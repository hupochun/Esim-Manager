package apdu

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"esim-manager/internal/domain"
)

const (
	DriverNameUSBCCID = "usbfs-ccid"

	ccidMsgIccPowerOn    byte = 0x62
	ccidMsgIccPowerOff   byte = 0x63
	ccidMsgGetSlotStatus byte = 0x65
	ccidMsgXfrBlock      byte = 0x6F

	ccidRespDataBlock  byte = 0x80
	ccidRespSlotStatus byte = 0x81

	usbClassSmartCard = 0x0B
)

// USBCCIDDeviceInfo describes a discovered USB Smart Card (CCID) interface.
type USBCCIDDeviceInfo struct {
	DeviceID        string
	SysfsPath       string
	DevNodePath     string
	BusNum          int
	DevNum          int
	VendorID        uint16
	ProductID       uint16
	ProductName     string
	InterfaceNumber int
	BulkOutEP       uint8
	BulkInEP        uint8
	MaxPacketSize   int
}

// CCIDBulkTransport abstracts USB bulk endpoint transfers so real Linux usbfs ioctls and deterministic
// unit tests share the exact same CCID Rev 1.1 protocol framing engine.
type CCIDBulkTransport interface {
	BulkOut(ctx context.Context, data []byte, timeoutMs int) error
	BulkIn(ctx context.Context, maxLen int, timeoutMs int) ([]byte, error)
	Close() error
}

// CCIDTransportOpener opens a CCIDBulkTransport for a discovered USBCCIDDeviceInfo.
type CCIDTransportOpener func(dev USBCCIDDeviceInfo) (CCIDBulkTransport, error)

// USBCCIDDriver implements APDUDriver for external USB CCID smartcard readers (e.g. 5ber/9eSIM/ACR39U)
// via pure-Go Linux usbfs bulk transfer ioctls.
type USBCCIDDriver struct {
	SysfsRoot string
	DevRoot   string
	TimeoutMs int
	Opener    CCIDTransportOpener
	Devices   []USBCCIDDeviceInfo // Optional static override for unit tests
}

// NewUSBCCIDDriver constructs a pure-Go Linux usbfs USB CCID driver.
func NewUSBCCIDDriver() *USBCCIDDriver {
	return &USBCCIDDriver{
		SysfsRoot: "/sys/bus/usb/devices",
		DevRoot:   "/dev/bus/usb",
		TimeoutMs: 5000,
		Opener:    openLinuxUsbfsCCID,
	}
}

func (d *USBCCIDDriver) Name() string { return DriverNameUSBCCID }

func (d *USBCCIDDriver) timeoutMs() int {
	if d.TimeoutMs <= 0 {
		return 5000
	}
	return d.TimeoutMs
}

func (d *USBCCIDDriver) enumerateDevices() ([]USBCCIDDeviceInfo, error) {
	if len(d.Devices) > 0 {
		out := make([]USBCCIDDeviceInfo, len(d.Devices))
		copy(out, d.Devices)
		return out, nil
	}
	sysRoot := d.SysfsRoot
	if strings.TrimSpace(sysRoot) == "" {
		sysRoot = "/sys/bus/usb/devices"
	}
	devRoot := d.DevRoot
	if strings.TrimSpace(devRoot) == "" {
		devRoot = "/dev/bus/usb"
	}

	entries, err := os.ReadDir(sysRoot)
	if err != nil {
		return nil, err
	}

	var found []USBCCIDDeviceInfo
	for _, entry := range entries {
		name := entry.Name()
		// Top-level USB devices do not contain ':' (interfaces contain ':').
		if strings.Contains(name, ":") || strings.HasPrefix(name, "usb") {
			continue
		}
		devDir := filepath.Join(sysRoot, name)
		busNum, err1 := readSysfsInt(filepath.Join(devDir, "busnum"), 10)
		devNum, err2 := readSysfsInt(filepath.Join(devDir, "devnum"), 10)
		if err1 != nil || err2 != nil {
			continue
		}
		vid, _ := readSysfsInt(filepath.Join(devDir, "idVendor"), 16)
		pid, _ := readSysfsInt(filepath.Join(devDir, "idProduct"), 16)
		prodBytes, _ := os.ReadFile(filepath.Join(devDir, "product"))
		prodName := strings.TrimSpace(string(prodBytes))

		rawDesc, _ := os.ReadFile(filepath.Join(devDir, "descriptors"))
		ifaces := parseUSBCCIDDescriptors(rawDesc)
		if len(ifaces) == 0 {
			// Fallback to sysfs interface sub-directories if raw descriptors unreadable
			ifaces = scanSysfsCCIDInterfaces(devDir)
		}
		for _, ifc := range ifaces {
			devPath := filepath.Join(devRoot, fmt.Sprintf("%03d", busNum), fmt.Sprintf("%03d", devNum))
			label := prodName
			if label == "" {
				label = fmt.Sprintf("USB CCID %04x:%04x", vid, pid)
			}
			found = append(found, USBCCIDDeviceInfo{
				DeviceID:        fmt.Sprintf("usb-%03d-%03d-if%d", busNum, devNum, ifc.ifaceNum),
				SysfsPath:       devDir,
				DevNodePath:     devPath,
				BusNum:          busNum,
				DevNum:          devNum,
				VendorID:        uint16(vid),
				ProductID:       uint16(pid),
				ProductName:     label,
				InterfaceNumber: ifc.ifaceNum,
				BulkOutEP:       ifc.bulkOut,
				BulkInEP:        ifc.bulkIn,
				MaxPacketSize:   ifc.maxPkt,
			})
		}
	}

	sort.Slice(found, func(i, j int) bool {
		return found[i].DeviceID < found[j].DeviceID
	})
	return found, nil
}

type parsedCCIDIface struct {
	ifaceNum int
	bulkOut  uint8
	bulkIn   uint8
	maxPkt   int
}

// parseUSBCCIDDescriptors parses binary USB device + config descriptors to locate SmartCard (0x0B) interfaces and Bulk IN/OUT endpoints.
func parseUSBCCIDDescriptors(desc []byte) []parsedCCIDIface {
	var out []parsedCCIDIface
	var cur *parsedCCIDIface

	pos := 0
	for pos+2 <= len(desc) {
		bLen := int(desc[pos])
		bType := desc[pos+1]
		if bLen < 2 || pos+bLen > len(desc) {
			break
		}
		rec := desc[pos : pos+bLen]
		pos += bLen

		switch bType {
		case 0x04: // Interface Descriptor
			if len(rec) >= 9 {
				if cur != nil && cur.bulkOut != 0 && cur.bulkIn != 0 {
					out = append(out, *cur)
				}
				cur = nil
				if rec[5] == usbClassSmartCard {
					cur = &parsedCCIDIface{
						ifaceNum: int(rec[2]),
						maxPkt:   64,
					}
				}
			}
		case 0x05: // Endpoint Descriptor
			if cur != nil && len(rec) >= 7 {
				epAddr := rec[2]
				bmAttr := rec[3]
				if (bmAttr & 0x03) == 0x02 { // Bulk transfer
					maxPkt := int(binary.LittleEndian.Uint16(rec[4:6]) & 0x07FF)
					if maxPkt > cur.maxPkt {
						cur.maxPkt = maxPkt
					}
					if (epAddr & 0x80) != 0 {
						if cur.bulkIn == 0 {
							cur.bulkIn = epAddr
						}
					} else {
						if cur.bulkOut == 0 {
							cur.bulkOut = epAddr
						}
					}
				}
			}
		}
	}
	if cur != nil && cur.bulkOut != 0 && cur.bulkIn != 0 {
		out = append(out, *cur)
	}
	return out
}

func scanSysfsCCIDInterfaces(devDir string) []parsedCCIDIface {
	sub, err := os.ReadDir(devDir)
	if err != nil {
		return nil
	}
	var out []parsedCCIDIface
	for _, s := range sub {
		if !strings.Contains(s.Name(), ":") {
			continue
		}
		ifDir := filepath.Join(devDir, s.Name())
		cls, err := readSysfsInt(filepath.Join(ifDir, "bInterfaceClass"), 16)
		if err != nil || cls != usbClassSmartCard {
			continue
		}
		ifNum, _ := readSysfsInt(filepath.Join(ifDir, "bInterfaceNumber"), 16)
		ifc := parsedCCIDIface{ifaceNum: ifNum, bulkOut: 0x02, bulkIn: 0x81, maxPkt: 64}
		epEntries, _ := os.ReadDir(ifDir)
		for _, ep := range epEntries {
			if !strings.HasPrefix(ep.Name(), "ep_") {
				continue
			}
			epDir := filepath.Join(ifDir, ep.Name())
			tBytes, _ := os.ReadFile(filepath.Join(epDir, "type"))
			if !strings.EqualFold(strings.TrimSpace(string(tBytes)), "Bulk") {
				continue
			}
			addr, err := strconv.ParseUint(strings.TrimPrefix(ep.Name(), "ep_"), 16, 8)
			if err != nil {
				continue
			}
			if (addr & 0x80) != 0 {
				ifc.bulkIn = uint8(addr)
			} else {
				ifc.bulkOut = uint8(addr)
			}
		}
		out = append(out, ifc)
	}
	return out
}

func readSysfsInt(path string, base int) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), base, 32)
	if err != nil {
		return 0, err
	}
	return int(v), nil
}

func (d *USBCCIDDriver) DiscoverSlots(ctx context.Context) ([]domain.EuiccChannel, error) {
	devs, err := d.enumerateDevices()
	if err != nil || len(devs) == 0 {
		return nil, nil
	}
	opener := d.Opener
	if opener == nil {
		opener = openLinuxUsbfsCCID
	}

	var channels []domain.EuiccChannel
	for idx, dev := range devs {
		if err := ctx.Err(); err != nil {
			return channels, err
		}
		ch := domain.EuiccChannel{
			ChannelID:   dev.DeviceID,
			Label:       dev.ProductName,
			Driver:      DriverNameUSBCCID,
			SlotID:      100 + idx,
			PortID:      0,
			IsInternal:  false,
			IsRemovable: true,
			Available:   false,
		}
		tr, openErr := opener(dev)
		if openErr != nil {
			ch.StatusMessage = openErr.Error()
			channels = append(channels, ch)
			continue
		}
		sess := NewCCIDCardSession(tr, 0, d.timeoutMs())
		atr, pwrErr := sess.PowerOn(ctx)
		_ = sess.CloseCard()
		if pwrErr != nil {
			ch.StatusMessage = pwrErr.Error()
			channels = append(channels, ch)
			continue
		}
		ch.ATR = strings.ToUpper(hex.EncodeToString(atr))
		if atrInfo, err := ParseATR(atr); err == nil {
			ch.MEPSupported = atrInfo.MEPCapable
		}
		ch.Available = true
		ch.StatusMessage = "ready"
		channels = append(channels, ch)
	}
	return channels, nil
}

func (d *USBCCIDDriver) CompatibilityCheck(ctx context.Context, isdrAIDs []string) ([]domain.CompatibilityReport, error) {
	devs, err := d.enumerateDevices()
	if err != nil || len(devs) == 0 {
		return []domain.CompatibilityReport{{
			Driver:    DriverNameUSBCCID,
			Target:    "/dev/bus/usb",
			Available: false,
			Supported: false,
			Reason:    "no USB CCID smartcard readers detected",
			Checks: []domain.CompatibilityCheckItem{{
				Name:   "usb_ccid_enumeration",
				Passed: false,
				Detail: "0 USB class 0x0B CCID interfaces present",
			}},
		}}, nil
	}

	opener := d.Opener
	if opener == nil {
		opener = openLinuxUsbfsCCID
	}

	var reports []domain.CompatibilityReport
	for _, dev := range devs {
		rep := domain.CompatibilityReport{
			Driver:    DriverNameUSBCCID,
			Target:    dev.DevNodePath,
			ChannelID: dev.DeviceID,
			Checks: []domain.CompatibilityCheckItem{{
				Name:   "usb_ccid_descriptor",
				Passed: true,
				Detail: fmt.Sprintf("%s (%04x:%04x if=%d in=0x%02x out=0x%02x)", dev.ProductName, dev.VendorID, dev.ProductID, dev.InterfaceNumber, dev.BulkInEP, dev.BulkOutEP),
			}},
		}
		tr, openErr := opener(dev)
		if openErr != nil {
			rep.Reason = openErr.Error()
			rep.Checks = append(rep.Checks, domain.CompatibilityCheckItem{
				Name:   "usbfs_open_claim",
				Passed: false,
				Detail: openErr.Error(),
			})
			reports = append(reports, rep)
			continue
		}
		rep.Available = true
		sess := NewCCIDCardSession(tr, 0, d.timeoutMs())
		atr, pwrErr := sess.PowerOn(ctx)
		if pwrErr != nil {
			_ = sess.CloseCard()
			rep.Reason = pwrErr.Error()
			rep.Checks = append(rep.Checks, domain.CompatibilityCheckItem{
				Name:   "icc_power_on",
				Passed: false,
				Detail: pwrErr.Error(),
			})
			reports = append(reports, rep)
			continue
		}
		rep.ATR = strings.ToUpper(hex.EncodeToString(atr))
		rep.Checks = append(rep.Checks, domain.CompatibilityCheckItem{
			Name:   "icc_power_on",
			Passed: true,
			Detail: "ATR=" + rep.ATR,
		})

		// Probe ISD-R selection
		var selected string
		for _, aidHex := range isdrAIDs {
			_, aidBytes, err := ParseValidateAID(aidHex)
			if err != nil {
				continue
			}
			lch, chErr := OpenRawISO7816Channel(ctx, nopCloseExchanger{sess}, aidBytes)
			if chErr == nil {
				selected = aidHex
				_ = lch.Close(ctx)
				break
			}
		}
		_ = sess.CloseCard()
		if selected != "" {
			rep.Supported = true
			rep.Checks = append(rep.Checks, domain.CompatibilityCheckItem{
				Name:   "isdr_select",
				Passed: true,
				Detail: "selected ISD-R AID " + selected,
			})
		} else {
			rep.Reason = "card answered ATR but rejected ISD-R AID selection"
			rep.Checks = append(rep.Checks, domain.CompatibilityCheckItem{
				Name:   "isdr_select",
				Passed: false,
				Detail: rep.Reason,
			})
		}
		reports = append(reports, rep)
	}
	return reports, nil
}

type nopCloseExchanger struct {
	inner RawCardExchanger
}

func (n nopCloseExchanger) ExchangeAPDU(ctx context.Context, cmd []byte) ([]byte, error) {
	return n.inner.ExchangeAPDU(ctx, cmd)
}
func (n nopCloseExchanger) CloseCard() error { return nil }

func (d *USBCCIDDriver) OpenChannel(ctx context.Context, channelID string, aid []byte) (LogicalChannel, error) {
	devs, err := d.enumerateDevices()
	if err != nil {
		return nil, domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "enumerate USB CCID devices", err)
	}
	var target *USBCCIDDeviceInfo
	for i := range devs {
		if devs[i].DeviceID == channelID {
			target = &devs[i]
			break
		}
	}
	if target == nil {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("USB CCID device %q not found", channelID))
	}
	opener := d.Opener
	if opener == nil {
		opener = openLinuxUsbfsCCID
	}
	tr, err := opener(*target)
	if err != nil {
		return nil, domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "open USB CCID transport", err)
	}
	sess := NewCCIDCardSession(tr, 0, d.timeoutMs())
	if _, err := sess.PowerOn(ctx); err != nil {
		_ = sess.CloseCard()
		return nil, err
	}
	return OpenRawISO7816Channel(ctx, sess, aid)
}

func (d *USBCCIDDriver) RefreshSlot(ctx context.Context, channelID string) error {
	devs, err := d.enumerateDevices()
	if err != nil {
		return err
	}
	opener := d.Opener
	if opener == nil {
		opener = openLinuxUsbfsCCID
	}
	for _, dev := range devs {
		if dev.DeviceID == channelID {
			tr, err := opener(dev)
			if err != nil {
				return err
			}
			sess := NewCCIDCardSession(tr, 0, d.timeoutMs())
			_, pErr := sess.PowerOn(ctx)
			cErr := sess.CloseCard()
			if pErr != nil {
				return pErr
			}
			return cErr
		}
	}
	return nil
}

// CCIDCardSession implements USB CCID Rev 1.1 framing (IccPowerOn, IccPowerOff, GetSlotStatus, XfrBlock)
// and satisfies RawCardExchanger.
type CCIDCardSession struct {
	mu        sync.Mutex
	transport CCIDBulkTransport
	slot      uint8
	seq       atomic.Uint32
	timeoutMs int
	poweredOn bool
	closed    bool
}

// NewCCIDCardSession creates a CCID protocol session on the given slot index (usually 0).
func NewCCIDCardSession(transport CCIDBulkTransport, slot uint8, timeoutMs int) *CCIDCardSession {
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	return &CCIDCardSession{
		transport: transport,
		slot:      slot,
		timeoutMs: timeoutMs,
	}
}

func (s *CCIDCardSession) nextSeq() byte {
	return byte((s.seq.Add(1) - 1) & 0xFF)
}

// EncodeCCIDFrame constructs a 10-byte CCID header followed by payload.
func EncodeCCIDFrame(msgType byte, slot byte, seq byte, spec0, spec1, spec2 byte, payload []byte) []byte {
	frame := make([]byte, 10+len(payload))
	frame[0] = msgType
	binary.LittleEndian.PutUint32(frame[1:5], uint32(len(payload)))
	frame[5] = slot
	frame[6] = seq
	frame[7] = spec0
	frame[8] = spec1
	frame[9] = spec2
	copy(frame[10:], payload)
	return frame
}

// PowerOn sends PC_to_RDR_IccPowerOn (auto voltage 0x00) and returns the card's ATR bytes.
func (s *CCIDCardSession) PowerOn(ctx context.Context) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	seq := s.nextSeq()
	frame := EncodeCCIDFrame(ccidMsgIccPowerOn, s.slot, seq, 0x00, 0x00, 0x00, nil)
	data, err := s.transceiveLocked(ctx, seq, ccidRespDataBlock, frame)
	if err != nil {
		return nil, err
	}
	s.poweredOn = true
	return data, nil
}

// GetSlotStatus sends PC_to_RDR_GetSlotStatus and returns bmICCStatus (0=active, 1=inactive, 2=absent).
func (s *CCIDCardSession) GetSlotStatus(ctx context.Context) (byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	seq := s.nextSeq()
	frame := EncodeCCIDFrame(ccidMsgGetSlotStatus, s.slot, seq, 0x00, 0x00, 0x00, nil)
	if err := s.transport.BulkOut(ctx, frame, s.timeoutMs); err != nil {
		return 0, domain.WrapError(domain.ErrAPDU, domain.CodeAPDU, "CCID GetSlotStatus BulkOut", err)
	}
	resp, err := s.transport.BulkIn(ctx, 64, s.timeoutMs)
	if err != nil {
		return 0, domain.WrapError(domain.ErrAPDU, domain.CodeAPDU, "CCID GetSlotStatus BulkIn", err)
	}
	if len(resp) < 10 || resp[0] != ccidRespSlotStatus {
		return 0, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "invalid CCID RDR_to_PC_SlotStatus header")
	}
	return resp[7] & 0x03, nil
}

// ExchangeAPDU sends PC_to_RDR_XfrBlock and reads RDR_to_PC_DataBlock, handling CCID time-extension packets.
func (s *CCIDCardSession) ExchangeAPDU(ctx context.Context, cmd []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil, domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "CCID session closed")
	}
	seq := s.nextSeq()
	// bBWI = 0x00, wLevelParameter = 0x0000 (short APDU / TPDU exchange)
	frame := EncodeCCIDFrame(ccidMsgXfrBlock, s.slot, seq, 0x00, 0x00, 0x00, cmd)
	return s.transceiveLocked(ctx, seq, ccidRespDataBlock, frame)
}

func (s *CCIDCardSession) transceiveLocked(ctx context.Context, seq byte, wantType byte, frame []byte) ([]byte, error) {
	if err := s.transport.BulkOut(ctx, frame, s.timeoutMs); err != nil {
		return nil, domain.WrapError(domain.ErrAPDU, domain.CodeAPDU, "CCID BulkOut failed", err)
	}

	const maxReadLoops = 64
	for attempt := 0; attempt < maxReadLoops; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pkt, err := s.transport.BulkIn(ctx, 4096, s.timeoutMs)
		if err != nil {
			return nil, domain.WrapError(domain.ErrAPDU, domain.CodeAPDU, "CCID BulkIn failed", err)
		}
		if len(pkt) < 10 {
			return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
				fmt.Sprintf("short CCID packet (%d bytes)", len(pkt)))
		}
		msgType := pkt[0]
		dwLen := int(binary.LittleEndian.Uint32(pkt[1:5]))
		respSeq := pkt[6]
		bStatus := pkt[7]
		bError := pkt[8]

		// Ignore asynchronous RDR_to_PC_NotifySlotChange (0x50) packets if reader shares bulk/intr pipe.
		if msgType == 0x50 || respSeq != seq {
			continue
		}

		cmdStatus := (bStatus >> 6) & 0x03
		if cmdStatus == 0x02 {
			// Time extension requested by smartcard reader: continue reading next BulkIn packet.
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if cmdStatus == 0x01 {
			return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
				fmt.Sprintf("CCID command failed (bStatus=0x%02X bError=0x%02X)", bStatus, bError))
		}
		if msgType != wantType {
			return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
				fmt.Sprintf("unexpected CCID response message 0x%02X (wanted 0x%02X)", msgType, wantType))
		}

		// Accumulate remaining payload bytes if USB packet was split across multiple BulkIn transfers.
		payload := append([]byte(nil), pkt[10:]...)
		for len(payload) < dwLen {
			more, mErr := s.transport.BulkIn(ctx, dwLen-len(payload)+64, s.timeoutMs)
			if mErr != nil {
				return nil, domain.WrapError(domain.ErrAPDU, domain.CodeAPDU, "CCID BulkIn continuation failed", mErr)
			}
			if len(more) == 0 {
				break
			}
			payload = append(payload, more...)
		}
		if len(payload) > dwLen {
			payload = payload[:dwLen]
		}
		return payload, nil
	}
	return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "CCID time-extension limit exceeded")
}

// CloseCard sends best-effort PC_to_RDR_IccPowerOff and closes the underlying USB bulk transport.
func (s *CCIDCardSession) CloseCard() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.poweredOn && s.transport != nil {
		seq := s.nextSeq()
		offFrame := EncodeCCIDFrame(ccidMsgIccPowerOff, s.slot, seq, 0x00, 0x00, 0x00, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_ = s.transport.BulkOut(ctx, offFrame, 500)
		_, _ = s.transport.BulkIn(ctx, 64, 500)
		cancel()
	}
	if s.transport != nil {
		return s.transport.Close()
	}
	return nil
}
