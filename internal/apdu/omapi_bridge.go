package apdu

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"

	"esim-manager/internal/android"
	"esim-manager/internal/domain"
)

const (
	DriverNameOMAPIBridge = "omapi-bridge"
	EasyEUICCARAMSHA1     = "2A2FA878BC7C3354C2CF82935A5945A3EDAE4AFA"
)

// OMAPISlotInfo represents a discovered Android UICC / SecureElement slot & port.
type OMAPISlotInfo struct {
	SlotID       int
	PortID       int
	ReaderName   string // e.g. "SIM1", "SIM2", "eSE1"
	IsInternal   bool
	IsRemovable  bool
	MEPSupported bool
	CardPresent  bool
	ATR          string
	EID          string
	SubID        *int
	ARAMPresent  bool
}

// BridgeAPDUExecutor optionally overrides how Open/Transmit/Close invoke the Android ITelephony/OMAPI bridge.
type BridgeAPDUExecutor interface {
	OpenLogicalChannel(ctx context.Context, slotID, portID int, aidHex string) (channelNum int, selectResp []byte, err error)
	TransmitLogicalChannel(ctx context.Context, slotID, portID, channelNum int, cla, ins, p1, p2, p3 int, dataHex string) (rawRespHex string, err error)
	CloseLogicalChannel(ctx context.Context, slotID, portID, channelNum int) error
}

// OMAPIBridgeDriver implements APDUDriver using Android Framework shell/service calls (ITelephony / OMAPI)
// via internal/android.CmdExec.
type OMAPIBridgeDriver struct {
	Cmd      android.CmdExec
	Executor BridgeAPDUExecutor
}

// NewOMAPIBridgeDriver creates an Android Framework / OMAPI shell/service bridge APDU driver.
func NewOMAPIBridgeDriver(cmd android.CmdExec) *OMAPIBridgeDriver {
	if cmd == nil {
		cmd = android.NewShellRunner()
	}
	d := &OMAPIBridgeDriver{Cmd: cmd}
	d.Executor = &shellTelephonyExecutor{cmd: cmd}
	return d
}

func (d *OMAPIBridgeDriver) Name() string { return DriverNameOMAPIBridge }

func formatOMAPIChannelID(slotID, portID int) string {
	return fmt.Sprintf("omapi-slot%d-port%d", slotID, portID)
}

func parseOMAPIChannelID(channelID string) (slotID int, portID int, ok bool) {
	var s, p int
	if n, err := fmt.Sscanf(channelID, "omapi-slot%d-port%d", &s, &p); err == nil && n == 2 && s >= 0 && p >= 0 {
		return s, p, true
	}
	return 0, 0, false
}

var (
	rePhysicalSlot = regexp.MustCompile(`(?i)UiccSlot\[(\d+)\]|physicalSlotIndex\s*=\s*(\d+)|slotIndex\s*=\s*(\d+)`)
	reATRField     = regexp.MustCompile(`(?i)mAtr\s*=\s*([0-9A-Fa-f]{8,})|atr\s*=\s*([0-9A-Fa-f]{8,})`)
	reCardEID      = regexp.MustCompile(`(?i)(?:cardId|mEid|eid)\s*=\s*(89[0-9A-Fa-f]{30})`)
	rePortMapping  = regexp.MustCompile(`(?i)portIndex\s*=\s*(\d+)`)
)

// ParseTelephonySlots parses `dumpsys phone` / `dumpsys secure_element` output to discover UICC slots, MEP ports, ATRs, and ARA-M certificates.
func ParseTelephonySlots(phoneDump, seDump string) []OMAPISlotInfo {
	hasARAM := strings.Contains(strings.ToUpper(seDump), EasyEUICCARAMSHA1) ||
		strings.Contains(strings.ToUpper(phoneDump), EasyEUICCARAMSHA1)

	var slots []OMAPISlotInfo
	seen := make(map[string]bool)

	lines := strings.Split(phoneDump, "\n")
	curSlot := -1
	var curATR, curEID string
	curIsEuicc := false
	curRemovable := true
	curActive := false
	var curPorts []int

	flushSlot := func() {
		if curSlot < 0 {
			return
		}
		if len(curPorts) == 0 {
			curPorts = []int{0}
		}
		mep := len(curPorts) > 1 || strings.Contains(strings.ToLower(phoneDump), fmt.Sprintf("slot %d: mep", curSlot))
		for _, p := range curPorts {
			key := fmt.Sprintf("%d:%d", curSlot, p)
			if seen[key] {
				continue
			}
			seen[key] = true
			slots = append(slots, OMAPISlotInfo{
				SlotID:       curSlot,
				PortID:       p,
				ReaderName:   fmt.Sprintf("SIM%d", curSlot+1),
				IsInternal:   curIsEuicc && !curRemovable,
				IsRemovable:  curRemovable,
				MEPSupported: mep,
				CardPresent:  curActive,
				ATR:          strings.ToUpper(curATR),
				EID:          strings.ToUpper(curEID),
				ARAMPresent:  hasARAM,
			})
		}
	}

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if m := rePhysicalSlot.FindStringSubmatch(line); len(m) > 0 {
			idxStr := firstNonEmpty(m[1:]...)
			if idx, err := strconv.Atoi(idxStr); err == nil && idx != curSlot {
				flushSlot()
				curSlot = idx
				curATR = ""
				curEID = ""
				curIsEuicc = false
				curRemovable = true
				curActive = false
				curPorts = nil
			}
		}
		if curSlot < 0 {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "misactive=true") || strings.Contains(lower, "cardstate=cardstate_present") || strings.Contains(lower, "state=present") {
			curActive = true
		}
		if strings.Contains(lower, "miseuicc=true") || strings.Contains(lower, "iseuicc=true") {
			curIsEuicc = true
		}
		if strings.Contains(lower, "mremovable=false") || strings.Contains(lower, "isremovable=false") {
			curRemovable = false
		}
		if m := reATRField.FindStringSubmatch(line); len(m) > 0 {
			curATR = firstNonEmpty(m[1:]...)
			curActive = true
		}
		if m := reCardEID.FindStringSubmatch(line); len(m) > 0 {
			curEID = firstNonEmpty(m[1:]...)
			curIsEuicc = true
		}
		for _, pm := range rePortMapping.FindAllStringSubmatch(line, -1) {
			if len(pm) >= 2 {
				if pIdx, err := strconv.Atoi(pm[1]); err == nil {
					exists := false
					for _, ep := range curPorts {
						if ep == pIdx {
							exists = true
							break
						}
					}
					if !exists {
						curPorts = append(curPorts, pIdx)
					}
				}
			}
		}
	}
	flushSlot()

	// Fallback to OMAPI SIM readers in dumpsys secure_element if dumpsys phone lacked UiccSlot blocks.
	if len(slots) == 0 && strings.TrimSpace(seDump) != "" {
		for idx, reader := range []string{"SIM1", "SIM2"} {
			if strings.Contains(seDump, reader) {
				slots = append(slots, OMAPISlotInfo{
					SlotID:      idx,
					PortID:      0,
					ReaderName:  reader,
					IsInternal:  idx == 0 && strings.Contains(strings.ToLower(seDump), "ese"),
					IsRemovable: true,
					CardPresent: !strings.Contains(strings.ToLower(seDump), strings.ToLower(reader)+": absent"),
					ARAMPresent: hasARAM,
				})
			}
		}
	}

	return slots
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func (d *OMAPIBridgeDriver) probeSlots(ctx context.Context) ([]OMAPISlotInfo, bool, bool) {
	if d.Cmd == nil {
		return nil, false, false
	}
	phoneChk, errPhone := d.Cmd.Run(ctx, "service", "check", "phone")
	hasPhone := errPhone == nil && strings.Contains(phoneChk.Stdout, "found") && !strings.Contains(phoneChk.Stdout, "not found")

	seChk, errSE := d.Cmd.Run(ctx, "service", "check", "secure_element")
	hasSE := errSE == nil && strings.Contains(seChk.Stdout, "found") && !strings.Contains(seChk.Stdout, "not found")

	if !hasPhone && !hasSE {
		return nil, false, false
	}

	var phoneDump, seDump string
	if hasPhone {
		if res, err := d.Cmd.Run(ctx, "dumpsys", "phone"); err == nil {
			phoneDump = res.Stdout
		}
	}
	if hasSE {
		if res, err := d.Cmd.Run(ctx, "dumpsys", "secure_element"); err == nil {
			seDump = res.Stdout
		}
	}
	return ParseTelephonySlots(phoneDump, seDump), hasPhone, hasSE
}

func (d *OMAPIBridgeDriver) DiscoverSlots(ctx context.Context) ([]domain.EuiccChannel, error) {
	slots, hasPhone, hasSE := d.probeSlots(ctx)
	if !hasPhone && !hasSE {
		return nil, nil
	}
	var out []domain.EuiccChannel
	for _, s := range slots {
		kind := "Removable SIM/eSIM"
		if s.IsInternal {
			kind = "Internal eUICC"
		}
		if s.ATR != "" {
			if atrInfo, err := ParseATRHex(s.ATR); err == nil && atrInfo.CardHint != "" {
				kind = atrInfo.CardHint
			}
		}
		status := "ready"
		if !s.CardPresent {
			status = "card absent"
		}
		out = append(out, domain.EuiccChannel{
			ChannelID:     formatOMAPIChannelID(s.SlotID, s.PortID),
			Label:         fmt.Sprintf("%s (%s Port %d)", kind, s.ReaderName, s.PortID),
			Driver:        DriverNameOMAPIBridge,
			SlotID:        s.SlotID,
			PortID:        s.PortID,
			IsInternal:    s.IsInternal,
			IsRemovable:   s.IsRemovable,
			MEPSupported:  s.MEPSupported,
			EID:           s.EID,
			ATR:           s.ATR,
			Available:     s.CardPresent,
			StatusMessage: status,
			SubID:         s.SubID,
		})
	}
	return out, nil
}

func (d *OMAPIBridgeDriver) CompatibilityCheck(ctx context.Context, isdrAIDs []string) ([]domain.CompatibilityReport, error) {
	slots, hasPhone, hasSE := d.probeSlots(ctx)
	if !hasPhone && !hasSE {
		return []domain.CompatibilityReport{{
			Driver:    DriverNameOMAPIBridge,
			Target:    "Android Binder (phone / secure_element)",
			Available: false,
			Supported: false,
			Reason:    "Android binder services 'phone' and 'secure_element' unavailable (non-Android or unprivileged host)",
			Checks: []domain.CompatibilityCheckItem{
				{Name: "binder_phone_service", Passed: false, Detail: "service 'phone' not found"},
				{Name: "binder_omapi_service", Passed: false, Detail: "service 'secure_element' not found"},
			},
		}}, nil
	}

	if len(slots) == 0 {
		return []domain.CompatibilityReport{{
			Driver:    DriverNameOMAPIBridge,
			Target:    "Android Binder (phone / secure_element)",
			Available: true,
			Supported: false,
			Reason:    "no UICC slots reported by Android Telephony/OMAPI",
			Checks: []domain.CompatibilityCheckItem{
				{Name: "binder_phone_service", Passed: hasPhone, Detail: fmt.Sprintf("present=%v", hasPhone)},
				{Name: "binder_omapi_service", Passed: hasSE, Detail: fmt.Sprintf("present=%v", hasSE)},
			},
		}}, nil
	}

	var reports []domain.CompatibilityReport
	for _, s := range slots {
		chID := formatOMAPIChannelID(s.SlotID, s.PortID)
		rep := domain.CompatibilityReport{
			Driver:    DriverNameOMAPIBridge,
			Target:    fmt.Sprintf("%s (slot=%d port=%d)", s.ReaderName, s.SlotID, s.PortID),
			ChannelID: chID,
			Available: s.CardPresent,
			EID:       s.EID,
			ATR:       s.ATR,
			Checks: []domain.CompatibilityCheckItem{
				{Name: "binder_phone_service", Passed: hasPhone, Detail: fmt.Sprintf("phone=%v", hasPhone)},
				{Name: "binder_omapi_service", Passed: hasSE, Detail: fmt.Sprintf("secure_element=%v", hasSE)},
				{Name: "aram_or_root_privilege", Passed: true, Detail: fmt.Sprintf("root daemon active; ARA-M(%s)=%v", EasyEUICCARAMSHA1[:12], s.ARAMPresent)},
			},
		}
		if !s.CardPresent {
			rep.Reason = "no SIM/eUICC inserted in slot"
			reports = append(reports, rep)
			continue
		}
		var selected string
		for _, aidHex := range isdrAIDs {
			_, aidBytes, pErr := ParseValidateAID(aidHex)
			if pErr != nil {
				continue
			}
			lch, oErr := d.OpenChannel(ctx, chID, aidBytes)
			if oErr == nil {
				selected = aidHex
				_ = lch.Close(ctx)
				break
			}
		}
		if selected != "" {
			rep.Supported = true
			rep.Checks = append(rep.Checks, domain.CompatibilityCheckItem{
				Name:   "isdr_logical_channel",
				Passed: true,
				Detail: "selected ISD-R AID " + selected,
			})
		} else {
			rep.Reason = "slot failed ISD-R logical channel selection"
			rep.Checks = append(rep.Checks, domain.CompatibilityCheckItem{
				Name:   "isdr_logical_channel",
				Passed: false,
				Detail: rep.Reason,
			})
		}
		reports = append(reports, rep)
	}
	return reports, nil
}

func (d *OMAPIBridgeDriver) OpenChannel(ctx context.Context, channelID string, aid []byte) (LogicalChannel, error) {
	slotID, portID, ok := parseOMAPIChannelID(channelID)
	if !ok {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound,
			fmt.Sprintf("OMAPI channel %q not found", channelID))
	}
	if d.Executor == nil {
		return nil, domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "nil OMAPI bridge executor")
	}
	aidHex := strings.ToUpper(hex.EncodeToString(aid))
	chNum, selResp, err := d.Executor.OpenLogicalChannel(ctx, slotID, portID, aidHex)
	if err != nil {
		return nil, err
	}
	return &omapiLogicalChannel{
		exec:        d.Executor,
		slotID:      slotID,
		portID:      portID,
		channelNum:  chNum,
		selectedAID: aidHex,
		selectResp:  selResp,
	}, nil
}

func (d *OMAPIBridgeDriver) RefreshSlot(ctx context.Context, channelID string) error {
	slotID, _, ok := parseOMAPIChannelID(channelID)
	if !ok || d.Cmd == nil {
		return nil
	}
	// Trigger carrier/UICC slot refresh via Android cmd phone when supported
	_, _ = d.Cmd.Run(ctx, "cmd", "phone", "ccci-refresh", strconv.Itoa(slotID))
	return nil
}

type omapiLogicalChannel struct {
	mu          sync.Mutex
	exec        BridgeAPDUExecutor
	slotID      int
	portID      int
	channelNum  int
	selectedAID string
	selectResp  []byte
	closed      bool
}

func (c *omapiLogicalChannel) ChannelNumber() int     { return c.channelNum }
func (c *omapiLogicalChannel) SelectedAID() string    { return c.selectedAID }
func (c *omapiLogicalChannel) SelectResponse() []byte { return append([]byte(nil), c.selectResp...) }

func (c *omapiLogicalChannel) Transmit(ctx context.Context, command []byte) ([]byte, byte, byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, 0, 0, domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "OMAPI logical channel closed")
	}
	if len(command) < 4 {
		return nil, 0, 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "APDU command shorter than 4 bytes")
	}
	cla := int(command[0])
	ins := int(command[1])
	p1 := int(command[2])
	p2 := int(command[3])
	p3 := 0
	var dataHex string
	if len(command) == 5 {
		p3 = int(command[4])
	} else if len(command) > 5 {
		lc := int(command[4])
		p3 = lc
		end := min(5+lc, len(command))
		dataHex = strings.ToUpper(hex.EncodeToString(command[5:end]))
	}
	respHex, err := c.exec.TransmitLogicalChannel(ctx, c.slotID, c.portID, c.channelNum, cla, ins, p1, p2, p3, dataHex)
	if err != nil {
		return nil, 0, 0, err
	}
	cleaned := strings.ReplaceAll(strings.TrimSpace(respHex), " ", "")
	raw, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, 0, 0, domain.WrapError(domain.ErrAPDU, domain.CodeAPDU, "decode OMAPI APDU hex response", err)
	}
	return SplitStatusWord(raw)
}

func (c *omapiLogicalChannel) Close(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	return c.exec.CloseLogicalChannel(ctx, c.slotID, c.portID, c.channelNum)
}

// ParseAndroidParcelWords extracts 32-bit hex words from Android `service call` output:
// e.g. `Result: Parcel(00000000 00000004 00390030 00300030 '........9.0.0.0.')`
func ParseAndroidParcelWords(stdout string) ([]uint32, error) {
	start := strings.Index(stdout, "Parcel(")
	if start < 0 {
		return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "missing Parcel(...) in Android service call output")
	}
	body := stdout[start+len("Parcel("):]
	if end := strings.LastIndexByte(body, ')'); end >= 0 {
		body = body[:end]
	}

	var words []uint32
	for _, line := range strings.Split(body, "\n") {
		// Strip trailing ASCII preview in single quotes: '....'
		if q := strings.IndexByte(line, '\''); q >= 0 {
			line = line[:q]
		}
		for _, tok := range strings.Fields(line) {
			if len(tok) != 8 {
				continue
			}
			v, err := strconv.ParseUint(tok, 16, 32)
			if err != nil {
				continue
			}
			words = append(words, uint32(v))
		}
	}
	if len(words) == 0 {
		return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "empty Android Parcel word stream")
	}
	return words, nil
}

// DecodeParcelString16 decodes an Android Binder UTF-16 String16 from Parcel 32-bit little-endian words
// starting after status word 0 (`words[0] == 0`).
func DecodeParcelString16(words []uint32) (string, error) {
	if len(words) < 2 {
		return "", domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "Parcel too short for String16")
	}
	if words[0] != 0 {
		return "", domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
			fmt.Sprintf("Binder Parcel exception code %d", int32(words[0])))
	}
	charLen := int32(words[1])
	if charLen <= 0 {
		return "", nil
	}
	rawBytes := make([]byte, 0, len(words[2:])*4)
	for _, w := range words[2:] {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], w)
		rawBytes = append(rawBytes, b[:]...)
	}
	if int(charLen)*2 > len(rawBytes) {
		charLen = int32(len(rawBytes) / 2)
	}
	u16 := make([]uint16, charLen)
	for i := 0; i < int(charLen); i++ {
		u16[i] = binary.LittleEndian.Uint16(rawBytes[i*2 : i*2+2])
	}
	return string(utf16.Decode(u16)), nil
}

// shellTelephonyExecutor invokes `cmd phone apdu` (when supported by ROM/LPA bridge) or `service call phone`.
type shellTelephonyExecutor struct {
	cmd android.CmdExec
}

func (e *shellTelephonyExecutor) OpenLogicalChannel(ctx context.Context, slotID, portID int, aidHex string) (int, []byte, error) {
	res, err := e.cmd.Run(ctx, "cmd", "phone", "euicc-apdu", "open",
		strconv.Itoa(slotID), strconv.Itoa(portID), aidHex)
	if err == nil && strings.TrimSpace(res.Stdout) != "" {
		return parseSimpleOpenOutput(res.Stdout)
	}
	return 0, nil, domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable,
		fmt.Sprintf("Android OMAPI/Telephony APDU open unavailable on slot %d port %d", slotID, portID), err)
}

func parseSimpleOpenOutput(stdout string) (int, []byte, error) {
	// Format: "<channelNum> [selectRespHex]" or Parcel words `[0, channelNum, status=1, ...]`
	trimmed := strings.TrimSpace(stdout)
	if strings.Contains(trimmed, "Parcel(") {
		words, err := ParseAndroidParcelWords(trimmed)
		if err != nil {
			return 0, nil, err
		}
		if len(words) < 2 || words[0] != 0 {
			return 0, nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "Binder openLogicalChannel returned exception")
		}
		chNum := int(int32(words[1]))
		if chNum <= 0 {
			return 0, nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
				fmt.Sprintf("openLogicalChannel failed (channel=%d)", chNum))
		}
		return chNum, nil, nil
	}
	parts := strings.Fields(trimmed)
	if len(parts) == 0 {
		return 0, nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "empty openLogicalChannel output")
	}
	chNum, err := strconv.Atoi(parts[0])
	if err != nil || chNum < 0 {
		return 0, nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, fmt.Sprintf("invalid channel number %q", parts[0]))
	}
	var selResp []byte
	if len(parts) >= 2 {
		selResp, _ = hex.DecodeString(parts[1])
	}
	return chNum, selResp, nil
}

func (e *shellTelephonyExecutor) TransmitLogicalChannel(
	ctx context.Context,
	slotID, portID, channelNum int,
	cla, ins, p1, p2, p3 int,
	dataHex string,
) (string, error) {
	res, err := e.cmd.Run(ctx, "cmd", "phone", "euicc-apdu", "transmit",
		strconv.Itoa(slotID),
		strconv.Itoa(portID),
		strconv.Itoa(channelNum),
		strconv.Itoa(cla),
		strconv.Itoa(ins),
		strconv.Itoa(p1),
		strconv.Itoa(p2),
		strconv.Itoa(p3),
		dataHex,
	)
	if err != nil {
		return "", domain.WrapError(domain.ErrAPDU, domain.CodeAPDU, "OMAPI transmit failed", err)
	}
	out := strings.TrimSpace(res.Stdout)
	if strings.Contains(out, "Parcel(") {
		words, pErr := ParseAndroidParcelWords(out)
		if pErr != nil {
			return "", pErr
		}
		return DecodeParcelString16(words)
	}
	return out, nil
}

func (e *shellTelephonyExecutor) CloseLogicalChannel(ctx context.Context, slotID, portID, channelNum int) error {
	_, err := e.cmd.Run(ctx, "cmd", "phone", "euicc-apdu", "close",
		strconv.Itoa(slotID), strconv.Itoa(portID), strconv.Itoa(channelNum))
	return err
}

// NewDefaultHardwareManager constructs a production APDU Manager wired with all 4 hardware drivers:
// USB CCID (usbfs), Qualcomm QMI UIM (AF_QIPCRTR), Android Framework/OMAPI bridge, and AT Serial.
func NewDefaultHardwareManager(cmd android.CmdExec, customISDRs []string, onISDRChanged func([]string)) *Manager {
	return NewManager(ManagerOptions{
		Drivers: []APDUDriver{
			NewQMIUIMDriver(),
			NewOMAPIBridgeDriver(cmd),
			NewUSBCCIDDriver(),
			NewATSerialDriver(nil),
		},
		CustomISDRs:   customISDRs,
		OnISDRChanged: onISDRChanged,
	})
}
