package apdu

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"esim-manager/internal/domain"
)

const (
	DriverNameQMIUIM = "qmi-uim"

	// Qualcomm QRTR & QMI UIM protocol constants
	QMIServiceUIM          uint32 = 0x0B
	QRTRTypeNewServer      uint32 = 0x04
	QRTRTypeRemoveServer   uint32 = 0x05
	QRTRTypeNewLookup      uint32 = 0x0A
	QRTRControlPort        uint32 = 0xFFFFFFFE

	qmiUIMGetCardStatusReq      uint16 = 0x002F
	qmiUIMPowerDownReq          uint16 = 0x0030
	qmiUIMPowerUpReq            uint16 = 0x0031
	qmiUIMSendAPDUReq           uint16 = 0x003B
	qmiUIMLogicalChannelReq     uint16 = 0x003F
	qmiUIMOpenLogicalChannelReq uint16 = 0x0042
)

// QMIPacketTransport abstracts an AF_QIPCRTR QMI UIM datagram session connected to the modem UIM service.
type QMIPacketTransport interface {
	SendQMI(ctx context.Context, payload []byte) error
	RecvQMI(ctx context.Context, timeout time.Duration) ([]byte, error)
	Close() error
}

// QMITransportDialer connects to Qualcomm QMI UIM service (0x0B) via AF_QIPCRTR or a test fake.
type QMITransportDialer func(ctx context.Context, timeout time.Duration) (QMIPacketTransport, error)

// QMIUIMSlotStatus summarizes physical card & port state parsed from QMI_UIM_GET_CARD_STATUS_RESP.
type QMIUIMSlotStatus struct {
	PhysicalSlot int
	CardPresent  bool
	MEPSupported bool
	ActivePorts  int
	ATR          []byte
}

// QMIUIMDriver implements APDUDriver over Qualcomm AF_QIPCRTR QMI UIM logical channels.
type QMIUIMDriver struct {
	Dialer  QMITransportDialer
	Timeout time.Duration
	txnSeq  atomic.Uint32
}

// NewQMIUIMDriver creates a pure-Go Qualcomm AF_QIPCRTR QMI UIM APDU driver.
func NewQMIUIMDriver() *QMIUIMDriver {
	return &QMIUIMDriver{
		Dialer:  dialLinuxQRTRUIM,
		Timeout: 5 * time.Second,
	}
}

func (d *QMIUIMDriver) Name() string { return DriverNameQMIUIM }

func (d *QMIUIMDriver) timeout() time.Duration {
	if d.Timeout <= 0 {
		return 5 * time.Second
	}
	return d.Timeout
}

func (d *QMIUIMDriver) nextTxnID() uint16 {
	v := uint16(d.txnSeq.Add(1) & 0xFFFF)
	if v == 0 {
		v = 1
	}
	return v
}

// QMITLV represents a single QMI Type-Length-Value element.
type QMITLV struct {
	Type  uint8
	Value []byte
}

// EncodeQMIRequest builds a 7-byte QMI service header (ctlFlags=0x00, txnID, msgID, msgLen) + TLVs.
func EncodeQMIRequest(txnID uint16, msgID uint16, tlvs ...QMITLV) []byte {
	bodyLen := 0
	for _, t := range tlvs {
		bodyLen += 3 + len(t.Value)
	}
	pkt := make([]byte, 7+bodyLen)
	pkt[0] = 0x00 // request
	binary.LittleEndian.PutUint16(pkt[1:3], txnID)
	binary.LittleEndian.PutUint16(pkt[3:5], msgID)
	binary.LittleEndian.PutUint16(pkt[5:7], uint16(bodyLen))

	off := 7
	for _, t := range tlvs {
		pkt[off] = t.Type
		binary.LittleEndian.PutUint16(pkt[off+1:off+3], uint16(len(t.Value)))
		copy(pkt[off+3:], t.Value)
		off += 3 + len(t.Value)
	}
	return pkt
}

// DecodeQMIResponse parses a QMI service packet, returning (ctlFlags, txnID, msgID, tlvs, err).
func DecodeQMIResponse(pkt []byte) (uint8, uint16, uint16, map[uint8][]byte, error) {
	if len(pkt) < 7 {
		return 0, 0, 0, nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
			fmt.Sprintf("short QMI UIM packet (%d bytes)", len(pkt)))
	}
	ctl := pkt[0]
	txnID := binary.LittleEndian.Uint16(pkt[1:3])
	msgID := binary.LittleEndian.Uint16(pkt[3:5])
	msgLen := int(binary.LittleEndian.Uint16(pkt[5:7]))
	if 7+msgLen > len(pkt) {
		msgLen = len(pkt) - 7
	}
	body := pkt[7 : 7+msgLen]
	tlvs := make(map[uint8][]byte)
	pos := 0
	for pos+3 <= len(body) {
		t := body[pos]
		ln := int(binary.LittleEndian.Uint16(body[pos+1 : pos+3]))
		pos += 3
		if pos+ln > len(body) {
			break
		}
		v := make([]byte, ln)
		copy(v, body[pos:pos+ln])
		tlvs[t] = v
		pos += ln
	}
	return ctl, txnID, msgID, tlvs, nil
}

// checkQMIResultTLV verifies QMI mandatory Result TLV 0x02 (result uint16 LE == 0, error uint16 LE).
func checkQMIResultTLV(tlvs map[uint8][]byte, op string) error {
	res, ok := tlvs[0x02]
	if !ok || len(res) < 4 {
		return nil
	}
	qmiResult := binary.LittleEndian.Uint16(res[0:2])
	qmiErr := binary.LittleEndian.Uint16(res[2:4])
	if qmiResult != 0 {
		return domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
			fmt.Sprintf("QMI UIM %s failed (qmiResult=%d qmiError=0x%04X)", op, qmiResult, qmiErr))
	}
	return nil
}

func exchangeQMI(ctx context.Context, tr QMIPacketTransport, timeout time.Duration, txnID uint16, msgID uint16, tlvs ...QMITLV) (map[uint8][]byte, error) {
	req := EncodeQMIRequest(txnID, msgID, tlvs...)
	if err := tr.SendQMI(ctx, req); err != nil {
		return nil, domain.WrapError(domain.ErrAPDU, domain.CodeAPDU, "QMI UIM send failed", err)
	}
	const maxReads = 32
	for i := 0; i < maxReads; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		raw, err := tr.RecvQMI(ctx, timeout)
		if err != nil {
			return nil, domain.WrapError(domain.ErrAPDU, domain.CodeAPDU, "QMI UIM recv failed", err)
		}
		ctl, gotTxn, gotMsg, parsed, err := DecodeQMIResponse(raw)
		if err != nil {
			return nil, err
		}
		// Skip unsolicited QMI indications (ctl == 0x04) or unrelated transaction IDs.
		if ctl == 0x04 || gotTxn != txnID || gotMsg != msgID {
			continue
		}
		return parsed, nil
	}
	return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "QMI UIM response transaction mismatch")
}

// parseQMICardStatusTLV decodes QMI_UIM_GET_CARD_STATUS TLV 0x10 (Card Status) and optional 0x19/0x11 ATR/MEP info.
func parseQMICardStatusTLV(tlvs map[uint8][]byte) []QMIUIMSlotStatus {
	raw, ok := tlvs[0x10]
	if !ok || len(raw) < 5 {
		return nil
	}
	// index_gw_pri(2B), index_1x_pri(2B), index_gw_sec(2B), index_1x_sec(2B), num_slot(1B)
	if len(raw) < 9 {
		return nil
	}
	numSlots := int(raw[8])
	pos := 9
	var out []QMIUIMSlotStatus
	for s := 0; s < numSlots && pos+4 <= len(raw); s++ {
		// card_state (uint8: 0=absent, 1=present, 2=error), upin_state(1B), upin_retries(1B), upuk_retries(1B),
		// error_code(1B), num_app(1B)
		if pos+6 > len(raw) {
			break
		}
		cardState := raw[pos]
		numApps := int(raw[pos+5])
		pos += 6
		// Skip per-app entries gracefully if present (minimum 8 bytes each in standard QMI UIM layout)
		for a := 0; a < numApps && pos < len(raw); a++ {
			if pos+5 > len(raw) {
				pos = len(raw)
				break
			}
			aidLen := int(raw[pos+4])
			skip := 5 + aidLen + 11
			if pos+skip > len(raw) {
				pos = len(raw)
				break
			}
			pos += skip
		}
		st := QMIUIMSlotStatus{
			PhysicalSlot: s,
			CardPresent:  cardState == 1,
			ActivePorts:  1,
		}
		out = append(out, st)
	}
	// Optional extended ATR TLV 0x1A (custom/extended card ATR list: count(1B) + [len(1B) + atrBytes]...)
	if atrRaw, hasATR := tlvs[0x1A]; hasATR && len(atrRaw) >= 2 {
		cnt := int(atrRaw[0])
		apos := 1
		for idx := 0; idx < cnt && idx < len(out) && apos < len(atrRaw); idx++ {
			ln := int(atrRaw[apos])
			apos++
			if apos+ln > len(atrRaw) {
				break
			}
			out[idx].ATR = append([]byte(nil), atrRaw[apos:apos+ln]...)
			if info, err := ParseATR(out[idx].ATR); err == nil && info.MEPCapable {
				out[idx].MEPSupported = true
				out[idx].ActivePorts = 2
			}
			apos += ln
		}
	}
	return out
}

func formatQMIChannelID(slot, port int) string {
	return fmt.Sprintf("qmi-slot%d-port%d", slot, port)
}

func parseQMIChannelID(channelID string) (slot int, port int, ok bool) {
	var s, p int
	if n, err := fmt.Sscanf(channelID, "qmi-slot%d-port%d", &s, &p); err == nil && n == 2 && s >= 0 && p >= 0 {
		return s, p, true
	}
	return 0, 0, false
}

func (d *QMIUIMDriver) DiscoverSlots(ctx context.Context) ([]domain.EuiccChannel, error) {
	dial := d.Dialer
	if dial == nil {
		dial = dialLinuxQRTRUIM
	}
	tr, err := dial(ctx, d.timeout())
	if err != nil {
		return nil, nil
	}
	defer tr.Close()

	tlvs, err := exchangeQMI(ctx, tr, d.timeout(), d.nextTxnID(), qmiUIMGetCardStatusReq)
	if err != nil {
		return nil, err
	}
	if err := checkQMIResultTLV(tlvs, "GET_CARD_STATUS"); err != nil {
		return nil, err
	}

	statuses := parseQMICardStatusTLV(tlvs)
	var out []domain.EuiccChannel
	for _, st := range statuses {
		ports := max(1, st.ActivePorts)
		for p := 0; p < ports; p++ {
			atrHex := strings.ToUpper(hex.EncodeToString(st.ATR))
			msg := "ready"
			if !st.CardPresent {
				msg = "no SIM/eUICC card present"
			}
			out = append(out, domain.EuiccChannel{
				ChannelID:     formatQMIChannelID(st.PhysicalSlot, p),
				Label:         fmt.Sprintf("Qualcomm QMI UIM Slot %d Port %d", st.PhysicalSlot, p),
				Driver:        DriverNameQMIUIM,
				SlotID:        st.PhysicalSlot,
				PortID:        p,
				IsInternal:    st.PhysicalSlot == 0,
				IsRemovable:   st.PhysicalSlot != 0,
				MEPSupported:  st.MEPSupported,
				ATR:           atrHex,
				Available:     st.CardPresent,
				StatusMessage: msg,
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Available && !out[j].Available
	})
	return out, nil
}

func (d *QMIUIMDriver) CompatibilityCheck(ctx context.Context, isdrAIDs []string) ([]domain.CompatibilityReport, error) {
	dial := d.Dialer
	if dial == nil {
		dial = dialLinuxQRTRUIM
	}
	tr, err := dial(ctx, d.timeout())
	if err != nil {
		return []domain.CompatibilityReport{{
			Driver:    DriverNameQMIUIM,
			Target:    "AF_QIPCRTR:0x0B",
			Available: false,
			Supported: false,
			Reason:    err.Error(),
			Checks: []domain.CompatibilityCheckItem{{
				Name:   "qrtr_qmi_uim_socket",
				Passed: false,
				Detail: err.Error(),
			}},
		}}, nil
	}
	defer tr.Close()

	tlvs, err := exchangeQMI(ctx, tr, d.timeout(), d.nextTxnID(), qmiUIMGetCardStatusReq)
	if err != nil {
		return []domain.CompatibilityReport{{
			Driver:    DriverNameQMIUIM,
			Target:    "AF_QIPCRTR:0x0B",
			Available: true,
			Supported: false,
			Reason:    err.Error(),
		}}, nil
	}
	statuses := parseQMICardStatusTLV(tlvs)
	if len(statuses) == 0 {
		return []domain.CompatibilityReport{{
			Driver:    DriverNameQMIUIM,
			Target:    "AF_QIPCRTR:0x0B",
			Available: true,
			Supported: false,
			Reason:    "QMI UIM returned 0 physical slots",
		}}, nil
	}

	var reports []domain.CompatibilityReport
	for _, st := range statuses {
		chID := formatQMIChannelID(st.PhysicalSlot, 0)
		rep := domain.CompatibilityReport{
			Driver:    DriverNameQMIUIM,
			Target:    fmt.Sprintf("UIM Slot %d", st.PhysicalSlot),
			ChannelID: chID,
			Available: st.CardPresent,
			ATR:       strings.ToUpper(hex.EncodeToString(st.ATR)),
			Checks: []domain.CompatibilityCheckItem{{
				Name:   "card_status",
				Passed: st.CardPresent,
				Detail: fmt.Sprintf("slot=%d present=%v", st.PhysicalSlot, st.CardPresent),
			}},
		}
		if !st.CardPresent {
			rep.Reason = "card absent"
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
				Name:   "open_logical_channel",
				Passed: true,
				Detail: "selected ISD-R AID " + selected,
			})
		} else {
			rep.Reason = "ISD-R selection rejected on QMI UIM slot"
			rep.Checks = append(rep.Checks, domain.CompatibilityCheckItem{
				Name:   "open_logical_channel",
				Passed: false,
				Detail: rep.Reason,
			})
		}
		reports = append(reports, rep)
	}
	return reports, nil
}

func (d *QMIUIMDriver) OpenChannel(ctx context.Context, channelID string, aid []byte) (LogicalChannel, error) {
	slot, _, ok := parseQMIChannelID(channelID)
	if !ok {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound,
			fmt.Sprintf("invalid QMI UIM channel ID %q", channelID))
	}
	dial := d.Dialer
	if dial == nil {
		dial = dialLinuxQRTRUIM
	}
	tr, err := dial(ctx, d.timeout())
	if err != nil {
		return nil, domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "dial QMI UIM QRTR", err)
	}

	// QMI slot index is 1-based (Slot 1 = 0x01, Slot 2 = 0x02).
	qmiSlot := uint8(slot + 1)
	aidVal := append([]byte{byte(len(aid))}, aid...)

	tlvs, err := exchangeQMI(
		ctx,
		tr,
		d.timeout(),
		d.nextTxnID(),
		qmiUIMOpenLogicalChannelReq,
		QMITLV{Type: 0x01, Value: []byte{qmiSlot}},
		QMITLV{Type: 0x10, Value: aidVal},
		QMITLV{Type: 0x11, Value: []byte{0x00}}, // FCP template
	)
	if err != nil {
		_ = tr.Close()
		return nil, err
	}
	if err := checkQMIResultTLV(tlvs, "OPEN_LOGICAL_CHANNEL"); err != nil {
		// Check optional card result TLV 0x11 (sw1, sw2) if present
		if swRaw, hasSW := tlvs[0x11]; hasSW && len(swRaw) >= 2 {
			_ = tr.Close()
			return nil, domain.NewAPDUError(swRaw[0], swRaw[1], "QMI UIM OPEN_LOGICAL_CHANNEL rejected by card")
		}
		_ = tr.Close()
		return nil, err
	}
	chTLV, ok := tlvs[0x10]
	if !ok || len(chTLV) < 1 {
		_ = tr.Close()
		return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "QMI UIM OPEN_LOGICAL_CHANNEL missing channel_id TLV 0x10")
	}
	logicalID := chTLV[0]

	var selResp []byte
	if sr, hasSR := tlvs[0x12]; hasSR && len(sr) >= 1 {
		ln := int(sr[0])
		if 1+ln <= len(sr) {
			selResp = append([]byte(nil), sr[1:1+ln]...)
		}
	}

	return &qmiLogicalChannel{
		driver:      d,
		transport:   tr,
		qmiSlot:     qmiSlot,
		channelID:   logicalID,
		selectedAID: strings.ToUpper(hex.EncodeToString(aid)),
		selectResp:  selResp,
	}, nil
}

func (d *QMIUIMDriver) RefreshSlot(ctx context.Context, channelID string) error {
	slot, _, ok := parseQMIChannelID(channelID)
	if !ok {
		return nil
	}
	dial := d.Dialer
	if dial == nil {
		dial = dialLinuxQRTRUIM
	}
	tr, err := dial(ctx, d.timeout())
	if err != nil {
		return err
	}
	defer tr.Close()

	qmiSlot := uint8(slot + 1)
	_, _ = exchangeQMI(ctx, tr, d.timeout(), d.nextTxnID(), qmiUIMPowerDownReq, QMITLV{Type: 0x01, Value: []byte{qmiSlot}})
	tlvs, err := exchangeQMI(ctx, tr, d.timeout(), d.nextTxnID(), qmiUIMPowerUpReq, QMITLV{Type: 0x01, Value: []byte{qmiSlot}})
	if err != nil {
		return err
	}
	return checkQMIResultTLV(tlvs, "POWER_UP")
}

type qmiLogicalChannel struct {
	mu          sync.Mutex
	driver      *QMIUIMDriver
	transport   QMIPacketTransport
	qmiSlot     uint8
	channelID   uint8
	selectedAID string
	selectResp  []byte
	closed      bool
}

func (c *qmiLogicalChannel) ChannelNumber() int      { return int(c.channelID) }
func (c *qmiLogicalChannel) SelectedAID() string     { return c.selectedAID }
func (c *qmiLogicalChannel) SelectResponse() []byte  { return append([]byte(nil), c.selectResp...) }
func (c *qmiLogicalChannel) UsesRawCLAChannel() bool { return true }

func (c *qmiLogicalChannel) Transmit(ctx context.Context, command []byte) ([]byte, byte, byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil, 0, 0, domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "QMI UIM logical channel closed")
	}

	// Ensure CLA carries logical channel bits matching TLV 0x10 (channel_id) for both STORE DATA (80 E2)
	// and GET RESPONSE (00 C0) on Qualcomm QMI UIM modems.
	wireCmd := append([]byte(nil), command...)
	if len(wireCmd) >= 4 && c.channelID > 0 {
		baseCLA, chBits := DecodeChannelFromCLA(wireCmd[0])
		if chBits == 0 {
			if encoded, err := EncodeChannelCLA(baseCLA, int(c.channelID)); err == nil {
				wireCmd[0] = encoded
			}
		}
	}

	apduVal := make([]byte, 2+len(wireCmd))
	binary.LittleEndian.PutUint16(apduVal[0:2], uint16(len(wireCmd)))
	copy(apduVal[2:], wireCmd)

	tlvs, err := exchangeQMI(
		ctx,
		c.transport,
		c.driver.timeout(),
		c.driver.nextTxnID(),
		qmiUIMSendAPDUReq,
		QMITLV{Type: 0x01, Value: []byte{c.qmiSlot}},
		QMITLV{Type: 0x02, Value: apduVal},
		QMITLV{Type: 0x10, Value: []byte{c.channelID}},
	)
	if err != nil {
		return nil, 0, 0, err
	}
	if err := checkQMIResultTLV(tlvs, "SEND_APDU"); err != nil {
		return nil, 0, 0, err
	}
	respTLV, ok := tlvs[0x10]
	if !ok || len(respTLV) < 2 {
		return nil, 0, 0, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "QMI UIM SEND_APDU missing response TLV 0x10")
	}
	respLen := int(binary.LittleEndian.Uint16(respTLV[0:2]))
	if 2+respLen > len(respTLV) {
		respLen = len(respTLV) - 2
	}
	rawAPDU := respTLV[2 : 2+respLen]
	return SplitStatusWord(rawAPDU)
}

func (c *qmiLogicalChannel) Close(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	// TLV 0x01 = slot (1B), TLV 0x11 = logical channel ID (1B) to close (TLV 0x10 is AID for open)
	closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _ = exchangeQMI(
		closeCtx,
		c.transport,
		2*time.Second,
		c.driver.nextTxnID(),
		qmiUIMLogicalChannelReq,
		QMITLV{Type: 0x01, Value: []byte{c.qmiSlot}},
		QMITLV{Type: 0x11, Value: []byte{c.channelID}},
	)
	cancel()
	return c.transport.Close()
}
