package apdu

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"esim-manager/internal/android"
	"esim-manager/internal/domain"
)

func TestParseATRAndTCK(t *testing.T) {
	// Direct convention T=0 only ATR with 0x80 compact TLV historical bytes + "5ber" marker:
	// TS=0x3B, T0=0x89 (TD1 present? No, 0x80 -> TD1 present! Let's test both T=0 and T=1 with TCK).
	t0OnlyHex := "3B0435626572" // TS=3B, T0=04 (no TA/TB/TC/TD, 4 hist bytes = "5ber")
	info, err := ParseATRHex(t0OnlyHex)
	if err != nil {
		t.Fatalf("ParseATRHex(T=0) unexpected error: %v", err)
	}
	if info.Convention != "direct" || info.CardHint != "5ber Removable eUICC" {
		t.Fatalf("unexpected ATR info: %+v", info)
	}

	// T=1 ATR with compact-TLV Category 0x80, Tag 0x73 (3 bytes card cap: extended len + 4 ch), Tag 0xF2 (MEP bit 0x02)
	// Prefix: 3B 88 80 01 80 73 C0 01 43 F2 00 02
	// Check: T0=0x88 (TD1 present, K=8 historical bytes), TD1=0x80 (TD2 present, T=0), TD2=0x01 (T=1 -> requires TCK!)
	// Hist (8 bytes): 80 73 00 00 43 F2 00 02
	prefix, _ := hex.DecodeString("3B8880018073000043F20002")
	withTCK := BuildATRWithTCK(prefix)
	mepInfo, err := ParseATR(withTCK)
	if err != nil {
		t.Fatalf("ParseATR(T=1 + TCK) failed: %v", err)
	}
	if !mepInfo.MEPCapable || !mepInfo.SupportsExtendedLen || mepInfo.MaxLogicalChannels < 4 {
		t.Fatalf("expected MEP + ExtendedLen + >=4 channels, got %+v", mepInfo)
	}

	// Corrupt TCK byte -> must fail checksum
	badTCK := append([]byte(nil), withTCK...)
	badTCK[len(badTCK)-1] ^= 0xFF
	if _, err := ParseATR(badTCK); err == nil {
		t.Fatalf("expected TCK validation error on corrupted ATR")
	}
}

func TestTraceLoggerRingBuffer(t *testing.T) {
	tl := NewTraceLogger(3)
	for i := 1; i <= 5; i++ {
		ch := "ch-a"
		if i == 4 {
			ch = "ch-b"
		}
		tl.RecordExchange(ch, fmt.Sprintf("CMD-%d", i), []byte{0x80, 0xE2, byte(i)}, []byte{byte(i)}, 0x90, 0x00, 2*time.Millisecond, nil)
	}

	all := tl.List("", 10)
	if len(all) != 3 {
		t.Fatalf("expected 3 entries in ring buffer, got %d", len(all))
	}
	if all[0].Label != "CMD-3" || all[1].Label != "CMD-4" || all[2].Label != "CMD-5" {
		t.Fatalf("unexpected ring order: %+v", all)
	}

	onlyA := tl.List("ch-a", 10)
	if len(onlyA) != 2 || onlyA[0].Label != "CMD-3" || onlyA[1].Label != "CMD-5" {
		t.Fatalf("unexpected filtered ring entries: %+v", onlyA)
	}
}

func TestTransmitES10ChunkingAndGetResponse(t *testing.T) {
	// Simulate 600-byte payload split into 240-byte STORE DATA chunks + 300-byte response split via 61 XX GET RESPONSE.
	wantResp := make([]byte, 300)
	for i := range wantResp {
		wantResp[i] = byte((i * 7) & 0xFF)
	}

	var rxPayload []byte
	respOffset := 0
	var seenMoreBlocks, seenLastBlocks int

	fakeCh := &funcLogicalChannel{
		chNum: 1,
		raw:   true,
		txFn: func(cmd []byte) ([]byte, byte, byte, error) {
			baseCLA, ch := DecodeChannelFromCLA(cmd[0])
			if ch != 1 {
				return nil, 0x68, 0x81, nil
			}
			switch cmd[1] {
			case insStoreData:
				if baseCLA != 0x80 {
					return nil, 0x6E, 0x00, nil
				}
				lc := int(cmd[4])
				rxPayload = append(rxPayload, cmd[5:5+lc]...)
				if cmd[2] == 0x11 { // GlobalPlatform 2.3 / SGP.22: 0x11 = more blocks
					seenMoreBlocks++
					return nil, 0x90, 0x00, nil
				}
				if cmd[2] != 0x91 { // GlobalPlatform 2.3 / SGP.22: 0x91 = last/only block
					return nil, 0x6A, 0x86, nil
				}
				seenLastBlocks++
				// Final STORE DATA block: return first 120 bytes + 61 B4 (180 remaining)
				part := wantResp[:120]
				respOffset = 120
				return part, 0x61, byte(len(wantResp) - respOffset), nil
			case insGetResponse:
				if baseCLA != 0x00 {
					return nil, 0x6E, 0x00, nil
				}
				rem := len(wantResp) - respOffset
				step := min(rem, 100)
				part := wantResp[respOffset : respOffset+step]
				respOffset += step
				if respOffset < len(wantResp) {
					return part, 0x61, byte(len(wantResp) - respOffset), nil
				}
				return part, 0x90, 0x00, nil
			default:
				return nil, 0x6D, 0x00, nil
			}
		},
	}

	input := make([]byte, 600)
	for i := range input {
		input[i] = byte(i & 0xFF)
	}
	got, err := TransmitES10(context.Background(), fakeCh, input, 240)
	if err != nil {
		t.Fatalf("TransmitES10 failed: %v", err)
	}
	if seenMoreBlocks != 2 || seenLastBlocks != 1 {
		t.Fatalf("expected 2 intermediate P1=0x11 blocks + 1 final P1=0x91 block, got more=%d last=%d", seenMoreBlocks, seenLastBlocks)
	}
	if string(rxPayload) != string(input) {
		t.Fatalf("reassembled command payload mismatch (got %d bytes, want %d)", len(rxPayload), len(input))
	}
	if string(got) != string(wantResp) {
		t.Fatalf("reassembled response payload mismatch (got %d bytes, want %d)", len(got), len(wantResp))
	}
}

type funcLogicalChannel struct {
	chNum int
	raw   bool
	txFn  func(cmd []byte) ([]byte, byte, byte, error)
}

func (f *funcLogicalChannel) ChannelNumber() int      { return f.chNum }
func (f *funcLogicalChannel) SelectedAID() string     { return domain.StandardISDRAID }
func (f *funcLogicalChannel) SelectResponse() []byte  { return nil }
func (f *funcLogicalChannel) UsesRawCLAChannel() bool { return f.raw }
func (f *funcLogicalChannel) Transmit(_ context.Context, cmd []byte) ([]byte, byte, byte, error) {
	return f.txFn(cmd)
}
func (f *funcLogicalChannel) Close(_ context.Context) error { return nil }

// fakeCCIDTransport simulates a USB CCID smartcard reader with a custom ISD-R AID to test CCID framing + AID fallback.
type fakeCCIDTransport struct {
	mu        sync.Mutex
	customAID []byte
	queue     [][]byte
}

func (f *fakeCCIDTransport) BulkOut(_ context.Context, data []byte, _ int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(data) < 10 {
		return fmt.Errorf("short CCID BulkOut")
	}
	msgType := data[0]
	seq := data[6]
	payload := data[10:]

	switch msgType {
	case ccidMsgIccPowerOn:
		atr, _ := hex.DecodeString("3B0439655349")
		f.queue = append(f.queue, EncodeCCIDFrame(ccidRespDataBlock, 0, seq, 0x00, 0x00, 0x00, atr))
	case ccidMsgIccPowerOff, ccidMsgGetSlotStatus:
		f.queue = append(f.queue, EncodeCCIDFrame(ccidRespSlotStatus, 0, seq, 0x01, 0x00, 0x00, nil))
	case ccidMsgXfrBlock:
		// Add a time-extension packet first (bStatus = 0x80 -> bmCommandStatus=2) to verify time-extension handling!
		f.queue = append(f.queue, EncodeCCIDFrame(ccidRespDataBlock, 0, seq, 0x80, 0x01, 0x00, nil))
		apduResp := f.handleAPDU(payload)
		f.queue = append(f.queue, EncodeCCIDFrame(ccidRespDataBlock, 0, seq, 0x00, 0x00, 0x00, apduResp))
	}
	return nil
}

func (f *fakeCCIDTransport) handleAPDU(cmd []byte) []byte {
	if len(cmd) >= 4 && cmd[1] == insManageChannel {
		if cmd[2] == 0x00 {
			return []byte{0x01, 0x90, 0x00} // opened channel 1
		}
		return []byte{0x90, 0x00}
	}
	if len(cmd) >= 5 && cmd[1] == insSelect {
		lc := int(cmd[4])
		aid := cmd[5 : 5+lc]
		if string(aid) == string(f.customAID) {
			return []byte{0x6F, 0x00, 0x90, 0x00}
		}
		return []byte{0x6A, 0x82} // file/applet not found
	}
	if len(cmd) >= 5 && cmd[1] == insStoreData {
		return []byte{0xBF, 0x3E, 0x02, 0x5A, 0x00, 0x90, 0x00}
	}
	return []byte{0x6D, 0x00}
}

func (f *fakeCCIDTransport) BulkIn(_ context.Context, _ int, _ int) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.queue) == 0 {
		return nil, fmt.Errorf("empty CCID BulkIn queue")
	}
	pkt := f.queue[0]
	f.queue = f.queue[1:]
	return pkt, nil
}

func (f *fakeCCIDTransport) Close() error { return nil }

func TestUSBCCIDAndCustomISDRFallback(t *testing.T) {
	customHex := "A0000005591010FFFFFFFF8900050500"
	_, customBytes, err := ParseValidateAID(customHex)
	if err != nil {
		t.Fatalf("ParseValidateAID: %v", err)
	}

	ccidDrv := &USBCCIDDriver{
		Devices: []USBCCIDDeviceInfo{{
			DeviceID:        "usb-001-002-if0",
			DevNodePath:     "/dev/bus/usb/001/002",
			VendorID:        0x072F,
			ProductID:       0x2200,
			ProductName:     "ACS ACR39U CCID Reader",
			InterfaceNumber: 0,
			BulkOutEP:       0x02,
			BulkInEP:        0x81,
		}},
		Opener: func(_ USBCCIDDeviceInfo) (CCIDBulkTransport, error) {
			return &fakeCCIDTransport{customAID: customBytes}, nil
		},
	}

	mgr := NewManager(ManagerOptions{
		Drivers:     []APDUDriver{ccidDrv},
		CustomISDRs: []string{domain.StandardISDRAID, customHex},
	})

	ctx := context.Background()
	channels, err := mgr.DiscoverChannels(ctx)
	if err != nil || len(channels) != 1 || !channels[0].Available {
		t.Fatalf("DiscoverChannels failed: channels=%+v err=%v", channels, err)
	}

	// First AID (StandardISDRAID) returns 6A82, fallback to customHex succeeds!
	lch, meta, err := mgr.OpenISDR(ctx, "usb-001-002-if0")
	if err != nil {
		t.Fatalf("OpenISDR fallback failed: %v", err)
	}
	if meta.ISDRAID != customHex || lch.SelectedAID() != customHex {
		t.Fatalf("expected custom AID %s selected, got %s", customHex, lch.SelectedAID())
	}

	resp, err := TransmitES10(ctx, lch, []byte{0xBF, 0x3E, 0x03, 0x5C, 0x01, 0x5A}, 240)
	if err != nil || len(resp) == 0 {
		t.Fatalf("TransmitES10 over CCID failed: resp=%X err=%v", resp, err)
	}
	_ = lch.Close(ctx)

	reps, err := mgr.CompatibilityCheck(ctx)
	if err != nil || len(reps) != 1 || !reps[0].Supported {
		t.Fatalf("CompatibilityCheck expected Supported=true, got %+v err=%v", reps, err)
	}

	traces := mgr.GetTraceLog("usb-001-002-if0", 20)
	if len(traces) < 3 {
		t.Fatalf("expected >=3 trace entries (failed std AID + succeeded custom AID + STORE DATA), got %d", len(traces))
	}
}

func TestQMIUIMDriverFraming(t *testing.T) {
	var mu sync.Mutex
	var q [][]byte
	var closedWithTLV11 bool
	var closedChannelByte byte
	var sawStoreDataP191, sawGetRespC0 bool

	fakeTr := &funcQMITransport{
		sendFn: func(pkt []byte) error {
			mu.Lock()
			defer mu.Unlock()
			_, txnID, msgID, tlvs, err := DecodeQMIResponse(pkt)
			if err != nil {
				return err
			}
			okRes := QMITLV{Type: 0x02, Value: []byte{0x00, 0x00, 0x00, 0x00}}
			switch msgID {
			case qmiUIMGetCardStatusReq:
				// 2 slots: Slot 0 absent (state=0), Slot 1 present (state=1) to verify Available-first sorting!
				cardStatus := []byte{
					0, 0, 0, 0, 0, 0, 0, 0,
					2,                   // num_slot = 2
					0, 0, 0, 0, 0, 0,    // slot 0: absent
					1, 0, 0, 0, 0, 0,    // slot 1: present
				}
				resp := EncodeQMIRequest(txnID, msgID, okRes, QMITLV{Type: 0x10, Value: cardStatus})
				resp[0] = 0x02
				q = append(q, resp)
			case qmiUIMOpenLogicalChannelReq:
				resp := EncodeQMIRequest(txnID, msgID, okRes, QMITLV{Type: 0x10, Value: []byte{0x02}})
				resp[0] = 0x02
				q = append(q, resp)
			case qmiUIMSendAPDUReq:
				chTLV := tlvs[0x10]
				if len(chTLV) != 1 || chTLV[0] != 0x02 {
					return fmt.Errorf("expected TLV 0x10 channel_id=0x02, got %X", chTLV)
				}
				apduIn := tlvs[0x02][2:]
				var apduOut []byte
				switch {
				case len(apduIn) >= 4 && apduIn[0] == 0x82 && apduIn[1] == insStoreData && apduIn[2] == 0x91:
					sawStoreDataP191 = true
					// Return 61 03 to exercise GET RESPONSE (02 C0 00 00 03) over QMI SEND_APDU!
					apduOut = []byte{0x61, 0x03}
				case len(apduIn) >= 5 && apduIn[0] == 0x02 && apduIn[1] == insGetResponse && apduIn[4] == 0x03:
					sawGetRespC0 = true
					apduOut = []byte{0xBF, 0x20, 0x00, 0x90, 0x00}
				default:
					return fmt.Errorf("unexpected QMI APDU bytes: %X", apduIn)
				}
				val := make([]byte, 2+len(apduOut))
				binary.LittleEndian.PutUint16(val[:2], uint16(len(apduOut)))
				copy(val[2:], apduOut)
				resp := EncodeQMIRequest(txnID, msgID, okRes, QMITLV{Type: 0x10, Value: val})
				resp[0] = 0x02
				q = append(q, resp)
			case qmiUIMLogicalChannelReq:
				if _, wrongAIDTLV := tlvs[0x10]; wrongAIDTLV {
					return fmt.Errorf("close logical channel must not send TLV 0x10 (AID)")
				}
				if chTLV, ok := tlvs[0x11]; ok && len(chTLV) == 1 {
					closedWithTLV11 = true
					closedChannelByte = chTLV[0]
				}
				resp := EncodeQMIRequest(txnID, msgID, okRes)
				resp[0] = 0x02
				q = append(q, resp)
			}
			return nil
		},
		recvFn: func() ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if len(q) == 0 {
				return nil, fmt.Errorf("empty QMI queue")
			}
			out := q[0]
			q = q[1:]
			return out, nil
		},
	}

	drv := &QMIUIMDriver{
		Dialer: func(_ context.Context, _ time.Duration) (QMIPacketTransport, error) {
			return fakeTr, nil
		},
	}

	ctx := context.Background()
	slots, err := drv.DiscoverSlots(ctx)
	if err != nil || len(slots) != 2 {
		t.Fatalf("QMI DiscoverSlots unexpected: %+v err=%v", slots, err)
	}
	if slots[0].ChannelID != "qmi-slot1-port0" || !slots[0].Available || slots[1].ChannelID != "qmi-slot0-port0" || slots[1].Available {
		t.Fatalf("expected Available slot1 sorted before unavailable slot0, got %+v", slots)
	}
	_, aid, _ := ParseValidateAID(domain.StandardISDRAID)
	lch, err := drv.OpenChannel(ctx, "qmi-slot1-port0", aid)
	if err != nil {
		t.Fatalf("QMI OpenChannel failed: %v", err)
	}
	respData, err := TransmitES10(ctx, lch, []byte{0xBF, 0x20, 0x00}, 240)
	if err != nil || len(respData) != 3 || !sawStoreDataP191 || !sawGetRespC0 {
		t.Fatalf("QMI TransmitES10 unexpected: data=%X saw91=%v sawC0=%v err=%v", respData, sawStoreDataP191, sawGetRespC0, err)
	}
	_ = lch.Close(ctx)
	if !closedWithTLV11 || closedChannelByte != 0x02 {
		t.Fatalf("expected QMI close logical channel TLV 0x11 with channel 0x02, got closed=%v ch=0x%02X", closedWithTLV11, closedChannelByte)
	}
}

type funcQMITransport struct {
	sendFn func([]byte) error
	recvFn func() ([]byte, error)
}

func (f *funcQMITransport) SendQMI(_ context.Context, p []byte) error            { return f.sendFn(p) }
func (f *funcQMITransport) RecvQMI(_ context.Context, _ time.Duration) ([]byte, error) { return f.recvFn() }
func (f *funcQMITransport) Close() error                                         { return nil }

func TestATSerialAndOMAPIBridge(t *testing.T) {
	// 1. AT Serial Driver test
	atDrv := &ATSerialDriver{
		DevicePaths: []string{"/dev/ttyUSB99"},
		Opener: func(_ string, _ time.Duration) (ATExchanger, error) {
			return &funcATExchanger{
				fn: func(cmd string) ([]string, error) {
					switch {
					case cmd == "AT+CCHO=?" || cmd == "ATE0" || strings.HasPrefix(cmd, "AT+CCHC="):
						return nil, nil
					case strings.HasPrefix(cmd, "AT+CCHO="):
						return []string{"+CCHO: 3"}, nil
					case strings.HasPrefix(cmd, "AT+CGLA=3,"):
						return []string{`+CGLA: 10,"BF2E009000"`}, nil
					default:
						return nil, fmt.Errorf("unexpected AT %s", cmd)
					}
				},
			}, nil
		},
	}

	ctx := context.Background()
	_, aid, _ := ParseValidateAID(domain.StandardISDRAID)
	atCh, err := atDrv.OpenChannel(ctx, "at-modem-0", aid)
	if err != nil {
		t.Fatalf("AT OpenChannel failed: %v", err)
	}
	data, sw1, sw2, err := atCh.Transmit(ctx, []byte{0x80, 0xE2, 0x91, 0x00, 0x03, 0xBF, 0x2E, 0x00})
	if err != nil || sw1 != 0x90 || sw2 != 0x00 || len(data) != 3 {
		t.Fatalf("AT Transmit failed: data=%X sw=%02X%02X err=%v", data, sw1, sw2, err)
	}
	_ = atCh.Close(ctx)

	// 2. OMAPI Bridge Parcel & dumpsys test
	fakeCmd := &fakeAndroidCmd{
		fn: func(name string, args ...string) (android.CmdResult, error) {
			cmdline := name + " " + strings.Join(args, " ")
			switch cmdline {
			case "service check phone", "service check secure_element":
				return android.CmdResult{Stdout: "Service phone: found\n"}, nil
			case "dumpsys phone":
				return android.CmdResult{Stdout: `
UiccSlot[0]: mIsActive=true mIsEuicc=true mRemovable=false mEid=89049032005001000000000000000001 mAtr=3B0435626572 portIndex=0 portIndex=1
`}, nil
			case "dumpsys secure_element":
				return android.CmdResult{Stdout: "ARA-M: " + EasyEUICCARAMSHA1 + "\n"}, nil
			default:
				if strings.HasPrefix(cmdline, "cmd phone euicc-apdu open") {
					return android.CmdResult{Stdout: "1 6F00\n"}, nil
				}
				if strings.HasPrefix(cmdline, "cmd phone euicc-apdu transmit") {
					// Return Android Parcel String16 encoding "9000" (4 UTF-16 chars: 0x0039, 0x0030, 0x0030, 0x0030)
					return android.CmdResult{Stdout: "Result: Parcel(00000000 00000004 00300039 00300030 '........9.0.0.0.')\n"}, nil
				}
				return android.CmdResult{Stdout: "OK\n"}, nil
			}
		},
	}

	omapiDrv := NewOMAPIBridgeDriver(fakeCmd)
	slots, err := omapiDrv.DiscoverSlots(ctx)
	if err != nil || len(slots) != 2 || !slots[0].MEPSupported {
		t.Fatalf("OMAPI DiscoverSlots expected 2 MEP ports, got %+v err=%v", slots, err)
	}
	omCh, err := omapiDrv.OpenChannel(ctx, "omapi-slot0-port0", aid)
	if err != nil {
		t.Fatalf("OMAPI OpenChannel failed: %v", err)
	}
	_, sw1, sw2, err = omCh.Transmit(ctx, []byte{0x80, 0xE2, 0x91, 0x00, 0x00})
	if err != nil || sw1 != 0x90 || sw2 != 0x00 {
		t.Fatalf("OMAPI Parcel Transmit failed: sw=%02X%02X err=%v", sw1, sw2, err)
	}
	_ = omCh.Close(ctx)
}

type funcATExchanger struct {
	fn func(string) ([]string, error)
}

func (f *funcATExchanger) SendAT(_ context.Context, cmd string) ([]string, error) { return f.fn(cmd) }
func (f *funcATExchanger) Close() error                                           { return nil }

type fakeAndroidCmd struct {
	fn func(name string, args ...string) (android.CmdResult, error)
}

func (f *fakeAndroidCmd) Run(_ context.Context, name string, args ...string) (android.CmdResult, error) {
	return f.fn(name, args...)
}
func (f *fakeAndroidCmd) RunShell(_ context.Context, script string) (android.CmdResult, error) {
	return f.fn("sh", "-c", script)
}
