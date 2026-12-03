package euicc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"

	"esim-manager/internal/apdu"
	"esim-manager/internal/domain"
	"esim-manager/internal/sgp22"
)

const mockGetResponseChunkMax = 240

type mockLogicalState struct {
	allocated    bool
	aidHex       string
	cmdBuf       []byte
	respBuf      []byte
	bppBuf       [][]byte
	bppActive    bool
	hasChallenge bool
	hasPrepared  bool
}

// MockChip simulates a real ISO 7816-4 + GSMA SGP.22 eUICC secure element over raw APDUs.
type MockChip struct {
	mu sync.Mutex

	EID              string
	ATR              []byte
	AllowedISDRAIDs  []string
	MEPSupported     bool
	PortCount        int
	SVN              string
	FirmwareVersion  string
	DefaultDPAddress string
	RootDSAddress    string
	SASNumber        string
	FreeNVRAMBytes   int64
	FreeRAMBytes     int64

	// StrictSGP22Session enforces SGP.22 §5.7.1 single-channel volatile state continuity:
	// BF38 requires prior BF2E on the same logical channel, and BF36 requires prior BF21 on the same channel.
	StrictSGP22Session bool
	// InjectBPPErrorAtSeg (1-based) makes the Nth BPP segment return an early BF37 ProfileInstallationResult error.
	InjectBPPErrorAtSeg int
	// BPPSegmentsReceived counts total BPP segments received for regression assertions.
	BPPSegmentsReceived int

	Profiles      []domain.ProfileInfo
	Notifications []domain.NotificationMeta
	NextNotifSeq  uint64
	Challenge     []byte

	channels map[int]*mockLogicalState
}

// NewMockChip constructs a stateful SGP.22 BER-TLV eUICC chip responder.
func NewMockChip(eid string, atrHex string, mep bool, portCount int) *MockChip {
	atr, err := hex.DecodeString(atrHex)
	if err != nil || len(atr) == 0 {
		prefix, _ := hex.DecodeString("3B8880018073000043F20002")
		if !mep {
			prefix, _ = hex.DecodeString("3B8880018073000043F20000")
		}
		atr = apdu.BuildATRWithTCK(prefix)
	}
	if portCount <= 0 {
		if mep {
			portCount = 2
		} else {
			portCount = 1
		}
	}
	return &MockChip{
		EID:              strings.ToUpper(eid),
		ATR:              atr,
		AllowedISDRAIDs:  []string{domain.StandardISDRAID},
		MEPSupported:     mep,
		PortCount:        portCount,
		SVN:              "2.4.0",
		FirmwareVersion:  "4.12.3",
		DefaultDPAddress: DefaultMockSMDPAddress,
		RootDSAddress:    DefaultMockSMDSAddress,
		SASNumber:        "GSMA-SAS-UP-0926",
		FreeNVRAMBytes:   393216,
		FreeRAMBytes:     65536,
		NextNotifSeq:     300,
		Challenge:        []byte{0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F},
		channels: map[int]*mockLogicalState{
			0: {allocated: true},
		},
	}
}

// ATRHex returns the uppercase hex-encoded ATR of this MockChip.
func (c *MockChip) ATRHex() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.ToUpper(hex.EncodeToString(c.ATR))
}

// NewCardExchanger returns an apdu.RawCardExchanger connected to this MockChip.
func (c *MockChip) NewCardExchanger() apdu.RawCardExchanger {
	return &mockCardConn{chip: c}
}

type mockCardConn struct {
	chip *MockChip
}

func (m *mockCardConn) ExchangeAPDU(_ context.Context, cmd []byte) ([]byte, error) {
	return m.chip.ExchangeAPDU(cmd), nil
}

func (m *mockCardConn) CloseCard() error { return nil }

// ExchangeAPDU processes a raw ISO 7816-4 APDU and returns [responseData... | SW1 | SW2].
func (c *MockChip) ExchangeAPDU(cmd []byte) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(cmd) < 4 {
		return []byte{0x67, 0x00}
	}
	baseCLA, chNum := apdu.DecodeChannelFromCLA(cmd[0])
	ins := cmd[1]
	p1 := cmd[2]
	p2 := cmd[3]

	// MANAGE CHANNEL (00 70)
	if ins == 0x70 {
		if p1 == 0x00 { // OPEN
			for id := 1; id <= 3; id++ {
				st := c.channels[id]
				if st == nil || !st.allocated {
					c.channels[id] = &mockLogicalState{allocated: true}
					return []byte{byte(id), 0x90, 0x00}
				}
			}
			return []byte{0x6A, 0x81}
		}
		if p1 == 0x80 { // CLOSE
			targetCh := int(p2)
			if targetCh > 0 {
				delete(c.channels, targetCh)
			}
			return []byte{0x90, 0x00}
		}
		return []byte{0x6A, 0x86}
	}

	st := c.channels[chNum]
	if st == nil || !st.allocated {
		return []byte{0x68, 0x81}
	}

	// SELECT by DF Name / AID (00 A4 04 00 <Lc> <AID>)
	if ins == 0xA4 {
		if p1 != 0x04 || len(cmd) < 5 {
			return []byte{0x6A, 0x86}
		}
		lc := int(cmd[4])
		if 5+lc > len(cmd) {
			return []byte{0x67, 0x00}
		}
		aidHex := strings.ToUpper(hex.EncodeToString(cmd[5 : 5+lc]))
		allowed := false
		for _, a := range c.AllowedISDRAIDs {
			if strings.EqualFold(a, aidHex) {
				allowed = true
				break
			}
		}
		if !allowed {
			return []byte{0x6A, 0x82}
		}
		st.aidHex = aidHex
		st.cmdBuf = nil
		st.respBuf = nil
		st.bppBuf = nil
		st.bppActive = false
		st.hasChallenge = false
		st.hasPrepared = false
		aidBytes, _ := hex.DecodeString(aidHex)
		fci := sgp22.EncodeConstructed(0x6F, sgp22.EncodeTLV(0x84, aidBytes))
		return append(fci, 0x90, 0x00)
	}

	// GET RESPONSE (00 C0 00 00 <Le>)
	if ins == 0xC0 {
		if baseCLA != 0x00 {
			return []byte{0x6E, 0x00}
		}
		if len(st.respBuf) == 0 {
			return []byte{0x90, 0x00}
		}
		le := mockGetResponseChunkMax
		if len(cmd) >= 5 && cmd[4] != 0 {
			le = int(cmd[4])
		}
		step := min(le, len(st.respBuf))
		chunk := append([]byte(nil), st.respBuf[:step]...)
		st.respBuf = st.respBuf[step:]
		if len(st.respBuf) > 0 {
			rem := min(len(st.respBuf), mockGetResponseChunkMax)
			return append(chunk, 0x61, byte(rem))
		}
		return append(chunk, 0x90, 0x00)
	}

	// ES10 STORE DATA (80 E2 <P1: 11=more | 91=last> <P2> <Lc> <data>) per GlobalPlatform 2.3 §11.11.2 / SGP.22 §5.7.1
	if ins == 0xE2 && baseCLA == 0x80 {
		if st.aidHex == "" {
			return []byte{0x69, 0x85} // conditions of use not satisfied (ISD-R not selected)
		}
		var chunk []byte
		if len(cmd) >= 5 {
			lc := int(cmd[4])
			if 5+lc > len(cmd) {
				return []byte{0x67, 0x00}
			}
			chunk = cmd[5 : 5+lc]
		}
		st.cmdBuf = append(st.cmdBuf, chunk...)
		if p1 == 0x11 {
			// Intermediate block (bit 7 = 0): acknowledge and wait for remaining blocks
			return []byte{0x90, 0x00}
		}
		if p1 != 0x91 {
			st.cmdBuf = nil
			return []byte{0x6A, 0x86}
		}

		fullPayload := append([]byte(nil), st.cmdBuf...)
		st.cmdBuf = nil

		respDER, sw1, sw2 := c.handleES10CommandLocked(st, fullPayload)
		if sw1 != 0x90 || sw2 != 0x00 {
			return []byte{sw1, sw2}
		}
		if len(respDER) <= mockGetResponseChunkMax {
			return append(respDER, 0x90, 0x00)
		}
		// Queue response in st.respBuf and return first slice + 61 XX!
		first := append([]byte(nil), respDER[:mockGetResponseChunkMax]...)
		st.respBuf = append([]byte(nil), respDER[mockGetResponseChunkMax:]...)
		rem := min(len(st.respBuf), mockGetResponseChunkMax)
		return append(first, 0x61, byte(rem))
	}

	return []byte{0x6D, 0x00}
}

func (c *MockChip) handleES10CommandLocked(st *mockLogicalState, payload []byte) ([]byte, byte, byte) {
	if len(payload) < 2 {
		return nil, 0x6A, 0x80
	}

	// Check segmented BoundProfilePackage (BF36 header + BF23, followed by A0, A1/88, A2/87, A3/86 segments)
	if bytes.HasPrefix(payload, []byte{0xBF, 0x36}) {
		if c.StrictSGP22Session && !st.hasPrepared {
			return encodePIRError([]byte{0x01, 0x02}, 10), 0x90, 0x00
		}
		st.bppActive = true
		st.bppBuf = [][]byte{append([]byte(nil), payload...)}
		c.BPPSegmentsReceived++
		if c.InjectBPPErrorAtSeg == len(st.bppBuf) {
			st.bppActive = false
			st.bppBuf = nil
			return encodePIRError([]byte{0x01, 0x02}, 5), 0x90, 0x00
		}
		return nil, 0x90, 0x00
	}
	if st.bppActive {
		firstByte := payload[0]
		if firstByte == 0xA0 || firstByte == 0xA1 || firstByte == 0xA2 || firstByte == 0xA3 ||
			firstByte == 0x87 || firstByte == 0x88 || firstByte == 0x86 {
			st.bppBuf = append(st.bppBuf, append([]byte(nil), payload...))
			c.BPPSegmentsReceived++
			if c.InjectBPPErrorAtSeg == len(st.bppBuf) {
				st.bppActive = false
				st.bppBuf = nil
				return encodePIRError([]byte{0x01, 0x02}, 6), 0x90, 0x00
			}
			// Check whether reassembled bytes now equal the full BF36 length declared in segment 0!
			joined := bytes.Join(st.bppBuf, nil)
			_, _, hdrLen, valLen, _, err := sgp22.ReadTagAndLength(joined)
			if err == nil && len(joined) >= hdrLen+valLen {
				st.bppActive = false
				st.bppBuf = nil
				st.hasPrepared = false
				return c.installReassembledBPPLocked(joined[:hdrLen+valLen])
			}
			return nil, 0x90, 0x00
		}
		st.bppActive = false
		st.bppBuf = nil
	}

	root, err := sgp22.DecodeSingle(payload, 0)
	if err != nil {
		return nil, 0x6A, 0x80
	}

	switch root.Tag {
	case sgp22.TagGetEuiccData: // BF3E -> 5A EID
		eidBytes, _ := hex.DecodeString(c.EID)
		return sgp22.EncodeConstructed(sgp22.TagGetEuiccData, sgp22.EncodeTLV(sgp22.TagEIDOrICCID, eidBytes)), 0x90, 0x00

	case sgp22.TagConfiguredAddresses: // BF3C
		var children [][]byte
		if c.DefaultDPAddress != "" {
			children = append(children, sgp22.EncodeTLV(0x80, []byte(c.DefaultDPAddress)))
		}
		if c.RootDSAddress != "" {
			children = append(children, sgp22.EncodeTLV(0x81, []byte(c.RootDSAddress)))
		}
		return sgp22.EncodeConstructed(sgp22.TagConfiguredAddresses, children...), 0x90, 0x00

	case sgp22.TagSetDefaultDpAddress: // BF3F
		if n, ok := root.FindChild(0x80); ok {
			c.DefaultDPAddress = strings.TrimSpace(string(n.Value))
		}
		return sgp22.EncodeConstructed(sgp22.TagSetDefaultDpAddress, sgp22.EncodeUint(0x80, 0)), 0x90, 0x00

	case sgp22.TagGetEuiccChallenge: // BF2E
		st.hasChallenge = true
		return sgp22.EncodeConstructed(sgp22.TagGetEuiccChallenge, sgp22.EncodeTLV(0x80, c.Challenge)), 0x90, 0x00

	case sgp22.TagEUICCInfo1: // BF20
		return c.encodeEUICCInfo1Locked(), 0x90, 0x00

	case sgp22.TagEUICCInfo2: // BF22
		return c.encodeEUICCInfo2Locked(), 0x90, 0x00

	case sgp22.TagAuthenticateServer: // BF38
		if c.StrictSGP22Session && !st.hasChallenge {
			return sgp22.EncodeConstructed(sgp22.TagAuthenticateServer, sgp22.EncodeUint(0x81, 4)), 0x90, 0x00
		}
		st.hasChallenge = false
		return c.handleAuthenticateServerLocked(root), 0x90, 0x00

	case sgp22.TagPrepareDownload: // BF21
		st.hasPrepared = true
		return c.handlePrepareDownloadLocked(root), 0x90, 0x00

	case sgp22.TagCancelSession: // BF41
		var txBytes []byte
		var reason uint64
		if tx, ok := root.FindChild(0x80); ok {
			txBytes = tx.Value
		}
		if r, ok := root.FindChild(0x81); ok {
			reason = sgp22.DecodeUint(r.Value)
		}
		signed := sgp22.EncodeConstructed(sgp22.TagSequence,
			sgp22.EncodeTLV(0x80, txBytes),
			sgp22.EncodeTLV(sgp22.TagOID, []byte{0x2B, 0x06, 0x01, 0x04, 0x01}),
			sgp22.EncodeUint(0x81, reason),
		)
		okResp := sgp22.EncodeConstructed(0xA0,
			signed,
			sgp22.EncodeTLV(sgp22.TagSignature, bytes.Repeat([]byte{0xCA}, 64)),
		)
		return sgp22.EncodeConstructed(sgp22.TagCancelSession, okResp), 0x90, 0x00

	case sgp22.TagProfileInfoList: // BF2D
		return c.encodeProfilesListLocked(), 0x90, 0x00

	case sgp22.TagEnableProfile: // BF31
		// Real SGP.22 v2 non-MEP chips reject unknown v3 port tag 0x82.
		if !c.MEPSupported {
			if _, hasPortTag := root.FindChild(0x82); hasPortTag {
				return nil, 0x6A, 0x80
			}
		}
		return c.handleEnableProfileLocked(root), 0x90, 0x00

	case sgp22.TagDisableProfile: // BF32
		return c.handleDisableProfileLocked(root), 0x90, 0x00

	case sgp22.TagDeleteProfile: // BF33
		return c.handleDeleteProfileLocked(root), 0x90, 0x00

	case sgp22.TagSetNickname: // BF29
		return c.handleSetNicknameLocked(root), 0x90, 0x00

	case sgp22.TagEuiccMemoryReset: // BF34
		return c.handleMemoryResetLocked(root), 0x90, 0x00

	case sgp22.TagListNotification: // BF28
		return c.handleListNotificationsLocked(root), 0x90, 0x00

	case sgp22.TagRetrieveNotifList: // BF2B
		return c.handleRetrieveNotificationLocked(root), 0x90, 0x00

	case sgp22.TagNotificationSent: // BF30
		return c.handleNotificationSentLocked(root), 0x90, 0x00

	default:
		return nil, 0x6A, 0x80
	}
}

func mockPKIDSeq(tag uint32) []byte {
	pkid1, _ := hex.DecodeString("81370f5125d0b1d408d4c3b232e6d25e795bebfb")
	pkid2, _ := hex.DecodeString("4c27967ad20c14b391e9601e41e604ad57c0222f")
	return sgp22.EncodeConstructed(tag,
		sgp22.EncodeTLV(sgp22.TagOctetString, pkid1),
		sgp22.EncodeTLV(sgp22.TagOctetString, pkid2),
	)
}

func (c *MockChip) encodeEUICCInfo1Locked() []byte {
	svn := c.SVN
	if c.MEPSupported && strings.HasPrefix(svn, "2.") {
		svn = "3.1.0"
	}
	return sgp22.EncodeConstructed(sgp22.TagEUICCInfo1,
		sgp22.EncodeVersion(0x82, svn),
		mockPKIDSeq(0xA9),
		mockPKIDSeq(0xAA),
	)
}

func (c *MockChip) encodeEUICCInfo2Locked() []byte {
	svn := c.SVN
	if c.MEPSupported && strings.HasPrefix(svn, "2.") {
		svn = "3.1.0"
	}
	extRes := bytes.Join([][]byte{
		sgp22.EncodeUint(0x81, uint64(len(c.Profiles))),
		sgp22.EncodeUint(0x82, uint64(c.FreeNVRAMBytes)),
		sgp22.EncodeUint(0x83, uint64(c.FreeRAMBytes)),
	}, nil)

	rspBits := []int{0, 1, 2, 3}
	lpaMode := "lpaInDevice"
	if c.MEPSupported {
		rspBits = append(rspBits, 13) // mepSupport
		lpaMode = "mepEnabled"
	}

	return sgp22.EncodeConstructed(sgp22.TagEUICCInfo2,
		sgp22.EncodeVersion(0x81, "2.2.0"),
		sgp22.EncodeVersion(0x82, svn),
		sgp22.EncodeVersion(0x83, c.FirmwareVersion),
		sgp22.EncodeTLV(0x84, extRes),
		sgp22.EncodeBitString(0x85, []int{1, 2, 4, 14}), // usim, isim, akaMilenage, javacard
		sgp22.EncodeVersion(0x86, "15.2.0"),
		sgp22.EncodeVersion(0x87, "2.3.1"),
		sgp22.EncodeBitString(0x88, rspBits),
		mockPKIDSeq(0xA9),
		mockPKIDSeq(0xAA),
		sgp22.EncodeUint(0x8B, 2), // mediumEuicc
		sgp22.EncodeVersion(sgp22.TagOctetString, "1.0.0"),
		sgp22.EncodeTLV(sgp22.TagUTF8String, []byte(c.SASNumber)),
		sgp22.EncodeConstructed(0xAC,
			sgp22.EncodeTLV(0x80, []byte("Android-Root-eUICC")),
			sgp22.EncodeTLV(0x81, []byte("https://"+c.RootDSAddress)),
		),
		sgp22.EncodeTLV(0x8E, []byte(lpaMode)),
		sgp22.EncodeUint(0x8F, uint64(c.PortCount)),
	)
}

func (c *MockChip) handleAuthenticateServerLocked(root sgp22.TLVNode) []byte {
	var txID []byte
	if srvSigned, ok := root.FindChild(sgp22.TagSequence); ok {
		if txNode, hasTx := srvSigned.FindChild(0x80); hasTx {
			txID = txNode.Value
		}
	}
	var matchingID string
	if ctxNode, ok := root.FindChild(0xA0); ok {
		if mNode, hasM := ctxNode.FindChild(0x80); hasM {
			matchingID = string(mNode.Value)
		}
	}
	eidBytes, _ := hex.DecodeString(c.EID)
	euiccSigned1 := sgp22.EncodeConstructed(sgp22.TagSequence,
		sgp22.EncodeTLV(0x80, txID),
		sgp22.EncodeTLV(0x83, []byte(c.DefaultDPAddress)),
		sgp22.EncodeTLV(sgp22.TagEIDOrICCID, eidBytes),
		sgp22.EncodeTLV(0x84, []byte(matchingID)),
		c.encodeEUICCInfo2Locked(),
	)
	authOk := sgp22.EncodeConstructed(0xA0,
		euiccSigned1,
		sgp22.EncodeTLV(sgp22.TagSignature, bytes.Repeat([]byte{0xA1}, 64)),
		sgp22.EncodeConstructed(sgp22.TagSequence, sgp22.EncodeTLV(0x04, eidBytes)),
		sgp22.EncodeConstructed(sgp22.TagSequence, sgp22.EncodeTLV(0x04, []byte("MOCK-EUM-CERT"))),
	)
	return sgp22.EncodeConstructed(sgp22.TagAuthenticateServer, authOk)
}

func (c *MockChip) handlePrepareDownloadLocked(root sgp22.TLVNode) []byte {
	var txID []byte
	if smdpSigned2, ok := root.FindChild(sgp22.TagSequence); ok {
		if tx, hasTx := smdpSigned2.FindChild(0x80); hasTx {
			txID = tx.Value
		}
	}
	var hashCC []byte
	if hcNode, ok := root.FindChild(sgp22.TagOctetString); ok {
		hashCC = hcNode.Value
	}
	otpk := bytes.Repeat([]byte{0x04}, 65)
	children := [][]byte{
		sgp22.EncodeTLV(0x80, txID),
		sgp22.EncodeTLV(sgp22.TagOtpk, otpk),
	}
	if len(hashCC) > 0 {
		children = append(children, sgp22.EncodeTLV(sgp22.TagOctetString, hashCC))
	}
	euiccSigned2 := sgp22.EncodeConstructed(sgp22.TagSequence, children...)
	dlOk := sgp22.EncodeConstructed(0xA0,
		euiccSigned2,
		sgp22.EncodeTLV(sgp22.TagSignature, bytes.Repeat([]byte{0xB2}, 64)),
	)
	return sgp22.EncodeConstructed(sgp22.TagPrepareDownload, dlOk)
}

func (c *MockChip) installReassembledBPPLocked(bppDER []byte) ([]byte, byte, byte) {
	root, err := sgp22.DecodeSingle(bppDER, sgp22.TagBoundProfilePackage)
	if err != nil {
		return nil, 0x6A, 0x80
	}

	var txIDBytes []byte
	if bf23, ok := root.FindChild(sgp22.TagInitSecureChannel); ok {
		if tx, hasTx := bf23.FindChild(0x80); hasTx {
			txIDBytes = tx.Value
		}
	}

	// Extract embedded StoreMetadataRequest (BF25) from A1 -> 88 chunks
	var metaBytes []byte
	if a1, ok := root.FindChild(0xA1); ok {
		for _, ch := range a1.Children {
			if ch.Tag == 0x88 {
				metaBytes = append(metaBytes, ch.Value...)
			}
		}
	}
	meta, err := sgp22.ParseStoreMetadataRequest(metaBytes)
	if err != nil || meta == nil || meta.ICCID == "" {
		return nil, 0x6A, 0x80
	}

	isdpAID := fmt.Sprintf("A0000005591010FFFFFFFF8900%06X", len(c.Profiles)+10)
	notifAddr := c.DefaultDPAddress
	if len(meta.NotificationConfig) > 0 && meta.NotificationConfig[0].NotificationAddress != "" {
		notifAddr = meta.NotificationConfig[0].NotificationAddress
	}

	newProf := domain.ProfileInfo{
		ICCID:               meta.ICCID,
		ISDPAID:             isdpAID,
		ProfileState:        domain.ProfileStateDisabled,
		ServiceProviderName: meta.ServiceProviderName,
		ProfileName:         meta.ProfileName,
		IconType:            meta.IconType,
		Icon:                meta.Icon,
		ProfileClass:        meta.ProfileClass,
		NotificationConfig:  meta.NotificationConfig,
		ProfileOwner:        meta.ProfileOwner,
		PolicyRules:         meta.PolicyRules,
		PortID:              0,
	}
	if newProf.ProfileClass == "" {
		newProf.ProfileClass = domain.ProfileClassOperational
	}

	// Replace if ICCID already exists, else append and reduce free NVRAM
	replaced := false
	for i := range c.Profiles {
		if c.Profiles[i].ICCID == newProf.ICCID {
			c.Profiles[i] = newProf
			replaced = true
			break
		}
	}
	if !replaced {
		c.Profiles = append(c.Profiles, newProf)
		if c.FreeNVRAMBytes > 32768 {
			c.FreeNVRAMBytes -= 32768
		}
	}

	c.NextNotifSeq++
	seq := c.NextNotifSeq
	nMeta := domain.NotificationMeta{
		SeqNumber:                  seq,
		ProfileManagementOperation: "install",
		NotificationAddress:        notifAddr,
		ICCID:                      newProf.ICCID,
	}
	c.Notifications = append(c.Notifications, nMeta)

	pir := encodePIRNotification(txIDBytes, nMeta)
	return pir, 0x90, 0x00
}

func encodeNotificationMetaTLV(m domain.NotificationMeta) []byte {
	var children [][]byte
	children = append(children, sgp22.EncodeUint(0x80, m.SeqNumber))
	children = append(children, sgp22.EncodeNotificationOp(0x81, m.ProfileManagementOperation))
	children = append(children, sgp22.EncodeTLV(sgp22.TagUTF8String, []byte(m.NotificationAddress)))
	if m.ICCID != "" {
		if tbcd, err := sgp22.EncodeICCIDTBCD(m.ICCID); err == nil {
			children = append(children, sgp22.EncodeTLV(sgp22.TagEIDOrICCID, tbcd))
		}
	}
	return sgp22.EncodeConstructed(sgp22.TagNotificationMeta, children...)
}

func encodePIRError(txIDBytes []byte, reason uint64) []byte {
	if len(txIDBytes) == 0 {
		txIDBytes = []byte{0x01, 0x02, 0x03, 0x04}
	}
	errRes := sgp22.EncodeConstructed(0xA1,
		sgp22.EncodeUint(0x80, 1),
		sgp22.EncodeUint(0x81, reason),
	)
	pirData := sgp22.EncodeConstructed(sgp22.TagPIRData,
		sgp22.EncodeTLV(0x80, txIDBytes),
		sgp22.EncodeConstructed(sgp22.TagNotificationMeta, sgp22.EncodeUint(0x80, 0)),
		sgp22.EncodeTLV(sgp22.TagOID, []byte{0x2B, 0x06, 0x01, 0x04, 0x01}),
		sgp22.EncodeConstructed(0xA2, errRes),
	)
	return sgp22.EncodeConstructed(sgp22.TagProfileInstallRes,
		pirData,
		sgp22.EncodeTLV(sgp22.TagSignature, bytes.Repeat([]byte{0xD4}, 64)),
	)
}

func encodePIRNotification(txIDBytes []byte, m domain.NotificationMeta) []byte {
	if len(txIDBytes) == 0 {
		txIDBytes = []byte{0x01, 0x02, 0x03, 0x04}
	}
	isdpBytes, _ := hex.DecodeString(domain.StandardISDRAID)
	successResult := sgp22.EncodeConstructed(0xA0,
		sgp22.EncodeTLV(sgp22.TagISDPAID, isdpBytes),
		sgp22.EncodeTLV(0x9F36, []byte{0x00, 0x00}),
	)
	pirData := sgp22.EncodeConstructed(sgp22.TagPIRData,
		sgp22.EncodeTLV(0x80, txIDBytes),
		encodeNotificationMetaTLV(m),
		sgp22.EncodeTLV(sgp22.TagOID, []byte{0x2B, 0x06, 0x01, 0x04, 0x01}),
		sgp22.EncodeConstructed(0xA2, successResult),
	)
	return sgp22.EncodeConstructed(sgp22.TagProfileInstallRes,
		pirData,
		sgp22.EncodeTLV(sgp22.TagSignature, bytes.Repeat([]byte{0xD4}, 64)),
	)
}

func (c *MockChip) encodeProfilesListLocked() []byte {
	entries := make([][]byte, 0, len(c.Profiles))
	for _, p := range c.Profiles {
		var fields [][]byte
		if tbcd, err := sgp22.EncodeICCIDTBCD(p.ICCID); err == nil {
			fields = append(fields, sgp22.EncodeTLV(sgp22.TagEIDOrICCID, tbcd))
		}
		if aidBytes, err := hex.DecodeString(p.ISDPAID); err == nil && len(aidBytes) > 0 {
			fields = append(fields, sgp22.EncodeTLV(sgp22.TagISDPAID, aidBytes))
		}
		stateVal := uint64(0)
		if p.ProfileState == domain.ProfileStateEnabled {
			stateVal = 1
		}
		fields = append(fields, sgp22.EncodeUint(sgp22.TagProfileState, stateVal))
		if p.ProfileNickname != "" {
			fields = append(fields, sgp22.EncodeTLV(0x90, []byte(p.ProfileNickname)))
		}
		if p.ServiceProviderName != "" {
			fields = append(fields, sgp22.EncodeTLV(0x91, []byte(p.ServiceProviderName)))
		}
		if p.ProfileName != "" {
			fields = append(fields, sgp22.EncodeTLV(0x92, []byte(p.ProfileName)))
		}
		if p.Icon != "" {
			if iconRaw, err := base64.StdEncoding.DecodeString(p.Icon); err == nil {
				iconTypeVal := uint64(1)
				if p.IconType == domain.IconTypeJPEG {
					iconTypeVal = 0
				}
				fields = append(fields, sgp22.EncodeUint(0x93, iconTypeVal))
				fields = append(fields, sgp22.EncodeTLV(0x94, iconRaw))
			}
		}
		clsVal := uint64(2)
		switch p.ProfileClass {
		case domain.ProfileClassTest:
			clsVal = 0
		case domain.ProfileClassProvisioning:
			clsVal = 1
		}
		fields = append(fields, sgp22.EncodeUint(0x95, clsVal))

		if len(p.NotificationConfig) > 0 {
			var ncSeq [][]byte
			for _, nc := range p.NotificationConfig {
				ncSeq = append(ncSeq, sgp22.EncodeConstructed(sgp22.TagSequence,
					sgp22.EncodeNotificationOp(0x80, nc.ProfileManagementOperation),
					sgp22.EncodeTLV(0x81, []byte(nc.NotificationAddress)),
				))
			}
			fields = append(fields, sgp22.EncodeConstructed(0xB6, ncSeq...))
		}
		if p.ProfileOwner != nil && p.ProfileOwner.MCCMNC != "" {
			var poFields [][]byte
			poFields = append(poFields, sgp22.EncodeTLV(0x80, []byte(p.ProfileOwner.MCCMNC)))
			if g1, err := hex.DecodeString(p.ProfileOwner.GID1); err == nil && len(g1) > 0 {
				poFields = append(poFields, sgp22.EncodeTLV(0x81, g1))
			}
			if g2, err := hex.DecodeString(p.ProfileOwner.GID2); err == nil && len(g2) > 0 {
				poFields = append(poFields, sgp22.EncodeTLV(0x82, g2))
			}
			fields = append(fields, sgp22.EncodeConstructed(0xB7, poFields...))
		}
		if p.PolicyRules.PPR1DisableDisallowed || p.PolicyRules.PPR2DeleteDisallowed || p.PolicyRules.PPR3DeleteOnDisable || p.PolicyRules.RawMask != 0 {
			fields = append(fields, sgp22.EncodePolicyRules(0x99, p.PolicyRules))
		}
		fields = append(fields, sgp22.EncodeUint(sgp22.TagProfilePort, uint64(max(0, p.PortID))))

		entries = append(entries, sgp22.EncodeConstructed(sgp22.TagProfileInfoSeq, fields...))
	}
	return sgp22.EncodeConstructed(sgp22.TagProfileInfoList, sgp22.EncodeConstructed(0xA0, entries...))
}

func extractTargetIDFromChoice(node sgp22.TLVNode) (iccid, aid string) {
	search := node
	if a0, ok := node.FindChild(0xA0); ok {
		search = a0
	}
	if n, ok := search.FindChild(sgp22.TagEIDOrICCID); ok {
		iccid = sgp22.DecodeICCID(n.Value)
	}
	if n, ok := search.FindChild(sgp22.TagISDPAID); ok {
		aid = strings.ToUpper(hex.EncodeToString(n.Value))
	}
	return iccid, aid
}

func (c *MockChip) matchProfileIdxLocked(iccid, aid string) int {
	for i := range c.Profiles {
		if iccid != "" && c.Profiles[i].ICCID == iccid {
			return i
		}
		if aid != "" && strings.EqualFold(c.Profiles[i].ISDPAID, aid) {
			return i
		}
	}
	return -1
}

func (c *MockChip) appendLifecycleNotifLocked(op string, prof domain.ProfileInfo) {
	addr := c.DefaultDPAddress
	for _, nc := range prof.NotificationConfig {
		if strings.EqualFold(nc.ProfileManagementOperation, op) && nc.NotificationAddress != "" {
			addr = nc.NotificationAddress
			break
		}
	}
	if addr == "" {
		addr = DefaultMockSMDPAddress
	}
	c.NextNotifSeq++
	c.Notifications = append(c.Notifications, domain.NotificationMeta{
		SeqNumber:                  c.NextNotifSeq,
		ProfileManagementOperation: op,
		NotificationAddress:        addr,
		ICCID:                      prof.ICCID,
	})
}

func (c *MockChip) handleEnableProfileLocked(root sgp22.TLVNode) []byte {
	iccid, aid := extractTargetIDFromChoice(root)
	idx := c.matchProfileIdxLocked(iccid, aid)
	if idx < 0 {
		return sgp22.EncodeConstructed(sgp22.TagEnableProfile, sgp22.EncodeUint(0x80, 1))
	}
	targetPort := 0
	if pn, ok := root.FindChild(0x82); ok {
		targetPort = int(sgp22.DecodeUint(pn.Value))
	}
	if targetPort >= c.PortCount {
		targetPort = 0
	}

	// Auto-disable any existing active profile on targetPort per SGP.22
	for i := range c.Profiles {
		if i != idx && c.Profiles[i].ProfileState == domain.ProfileStateEnabled && max(0, c.Profiles[i].PortID) == targetPort {
			c.Profiles[i].ProfileState = domain.ProfileStateDisabled
			c.appendLifecycleNotifLocked("disable", c.Profiles[i])
		}
	}
	c.Profiles[idx].ProfileState = domain.ProfileStateEnabled
	c.Profiles[idx].PortID = targetPort
	c.appendLifecycleNotifLocked("enable", c.Profiles[idx])

	return sgp22.EncodeConstructed(sgp22.TagEnableProfile, sgp22.EncodeUint(0x80, 0))
}

func (c *MockChip) handleDisableProfileLocked(root sgp22.TLVNode) []byte {
	iccid, aid := extractTargetIDFromChoice(root)
	idx := c.matchProfileIdxLocked(iccid, aid)
	if idx < 0 {
		return sgp22.EncodeConstructed(sgp22.TagDisableProfile, sgp22.EncodeUint(0x80, 1))
	}
	if c.Profiles[idx].ProfileState != domain.ProfileStateEnabled {
		return sgp22.EncodeConstructed(sgp22.TagDisableProfile, sgp22.EncodeUint(0x80, 2))
	}
	prof := c.Profiles[idx]
	c.Profiles[idx].ProfileState = domain.ProfileStateDisabled
	c.appendLifecycleNotifLocked("disable", prof)

	// Enforce PPR3 (auto-delete on disable) if set
	if prof.PolicyRules.PPR3DeleteOnDisable && !prof.PolicyRules.PPR2DeleteDisallowed {
		c.Profiles = append(c.Profiles[:idx], c.Profiles[idx+1:]...)
		c.FreeNVRAMBytes += 32768
		c.appendLifecycleNotifLocked("delete", prof)
	}
	return sgp22.EncodeConstructed(sgp22.TagDisableProfile, sgp22.EncodeUint(0x80, 0))
}

func (c *MockChip) handleDeleteProfileLocked(root sgp22.TLVNode) []byte {
	iccid, aid := extractTargetIDFromChoice(root)
	idx := c.matchProfileIdxLocked(iccid, aid)
	if idx < 0 {
		return sgp22.EncodeConstructed(sgp22.TagDeleteProfile, sgp22.EncodeUint(0x80, 1))
	}
	if c.Profiles[idx].ProfileState == domain.ProfileStateEnabled {
		return sgp22.EncodeConstructed(sgp22.TagDeleteProfile, sgp22.EncodeUint(0x80, 2))
	}
	if c.Profiles[idx].PolicyRules.PPR2DeleteDisallowed {
		return sgp22.EncodeConstructed(sgp22.TagDeleteProfile, sgp22.EncodeUint(0x80, 3))
	}
	prof := c.Profiles[idx]
	c.Profiles = append(c.Profiles[:idx], c.Profiles[idx+1:]...)
	c.FreeNVRAMBytes += 32768
	c.appendLifecycleNotifLocked("delete", prof)
	return sgp22.EncodeConstructed(sgp22.TagDeleteProfile, sgp22.EncodeUint(0x80, 0))
}

func (c *MockChip) handleSetNicknameLocked(root sgp22.TLVNode) []byte {
	var iccid string
	if n, ok := root.FindChild(sgp22.TagEIDOrICCID); ok {
		iccid = sgp22.DecodeICCID(n.Value)
	}
	idx := c.matchProfileIdxLocked(iccid, "")
	if idx < 0 {
		return sgp22.EncodeConstructed(sgp22.TagSetNickname, sgp22.EncodeUint(0x80, 1))
	}
	var nick string
	if nn, ok := root.FindChild(0x90); ok {
		nick = string(nn.Value)
	}
	c.Profiles[idx].ProfileNickname = nick
	return sgp22.EncodeConstructed(sgp22.TagSetNickname, sgp22.EncodeUint(0x80, 0))
}

func (c *MockChip) handleMemoryResetLocked(root sgp22.TLVNode) []byte {
	optsNode, ok := root.FindChild(0x82)
	if !ok {
		return sgp22.EncodeConstructed(sgp22.TagEuiccMemoryReset, sgp22.EncodeUint(0x80, 127))
	}
	delOp := sgp22.HasBitStringBit(optsNode.Value, 0)
	delTest := sgp22.HasBitStringBit(optsNode.Value, 1)
	resetDP := sgp22.HasBitStringBit(optsNode.Value, 2)

	var kept []domain.ProfileInfo
	deletedAny := false
	for _, p := range c.Profiles {
		if delOp && p.ProfileClass == domain.ProfileClassOperational {
			deletedAny = true
			continue
		}
		if delTest && p.ProfileClass == domain.ProfileClassTest {
			deletedAny = true
			continue
		}
		kept = append(kept, p)
	}
	c.Profiles = kept
	if resetDP {
		c.DefaultDPAddress = ""
		deletedAny = true
	}
	code := uint64(0)
	if !deletedAny {
		code = 1 // nothingToDelete
	}
	return sgp22.EncodeConstructed(sgp22.TagEuiccMemoryReset, sgp22.EncodeUint(0x80, code))
}

func (c *MockChip) handleListNotificationsLocked(root sgp22.TLVNode) []byte {
	var wantOp string
	if flt, ok := root.FindChild(0x81); ok {
		wantOp = sgp22.DecodeNotificationOp(flt.Value)
	}
	var items [][]byte
	for _, m := range c.Notifications {
		if wantOp != "" && wantOp != "unknown" && !strings.EqualFold(m.ProfileManagementOperation, wantOp) {
			continue
		}
		items = append(items, encodeNotificationMetaTLV(m))
	}
	return sgp22.EncodeConstructed(sgp22.TagListNotification, sgp22.EncodeConstructed(0xA0, items...))
}

func (c *MockChip) handleRetrieveNotificationLocked(root sgp22.TLVNode) []byte {
	var targetSeq uint64
	hasSeq := false
	if a0, ok := root.FindChild(0xA0); ok {
		if sn, ok := a0.FindChild(0x80); ok {
			targetSeq = sgp22.DecodeUint(sn.Value)
			hasSeq = true
		}
	}
	var matched [][]byte
	for _, m := range c.Notifications {
		if hasSeq && m.SeqNumber != targetSeq {
			continue
		}
		if m.ProfileManagementOperation == "install" {
			matched = append(matched, encodePIRNotification([]byte{0xAA, 0xBB}, m))
		} else {
			otherSigned := sgp22.EncodeConstructed(sgp22.TagSequence,
				encodeNotificationMetaTLV(m),
				sgp22.EncodeTLV(sgp22.TagSignature, bytes.Repeat([]byte{0xE5}, 64)),
			)
			matched = append(matched, otherSigned)
		}
	}
	if len(matched) == 0 {
		return sgp22.EncodeConstructed(sgp22.TagRetrieveNotifList, sgp22.EncodeUint(0x81, 1))
	}
	return sgp22.EncodeConstructed(sgp22.TagRetrieveNotifList, sgp22.EncodeConstructed(0xA0, matched...))
}

func (c *MockChip) handleNotificationSentLocked(root sgp22.TLVNode) []byte {
	sn, ok := root.FindChild(0x80)
	if !ok {
		return sgp22.EncodeConstructed(sgp22.TagNotificationSent, sgp22.EncodeUint(0x80, 127))
	}
	seq := sgp22.DecodeUint(sn.Value)
	for i := range c.Notifications {
		if c.Notifications[i].SeqNumber == seq {
			c.Notifications = append(c.Notifications[:i], c.Notifications[i+1:]...)
			return sgp22.EncodeConstructed(sgp22.TagNotificationSent, sgp22.EncodeUint(0x80, 0))
		}
	}
	return sgp22.EncodeConstructed(sgp22.TagNotificationSent, sgp22.EncodeUint(0x80, 1))
}
