package sgp22

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"esim-manager/internal/domain"
)

func TestBERTLVMultiByteTagsAndDefiniteLengths(t *testing.T) {
	// Test multi-byte tags BF20..BF41 + 2-byte definite length (0x82) > 256 bytes
	largePayload := make([]byte, 350)
	for i := range largePayload {
		largePayload[i] = byte((i * 13) & 0xFF)
	}

	child1 := EncodeTLV(0x5A, []byte{0x89, 0x04, 0x90, 0x32})
	child2 := EncodeTLV(0x9F70, []byte{0x01})
	child3 := EncodeTLV(0x80, largePayload)
	outer := EncodeConstructed(TagBoundProfilePackage, child1, child2, child3)

	root, err := DecodeSingle(outer, TagBoundProfilePackage)
	if err != nil {
		t.Fatalf("DecodeSingle(BF36) failed: %v", err)
	}
	if len(root.Children) != 3 {
		t.Fatalf("expected 3 children, got %d", len(root.Children))
	}
	n9F70, ok := root.FindChild(0x9F70)
	if !ok || DecodeUint(n9F70.Value) != 1 {
		t.Fatalf("expected 9F70=1, got %+v", n9F70)
	}
	n80, ok := root.FindChild(0x80)
	if !ok || !bytes.Equal(n80.Value, largePayload) {
		t.Fatalf("large 0x82 length payload mismatch")
	}

	// Also test BER indefinite-length (0x80 ... 00 00) decoding compatibility
	indef := []byte{0xBF, 0x2D, 0x80, 0x80, 0x02, 0xAA, 0xBB, 0x00, 0x00}
	indefNode, err := DecodeSingle(indef, TagProfileInfoList)
	if err != nil || len(indefNode.Children) != 1 {
		t.Fatalf("indefinite length decode failed: node=%+v err=%v", indefNode, err)
	}
}

func TestICCIDTBCDRoundTrip(t *testing.T) {
	for _, iccid := range []string{"89860012345678901230", "8901410321111851072"} {
		tbcd, err := EncodeICCIDTBCD(iccid)
		if err != nil {
			t.Fatalf("EncodeICCIDTBCD(%s) failed: %v", iccid, err)
		}
		if tbcd[0] != 0x98 {
			t.Fatalf("expected swapped TBCD leading byte 0x98, got 0x%02X", tbcd[0])
		}
		got := DecodeICCID(tbcd)
		if got != iccid {
			t.Fatalf("DecodeICCID round-trip mismatch: got %q, want %q", got, iccid)
		}
	}
}

func TestParseActivationCodeEdgeCases(t *testing.T) {
	// Edge Case #1: minimal 3-part AC
	ac1, err := ParseActivationCode("LPA:1$smdp.example.com$MATCH-123")
	if err != nil {
		t.Fatalf("AC #1 failed: %v", err)
	}
	if ac1.SMDPAddress != "smdp.example.com" || ac1.MatchingID != "MATCH-123" || ac1.OID != "" || ac1.ConfirmationCodeRequired || ac1.IsSMDS {
		t.Fatalf("AC #1 mismatch: %+v", ac1)
	}

	// Edge Case #2: full 5-part AC with OID and CC flag + empty OID $$1
	ac2, err := ParseActivationCode("LPA:1$smdp.example.com$MATCH-123$1.2.3.4$1")
	if err != nil || ac2.OID != "1.2.3.4" || !ac2.ConfirmationCodeRequired {
		t.Fatalf("AC #2 mismatch: %+v err=%v", ac2, err)
	}
	ac2b, err := ParseActivationCode("LPA:1$smdp.example.com$MATCH-123$$1")
	if err != nil || ac2b.OID != "" || !ac2b.ConfirmationCodeRequired {
		t.Fatalf("AC #2b empty OID mismatch: %+v err=%v", ac2b, err)
	}

	// Edge Case #3: lowercase scheme + whitespace/newlines
	ac3, err := ParseActivationCode("  \n lpa:1$smdp.carrier.io$ABC-999 \r\n ")
	if err != nil || ac3.SMDPAddress != "smdp.carrier.io" || ac3.MatchingID != "ABC-999" {
		t.Fatalf("AC #3 lowercase/trim mismatch: %+v err=%v", ac3, err)
	}

	// SM-DS discovery codes
	acSMDS1, err := ParseActivationCode("LPA:1$$")
	if err != nil || !acSMDS1.IsSMDS {
		t.Fatalf("expected LPA:1$$ IsSMDS=true, got %+v err=%v", acSMDS1, err)
	}
	acSMDS2, err := ParseActivationCode("LPA:1$lpa.ds.gsma.com$")
	if err != nil || !acSMDS2.IsSMDS || acSMDS2.SMDPAddress != "lpa.ds.gsma.com" {
		t.Fatalf("expected lpa.ds.gsma.com IsSMDS=true, got %+v err=%v", acSMDS2, err)
	}

	// Invalid inputs -> must return ErrInvalidArgument (HTTP 400)
	for _, bad := range []string{
		"",
		"INVALID",
		"LPA:2$smdp.example.com$123",
		"LPA:1$smdp.example.com",
		"LPA:1$$MATCH-WITHOUT-SMDP",
		"LPA:1$bad host$123",
		"LPA:1$smdp.example.com$123$$9",
	} {
		if _, err := ParseActivationCode(bad); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument for %q, got %v", bad, err)
		}
	}
}

func TestConfirmationCodeDoubleHash(t *testing.T) {
	// SPEC_01 Edge Case #4: confirmationCode="1234", transactionId="ABCD"
	got, err := ComputeConfirmationCodeHash("1234", "ABCD")
	if err != nil {
		t.Fatalf("ComputeConfirmationCodeHash failed: %v", err)
	}
	inner := sha256.Sum256([]byte("1234"))
	txBytes, _ := hex.DecodeString("ABCD")
	wantArr := sha256.Sum256(append(inner[:], txBytes...))
	if !bytes.Equal(got, wantArr[:]) {
		t.Fatalf("hashCc mismatch:\ngot  %x\nwant %x", got, wantArr[:])
	}
}

func TestSegmentBoundProfilePackageAndSetNicknameLimit(t *testing.T) {
	bpp := EncodeConstructed(TagBoundProfilePackage,
		EncodeConstructed(TagInitSecureChannel, EncodeTLV(0x80, []byte{0x01, 0x02})),
		EncodeConstructed(0xA0, EncodeTLV(0x87, []byte{0xAA})),
		EncodeConstructed(0xA1, EncodeTLV(0x88, []byte{0xBB}), EncodeTLV(0x88, []byte{0xCC})),
		EncodeConstructed(0xA3, EncodeTLV(0x86, []byte{0xDD}), EncodeTLV(0x86, []byte{0xEE})),
	)

	segs, err := SegmentBoundProfilePackage(bpp)
	if err != nil {
		t.Fatalf("SegmentBoundProfilePackage failed: %v", err)
	}
	// Expect: 1 (BF36+BF23) + 1 (A0+87) + 2 (A1+88, 88) + 2 (A3+86, 86) = 6 segments
	if len(segs) != 6 {
		t.Fatalf("expected 6 BPP segments, got %d", len(segs))
	}

	// SPEC_01 Edge Case #5 & #6: 22 CJK chars = 66 UTF-8 bytes (> 64) rejected; empty string "" accepted
	tooLongCJK := "一二三四五六七八九十一二三四五六七八九十一二" // 22 * 3 = 66 bytes
	if _, err := BuildSetNicknameRequest("89860012345678901230", tooLongCJK); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for 66-byte CJK nickname, got %v", err)
	}
	if _, err := BuildSetNicknameRequest("89860012345678901230", ""); err != nil {
		t.Fatalf("expected empty nickname to be valid, got %v", err)
	}
}

func TestEncodeIMEITBCDAndEnableProfilePortTag(t *testing.T) {
	// 15-digit IMEI "352906111234567" -> Octet8 swapped-nibble TBCD padded with 'F': 53 92 60 11 21 43 65 F7
	got, err := EncodeIMEITBCD("352906111234567")
	if err != nil {
		t.Fatalf("EncodeIMEITBCD failed: %v", err)
	}
	want, _ := hex.DecodeString("53926011214365F7")
	if !bytes.Equal(got, want) {
		t.Fatalf("IMEI TBCD mismatch: got %X want %X", got, want)
	}

	req := BuildAuthenticateServerRequest(AuthenticateServerParams{
		ServerSigned1:       EncodeConstructed(TagSequence, EncodeTLV(0x80, []byte{0x01})),
		ServerSignature1:    EncodeTLV(TagSignature, []byte{0xAA}),
		EuiccCiPKIdToBeUsed: EncodeTLV(TagOctetString, []byte{0xBB}),
		ServerCertificate:   EncodeConstructed(TagSequence, EncodeTLV(0x04, []byte{0xCC})),
		MatchingID:          "M1",
		IMEI:                "352906111234567",
	})
	root, err := DecodeSingle(req, TagAuthenticateServer)
	if err != nil {
		t.Fatalf("DecodeSingle(BF38): %v", err)
	}
	ctx1, ok := root.FindChild(0xA0)
	if !ok {
		t.Fatalf("missing ctxParams1 A0")
	}
	devInfo, ok := ctx1.FindChild(0xA1)
	if !ok {
		t.Fatalf("missing deviceInfo A1")
	}
	imeiNode, ok := devInfo.FindChild(0x82)
	if !ok || !bytes.Equal(imeiNode.Value, want) {
		t.Fatalf("expected TBCD IMEI %X in BF38 deviceInfo.imei (82), got %X (ok=%v)", want, imeiNode.Value, ok)
	}

	// BuildEnableProfileRequest omits tag 0x82 when PortID is nil, includes 0x82 when PortID is set
	derNoPort, err := BuildEnableProfileRequest(domain.ProfileTarget{ICCID: "89860012345678901230", RefreshFlag: true})
	if err != nil {
		t.Fatalf("BuildEnableProfileRequest(no port): %v", err)
	}
	nodeNoPort, err := DecodeSingle(derNoPort, TagEnableProfile)
	if err != nil {
		t.Fatalf("DecodeSingle(BF31 no port): %v", err)
	}
	if _, has82 := nodeNoPort.FindChild(0x82); has82 {
		t.Fatalf("expected BF31 to omit tag 0x82 when PortID is nil")
	}

	p1 := 1
	derPort1, err := BuildEnableProfileRequest(domain.ProfileTarget{ICCID: "89860012345678901230", RefreshFlag: true, PortID: &p1})
	if err != nil {
		t.Fatalf("BuildEnableProfileRequest(port 1): %v", err)
	}
	nodePort1, err := DecodeSingle(derPort1, TagEnableProfile)
	if err != nil {
		t.Fatalf("DecodeSingle(BF31 port 1): %v", err)
	}
	n82, has82 := nodePort1.FindChild(0x82)
	if !has82 || DecodeUint(n82.Value) != 1 {
		t.Fatalf("expected BF31 tag 0x82 = 1 when PortID=1, got %+v (ok=%v)", n82, has82)
	}
}
