package sgp22

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"esim-manager/internal/domain"
)

// Authoritative GSMA SGP.22 ASN.1 BER-TLV tags (ES10a / ES10b / ES10c / RSPDefinitions).
const (
	TagInteger     uint32 = 0x02
	TagBitString   uint32 = 0x03
	TagOctetString uint32 = 0x04
	TagOID         uint32 = 0x06
	TagUTF8String  uint32 = 0x0C
	TagSequence    uint32 = 0x30

	TagISDPAID    uint32 = 0x4F
	TagEIDOrICCID uint32 = 0x5A
	TagTagList    uint32 = 0x5C
	TagSignature  uint32 = 0x5F37
	TagOtpk       uint32 = 0x5F49

	TagProfileInfoSeq      uint32 = 0xE3
	TagProfileState        uint32 = 0x9F70
	TagProfilePort         uint32 = 0x9F24
	TagEUICCInfo1          uint32 = 0xBF20
	TagPrepareDownload     uint32 = 0xBF21
	TagEUICCInfo2          uint32 = 0xBF22
	TagInitSecureChannel   uint32 = 0xBF23
	TagConfigureISDP       uint32 = 0xBF24
	TagStoreMetadata       uint32 = 0xBF25
	TagReplaceSessionKeys  uint32 = 0xBF26
	TagPIRData             uint32 = 0xBF27
	TagListNotification    uint32 = 0xBF28
	TagSetNickname         uint32 = 0xBF29
	TagUpdateMetadata      uint32 = 0xBF2A
	TagRetrieveNotifList   uint32 = 0xBF2B
	TagProfileInfoList     uint32 = 0xBF2D
	TagGetEuiccChallenge   uint32 = 0xBF2E
	TagNotificationMeta    uint32 = 0xBF2F
	TagNotificationSent    uint32 = 0xBF30
	TagEnableProfile       uint32 = 0xBF31
	TagDisableProfile      uint32 = 0xBF32
	TagDeleteProfile       uint32 = 0xBF33
	TagEuiccMemoryReset    uint32 = 0xBF34
	TagBoundProfilePackage uint32 = 0xBF36
	TagProfileInstallRes   uint32 = 0xBF37
	TagAuthenticateServer  uint32 = 0xBF38
	TagInitiateAuth        uint32 = 0xBF39
	TagGetBPP              uint32 = 0xBF3A
	TagAuthenticateClient  uint32 = 0xBF3B
	TagConfiguredAddresses uint32 = 0xBF3C
	TagGetEuiccData        uint32 = 0xBF3E
	TagSetDefaultDpAddress uint32 = 0xBF3F
	TagCancelSession       uint32 = 0xBF41
)

// TLVNode represents a parsed ASN.1 BER-TLV / DER element.
type TLVNode struct {
	Tag         uint32
	Constructed bool
	Value       []byte
	Raw         []byte // Complete encoded [Tag | Length | Value] slice
	Children    []TLVNode
}

// EncodeTag serializes a 1..4 byte ASN.1 tag (e.g. 0x5A -> [5A], 0xBF22 -> [BF 22]).
func EncodeTag(tag uint32) []byte {
	switch {
	case tag <= 0xFF:
		return []byte{byte(tag)}
	case tag <= 0xFFFF:
		return []byte{byte(tag >> 8), byte(tag)}
	case tag <= 0xFFFFFF:
		return []byte{byte(tag >> 16), byte(tag >> 8), byte(tag)}
	default:
		return []byte{byte(tag >> 24), byte(tag >> 16), byte(tag >> 8), byte(tag)}
	}
}

// EncodeLength serializes an ASN.1 DER definite length field.
func EncodeLength(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n <= 0xFF:
		return []byte{0x81, byte(n)}
	case n <= 0xFFFF:
		return []byte{0x82, byte(n >> 8), byte(n)}
	case n <= 0xFFFFFF:
		return []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	default:
		return []byte{0x84, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
}

// EncodeTLV encodes a single BER-TLV / DER element with definite length.
func EncodeTLV(tag uint32, value []byte) []byte {
	tb := EncodeTag(tag)
	lb := EncodeLength(len(value))
	out := make([]byte, 0, len(tb)+len(lb)+len(value))
	out = append(out, tb...)
	out = append(out, lb...)
	out = append(out, value...)
	return out
}

// EncodeConstructed concatenates child TLV byte slices under a constructed tag.
func EncodeConstructed(tag uint32, children ...[]byte) []byte {
	total := 0
	for _, c := range children {
		total += len(c)
	}
	val := make([]byte, 0, total)
	for _, c := range children {
		val = append(val, c...)
	}
	return EncodeTLV(tag, val)
}

// EncodeHeaderOnly encodes only [Tag | DefiniteLength] without appending Value (used in SGP.22 BPP segmentation).
func EncodeHeaderOnly(tag uint32, valueLen int) []byte {
	tb := EncodeTag(tag)
	lb := EncodeLength(valueLen)
	out := make([]byte, 0, len(tb)+len(lb))
	out = append(out, tb...)
	out = append(out, lb...)
	return out
}

// ReadTagAndLength parses the leading BER-TLV tag and length at data[0:], returning (tag, constructed, headerLen, valueLen, indefinite, error).
func ReadTagAndLength(data []byte) (uint32, bool, int, int, bool, error) {
	if len(data) < 2 {
		return 0, false, 0, 0, false, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "BER-TLV shorter than 2 bytes")
	}
	b0 := data[0]
	constructed := (b0 & 0x20) != 0
	tag := uint32(b0)
	pos := 1

	// Multi-byte tag form when low 5 bits == 0x1F
	if (b0 & 0x1F) == 0x1F {
		for {
			if pos >= len(data) {
				return 0, false, 0, 0, false, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "truncated multi-byte BER-TLV tag")
			}
			b := data[pos]
			pos++
			if tag > 0x00FFFFFF {
				return 0, false, 0, 0, false, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "BER-TLV tag exceeds 4 bytes")
			}
			tag = (tag << 8) | uint32(b)
			if (b & 0x80) == 0 {
				break
			}
		}
	}

	if pos >= len(data) {
		return 0, false, 0, 0, false, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "missing BER-TLV length byte")
	}
	lb := data[pos]
	pos++

	if lb == 0x80 {
		if !constructed {
			return 0, false, 0, 0, false, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "indefinite length not allowed on primitive TLV")
		}
		return tag, constructed, pos, 0, true, nil
	}

	if (lb & 0x80) == 0 {
		return tag, constructed, pos, int(lb), false, nil
	}

	numOctets := int(lb & 0x7F)
	if numOctets == 0 || numOctets > 4 {
		return 0, false, 0, 0, false, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("unsupported BER-TLV length octets %d", numOctets))
	}
	if pos+numOctets > len(data) {
		return 0, false, 0, 0, false, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "truncated BER-TLV long-form length")
	}
	valLen := 0
	for i := 0; i < numOctets; i++ {
		valLen = (valLen << 8) | int(data[pos+i])
	}
	if valLen < 0 {
		return 0, false, 0, 0, false, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "negative BER-TLV length")
	}
	pos += numOctets
	return tag, constructed, pos, valLen, false, nil
}

// DecodeTLV recursively decodes a sequence of BER-TLV / DER elements from data.
func DecodeTLV(data []byte) ([]TLVNode, error) {
	var nodes []TLVNode
	pos := 0
	for pos < len(data) {
		// Skip 0x00 or 0xFF ISO 7816 padding if trailing
		if data[pos] == 0x00 && pos+1 < len(data) && data[pos+1] == 0x00 {
			pos += 2
			continue
		}
		node, consumed, err := decodeOneNode(data[pos:])
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, node)
		pos += consumed
	}
	return nodes, nil
}

func decodeOneNode(data []byte) (TLVNode, int, error) {
	tag, constructed, hdrLen, valLen, indef, err := ReadTagAndLength(data)
	if err != nil {
		return TLVNode{}, 0, err
	}

	if indef {
		// Parse children until End-Of-Contents (0x00 0x00)
		var children []TLVNode
		cur := hdrLen
		foundEOC := false
		for cur < len(data) {
			if cur+1 < len(data) && data[cur] == 0x00 && data[cur+1] == 0x00 {
				valBytes := append([]byte(nil), data[hdrLen:cur]...)
				rawBytes := append([]byte(nil), data[:cur+2]...)
				foundEOC = true
				return TLVNode{
					Tag:         tag,
					Constructed: true,
					Value:       valBytes,
					Raw:         rawBytes,
					Children:    children,
				}, cur + 2, nil
			}
			ch, n, cErr := decodeOneNode(data[cur:])
			if cErr != nil {
				return TLVNode{}, 0, cErr
			}
			children = append(children, ch)
			cur += n
		}
		if !foundEOC {
			return TLVNode{}, 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "missing EOC (00 00) for indefinite BER-TLV")
		}
	}

	totalLen := hdrLen + valLen
	if totalLen > len(data) {
		return TLVNode{}, 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("BER-TLV tag 0x%X value length %d exceeds buffer (%d)", tag, valLen, len(data)-hdrLen))
	}

	val := make([]byte, valLen)
	copy(val, data[hdrLen:totalLen])
	raw := make([]byte, totalLen)
	copy(raw, data[:totalLen])

	node := TLVNode{
		Tag:         tag,
		Constructed: constructed,
		Value:       val,
		Raw:         raw,
	}
	if constructed && len(val) > 0 {
		if children, cErr := DecodeTLV(val); cErr == nil {
			node.Children = children
		}
	}
	return node, totalLen, nil
}

// DecodeSingle parses data and asserts the root element matches expectedTag (when expectedTag != 0).
func DecodeSingle(data []byte, expectedTag uint32) (TLVNode, error) {
	nodes, err := DecodeTLV(data)
	if err != nil {
		return TLVNode{}, err
	}
	if len(nodes) == 0 {
		return TLVNode{}, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "empty BER-TLV response")
	}
	root := nodes[0]
	if expectedTag != 0 && root.Tag != expectedTag {
		return TLVNode{}, domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
			fmt.Sprintf("unexpected BER-TLV root tag 0x%X (expected 0x%X)", root.Tag, expectedTag))
	}
	return root, nil
}

// FindChild returns the first direct child matching tag.
func (n TLVNode) FindChild(tag uint32) (TLVNode, bool) {
	for _, c := range n.Children {
		if c.Tag == tag {
			return c, true
		}
	}
	return TLVNode{}, false
}

// FindChildren returns all direct children matching tag.
func (n TLVNode) FindChildren(tag uint32) []TLVNode {
	var out []TLVNode
	for _, c := range n.Children {
		if c.Tag == tag {
			out = append(out, c)
		}
	}
	return out
}

// EncodeUint encodes an unsigned integer in minimal big-endian ASN.1 INTEGER bytes.
func EncodeUint(tag uint32, v uint64) []byte {
	if v == 0 {
		return EncodeTLV(tag, []byte{0x00})
	}
	var buf [9]byte
	pos := len(buf)
	for v > 0 {
		pos--
		buf[pos] = byte(v & 0xFF)
		v >>= 8
	}
	// Prepend 0x00 if MSB has sign bit 0x80 set so positive ASN.1 INTEGER stays non-negative.
	if (buf[pos] & 0x80) != 0 {
		pos--
		buf[pos] = 0x00
	}
	return EncodeTLV(tag, buf[pos:])
}

// DecodeUint parses a big-endian unsigned integer from an ASN.1 INTEGER / context primitive value.
func DecodeUint(val []byte) uint64 {
	var out uint64
	for _, b := range val {
		out = (out << 8) | uint64(b)
	}
	return out
}

// EncodeVersion encodes a "major.minor.patch" string into SGP.22 3-byte VersionType.
func EncodeVersion(tag uint32, ver string) []byte {
	parts := strings.Split(strings.TrimSpace(ver), ".")
	var b [3]byte
	for i := 0; i < 3 && i < len(parts); i++ {
		if n, err := strconv.Atoi(parts[i]); err == nil && n >= 0 && n <= 255 {
			b[i] = byte(n)
		}
	}
	return EncodeTLV(tag, b[:])
}

// DecodeVersion formats SGP.22 3-byte VersionType into "major.minor.patch".
func DecodeVersion(val []byte) string {
	if len(val) < 3 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", val[0], val[1], val[2])
}

// EncodeICCIDTBCD encodes a 18..20 digit ICCID into SGP.22 / GSM swapped-nibble TBCD (10 bytes, padded with 'F').
func EncodeICCIDTBCD(iccid string) ([]byte, error) {
	cleaned := strings.TrimSpace(iccid)
	if len(cleaned) < 10 || len(cleaned) > 20 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid ICCID %q (must be 10..20 digits)", iccid))
	}
	for i := 0; i < len(cleaned); i++ {
		c := cleaned[i]
		if (c < '0' || c > '9') && c != 'F' && c != 'f' {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
				fmt.Sprintf("invalid character in ICCID %q", iccid))
		}
	}
	padded := strings.ToUpper(cleaned)
	for len(padded)%2 != 0 || len(padded) < 20 {
		padded += "F"
		if len(padded) >= 20 {
			break
		}
	}
	rawHex, err := hex.DecodeString(padded)
	if err != nil {
		return nil, err
	}
	// Swap nibbles per byte (TBCD): "89..." -> 0x98 ...
	out := make([]byte, len(rawHex))
	for i, b := range rawHex {
		out[i] = ((b & 0x0F) << 4) | ((b >> 4) & 0x0F)
	}
	return out, nil
}

// DecodeICCID decodes either SGP.22 swapped-nibble TBCD (0x98...) or unswapped BCD (0x89...) into a clean digit string.
func DecodeICCID(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	// Detect whether nibbles are swapped (0x98 -> first digit '8', second digit '9') vs unswapped (0x89).
	swapped := true
	if raw[0] == 0x89 {
		swapped = false
	} else if (raw[0]&0x0F) == 0x08 && ((raw[0]>>4)&0x0F) == 0x09 {
		swapped = true
	}

	var buf bytes.Buffer
	for _, b := range raw {
		var d1, d2 byte
		if swapped {
			d1 = b & 0x0F
			d2 = (b >> 4) & 0x0F
		} else {
			d1 = (b >> 4) & 0x0F
			d2 = b & 0x0F
		}
		if d1 < 10 {
			buf.WriteByte('0' + d1)
		} else if d1 != 0x0F {
			buf.WriteByte('A' + (d1 - 10))
		}
		if d2 < 10 {
			buf.WriteByte('0' + d2)
		} else if d2 != 0x0F {
			buf.WriteByte('A' + (d2 - 10))
		}
	}
	return buf.String()
}

// EncodeBitString encodes a set of bit indices (0 = MSB of byte 0) as an ASN.1 BIT STRING with exact unusedBits count.
func EncodeBitString(tag uint32, bitPositions []int) []byte {
	if len(bitPositions) == 0 {
		return EncodeTLV(tag, []byte{0x00})
	}
	maxBit := 0
	for _, b := range bitPositions {
		if b > maxBit {
			maxBit = b
		}
	}
	numBytes := (maxBit / 8) + 1
	unused := byte((numBytes*8 - 1) - maxBit)
	val := make([]byte, 1+numBytes)
	val[0] = unused
	for _, b := range bitPositions {
		if b < 0 {
			continue
		}
		byteIdx := 1 + (b / 8)
		bitMask := byte(0x80 >> (b % 8))
		val[byteIdx] |= bitMask
	}
	return EncodeTLV(tag, val)
}

// HasBitStringBit checks whether bit index pos (0 = MSB of first content byte) is set in an ASN.1 BIT STRING value.
func HasBitStringBit(val []byte, pos int) bool {
	if len(val) < 2 || pos < 0 {
		return false
	}
	unused := int(val[0])
	totalBits := (len(val)-1)*8 - unused
	if pos >= totalBits {
		return false
	}
	b := val[1+(pos/8)]
	return (b & (0x80 >> (pos % 8))) != 0
}

// EncodePolicyRules encodes domain.ProfilePolicyRules into SGP.22 PprIds BIT STRING
// (bit 1 = ppr1, bit 2 = ppr2, bit 3 = ppr3).
func EncodePolicyRules(tag uint32, rules domain.ProfilePolicyRules) []byte {
	var bits []int
	if rules.PPR1DisableDisallowed {
		bits = append(bits, 1)
	}
	if rules.PPR2DeleteDisallowed {
		bits = append(bits, 2)
	}
	if rules.PPR3DeleteOnDisable {
		bits = append(bits, 3)
	}
	if len(bits) == 0 && rules.RawMask != 0 {
		return EncodeTLV(tag, []byte{0x04, rules.RawMask})
	}
	return EncodeBitString(tag, bits)
}

// DecodePolicyRules decodes SGP.22 PprIds BIT STRING into domain.ProfilePolicyRules.
func DecodePolicyRules(val []byte) domain.ProfilePolicyRules {
	if len(val) < 2 {
		return domain.ProfilePolicyRules{}
	}
	return domain.ProfilePolicyRules{
		PPR1DisableDisallowed: HasBitStringBit(val, 1),
		PPR2DeleteDisallowed:  HasBitStringBit(val, 2),
		PPR3DeleteOnDisable:   HasBitStringBit(val, 3),
		RawMask:               val[1],
	}
}

// BuildPPRWarnings generates clear human-readable warnings for any active Profile Policy Rules.
func BuildPPRWarnings(rules domain.ProfilePolicyRules) []string {
	var warnings []string
	if rules.PPR1DisableDisallowed {
		warnings = append(warnings, "PPR1: Disabling this profile is disallowed by carrier policy")
	}
	if rules.PPR2DeleteDisallowed {
		warnings = append(warnings, "PPR2: Deleting this profile is disallowed by carrier policy")
	}
	if rules.PPR3DeleteOnDisable {
		warnings = append(warnings, "PPR3: Disabling this profile will automatically delete it")
	}
	return warnings
}

// EncodeNotificationOp encodes "install"/"enable"/"disable"/"delete" into SGP.22 NotificationEvent BIT STRING.
func EncodeNotificationOp(tag uint32, op string) []byte {
	switch strings.ToLower(strings.TrimSpace(op)) {
	case "install":
		return EncodeBitString(tag, []int{0})
	case "enable":
		return EncodeBitString(tag, []int{1})
	case "disable":
		return EncodeBitString(tag, []int{2})
	case "delete":
		return EncodeBitString(tag, []int{3})
	default:
		return EncodeBitString(tag, []int{0})
	}
}

// DecodeNotificationOp decodes SGP.22 NotificationEvent BIT STRING into "install"/"enable"/"disable"/"delete".
func DecodeNotificationOp(val []byte) string {
	switch {
	case HasBitStringBit(val, 0):
		return "install"
	case HasBitStringBit(val, 1):
		return "enable"
	case HasBitStringBit(val, 2):
		return "disable"
	case HasBitStringBit(val, 3):
		return "delete"
	default:
		return "unknown"
	}
}
