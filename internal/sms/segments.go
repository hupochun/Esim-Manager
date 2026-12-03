package sms

import (
	"encoding/hex"
	"fmt"
	"strings"
	"sync/atomic"
	"unicode/utf16"

	"esim-manager/internal/domain"
)

const (
	EncodingGSM7 = "GSM7"
	EncodingUCS2 = "UCS2"

	GSM7SingleLimit    = 160
	GSM7ConcatLimit    = 153
	UCS2SingleLimit    = 70
	UCS2ConcatLimit    = 67
)

// gsm7BasicMap contains the 3GPP TS 23.038 GSM 7-bit default alphabet (0x00..0x7F excluding 0x1B ESC).
var gsm7BasicMap = map[rune]byte{
	'@': 0x00, '£': 0x01, '$': 0x02, '¥': 0x03, 'è': 0x04, 'é': 0x05, 'ù': 0x06, 'ì': 0x07,
	'ò': 0x08, 'Ç': 0x09, '\n': 0x0A, 'Ø': 0x0B, 'ø': 0x0C, '\r': 0x0D, 'Å': 0x0E, 'å': 0x0F,
	'Δ': 0x10, '_': 0x11, 'Φ': 0x12, 'Γ': 0x13, 'Λ': 0x14, 'Ω': 0x15, 'Π': 0x16, 'Ψ': 0x17,
	'Σ': 0x18, 'Θ': 0x19, 'Ξ': 0x1A, 'Æ': 0x1C, 'æ': 0x1D, 'ß': 0x1E, 'É': 0x1F,
	' ': 0x20, '!': 0x21, '"': 0x22, '#': 0x23, '¤': 0x24, '%': 0x25, '&': 0x26, '\'': 0x27,
	'(': 0x28, ')': 0x29, '*': 0x2A, '+': 0x2B, ',': 0x2C, '-': 0x2D, '.': 0x2E, '/': 0x2F,
	'0': 0x30, '1': 0x31, '2': 0x32, '3': 0x33, '4': 0x34, '5': 0x35, '6': 0x36, '7': 0x37,
	'8': 0x38, '9': 0x39, ':': 0x3A, ';': 0x3B, '<': 0x3C, '=': 0x3D, '>': 0x3E, '?': 0x3F,
	'¡': 0x40, 'A': 0x41, 'B': 0x42, 'C': 0x43, 'D': 0x44, 'E': 0x45, 'F': 0x46, 'G': 0x47,
	'H': 0x48, 'I': 0x49, 'J': 0x4A, 'K': 0x4B, 'L': 0x4C, 'M': 0x4D, 'N': 0x4E, 'O': 0x4F,
	'P': 0x50, 'Q': 0x51, 'R': 0x52, 'S': 0x53, 'T': 0x54, 'U': 0x55, 'V': 0x56, 'W': 0x57,
	'X': 0x58, 'Y': 0x59, 'Z': 0x5A, 'Ä': 0x5B, 'Ö': 0x5C, 'Ñ': 0x5D, 'Ü': 0x5E, '§': 0x5F,
	'¿': 0x60, 'a': 0x61, 'b': 0x62, 'c': 0x63, 'd': 0x64, 'e': 0x65, 'f': 0x66, 'g': 0x67,
	'h': 0x68, 'i': 0x69, 'j': 0x6A, 'k': 0x6B, 'l': 0x6C, 'm': 0x6D, 'n': 0x6E, 'o': 0x6F,
	'p': 0x70, 'q': 0x71, 'r': 0x72, 's': 0x73, 't': 0x74, 'u': 0x75, 'v': 0x76, 'w': 0x77,
	'x': 0x78, 'y': 0x79, 'z': 0x7A, 'ä': 0x7B, 'ö': 0x7C, 'ñ': 0x7D, 'ü': 0x7E, 'à': 0x7F,
}

// gsm7ExtMap contains the 3GPP TS 23.038 GSM 7-bit default alphabet extension table
// (escaped via 0x1B + code, counting as 2 septets each).
var gsm7ExtMap = map[rune]byte{
	'\f': 0x0A,
	'^':  0x14,
	'{':  0x28,
	'}':  0x29,
	'\\': 0x2F,
	'[':  0x3C,
	'~':  0x3D,
	']':  0x3E,
	'|':  0x40,
	'€':  0x65,
}

var concatRefCounter atomic.Uint32

// gsm7SeptetCost returns the septet count (1 or 2) if r is representable in GSM-7, or (0, false) otherwise.
func gsm7SeptetCost(r rune) (int, bool) {
	if _, ok := gsm7BasicMap[r]; ok {
		return 1, true
	}
	if _, ok := gsm7ExtMap[r]; ok {
		return 2, true
	}
	return 0, false
}

// utf16UnitCost returns the UTF-16 code-unit length (1 for BMP, 2 for supplementary planes).
func utf16UnitCost(r rune) int {
	n := utf16.RuneLen(r)
	if n < 0 {
		// Invalid surrogate codepoint falls back to replacement character U+FFFD (1 code unit).
		return 1
	}
	return n
}

// ComputeSegments calculates the 3GPP TS 23.038 GSM-7 vs UCS-2 encoding, character/unit count,
// segment count, per-segment limit, single-message limit, and remaining units in the final segment.
func ComputeSegments(body string) domain.SMSSegmentInfo {
	if body == "" {
		return domain.SMSSegmentInfo{
			Encoding:        EncodingGSM7,
			CharCount:       0,
			SegmentCount:    0,
			PerSegmentLimit: GSM7SingleLimit,
			SingleLimit:     GSM7SingleLimit,
			Remaining:       GSM7SingleLimit,
		}
	}

	isGSM7 := true
	totalSeptets := 0
	for _, r := range body {
		cost, ok := gsm7SeptetCost(r)
		if !ok {
			isGSM7 = false
			break
		}
		totalSeptets += cost
	}

	if isGSM7 {
		if totalSeptets <= GSM7SingleLimit {
			return domain.SMSSegmentInfo{
				Encoding:        EncodingGSM7,
				CharCount:       totalSeptets,
				SegmentCount:    1,
				PerSegmentLimit: GSM7SingleLimit,
				SingleLimit:     GSM7SingleLimit,
				Remaining:       GSM7SingleLimit - totalSeptets,
			}
		}
		segCount, lastUsed := packUnits(body, GSM7ConcatLimit, func(r rune) int {
			cost, _ := gsm7SeptetCost(r)
			return cost
		})
		return domain.SMSSegmentInfo{
			Encoding:        EncodingGSM7,
			CharCount:       totalSeptets,
			SegmentCount:    segCount,
			PerSegmentLimit: GSM7ConcatLimit,
			SingleLimit:     GSM7SingleLimit,
			Remaining:       GSM7ConcatLimit - lastUsed,
		}
	}

	totalUTF16 := 0
	for _, r := range body {
		totalUTF16 += utf16UnitCost(r)
	}
	if totalUTF16 <= UCS2SingleLimit {
		return domain.SMSSegmentInfo{
			Encoding:        EncodingUCS2,
			CharCount:       totalUTF16,
			SegmentCount:    1,
			PerSegmentLimit: UCS2SingleLimit,
			SingleLimit:     UCS2SingleLimit,
			Remaining:       UCS2SingleLimit - totalUTF16,
		}
	}
	segCount, lastUsed := packUnits(body, UCS2ConcatLimit, utf16UnitCost)
	return domain.SMSSegmentInfo{
		Encoding:        EncodingUCS2,
		CharCount:       totalUTF16,
		SegmentCount:    segCount,
		PerSegmentLimit: UCS2ConcatLimit,
		SingleLimit:     UCS2SingleLimit,
		Remaining:       UCS2ConcatLimit - lastUsed,
	}
}

// packUnits greedily packs runes into segments of maxUnits without splitting multi-unit
// runes (2-septet GSM-7 extension chars or 2-unit UTF-16 surrogate pairs) across boundaries.
func packUnits(body string, maxUnits int, costFn func(rune) int) (segments int, lastSegmentUnits int) {
	segments = 1
	used := 0
	for _, r := range body {
		c := costFn(r)
		if used+c > maxUnits && used > 0 {
			segments++
			used = c
		} else {
			used += c
		}
	}
	return segments, used
}

// SplitMultipart divides body into one or more SMS segments adhering to GSM-7 (160/153) or
// UCS-2 (70/67) limits without splitting GSM-7 escape sequences or UTF-16 surrogate pairs.
func SplitMultipart(body string) []string {
	if body == "" {
		return nil
	}
	info := ComputeSegments(body)
	if info.SegmentCount <= 1 {
		return []string{body}
	}

	var costFn func(rune) int
	maxUnits := info.PerSegmentLimit
	if info.Encoding == EncodingGSM7 {
		costFn = func(r rune) int {
			c, _ := gsm7SeptetCost(r)
			return c
		}
	} else {
		costFn = utf16UnitCost
	}

	parts := make([]string, 0, info.SegmentCount)
	var sb strings.Builder
	used := 0
	for _, r := range body {
		c := costFn(r)
		if used+c > maxUnits && used > 0 {
			parts = append(parts, sb.String())
			sb.Reset()
			used = 0
		}
		sb.WriteRune(r)
		used += c
	}
	if sb.Len() > 0 {
		parts = append(parts, sb.String())
	}
	return parts
}

// SubmitPDU holds an encoded 3GPP TS 23.040 SMS-SUBMIT PDU for AT+CMGS=0 dispatch.
type SubmitPDU struct {
	Hex       string // Full hex string including leading 0x00 SMSC length byte
	TPDULen   int    // Byte length of TPDU excluding the leading SMSC info byte
}

// EncodeSubmitPDUs encodes single or concatenated 3GPP TS 23.040 SMS-SUBMIT PDUs
// for AT+CMGS PDU-mode transmission.
func EncodeSubmitPDUs(dest, body string, requestDeliveryReport bool) ([]SubmitPDU, error) {
	daBytes, err := encodeTPDestinationAddress(dest)
	if err != nil {
		return nil, err
	}
	parts := SplitMultipart(body)
	if len(parts) == 0 {
		return nil, fmt.Errorf("empty sms body")
	}
	if len(parts) > 255 {
		return nil, fmt.Errorf("sms body exceeds 255 segments (%d)", len(parts))
	}

	info := ComputeSegments(body)
	isMultipart := len(parts) > 1
	ref := byte(concatRefCounter.Add(1) & 0xFF)

	pdus := make([]SubmitPDU, 0, len(parts))
	for i, part := range parts {
		var tpdu []byte
		firstOctet := byte(0x01) // SMS-SUBMIT
		if requestDeliveryReport {
			firstOctet |= 0x20 // TP-SRR
		}
		if isMultipart {
			firstOctet |= 0x40 // TP-UDHI
		}
		tpdu = append(tpdu, firstOctet)
		tpdu = append(tpdu, byte(i&0xFF)) // TP-MR
		tpdu = append(tpdu, daBytes...)
		tpdu = append(tpdu, 0x00) // TP-PID

		var udh []byte
		if isMultipart {
			udh = []byte{0x05, 0x00, 0x03, ref, byte(len(parts)), byte(i + 1)}
		}

		if info.Encoding == EncodingGSM7 {
			tpdu = append(tpdu, 0x00) // TP-DCS: GSM 7-bit default alphabet
			septets := encodeGSM7Septets(part)
			udl, ud := packGSM7UserData(udh, septets)
			tpdu = append(tpdu, udl)
			tpdu = append(tpdu, ud...)
		} else {
			tpdu = append(tpdu, 0x08) // TP-DCS: UCS-2 (16-bit)
			u16 := utf16.Encode([]rune(part))
			payload := make([]byte, 0, len(udh)+len(u16)*2)
			payload = append(payload, udh...)
			for _, word := range u16 {
				payload = append(payload, byte(word>>8), byte(word))
			}
			tpdu = append(tpdu, byte(len(payload))) // TP-UDL in octets for UCS-2
			tpdu = append(tpdu, payload...)
		}

		full := append([]byte{0x00}, tpdu...) // 0x00 = use default SMSC stored on SIM
		pdus = append(pdus, SubmitPDU{
			Hex:     strings.ToUpper(hex.EncodeToString(full)),
			TPDULen: len(tpdu),
		})
	}
	return pdus, nil
}

func encodeTPDestinationAddress(dest string) ([]byte, error) {
	cleaned := cleanDialableDestination(dest)
	if cleaned == "" {
		return nil, fmt.Errorf("invalid destination %q", dest)
	}
	tonNpi := byte(0x81) // Unknown TON, ISDN/telephone NPI
	digits := cleaned
	if strings.HasPrefix(digits, "+") {
		tonNpi = 0x91 // International TON, ISDN/telephone NPI
		digits = digits[1:]
	}
	if len(digits) == 0 || len(digits) > 20 {
		return nil, fmt.Errorf("destination %q digit count out of range", dest)
	}

	semiOctets := make([]byte, 0, (len(digits)+1)/2)
	for i := 0; i < len(digits); i += 2 {
		lo, ok := bcdNibble(digits[i])
		if !ok {
			return nil, fmt.Errorf("invalid BCD char %q in destination", digits[i])
		}
		hi := byte(0x0F)
		if i+1 < len(digits) {
			var ok2 bool
			hi, ok2 = bcdNibble(digits[i+1])
			if !ok2 {
				return nil, fmt.Errorf("invalid BCD char %q in destination", digits[i+1])
			}
		}
		semiOctets = append(semiOctets, (hi<<4)|lo)
	}

	out := make([]byte, 0, 2+len(semiOctets))
	out = append(out, byte(len(digits)), tonNpi)
	out = append(out, semiOctets...)
	return out, nil
}

func bcdNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c == '*':
		return 0x0A, true
	case c == '#':
		return 0x0B, true
	default:
		return 0, false
	}
}

func encodeGSM7Septets(s string) []byte {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		if b, ok := gsm7BasicMap[r]; ok {
			out = append(out, b)
		} else if ext, ok := gsm7ExtMap[r]; ok {
			out = append(out, 0x1B, ext)
		}
	}
	return out
}

func packGSM7UserData(udh []byte, septets []byte) (udl byte, ud []byte) {
	if len(udh) == 0 {
		udl = byte(len(septets))
		totalBits := len(septets) * 7
		out := make([]byte, (totalBits+7)/8)
		bitPos := 0
		for _, s := range septets {
			byteIdx := bitPos / 8
			shift := uint(bitPos % 8)
			out[byteIdx] |= (s & 0x7F) << shift
			if shift > 1 {
				out[byteIdx+1] |= (s & 0x7F) >> (8 - shift)
			}
			bitPos += 7
		}
		return udl, out
	}

	// With UDH (e.g. 6 bytes = 48 bits -> 7 septets = 49 bits, 1 fill bit),
	// TP-UDL for GSM 7-bit is total septets including UDH + fill bits.
	udhBits := len(udh) * 8
	udhSeptets := (udhBits + 6) / 7
	fillBits := udhSeptets*7 - udhBits
	totalSeptets := udhSeptets + len(septets)
	totalBits := udhBits + fillBits + len(septets)*7
	out := make([]byte, (totalBits+7)/8)
	copy(out, udh)
	bitPos := udhBits + fillBits
	for _, s := range septets {
		byteIdx := bitPos / 8
		shift := uint(bitPos % 8)
		out[byteIdx] |= (s & 0x7F) << shift
		if shift > 1 {
			out[byteIdx+1] |= (s & 0x7F) >> (8 - shift)
		}
		bitPos += 7
	}
	return byte(totalSeptets), out
}
