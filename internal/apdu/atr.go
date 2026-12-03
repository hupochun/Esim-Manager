package apdu

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"

	"esim-manager/internal/domain"
)

// ATRInfo holds decoded ISO/IEC 7816-3 Answer-To-Reset metadata.
type ATRInfo struct {
	RawHex              string `json:"rawHex"`
	Convention          string `json:"convention"` // "direct" (0x3B) or "inverse" (0x3F)
	Protocols           []int  `json:"protocols"`  // e.g. [0], [0, 1], [0, 15]
	HistoricalBytes     []byte `json:"historicalBytes,omitempty"`
	HistoricalHex       string `json:"historicalHex,omitempty"`
	MaxLogicalChannels  int    `json:"maxLogicalChannels"`
	SupportsExtendedLen bool   `json:"supportsExtendedLen"`
	MEPCapable          bool   `json:"mepCapable"`
	CardHint            string `json:"cardHint,omitempty"`
	TCKValid            bool   `json:"tckValid"`
}

// ParseATRHex parses a hex-encoded ISO/IEC 7816-3 ATR string.
func ParseATRHex(atrHex string) (*ATRInfo, error) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(atrHex), " ", "")
	cleaned = strings.ReplaceAll(cleaned, ":", "")
	if cleaned == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "empty ATR hex string")
	}
	raw, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, domain.WrapError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid ATR hex string", err)
	}
	return ParseATR(raw)
}

// ParseATR decodes raw ISO/IEC 7816-3 ATR bytes, verifying T0/TDi interface bytes and TCK when required.
func ParseATR(raw []byte) (*ATRInfo, error) {
	if len(raw) < 2 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "ATR shorter than 2 bytes")
	}

	info := &ATRInfo{
		RawHex:             strings.ToUpper(hex.EncodeToString(raw)),
		MaxLogicalChannels: 1,
		TCKValid:           true,
	}

	switch raw[0] {
	case 0x3B:
		info.Convention = "direct"
	case 0x3F:
		info.Convention = "inverse"
	default:
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid ATR TS byte 0x%02X (expected 0x3B or 0x3F)", raw[0]))
	}

	t0 := raw[1]
	histCount := int(t0 & 0x0F)
	yi := t0 >> 4
	pos := 2

	protoSeen := make(map[int]bool)
	needsTCK := false

	for {
		// TAi
		if (yi & 0x01) != 0 {
			if pos >= len(raw) {
				return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "truncated ATR at TAi")
			}
			pos++
		}
		// TBi
		if (yi & 0x02) != 0 {
			if pos >= len(raw) {
				return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "truncated ATR at TBi")
			}
			pos++
		}
		// TCi
		if (yi & 0x04) != 0 {
			if pos >= len(raw) {
				return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "truncated ATR at TCi")
			}
			pos++
		}
		// TDi
		if (yi & 0x08) != 0 {
			if pos >= len(raw) {
				return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "truncated ATR at TDi")
			}
			td := raw[pos]
			pos++
			proto := int(td & 0x0F)
			if !protoSeen[proto] {
				protoSeen[proto] = true
				info.Protocols = append(info.Protocols, proto)
			}
			if proto != 0 {
				needsTCK = true
			}
			yi = td >> 4
		} else {
			break
		}
	}

	if len(info.Protocols) == 0 {
		info.Protocols = []int{0}
	}

	if pos+histCount > len(raw) {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "truncated ATR historical bytes")
	}
	hist := make([]byte, histCount)
	copy(hist, raw[pos:pos+histCount])
	info.HistoricalBytes = hist
	info.HistoricalHex = strings.ToUpper(hex.EncodeToString(hist))
	pos += histCount

	if needsTCK {
		if pos >= len(raw) {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "missing required ATR TCK checksum byte")
		}
		var xor byte
		for _, b := range raw[1 : pos+1] {
			xor ^= b
		}
		if xor != 0 {
			info.TCKValid = false
			return info, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid ATR TCK checksum")
		}
	}

	parseCompactTLVHistorical(hist, info)
	detectRemovableCardHint(raw, hist, info)

	return info, nil
}

// parseCompactTLVHistorical inspects ISO 7816-4 Category 0x80 compact-TLV historical bytes for UICC/eUICC capabilities.
func parseCompactTLVHistorical(hist []byte, info *ATRInfo) {
	if len(hist) < 2 || hist[0] != 0x80 {
		return
	}
	i := 1
	for i < len(hist) {
		hdr := hist[i]
		i++
		tag := hdr >> 4
		ln := int(hdr & 0x0F)
		if i+ln > len(hist) {
			break
		}
		val := hist[i : i+ln]
		i += ln

		// Tag 7 = Card capabilities (ISO 7816-4 §8.1.1.2.7)
		if tag == 0x07 && len(val) >= 3 {
			b3 := val[2]
			if (b3 & 0x40) != 0 {
				info.SupportsExtendedLen = true
			}
			// Bits b3..b1 encode logical channel count support (1..8 or 20)
			chBits := b3 & 0x07
			switch {
			case chBits == 0x07:
				info.MaxLogicalChannels = 20
			case chBits > 0:
				info.MaxLogicalChannels = int(chBits) + 1
			case (b3 & 0x18) != 0:
				info.MaxLogicalChannels = 4
			}
		}
		// ETSI TS 102 221 Tag 0x0F / SGP.22 v3 card capability byte indicating eUICC & MEP
		if tag == 0x0F && len(val) >= 2 {
			// ETSI TS 102 221 eUICC + MEP indicator bits in terminal/card support bytes
			if (val[len(val)-1] & 0x02) != 0 {
				info.MEPCapable = true
			}
		}
	}
}

func detectRemovableCardHint(raw, hist []byte, info *ATRInfo) {
	upperHex := info.RawHex
	switch {
	case bytes.Contains(hist, []byte("5ber")) || strings.Contains(upperHex, "35626572"):
		info.CardHint = "5ber Removable eUICC"
	case bytes.Contains(hist, []byte("eSIM.me")) || strings.Contains(upperHex, "6553494D"):
		info.CardHint = "eSIM.me Removable eUICC"
	case bytes.Contains(hist, []byte("ESTK")) || strings.Contains(upperHex, "4553544B"):
		info.CardHint = "ESTKme Removable eUICC"
	case bytes.Contains(hist, []byte("9eSIM")) || strings.Contains(upperHex, "396553494D"):
		info.CardHint = "9eSIM Removable eUICC"
	case info.MEPCapable:
		info.CardHint = "SGP.22 v3 MEP eUICC"
	case len(raw) > 0:
		info.CardHint = "ISO 7816-4 SmartCard / eUICC"
	}
}

// BuildATRWithTCK appends a valid XOR TCK byte when T!=0 is present in an ATR prefix.
func BuildATRWithTCK(prefixWithoutTCK []byte) []byte {
	out := make([]byte, len(prefixWithoutTCK)+1)
	copy(out, prefixWithoutTCK)
	var xor byte
	for _, b := range prefixWithoutTCK[1:] {
		xor ^= b
	}
	out[len(prefixWithoutTCK)] = xor
	return out
}
