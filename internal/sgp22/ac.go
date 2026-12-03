package sgp22

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"esim-manager/internal/domain"
)

// ParseActivationCode parses a GSMA SGP.22 §4.1.1 Activation Code string:
//   LPA:1$<smdpAddress>$<matchingId>[$<oid>[$<confirmationCodeRequired>]]
// Also handles case-insensitive `lpa:` deep-link prefixes, surrounding whitespace/newlines,
// empty OID with `$1` (`LPA:1$smdp$match$$1`), and SM-DS discovery codes (`LPA:1$$` or SM-DS host).
func ParseActivationCode(raw string) (*domain.ActivationCode, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "activation code cannot be empty")
	}

	// Strip case-insensitive LPA: (or lpa://) scheme prefix
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "lpa:") {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			"invalid activation code: must start with 'LPA:'")
	}
	body := trimmed[4:]
	if strings.HasPrefix(body, "//") {
		body = body[2:]
	}

	parts := strings.Split(body, "$")
	if len(parts) < 3 || len(parts) > 5 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid activation code field count (%d): expected LPA:1$<smdp>$<matchingId>[$<oid>[$<cc>]]", len(parts)))
	}

	format := strings.TrimSpace(parts[0])
	if format != "1" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("unsupported activation code format %q (expected '1')", format))
	}

	smdp := strings.TrimSpace(parts[1])
	matchingID := strings.TrimSpace(parts[2])

	var oid string
	if len(parts) >= 4 {
		oid = strings.TrimSpace(parts[3])
	}

	ccRequired := false
	if len(parts) == 5 {
		ccToken := strings.ToLower(strings.TrimSpace(parts[4]))
		switch ccToken {
		case "1", "true":
			ccRequired = true
		case "", "0", "false":
			ccRequired = false
		default:
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
				fmt.Sprintf("invalid confirmation code flag %q (expected '0' or '1')", parts[4]))
		}
	}

	// Detect SM-DS mode vs normal SM-DP+ mode:
	// 1. "LPA:1$$" -> default Root SM-DS discovery (both smdp and matchingId empty)
	// 2. Host explicitly referencing SM-DS (e.g. smds.* or *.ds.gsma.*)
	isSMDS := false
	if smdp == "" {
		if matchingID == "" && oid == "" && !ccRequired {
			isSMDS = true
		} else {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
				"missing SM-DP+ address in activation code")
		}
	} else {
		if err := validateRSPHostname(smdp); err != nil {
			return nil, err
		}
		lowerHost := strings.ToLower(smdp)
		if strings.HasPrefix(lowerHost, "smds.") ||
			strings.Contains(lowerHost, ".smds.") ||
			strings.Contains(lowerHost, ".ds.") {
			isSMDS = true
		}
	}

	return &domain.ActivationCode{
		Raw:                      trimmed,
		Format:                   format,
		SMDPAddress:              smdp,
		MatchingID:               matchingID,
		OID:                      oid,
		ConfirmationCodeRequired: ccRequired,
		IsSMDS:                   isSMDS,
	}, nil
}

func validateRSPHostname(addr string) error {
	s := strings.TrimSpace(addr)
	if s == "" {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "RSP server address cannot be empty")
	}
	if strings.ContainsAny(s, " \t\r\n/\\?#@") {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid RSP server hostname %q", addr))
	}
	if !strings.Contains(s, ".") && !strings.HasPrefix(strings.ToLower(s), "localhost") {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("RSP server address %q must be a valid FQDN", addr))
	}
	return nil
}

// ComputeConfirmationCodeHash computes the GSMA SGP.22 §5.7.12 double SHA-256 Confirmation Code hash:
//   hashCc = SHA256( SHA256(UTF8(confirmationCode)) || TransactionIdBytes )
func ComputeConfirmationCodeHash(confirmationCode string, transactionIDHex string) ([]byte, error) {
	if confirmationCode == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeConfirmationRequired, "confirmation code cannot be empty")
	}
	txClean := strings.TrimSpace(transactionIDHex)
	if txClean == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "transactionId cannot be empty")
	}

	var txBytes []byte
	normHex := txClean
	if len(normHex)%2 != 0 {
		normHex = "0" + normHex
	}
	if decoded, err := hex.DecodeString(normHex); err == nil {
		txBytes = decoded
	} else {
		txBytes = []byte(txClean)
	}

	inner := sha256.Sum256([]byte(confirmationCode))
	outerInput := make([]byte, 0, len(inner)+len(txBytes))
	outerInput = append(outerInput, inner[:]...)
	outerInput = append(outerInput, txBytes...)

	outer := sha256.Sum256(outerInput)
	return outer[:], nil
}
