package call

import (
	"fmt"
	"strings"

	"esim-manager/internal/domain"
)

const maxDialNumberLen = 64

// ValidateDialNumber normalizes and validates an E.164, local, or MMI/USSD dialable string.
// Allowed characters after stripping visual formatting (' ', '\t', '-', '.', '(', ')') are:
// '0'-'9', '+', '*', '#', ',', ';', with at least one ASCII digit '0'-'9'.
func ValidateDialNumber(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "phone number is required")
	}

	if len(trimmed) >= 4 && strings.EqualFold(trimmed[:4], "tel:") {
		trimmed = strings.TrimSpace(trimmed[4:])
	}

	var b strings.Builder
	b.Grow(len(trimmed))
	hasDigit := false

	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		switch {
		case c == ' ' || c == '\t' || c == '-' || c == '.' || c == '(' || c == ')':
			continue
		case c >= '0' && c <= '9':
			hasDigit = true
			b.WriteByte(c)
		case c == '+' || c == '*' || c == '#' || c == ',' || c == ';':
			b.WriteByte(c)
		default:
			return "", domain.NewError(
				domain.ErrInvalidArgument,
				domain.CodeInvalidArgument,
				fmt.Sprintf("invalid character %q in phone number", c),
			)
		}
	}

	normalized := b.String()
	if normalized == "" || !hasDigit {
		return "", domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "phone number must contain at least one digit")
	}
	if len(normalized) > maxDialNumberLen {
		return "", domain.NewError(
			domain.ErrInvalidArgument,
			domain.CodeInvalidArgument,
			fmt.Sprintf("phone number exceeds maximum length of %d characters", maxDialNumberLen),
		)
	}
	return normalized, nil
}

// FormatTelURI formats a validated dial string as an Android tel: URI, percent-encoding '#'
// so MMI/USSD codes (e.g. *#06#, *100#) are not truncated as URI fragments.
func FormatTelURI(normalizedNumber string) string {
	escaped := strings.ReplaceAll(normalizedNumber, "#", "%23")
	return "tel:" + escaped
}

// ValidateDTMF checks that digit is a single ITU-T DTMF character (0-9, *, #, A-D).
// Lowercase 'a'-'d' are normalized to uppercase 'A'-'D'.
func ValidateDTMF(digit string) (string, error) {
	if len(digit) != 1 {
		return "", domain.NewError(
			domain.ErrInvalidArgument,
			domain.CodeInvalidArgument,
			"DTMF digit must be a single character in 0-9, *, #, A-D",
		)
	}
	c := digit[0]
	switch {
	case c >= '0' && c <= '9':
		return digit, nil
	case c == '*' || c == '#':
		return digit, nil
	case c >= 'A' && c <= 'D':
		return digit, nil
	case c >= 'a' && c <= 'd':
		return string(c - 'a' + 'A'), nil
	default:
		return "", domain.NewError(
			domain.ErrInvalidArgument,
			domain.CodeInvalidArgument,
			fmt.Sprintf("invalid DTMF character %q: want 0-9, *, #, or A-D", c),
		)
	}
}

// DTMFKeyEventCode maps a validated single DTMF digit (0-9, *, #, A-D) to Android KeyEvent keycodes.
func DTMFKeyEventCode(digit string) (int, bool) {
	if len(digit) != 1 {
		return 0, false
	}
	c := digit[0]
	switch {
	case c >= '0' && c <= '9':
		return 7 + int(c-'0'), true // KEYCODE_0 (7) .. KEYCODE_9 (16)
	case c == '*':
		return 17, true // KEYCODE_STAR
	case c == '#':
		return 18, true // KEYCODE_POUND
	case c >= 'A' && c <= 'D':
		return 29 + int(c-'A'), true // KEYCODE_A (29) .. KEYCODE_D (32)
	default:
		return 0, false
	}
}
