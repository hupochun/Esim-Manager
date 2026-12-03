package config

import (
	"crypto/subtle"
	"net/http"
	"net/url"
	"strings"

	"esim-manager/internal/domain"
)

const CSRFHeaderName = "X-CSRF-Token"

// CSRFValidator enforces strict Origin/Referer and X-CSRF-Token checks.
type CSRFValidator struct {
	AllowedOrigins []string
}

// NewCSRFValidator creates a CSRFValidator configured with optional extra allowed origins.
func NewCSRFValidator(allowedOrigins []string) *CSRFValidator {
	return &CSRFValidator{
		AllowedOrigins: append([]string(nil), allowedOrigins...),
	}
}

// IsStateChangingMethod reports whether the HTTP method mutates server state.
func IsStateChangingMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

// ValidateOrigin checks Origin (or Referer when Origin is absent) against r.Host and AllowedOrigins.
// Explicitly rejects "null" and "*" origins.
func (v *CSRFValidator) ValidateOrigin(r *http.Request) error {
	if r == nil {
		return domain.NewError(domain.ErrForbidden, domain.CodeForbidden, "nil request")
	}

	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		return v.checkOriginHeader(origin, r.Host, true)
	}

	referer := strings.TrimSpace(r.Header.Get("Referer"))
	if referer != "" {
		return v.checkOriginHeader(referer, r.Host, false)
	}

	return domain.NewError(domain.ErrForbidden, domain.CodeForbidden, "missing Origin and Referer header")
}

// ValidateWebSocketOrigin validates Origin on WebSocket upgrades if present.
// Rejects "null", "*", and cross-origin values.
func (v *CSRFValidator) ValidateWebSocketOrigin(r *http.Request) error {
	if r == nil {
		return domain.NewError(domain.ErrForbidden, domain.CodeForbidden, "nil request")
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return nil
	}
	return v.checkOriginHeader(origin, r.Host, true)
}

// ValidateCSRFToken verifies X-CSRF-Token matches claims.CSRFToken in constant time.
func (v *CSRFValidator) ValidateCSRFToken(claims *SessionClaims, r *http.Request) error {
	if claims == nil || claims.CSRFToken == "" {
		return domain.NewError(domain.ErrForbidden, domain.CodeForbidden, "missing session csrf claims")
	}
	if r == nil {
		return domain.NewError(domain.ErrForbidden, domain.CodeForbidden, "nil request")
	}
	got := strings.TrimSpace(r.Header.Get(CSRFHeaderName))
	if got == "" {
		return domain.NewError(domain.ErrForbidden, domain.CodeForbidden, "missing X-CSRF-Token header")
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(claims.CSRFToken)) != 1 {
		return domain.NewError(domain.ErrForbidden, domain.CodeForbidden, "invalid X-CSRF-Token header")
	}
	return nil
}

// ValidateCookieMutation runs both Origin/Referer and X-CSRF-Token validation for cookie-authenticated mutations.
func (v *CSRFValidator) ValidateCookieMutation(claims *SessionClaims, r *http.Request) error {
	if !IsStateChangingMethod(r.Method) {
		return nil
	}
	if err := v.ValidateOrigin(r); err != nil {
		return err
	}
	return v.ValidateCSRFToken(claims, r)
}

func (v *CSRFValidator) checkOriginHeader(rawOrigin, reqHost string, isOrigin bool) error {
	if rawOrigin == "*" || strings.EqualFold(rawOrigin, "null") {
		return domain.NewError(domain.ErrForbidden, domain.CodeForbidden, "disallowed origin header")
	}

	u, err := url.Parse(rawOrigin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return domain.NewError(domain.ErrForbidden, domain.CodeForbidden, "malformed origin header")
	}
	if u.User != nil {
		return domain.NewError(domain.ErrForbidden, domain.CodeForbidden, "origin header must not contain userinfo")
	}
	if isOrigin && (u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(rawOrigin, "?#")) {
		return domain.NewError(domain.ErrForbidden, domain.CodeForbidden, "origin header must not contain path, query, or fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return domain.NewError(domain.ErrForbidden, domain.CodeForbidden, "unsupported origin scheme")
	}

	if reqHost != "" && strings.EqualFold(u.Host, reqHost) {
		return nil
	}

	normOrigin := scheme + "://" + strings.ToLower(u.Host)
	for _, allowed := range v.AllowedOrigins {
		cand := strings.TrimSpace(allowed)
		if cand == "" || cand == "*" || strings.EqualFold(cand, "null") {
			continue
		}
		if strings.EqualFold(cand, normOrigin) || strings.EqualFold(cand, u.Host) {
			return nil
		}
		if au, err := url.Parse(cand); err == nil && au.User == nil && au.Scheme != "" && au.Host != "" {
			if strings.EqualFold(au.Scheme, scheme) && strings.EqualFold(au.Host, u.Host) {
				return nil
			}
		}
	}

	return domain.NewError(domain.ErrForbidden, domain.CodeForbidden, "origin does not match request host or allowedOrigins")
}
