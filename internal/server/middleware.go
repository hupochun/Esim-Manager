package server

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"esim-manager/internal/config"
	"esim-manager/internal/domain"
)

type authContextKey struct{}

// AuthSession holds the verified session details attached to an authenticated request context.
type AuthSession struct {
	Token  string
	Claims *config.SessionClaims
	Via    config.SessionKind
}

func withAuthSession(ctx context.Context, sess *AuthSession) context.Context {
	return context.WithValue(ctx, authContextKey{}, sess)
}

// AuthSessionFromContext retrieves the verified AuthSession from ctx if present.
func AuthSessionFromContext(ctx context.Context) (*AuthSession, bool) {
	sess, ok := ctx.Value(authContextKey{}).(*AuthSession)
	return sess, ok && sess != nil
}

const defaultCSP = "default-src 'self'; " +
	"script-src 'self' 'unsafe-inline'; " +
	"style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data: blob:; " +
	"media-src 'self' blob: mediastream:; " +
	"worker-src 'self' blob:; " +
	"connect-src 'self' ws: wss:; " +
	"font-src 'self' data:; " +
	"object-src 'none'; " +
	"base-uri 'self'; " +
	"frame-ancestors 'none'"

func applySecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Content-Security-Policy", defaultCSP)
}

func (s *Server) clientIP(r *http.Request) string {
	trusted := s.trustedProxiesSnapshot()
	return config.ClientIP(r.RemoteAddr, r.Header.Get("X-Forwarded-For"), trusted)
}

func (s *Server) isSecureRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if s.tlsEnabledSnapshot() {
		return true
	}
	trusted := s.trustedProxiesSnapshot()
	if len(trusted) > 0 && isPeerInPrefixes(r.RemoteAddr, trusted) {
		xfp := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
		if idx := strings.IndexByte(xfp, ','); idx >= 0 {
			xfp = strings.TrimSpace(xfp[:idx])
		}
		if strings.EqualFold(xfp, "https") {
			return true
		}
	}
	return false
}

func isPeerInPrefixes(remoteAddr string, prefixes []netip.Prefix) bool {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		host = host[:idx]
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// validatePublicMutationOrigin enforces Origin/Referer checks when those headers are present
// on public auth endpoints (/api/v1/auth/login, /api/v1/auth/local-exchange), while allowing
// headerless CLI/local clients.
func (s *Server) validatePublicMutationOrigin(r *http.Request) error {
	if strings.TrimSpace(r.Header.Get("Origin")) == "" && strings.TrimSpace(r.Header.Get("Referer")) == "" {
		return nil
	}
	return s.csrfValidatorSnapshot().ValidateOrigin(r)
}

// requireAuth wraps an endpoint handler with session verification (Cookie, Bearer, or
// optional ?token= query parameter ONLY when allowQueryToken is true) and CSRF/Origin protection.
func (s *Server) requireAuth(allowQueryToken bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, err := s.authenticateRequest(r, allowQueryToken)
		if err != nil {
			writeError(w, err)
			return
		}
		next(w, r.WithContext(withAuthSession(r.Context(), sess)))
	}
}

func (s *Server) authenticateRequest(r *http.Request, allowQueryToken bool) (*AuthSession, error) {
	csrf := s.csrfValidatorSnapshot()

	// Check WebSocket / stream Origin upfront if present so cross-origin upgrades get 403.
	if IsWebSocketUpgrade(r) || allowQueryToken {
		if err := csrf.ValidateWebSocketOrigin(r); err != nil {
			return nil, err
		}
	}

	rawAuthHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	bearerTok, hasBearer := config.ExtractBearerToken(r)
	cookieTok, hasCookie := config.ExtractSessionCookie(r)

	var (
		tok    string
		claims *config.SessionClaims
		via    config.SessionKind
	)

	switch {
	case rawAuthHdr != "":
		if !hasBearer {
			return nil, domain.NewError(domain.ErrUnauthorized, domain.CodeUnauthorized, "invalid Authorization header scheme")
		}
		c, err := s.sessions.Verify(bearerTok)
		if err != nil {
			return nil, err
		}
		tok = bearerTok
		claims = c
		via = config.SessionKindBearer

	case hasCookie:
		c, err := s.sessions.Verify(cookieTok)
		if err != nil {
			return nil, err
		}
		tok = cookieTok
		claims = c
		via = config.SessionKindCookie

	case allowQueryToken:
		qTok := strings.TrimSpace(r.URL.Query().Get("token"))
		if qTok == "" {
			return nil, domain.NewError(domain.ErrUnauthorized, domain.CodeUnauthorized, "authentication required")
		}
		c, err := s.sessions.Verify(qTok)
		if err != nil {
			return nil, err
		}
		tok = qTok
		claims = c
		via = config.SessionKindBearer

	default:
		return nil, domain.NewError(domain.ErrUnauthorized, domain.CodeUnauthorized, "authentication required")
	}

	if config.IsStateChangingMethod(r.Method) {
		if via == config.SessionKindCookie {
			if err := csrf.ValidateCookieMutation(claims, r); err != nil {
				return nil, err
			}
		} else {
			// Bearer API clients: enforce Origin/Referer if sent, and X-CSRF-Token if sent.
			if strings.TrimSpace(r.Header.Get("Origin")) != "" || strings.TrimSpace(r.Header.Get("Referer")) != "" {
				if err := csrf.ValidateOrigin(r); err != nil {
					return nil, err
				}
			}
			if strings.TrimSpace(r.Header.Get(config.CSRFHeaderName)) != "" {
				if err := csrf.ValidateCSRFToken(claims, r); err != nil {
					return nil, err
				}
			}
		}
	}

	return &AuthSession{
		Token:  tok,
		Claims: claims,
		Via:    via,
	}, nil
}
