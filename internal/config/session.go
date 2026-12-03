package config

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"esim-manager/internal/domain"
)

const (
	SessionCookieName = "esim_session"
	sessionTokenVer   = "v1"
)

type SessionKind string

const (
	SessionKindCookie SessionKind = "cookie"
	SessionKindBearer SessionKind = "bearer"
)

type SessionClaims struct {
	SID       string      `json:"sid"`
	IssuedAt  int64       `json:"iat"`
	ExpiresAt int64       `json:"exp"`
	Kind      SessionKind `json:"kind"`
	CSRFToken string      `json:"csrf"`
}

// SessionManager signs, verifies, revokes, and rotates HMAC-SHA256 session tokens.
type SessionManager struct {
	mu      sync.RWMutex
	secret  []byte
	revoked map[string]int64
	Now     func() time.Time
}

// NewSessionManager initializes a SessionManager with a copy of secret.
func NewSessionManager(secret []byte) (*SessionManager, error) {
	if len(secret) < 16 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "session secret must be at least 16 bytes")
	}
	sec := make([]byte, len(secret))
	copy(sec, secret)
	return &SessionManager{
		secret:  sec,
		revoked: make(map[string]int64),
		Now:     time.Now,
	}, nil
}

func (m *SessionManager) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

// Issue creates a signed v1.<payload>.<mac> token for the given kind and TTL.
func (m *SessionManager) Issue(kind SessionKind, ttl time.Duration) (string, SessionClaims, error) {
	if kind == "" {
		kind = SessionKindCookie
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}

	sidRaw := make([]byte, 16)
	csrfRaw := make([]byte, 24)
	if _, err := rand.Read(sidRaw); err != nil {
		return "", SessionClaims{}, fmt.Errorf("generate sid: %w", err)
	}
	if _, err := rand.Read(csrfRaw); err != nil {
		return "", SessionClaims{}, fmt.Errorf("generate csrf token: %w", err)
	}

	now := m.now()
	claims := SessionClaims{
		SID:       base64.RawURLEncoding.EncodeToString(sidRaw),
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(ttl).Unix(),
		Kind:      kind,
		CSRFToken: base64.RawURLEncoding.EncodeToString(csrfRaw),
	}

	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", SessionClaims{}, err
	}
	payloadEnc := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := sessionTokenVer + "." + payloadEnc

	m.mu.RLock()
	secret := append([]byte(nil), m.secret...)
	m.mu.RUnlock()

	sig := signHMAC(secret, signingInput)
	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	return token, claims, nil
}

// Verify validates the HMAC signature, expiration, and server-side revocation list.
func (m *SessionManager) Verify(token string) (*SessionClaims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] != sessionTokenVer {
		return nil, domain.NewError(domain.ErrUnauthorized, domain.CodeUnauthorized, "invalid session token format")
	}

	sigGot, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, domain.NewError(domain.ErrUnauthorized, domain.CodeUnauthorized, "invalid session signature encoding")
	}
	signingInput := parts[0] + "." + parts[1]

	m.mu.RLock()
	secret := append([]byte(nil), m.secret...)
	m.mu.RUnlock()

	sigWant := signHMAC(secret, signingInput)
	if !hmac.Equal(sigGot, sigWant) {
		return nil, domain.NewError(domain.ErrUnauthorized, domain.CodeUnauthorized, "invalid session token signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, domain.NewError(domain.ErrUnauthorized, domain.CodeUnauthorized, "invalid session payload encoding")
	}
	var claims SessionClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, domain.NewError(domain.ErrUnauthorized, domain.CodeUnauthorized, "invalid session payload")
	}

	nowUnix := m.now().Unix()
	if claims.ExpiresAt <= nowUnix {
		return nil, domain.NewError(domain.ErrUnauthorized, domain.CodeUnauthorized, "session token expired")
	}

	m.mu.RLock()
	_, isRevoked := m.revoked[claims.SID]
	m.mu.RUnlock()
	if isRevoked {
		return nil, domain.NewError(domain.ErrUnauthorized, domain.CodeUnauthorized, "session token revoked")
	}

	return &claims, nil
}

// Revoke marks a session ID as revoked until its expiration time and prunes expired entries.
func (m *SessionManager) Revoke(sid string, expiresAt int64) {
	if sid == "" {
		return
	}
	nowUnix := m.now().Unix()
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, exp := range m.revoked {
		if exp <= nowUnix {
			delete(m.revoked, id)
		}
	}
	if expiresAt <= nowUnix {
		expiresAt = nowUnix + 60
	}
	m.revoked[sid] = expiresAt
}

// Logout verifies the token and revokes its SID immediately.
func (m *SessionManager) Logout(token string) error {
	claims, err := m.Verify(token)
	if err != nil {
		return err
	}
	m.Revoke(claims.SID, claims.ExpiresAt)
	return nil
}

// RotateSecret replaces the HMAC signing key and clears obsolete revocation entries,
// immediately invalidating all previously issued cookies and Bearer tokens.
func (m *SessionManager) RotateSecret(newSecret []byte) error {
	if len(newSecret) < 16 {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "new session secret must be at least 16 bytes")
	}
	sec := make([]byte, len(newSecret))
	copy(sec, newSecret)

	m.mu.Lock()
	m.secret = sec
	m.revoked = make(map[string]int64)
	m.mu.Unlock()
	return nil
}

func signHMAC(secret []byte, data string) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

// BuildSessionCookie creates a hardened HttpOnly, SameSite=Strict session cookie.
func BuildSessionCookie(token string, expiresAt time.Time, secure bool) *http.Cookie {
	return &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expiresAt.UTC(),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	}
}

// ClearSessionCookie returns an expired cookie that instructs browsers to remove esim_session.
func ClearSessionCookie(secure bool) *http.Cookie {
	return &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0).UTC(),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	}
}

// ExtractBearerToken extracts a token from Authorization: Bearer <token>.
func ExtractBearerToken(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) < 7 || !strings.EqualFold(auth[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(auth[7:])
	if tok == "" {
		return "", false
	}
	return tok, true
}

// ExtractSessionCookie extracts the esim_session cookie value if present.
func ExtractSessionCookie(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	c, err := r.Cookie(SessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return "", false
	}
	return strings.TrimSpace(c.Value), true
}
