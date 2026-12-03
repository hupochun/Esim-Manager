package config

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"esim-manager/internal/domain"
)

const DefaultNonceTTL = 60 * time.Second

type storedNonce struct {
	HashHex   string `json:"hash"`
	ExpiresAt int64  `json:"expiresAt"`
}

// NonceStorePathFromConfig derives the shared tmp/nonces.json path next to configPath.
func NonceStorePathFromConfig(configPath string) string {
	dir := filepath.Dir(strings.TrimSpace(configPath))
	if dir == "" || dir == "." {
		dir = DefaultRuntimeDir
	}
	return filepath.Join(dir, "tmp", "nonces.json")
}

// IsLoopbackRemoteAddr verifies that a TCP remoteAddr originates strictly from 127.0.0.1/8 or ::1.
func IsLoopbackRemoteAddr(remoteAddr string) bool {
	s := strings.TrimSpace(remoteAddr)
	if s == "" {
		return false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

// FileNonceStore stores single-use, SHA-256-hashed loopback nonces under an exclusive flock.
type FileNonceStore struct {
	Path string
	Now  func() time.Time
}

func NewFileNonceStore(path string) *FileNonceStore {
	return &FileNonceStore{
		Path: path,
		Now:  time.Now,
	}
}

func (s *FileNonceStore) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *FileNonceStore) withLock(fn func() error) error {
	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir nonce dir %s: %w", dir, err)
	}
	lockPath := s.Path + ".lock"
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open nonce lock file: %w", err)
	}
	defer lf.Close()

	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("flock nonce store: %w", err)
	}
	defer func() {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	}()

	return fn()
}

func (s *FileNonceStore) loadUnlocked(nowUnix int64) ([]storedNonce, error) {
	data, err := os.ReadFile(s.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, nil
	}
	var entries []storedNonce
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, err
	}
	valid := entries[:0]
	for _, e := range entries {
		if e.ExpiresAt > nowUnix && e.HashHex != "" {
			valid = append(valid, e)
		}
	}
	return valid, nil
}

func (s *FileNonceStore) saveUnlocked(entries []storedNonce) error {
	data, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	return AtomicWriteFile(s.Path, data, 0o600)
}

func hashNonceHex(nonce string) string {
	sum := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(sum[:])
}

// Issue creates a single-use random nonce valid for ttl (default 60s) and persists its SHA-256 hash.
func (s *FileNonceStore) Issue(ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = DefaultNonceTTL
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(raw)
	hashHex := hashNonceHex(nonce)
	now := s.now()
	exp := now.Add(ttl).Unix()
	if exp <= now.Unix() {
		exp = now.Unix() + 1
	}

	err := s.withLock(func() error {
		entries, err := s.loadUnlocked(now.Unix())
		if err != nil {
			return err
		}
		entries = append(entries, storedNonce{
			HashHex:   hashHex,
			ExpiresAt: exp,
		})
		return s.saveUnlocked(entries)
	})
	if err != nil {
		return "", err
	}
	return nonce, nil
}

// Consume validates that remoteAddr is loopback, verifies the nonce exists & is unexpired,
// and atomically removes it so it can never be reused.
func (s *FileNonceStore) Consume(remoteAddr, nonce string) error {
	if !IsLoopbackRemoteAddr(remoteAddr) {
		return domain.NewError(domain.ErrForbidden, domain.CodeForbidden, "local-exchange is restricted to loopback addresses")
	}
	nonce = strings.TrimSpace(nonce)
	if nonce == "" {
		return domain.NewError(domain.ErrUnauthorized, domain.CodeUnauthorized, "missing nonce")
	}
	targetHash := hashNonceHex(nonce)
	nowUnix := s.now().Unix()

	return s.withLock(func() error {
		entries, err := s.loadUnlocked(nowUnix)
		if err != nil {
			return err
		}
		matchedIdx := -1
		for i, e := range entries {
			if subtle.ConstantTimeCompare([]byte(e.HashHex), []byte(targetHash)) == 1 {
				matchedIdx = i
			}
		}
		if matchedIdx < 0 {
			// Persist pruned state as well.
			_ = s.saveUnlocked(entries)
			return domain.NewError(domain.ErrUnauthorized, domain.CodeUnauthorized, "invalid or expired nonce")
		}
		remaining := make([]storedNonce, 0, len(entries)-1)
		remaining = append(remaining, entries[:matchedIdx]...)
		remaining = append(remaining, entries[matchedIdx+1:]...)
		return s.saveUnlocked(remaining)
	})
}
