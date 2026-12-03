package config

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"esim-manager/internal/domain"
)

const (
	DefaultRateWindow  = 5 * time.Minute
	DefaultMaxFailures = 5
	DefaultBaseLockout = 60 * time.Second
	DefaultMaxLockout  = 900 * time.Second
)

// ParseTrustedProxies parses IP addresses and CIDR prefixes for trusted reverse proxies.
func ParseTrustedProxies(entries []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
					fmt.Sprintf("invalid trusted proxy CIDR %q: %v", s, err))
			}
			out = append(out, p)
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
				fmt.Sprintf("invalid trusted proxy IP %q: %v", s, err))
		}
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		out = append(out, netip.PrefixFrom(addr, bits))
	}
	return out, nil
}

func parseRemoteAddr(remoteAddr string) (netip.Addr, bool) {
	s := strings.TrimSpace(remoteAddr)
	if s == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func isTrustedAddr(addr netip.Addr, trusted []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ClientIP extracts the real client IP. X-Forwarded-For is honored right-to-left
// ONLY when the direct TCP peer (remoteAddr) matches trusted.
func ClientIP(remoteAddr, xff string, trusted []netip.Prefix) string {
	peer, ok := parseRemoteAddr(remoteAddr)
	if !ok {
		return strings.TrimSpace(remoteAddr)
	}
	if len(trusted) == 0 || !isTrustedAddr(peer, trusted) || strings.TrimSpace(xff) == "" {
		return peer.String()
	}

	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		candStr := strings.TrimSpace(parts[i])
		if candStr == "" {
			continue
		}
		cand, err := netip.ParseAddr(candStr)
		if err != nil {
			// Malformed XFF element: stop trusting chain and return peer or last valid.
			return peer.String()
		}
		cand = cand.Unmap()
		if !isTrustedAddr(cand, trusted) {
			return cand.String()
		}
	}
	return peer.String()
}

type ipBucket struct {
	failures    []time.Time
	lockedUntil time.Time
	strikes     int
}

// RateLimiter implements a sliding-window exponential-backoff login limiter.
type RateLimiter struct {
	mu          sync.Mutex
	Window      time.Duration
	MaxFailures int
	BaseLockout time.Duration
	MaxLockout  time.Duration
	Now         func() time.Time
	buckets     map[string]*ipBucket
	lastPrune   time.Time
}

// NewRateLimiter creates a RateLimiter with defaults (5 failures / 5m -> 60s..900s lockout).
func NewRateLimiter() *RateLimiter {
	return &RateLimiter{
		Window:      DefaultRateWindow,
		MaxFailures: DefaultMaxFailures,
		BaseLockout: DefaultBaseLockout,
		MaxLockout:  DefaultMaxLockout,
		Now:         time.Now,
		buckets:     make(map[string]*ipBucket),
	}
}

func (rl *RateLimiter) now() time.Time {
	if rl.Now != nil {
		return rl.Now()
	}
	return time.Now()
}

func (rl *RateLimiter) effectiveWindow() time.Duration {
	if rl.Window <= 0 {
		return DefaultRateWindow
	}
	return rl.Window
}

func ceilSeconds(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	sec := int((d + time.Second - 1) / time.Second)
	if sec < 1 {
		return 1
	}
	return sec
}

func (rl *RateLimiter) pruneExpiredLocked(now time.Time) {
	if len(rl.buckets) == 0 {
		return
	}
	window := rl.effectiveWindow()
	cutoff := now.Add(-window)
	for key, b := range rl.buckets {
		if !b.lockedUntil.IsZero() && now.Before(b.lockedUntil.Add(window)) {
			continue
		}
		hasRecent := false
		for _, ts := range b.failures {
			if ts.After(cutoff) {
				hasRecent = true
				break
			}
		}
		if !hasRecent {
			delete(rl.buckets, key)
		}
	}
	rl.lastPrune = now
}

func (rl *RateLimiter) maybePruneLocked(now time.Time) {
	if len(rl.buckets) == 0 {
		return
	}
	interval := time.Second
	if w := rl.effectiveWindow(); w < interval {
		interval = w
	}
	if rl.lastPrune.IsZero() || !now.Before(rl.lastPrune.Add(interval)) || now.Before(rl.lastPrune) {
		rl.pruneExpiredLocked(now)
	}
}

// Check returns nil if key is permitted to attempt authentication, or an ErrRateLimited *AppError.
func (rl *RateLimiter) Check(key string) error {
	now := rl.now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	rl.maybePruneLocked(now)

	b, ok := rl.buckets[key]
	if !ok {
		return nil
	}
	if !b.lockedUntil.IsZero() && now.Before(b.lockedUntil) {
		rem := ceilSeconds(b.lockedUntil.Sub(now))
		return domain.NewRateLimitError(rem, fmt.Sprintf("too many failed login attempts; retry after %ds", rem))
	}
	return nil
}

// RecordFailure records an authentication failure and triggers exponential lockout after MaxFailures.
func (rl *RateLimiter) RecordFailure(key string) (locked bool, retryAfterSec int) {
	now := rl.now()
	window := rl.effectiveWindow()
	maxFail := rl.MaxFailures
	if maxFail <= 0 {
		maxFail = DefaultMaxFailures
	}
	base := rl.BaseLockout
	if base <= 0 {
		base = DefaultBaseLockout
	}
	maxLock := rl.MaxLockout
	if maxLock <= 0 {
		maxLock = DefaultMaxLockout
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	rl.maybePruneLocked(now)
	if rl.buckets == nil {
		rl.buckets = make(map[string]*ipBucket)
	}

	b, ok := rl.buckets[key]
	if !ok {
		b = &ipBucket{}
		rl.buckets[key] = b
	}

	// If currently locked, keep existing lockout.
	if !b.lockedUntil.IsZero() && now.Before(b.lockedUntil) {
		return true, ceilSeconds(b.lockedUntil.Sub(now))
	}

	// Prune expired failures outside sliding window.
	cutoff := now.Add(-window)
	kept := b.failures[:0]
	for _, ts := range b.failures {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	b.failures = append(kept, now)

	if len(b.failures) >= maxFail {
		dur := base
		for i := 0; i < b.strikes; i++ {
			dur *= 2
			if dur >= maxLock {
				dur = maxLock
				break
			}
		}
		if dur > maxLock {
			dur = maxLock
		}
		b.lockedUntil = now.Add(dur)
		b.failures = nil
		b.strikes++
		return true, ceilSeconds(dur)
	}
	return false, 0
}

// Reset clears failure history and lockouts for key upon successful authentication.
func (rl *RateLimiter) Reset(key string) {
	rl.mu.Lock()
	delete(rl.buckets, key)
	rl.mu.Unlock()
}
