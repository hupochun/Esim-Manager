package android

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultDnsproxydSocket = "/dev/socket/dnsproxyd"
	DefaultDNSCacheTTL     = 30 * time.Second

	androidAFInet  = 2
	androidAFInet6 = 10
	maxAddrLen     = 4096
)

var DefaultFallbackDNSServers = []string{
	"223.5.5.5:53",
	"1.1.1.1:53",
	"8.8.8.8:53",
}

// DnsproxydClient queries Android's netd/DnsResolver /dev/socket/dnsproxyd UNIX stream socket.
type DnsproxydClient struct {
	SocketPath string
	Timeout    time.Duration
}

// NewDnsproxydClient returns a DnsproxydClient targeting /dev/socket/dnsproxyd.
func NewDnsproxydClient() *DnsproxydClient {
	return &DnsproxydClient{
		SocketPath: DefaultDnsproxydSocket,
		Timeout:    5 * time.Second,
	}
}

// Available reports whether the dnsproxyd UNIX socket exists.
func (c *DnsproxydClient) Available() bool {
	sock := c.socketPath()
	_, err := os.Stat(sock)
	return err == nil
}

func (c *DnsproxydClient) socketPath() string {
	if strings.TrimSpace(c.SocketPath) == "" {
		return DefaultDnsproxydSocket
	}
	return c.SocketPath
}

// LookupIP sends a FrameworkListener getaddrinfo command over AF_UNIX SOCK_STREAM and parses the BE32 addrinfo stream.
func (c *DnsproxydClient) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, fmt.Errorf("empty host")
	}
	if strings.ContainsAny(host, " \t\r\n\x00") {
		return nil, fmt.Errorf("invalid hostname %q", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "unix", c.socketPath())
	if err != nil {
		return nil, fmt.Errorf("dial dnsproxyd %s: %w", c.socketPath(), err)
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	// FrameworkListener DnsProxyListener::GetAddrInfoCmd expects 8 nul-terminated args:
	// getaddrinfo <host> <service> <ai_flags> <ai_family> <ai_socktype> <ai_protocol> <netId>\0
	req := fmt.Sprintf("getaddrinfo %s ^ 0 0 1 0 0\x00", host)
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, fmt.Errorf("write dnsproxyd request: %w", err)
	}

	statusLine, err := readNullTerminatedString(conn, 1024)
	if err != nil {
		return nil, fmt.Errorf("read dnsproxyd status: %w", err)
	}
	if statusLine != "222" && !strings.HasPrefix(statusLine, "222 ") {
		return nil, fmt.Errorf("dnsproxyd lookup failed: %s", statusLine)
	}

	var ips []net.IP
	seen := make(map[string]struct{})
	for {
		var hasNext uint32
		if err := binary.Read(conn, binary.BigEndian, &hasNext); err != nil {
			return nil, fmt.Errorf("read dnsproxyd marker: %w", err)
		}
		if hasNext == 0 {
			break
		}
		if hasNext != 1 {
			return nil, fmt.Errorf("unexpected dnsproxyd continuation marker %d", hasNext)
		}

		var header [4]uint32 // flags, family, socktype, protocol
		if err := binary.Read(conn, binary.BigEndian, &header); err != nil {
			return nil, fmt.Errorf("read addrinfo header: %w", err)
		}
		family := header[1]

		var addrLen uint32
		if err := binary.Read(conn, binary.BigEndian, &addrLen); err != nil {
			return nil, fmt.Errorf("read addrinfo addrlen: %w", err)
		}
		if addrLen > maxAddrLen {
			return nil, fmt.Errorf("addrlen too large: %d", addrLen)
		}
		addr := make([]byte, addrLen)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return nil, fmt.Errorf("read addrinfo addr: %w", err)
		}

		var canonLen uint32
		if err := binary.Read(conn, binary.BigEndian, &canonLen); err != nil {
			return nil, fmt.Errorf("read addrinfo canonlen: %w", err)
		}
		if canonLen > maxAddrLen {
			return nil, fmt.Errorf("canonlen too large: %d", canonLen)
		}
		if canonLen > 0 {
			if _, err := io.CopyN(io.Discard, conn, int64(canonLen)); err != nil {
				return nil, fmt.Errorf("read addrinfo canonname: %w", err)
			}
		}

		if ip := extractSockaddrIP(family, addr); ip != nil {
			key := ip.String()
			if _, ok := seen[key]; !ok {
				seen[key] = struct{}{}
				ips = append(ips, ip)
			}
		}
	}

	if len(ips) == 0 {
		return nil, fmt.Errorf("dnsproxyd returned no addresses for %s", host)
	}
	return ips, nil
}

func readNullTerminatedString(r io.Reader, limit int) (string, error) {
	var buf []byte
	b := make([]byte, 1)
	for len(buf) < limit {
		if _, err := r.Read(b); err != nil {
			return "", err
		}
		if b[0] == 0 {
			return string(buf), nil
		}
		buf = append(buf, b[0])
	}
	return "", fmt.Errorf("status line exceeded %d bytes", limit)
}

func extractSockaddrIP(family uint32, addr []byte) net.IP {
	switch family {
	case androidAFInet:
		if len(addr) >= 8 {
			ip := make(net.IP, 4)
			copy(ip, addr[4:8])
			return ip
		}
	case androidAFInet6:
		if len(addr) >= 24 {
			ip := make(net.IP, 16)
			copy(ip, addr[8:24])
			return ip
		}
	}
	return nil
}

// AndroidResolver resolves hostnames via Android dnsproxyd first, falling back to a pure-Go
// net.Resolver backed by `getprop net.dns1..4` and configurable public DNS servers.
type AndroidResolver struct {
	Dnsproxyd         *DnsproxydClient
	Cmd               CmdExec
	FallbackServers   []string
	CacheTTL          time.Duration
	DialTimeout       time.Duration
	UseHostResolvConf bool

	mu          sync.Mutex
	cachedAt    time.Time
	cachedAddrs []string
	rrIdx       atomic.Uint64
}

// NewAndroidResolver creates a pure-Go AndroidResolver using ShellRunner and /dev/socket/dnsproxyd.
func NewAndroidResolver(cmd CmdExec) *AndroidResolver {
	if cmd == nil {
		cmd = NewShellRunner()
	}
	return &AndroidResolver{
		Dnsproxyd:       NewDnsproxydClient(),
		Cmd:             cmd,
		FallbackServers: append([]string(nil), DefaultFallbackDNSServers...),
		CacheTTL:        DefaultDNSCacheTTL,
		DialTimeout:     5 * time.Second,
	}
}

// UpstreamServers returns deduplicated DNS endpoints from getprop net.dns1..4 + FallbackServers.
func (r *AndroidResolver) UpstreamServers(ctx context.Context) []string {
	ttl := r.CacheTTL
	if ttl <= 0 {
		ttl = DefaultDNSCacheTTL
	}

	r.mu.Lock()
	if len(r.cachedAddrs) > 0 && time.Since(r.cachedAt) < ttl {
		out := append([]string(nil), r.cachedAddrs...)
		r.mu.Unlock()
		return out
	}
	r.mu.Unlock()

	var discovered []string
	seen := make(map[string]struct{})
	addServer := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			if ip := net.ParseIP(s); ip != nil {
				s = net.JoinHostPort(ip.String(), "53")
			} else {
				return
			}
		}
		if _, exists := seen[s]; !exists {
			seen[s] = struct{}{}
			discovered = append(discovered, s)
		}
	}

	if r.Cmd != nil {
		for _, prop := range []string{"net.dns1", "net.dns2", "net.dns3", "net.dns4"} {
			if val, err := GetProp(ctx, r.Cmd, prop); err == nil && val != "" {
				addServer(val)
			}
		}
	}
	for _, fb := range r.FallbackServers {
		addServer(fb)
	}

	r.mu.Lock()
	r.cachedAddrs = append([]string(nil), discovered...)
	r.cachedAt = time.Now()
	r.mu.Unlock()

	return discovered
}

// Resolver returns a Go stdlib *net.Resolver whose Dial routes DNS queries to Android's
// upstream DNS servers (from getprop net.dns1..4 + FallbackServers) using round-robin selection.
func (r *AndroidResolver) Resolver() *net.Resolver {
	timeout := r.DialTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout}
			if r.UseHostResolvConf && address != "127.0.0.1:53" && address != "[::1]:53" {
				return d.DialContext(ctx, network, address)
			}
			servers := r.UpstreamServers(ctx)
			if len(servers) == 0 {
				return nil, errors.New("no upstream DNS servers configured")
			}
			start := int((r.rrIdx.Add(1) - 1) % uint64(len(servers)))
			var lastErr error
			for offset := 0; offset < len(servers); offset++ {
				srv := servers[(start+offset)%len(servers)]
				conn, err := d.DialContext(ctx, network, srv)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

func (r *AndroidResolver) resolverForServer(srv string) *net.Resolver {
	timeout := r.DialTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout}
			if r.UseHostResolvConf && address != "127.0.0.1:53" && address != "[::1]:53" {
				return d.DialContext(ctx, network, address)
			}
			return d.DialContext(ctx, network, srv)
		},
	}
}

// LookupIP tries DnsproxydClient first, then iterates across UpstreamServers with bounded
// per-server timeouts so dead/blackhole UDP primaries fail over cleanly.
func (r *AndroidResolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(strings.TrimSpace(host)); ip != nil {
		return []net.IP{ip}, nil
	}
	var dpErr error
	if r.Dnsproxyd != nil && r.Dnsproxyd.Available() {
		ips, err := r.Dnsproxyd.LookupIP(ctx, host)
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		dpErr = err
	}

	servers := r.UpstreamServers(ctx)
	if len(servers) == 0 {
		ips, err := r.Resolver().LookupIP(ctx, "ip", host)
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if dpErr != nil {
			return nil, fmt.Errorf("dns lookup %s failed (dnsproxyd=%v; fallback=%w)", host, dpErr, err)
		}
		return nil, err
	}

	perServerCap := 1500 * time.Millisecond
	if r.DialTimeout > 0 && r.DialTimeout*2 < perServerCap {
		perServerCap = r.DialTimeout * 2
	}

	var lastErr error
	for i, srv := range servers {
		if err := ctx.Err(); err != nil {
			lastErr = err
			break
		}

		attemptTimeout := perServerCap
		if deadline, ok := ctx.Deadline(); ok {
			rem := time.Until(deadline)
			if rem <= 0 {
				lastErr = context.DeadlineExceeded
				break
			}
			remainingCount := len(servers) - i
			if remainingCount > 1 {
				share := rem / time.Duration(remainingCount)
				if share < attemptTimeout {
					attemptTimeout = share
				}
			} else {
				attemptTimeout = rem
			}
		}

		attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		ips, err := r.resolverForServer(srv).LookupIP(attemptCtx, "ip", host)
		cancel()
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if err != nil {
			lastErr = err
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("dns lookup %s returned no addresses", host)
	}
	if dpErr != nil {
		return nil, fmt.Errorf("dns lookup %s failed (dnsproxyd=%v; fallback=%w)", host, dpErr, lastErr)
	}
	return nil, lastErr
}

// NewAndroidDialContext returns a net.Dialer.DialContext-compatible function using r for DNS resolution.
func NewAndroidDialContext(r *AndroidResolver) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if r == nil {
		r = NewAndroidResolver(nil)
	}
	timeout := r.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	baseDialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return baseDialer.DialContext(ctx, network, addr)
		}
		if net.ParseIP(host) != nil {
			return baseDialer.DialContext(ctx, network, addr)
		}
		ips, err := r.LookupIP(ctx, host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			target := net.JoinHostPort(ip.String(), port)
			conn, err := baseDialer.DialContext(ctx, network, target)
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("no dialable IP for %s", addr)
		}
		return nil, lastErr
	}
}

// InstallDefaultResolver configures net.DefaultResolver to use Android's DNS discovery.
func InstallDefaultResolver(r *AndroidResolver) {
	if r == nil {
		r = NewAndroidResolver(nil)
	}
	net.DefaultResolver = r.Resolver()
}
