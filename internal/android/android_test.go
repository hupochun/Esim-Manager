package android

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"esim-manager/internal/domain"
)

type fakeCmdExec struct {
	props map[string]string
}

func (f *fakeCmdExec) Run(ctx context.Context, name string, args ...string) (CmdResult, error) {
	if name == "getprop" && len(args) == 1 {
		if v, ok := f.props[args[0]]; ok {
			return CmdResult{Stdout: v + "\n", ExitCode: 0}, nil
		}
		return CmdResult{Stdout: "\n", ExitCode: 0}, nil
	}
	return CmdResult{ExitCode: 1}, fmt.Errorf("unexpected cmd: %s %v", name, args)
}

func (f *fakeCmdExec) RunShell(ctx context.Context, script string) (CmdResult, error) {
	return CmdResult{ExitCode: 1}, errors.New("not implemented")
}

func TestShellRunnerAndGetProp(t *testing.T) {
	runner := &ShellRunner{
		ShellPath:      "/bin/sh",
		DefaultTimeout: 5 * time.Second,
	}
	res, err := runner.RunShell(context.Background(), "printf 'hello-android'")
	if err != nil {
		t.Fatalf("RunShell: %v", err)
	}
	if res.Stdout != "hello-android" || res.ExitCode != 0 {
		t.Fatalf("unexpected RunShell result: %+v", res)
	}

	failRes, err := runner.RunShell(context.Background(), "exit 42")
	if err == nil || failRes.ExitCode != 42 {
		t.Fatalf("expected exit code 42, got res=%+v err=%v", failRes, err)
	}

	fake := &fakeCmdExec{props: map[string]string{
		"ro.build.version.sdk": "35",
		"net.dns1":             "192.0.2.53",
	}}
	if got, err := GetProp(context.Background(), fake, "net.dns1"); err != nil || got != "192.0.2.53" {
		t.Fatalf("GetProp(net.dns1) = (%q, %v), want (192.0.2.53, nil)", got, err)
	}
	if api := GetAndroidAPILevel(context.Background(), fake); api != 35 {
		t.Fatalf("GetAndroidAPILevel = %d, want 35", api)
	}
}

func TestDnsproxydClientIPv4AndIPv6(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	sockPath := "d.sock"

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	defer ln.Close()

	wantV4 := net.ParseIP("93.184.216.34").To4()
	wantV6 := net.ParseIP("2606:2800:220:1:248:1893:25c8:1946").To16()

	errCh := make(chan error, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				req, err := readNullTerminatedString(c, 512)
				if err != nil {
					errCh <- err
					return
				}
				if strings.HasPrefix(req, "getaddrinfo fail.invalid") {
					_, _ = io.WriteString(c, "401 0 nodename nor servname provided\x00")
					return
				}
				if !strings.HasPrefix(req, "getaddrinfo rsp.gsma.test ^ ") {
					errCh <- fmt.Errorf("unexpected dnsproxyd command: %q", req)
					return
				}
				_, _ = io.WriteString(c, "222 0 success\x00")

				// Record 1: AF_INET sockaddr_in (16 bytes, IP at offset 4..8)
				sockaddrV4 := make([]byte, 16)
				binary.LittleEndian.PutUint16(sockaddrV4[0:2], androidAFInet)
				copy(sockaddrV4[4:8], wantV4)
				writeDnsproxydAddrInfo(c, androidAFInet, sockaddrV4, "rsp.gsma.test")

				// Record 2: AF_INET6 sockaddr_in6 (28 bytes, IP at offset 8..24)
				sockaddrV6 := make([]byte, 28)
				binary.LittleEndian.PutUint16(sockaddrV6[0:2], androidAFInet6)
				copy(sockaddrV6[8:24], wantV6)
				writeDnsproxydAddrInfo(c, androidAFInet6, sockaddrV6, "")

				// Terminator
				_ = binary.Write(c, binary.BigEndian, uint32(0))
			}(conn)
		}
	}()

	client := &DnsproxydClient{SocketPath: sockPath, Timeout: 2 * time.Second}
	if !client.Available() {
		t.Fatalf("expected client.Available() == true")
	}

	ips, err := client.LookupIP(context.Background(), "rsp.gsma.test")
	if err != nil {
		t.Fatalf("LookupIP: %v", err)
	}
	if len(ips) != 2 {
		t.Fatalf("got %d IPs (%v), want 2", len(ips), ips)
	}
	if !ips[0].Equal(wantV4) || !ips[1].Equal(wantV6) {
		t.Fatalf("IPs = %v, want [%v, %v]", ips, wantV4, wantV6)
	}

	if _, err := client.LookupIP(context.Background(), "fail.invalid"); err == nil {
		t.Fatalf("expected error on 401 dnsproxyd response")
	}

	select {
	case e := <-errCh:
		t.Fatalf("mock dnsproxyd server error: %v", e)
	default:
	}
}

func writeDnsproxydAddrInfo(w io.Writer, family uint32, sockaddr []byte, canon string) {
	_ = binary.Write(w, binary.BigEndian, uint32(1)) // hasNext
	_ = binary.Write(w, binary.BigEndian, [4]uint32{0, family, 1, 6})
	_ = binary.Write(w, binary.BigEndian, uint32(len(sockaddr)))
	_, _ = w.Write(sockaddr)
	_ = binary.Write(w, binary.BigEndian, uint32(len(canon)))
	if len(canon) > 0 {
		_, _ = io.WriteString(w, canon)
	}
}

func TestAndroidResolverFallbackUDPAndDialContext(t *testing.T) {
	// Start local UDP mock DNS server answering A queries for "smdp.local." with 127.0.0.1
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket udp: %v", err)
	}
	defer pc.Close()

	// Start local TCP echo server that DialContext will reach via resolved 127.0.0.1
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen tcp: %v", err)
	}
	defer tcpLn.Close()

	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "OK")
			_ = c.Close()
		}
	}()

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			resp := buildDNSAResponse(buf[:n], net.IPv4(127, 0, 0, 1))
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	// Mock getprop net.dns1 with host:port pointing to our UDP test server
	fakeCmd := &fakeCmdExec{props: map[string]string{
		"net.dns1": pc.LocalAddr().String(),
	}}
	res := &AndroidResolver{
		Dnsproxyd:       &DnsproxydClient{SocketPath: filepath.Join(t.TempDir(), "missing.sock")},
		Cmd:             fakeCmd,
		FallbackServers: []string{pc.LocalAddr().String()},
		CacheTTL:        time.Minute,
		DialTimeout:     2 * time.Second,
	}

	// Verify UpstreamServers deduplicates net.dns1 and FallbackServers
	upstreams := res.UpstreamServers(context.Background())
	if len(upstreams) != 1 || upstreams[0] != pc.LocalAddr().String() {
		t.Fatalf("UpstreamServers = %v, want [%s]", upstreams, pc.LocalAddr().String())
	}

	// Exercise Resolver().Dial interception of 127.0.0.1:53 -> local UDP server -> DialContext to TCP server
	_, tcpPort, _ := net.SplitHostPort(tcpLn.Addr().String())
	dialCtx := NewAndroidDialContext(res)
	conn, err := dialCtx(context.Background(), "tcp", "smdp.local:"+tcpPort)
	if err != nil {
		t.Fatalf("NewAndroidDialContext: %v", err)
	}
	defer conn.Close()
	got, _ := io.ReadAll(conn)
	if string(got) != "OK" {
		t.Fatalf("tcp payload = %q, want OK", string(got))
	}
}

// buildDNSAResponse constructs a minimal RFC 1035 response (A record for QTYPE=1, NODATA otherwise).
func buildDNSAResponse(query []byte, ip net.IP) []byte {
	// Locate end of QNAME (starts at byte 12)
	idx := 12
	for idx < len(query) {
		l := int(query[idx])
		idx++
		if l == 0 {
			break
		}
		idx += l
	}
	qEnd := idx + 4 // QTYPE (2) + QCLASS (2)
	if qEnd > len(query) {
		qEnd = len(query)
	}
	var qtype uint16
	if idx+2 <= len(query) {
		qtype = binary.BigEndian.Uint16(query[idx : idx+2])
	}

	var out bytes.Buffer
	out.Write(query[0:2])         // ID
	out.Write([]byte{0x81, 0x80}) // QR=1, RD=1, RA=1
	out.Write([]byte{0x00, 0x01}) // QDCOUNT = 1
	if qtype == 1 {
		out.Write([]byte{0x00, 0x01}) // ANCOUNT = 1
	} else {
		out.Write([]byte{0x00, 0x00}) // ANCOUNT = 0 (NODATA for AAAA)
	}
	out.Write([]byte{0x00, 0x00, 0x00, 0x00}) // NSCOUNT=0, ARCOUNT=0
	out.Write(query[12:qEnd])                 // Question
	if qtype == 1 {
		out.Write([]byte{0xC0, 0x0C})             // NAME pointer to offset 12
		out.Write([]byte{0x00, 0x01, 0x00, 0x01}) // TYPE=A, CLASS=IN
		out.Write([]byte{0x00, 0x00, 0x00, 0x3C}) // TTL=60s
		out.Write([]byte{0x00, 0x04})             // RDLENGTH=4
		out.Write(ip.To4())
	}
	return out.Bytes()
}

func TestLoadTrustPoolFormatsAndSymlinkDedup(t *testing.T) {
	dir := t.TempDir()

	ca1, leaf1 := generateTestCAAndLeaf(t, "ca1.test")
	ca2, leaf2 := generateTestCAAndLeaf(t, "ca2.test")
	ca3, leaf3 := generateTestCAAndLeaf(t, "ca3.test")

	// 1. Standard CERTIFICATE PEM
	pem1 := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca1.Raw})
	if err := os.WriteFile(filepath.Join(dir, "11111111.0"), pem1, 0o644); err != nil {
		t.Fatal(err)
	}
	// Same-dir symlink alias should be skipped
	if err := os.Symlink("11111111.0", filepath.Join(dir, "11111111.1")); err != nil {
		t.Fatal(err)
	}

	// 2. OpenSSL TRUSTED CERTIFICATE (X509_AUX: Certificate SEQUENCE + CERT_AUX SEQUENCE)
	auxSeq, err := asn1.Marshal(struct {
		Alias string
	}{Alias: "Test Trusted CA"})
	if err != nil {
		t.Fatal(err)
	}
	trustedBytes := append(append([]byte(nil), ca2.Raw...), auxSeq...)
	pem2 := pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: trustedBytes})
	if err := os.WriteFile(filepath.Join(dir, "22222222.0"), pem2, 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Raw DER certificate
	if err := os.WriteFile(filepath.Join(dir, "33333333.der"), ca3.Raw, 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := LoadTrustPoolWithReport(TrustPoolOptions{
		SystemDirs:         []string{dir},
		IncludeHostSystem:  false,
		IncludeEmbeddedCAs: true,
	})
	if err != nil {
		t.Fatalf("LoadTrustPoolWithReport: %v", err)
	}
	if rep.SkippedSymlinks != 1 {
		t.Fatalf("SkippedSymlinks = %d, want 1", rep.SkippedSymlinks)
	}
	if rep.LoadedCerts != 3 {
		t.Fatalf("LoadedCerts = %d, want 3", rep.LoadedCerts)
	}

	for i, leaf := range []*x509.Certificate{leaf1, leaf2, leaf3} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: rep.Pool}); err != nil {
			t.Fatalf("leaf%d verify failed: %v", i+1, err)
		}
	}

	// Verify GSMA CI PKID registry
	pkids := KnownGSMACIRootPKIDs()
	if len(pkids) < 2 {
		t.Fatalf("expected at least 2 known GSMA CI PKIDs")
	}
	if ci, ok := LookupGSMACIRootPKID("81:37:0F:51:25:D0:B1:D4:08:D4:C3:B2:32:E6:D2:5E:79:5B:EB:FB"); !ok || !strings.Contains(ci.Name, "RSP2") {
		t.Fatalf("LookupGSMACIRootPKID failed: ok=%v ci=%+v", ok, ci)
	}
	if len(EmbeddedGSMACICerts()) != 0 {
		t.Fatalf("expected zero fabricated embedded certs")
	}
}

func TestDnsproxydClientStatusValidation(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	sockPath := "d2.sock"

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	defer ln.Close()

	wantV4 := net.ParseIP("198.51.100.10").To4()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				req, err := readNullTerminatedString(c, 512)
				if err != nil {
					return
				}
				if strings.HasPrefix(req, "getaddrinfo bogus2220.test ") {
					// Emit "2220 bogus" followed by valid addrinfo payload to prove status check rejects it.
					_, _ = io.WriteString(c, "2220 bogus\x00")
					sockaddrV4 := make([]byte, 16)
					binary.LittleEndian.PutUint16(sockaddrV4[0:2], androidAFInet)
					copy(sockaddrV4[4:8], wantV4)
					writeDnsproxydAddrInfo(c, androidAFInet, sockaddrV4, "")
					_ = binary.Write(c, binary.BigEndian, uint32(0))
					return
				}
				if strings.HasPrefix(req, "getaddrinfo exact222.test ") {
					_, _ = io.WriteString(c, "222\x00")
					sockaddrV4 := make([]byte, 16)
					binary.LittleEndian.PutUint16(sockaddrV4[0:2], androidAFInet)
					copy(sockaddrV4[4:8], wantV4)
					writeDnsproxydAddrInfo(c, androidAFInet, sockaddrV4, "")
					_ = binary.Write(c, binary.BigEndian, uint32(0))
					return
				}
			}(conn)
		}
	}()

	client := &DnsproxydClient{SocketPath: sockPath, Timeout: 2 * time.Second}
	if _, err := client.LookupIP(context.Background(), "bogus2220.test"); err == nil {
		t.Fatalf("expected error on 2220 status line, got nil")
	}
	ips, err := client.LookupIP(context.Background(), "exact222.test")
	if err != nil || len(ips) != 1 || !ips[0].Equal(wantV4) {
		t.Fatalf("LookupIP(exact222.test) = (%v, %v), want ([%v], nil)", ips, err, wantV4)
	}
}

func startMockUDPDNSServer(t *testing.T, replyIP net.IP) net.PacketConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			resp := buildDNSAResponse(buf[:n], replyIP)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc
}

func TestAndroidResolverDeadBlackholePrimaryDNSFailover(t *testing.T) {
	// Blackhole UDP socket that accepts packets and never responds.
	blackholePC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket blackhole: %v", err)
	}
	defer blackholePC.Close()

	// 1. Failover from dead/blackhole net.dns1 -> working net.dns2
	wantDNS2 := net.IPv4(10, 20, 30, 40)
	dns2PC := startMockUDPDNSServer(t, wantDNS2)

	resDNS2 := &AndroidResolver{
		Dnsproxyd:       &DnsproxydClient{SocketPath: filepath.Join(t.TempDir(), "missing.sock")},
		Cmd:             &fakeCmdExec{props: map[string]string{"net.dns1": blackholePC.LocalAddr().String(), "net.dns2": dns2PC.LocalAddr().String()}},
		FallbackServers: nil,
		CacheTTL:        time.Minute,
		DialTimeout:     300 * time.Millisecond,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	ips, err := resDNS2.LookupIP(ctx, "esim.test.local")
	if err != nil {
		t.Fatalf("LookupIP failover to net.dns2 failed: %v", err)
	}
	if len(ips) == 0 || !ips[0].Equal(wantDNS2) {
		t.Fatalf("LookupIP(net.dns2 failover) = %v, want %v", ips, wantDNS2)
	}

	// 2. Failover from dead/blackhole net.dns1 -> FallbackServers
	wantFB := net.IPv4(10, 20, 30, 41)
	fbPC := startMockUDPDNSServer(t, wantFB)

	resFB := &AndroidResolver{
		Dnsproxyd:       &DnsproxydClient{SocketPath: filepath.Join(t.TempDir(), "missing.sock")},
		Cmd:             &fakeCmdExec{props: map[string]string{"net.dns1": blackholePC.LocalAddr().String()}},
		FallbackServers: []string{fbPC.LocalAddr().String()},
		CacheTTL:        time.Minute,
		DialTimeout:     300 * time.Millisecond,
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel2()

	ips2, err := resFB.LookupIP(ctx2, "esim.fallback.local")
	if err != nil {
		t.Fatalf("LookupIP failover to FallbackServers failed: %v", err)
	}
	if len(ips2) == 0 || !ips2[0].Equal(wantFB) {
		t.Fatalf("LookupIP(FallbackServers failover) = %v, want %v", ips2, wantFB)
	}

	// 3. Verify Resolver().Dial rotates round-robin across UpstreamServers instead of pinning servers[0]
	r := resDNS2.Resolver()
	c1, err := r.Dial(context.Background(), "udp", "127.0.0.1:53")
	if err != nil {
		t.Fatalf("Dial 1: %v", err)
	}
	addr1 := c1.RemoteAddr().String()
	_ = c1.Close()

	c2, err := r.Dial(context.Background(), "udp", "127.0.0.1:53")
	if err != nil {
		t.Fatalf("Dial 2: %v", err)
	}
	addr2 := c2.RemoteAddr().String()
	_ = c2.Close()

	if addr1 == addr2 {
		t.Fatalf("Resolver().Dial did not rotate round-robin: addr1=%s addr2=%s", addr1, addr2)
	}
}

func generateTestCAAndLeaf(t *testing.T, dnsName string) (*x509.Certificate, *x509.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "CA " + dnsName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return caCert, leafCert
}

func TestEnvRootManagerABIAndDirs(t *testing.T) {
	base := filepath.Join(t.TempDir(), "esim_manager")
	paths, err := EnsureRuntimeDirs(base)
	if err != nil {
		t.Fatalf("EnsureRuntimeDirs: %v", err)
	}
	for _, d := range []string{paths.BaseDir, paths.LogsDir, paths.TmpDir, paths.DataDir, paths.CertsDir} {
		info, err := os.Stat(d)
		if err != nil || !info.IsDir() {
			t.Fatalf("missing runtime dir %s: %v", d, err)
		}
	}

	noPaths := func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }

	// APATCH takes precedence over KSU and MAGISK_VER_CODE
	mgr := DetectRootManager(func(k string) string {
		switch k {
		case "APATCH", "KSU":
			return "true"
		case "MAGISK_VER_CODE":
			return "28000"
		default:
			return ""
		}
	}, noPaths)
	if mgr != domain.RootManagerAPatch {
		t.Fatalf("DetectRootManager(APATCH+KSU+MAGISK) = %s, want APatch", mgr)
	}

	mgrKSU := DetectRootManager(func(k string) string {
		if k == "KSU" {
			return "true"
		}
		if k == "MAGISK_VER_CODE" {
			return "28000"
		}
		return ""
	}, noPaths)
	if mgrKSU != domain.RootManagerKernelSU {
		t.Fatalf("DetectRootManager(KSU+MAGISK) = %s, want KernelSU", mgrKSU)
	}

	mgrMagisk := DetectRootManager(func(k string) string {
		if k == "MAGISK_VER_CODE" {
			return "28000"
		}
		return ""
	}, noPaths)
	if mgrMagisk != domain.RootManagerMagisk {
		t.Fatalf("DetectRootManager(MAGISK) = %s, want Magisk", mgrMagisk)
	}

	// Path fallback
	mgrPath := DetectRootManager(func(string) string { return "" }, func(p string) (os.FileInfo, error) {
		if p == "/data/adb/ksu" {
			return nil, nil
		}
		return nil, os.ErrNotExist
	})
	if mgrPath != domain.RootManagerKernelSU {
		t.Fatalf("DetectRootManager(path fallback) = %s, want KernelSU", mgrPath)
	}

	// ABI mappings
	abiCases := []struct {
		goarch string
		abi    string
	}{
		{"arm64", "arm64-v8a"},
		{"arm", "armeabi-v7a"},
		{"amd64", "x86_64"},
		{"386", "x86"},
	}
	for _, tc := range abiCases {
		if got := GoArchToAndroidABI(tc.goarch); got != tc.abi {
			t.Fatalf("GoArchToAndroidABI(%s) = %s, want %s", tc.goarch, got, tc.abi)
		}
		if got, err := AndroidABIToGoArch(tc.abi); err != nil || got != tc.goarch {
			t.Fatalf("AndroidABIToGoArch(%s) = (%s, %v), want (%s, nil)", tc.abi, got, err, tc.goarch)
		}
	}
}
