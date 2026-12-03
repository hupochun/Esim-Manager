package config

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"esim-manager/internal/domain"
)

func TestConfigJSONYAMLAtomicSaveAndValidation(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "config.json")

	cfg, created, err := LoadOrInitConfig(jsonPath)
	if err != nil {
		t.Fatalf("LoadOrInitConfig: %v", err)
	}
	if !created {
		t.Fatalf("expected created=true on fresh path")
	}
	if cfg.ListenAddr != DefaultListenAddr {
		t.Fatalf("ListenAddr = %q, want %q", cfg.ListenAddr, DefaultListenAddr)
	}
	if cfg.Auth.SessionSecret == "" {
		t.Fatalf("expected non-empty SessionSecret")
	}

	info, err := os.Stat(jsonPath)
	if err != nil {
		t.Fatalf("Stat(%s): %v", jsonPath, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("config.json perm = %o, want 0600", perm)
	}

	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if rawMap["listenAddr"] != DefaultListenAddr {
		t.Fatalf("JSON key listenAddr = %v, want %q", rawMap["listenAddr"], DefaultListenAddr)
	}
	if _, hasTLS := rawMap["tls"]; !hasTLS {
		t.Fatalf("expected JSON key tls")
	}

	// Refuse non-loopback binds without PasswordHash
	for _, badBind := range []string{":8765", "0.0.0.0:8765", "[::]:8765", "192.168.1.50:8765"} {
		bad := *cfg
		bad.ListenAddr = badBind
		bad.Auth.PasswordHash = ""
		if err := bad.Validate(); !errors.Is(err, domain.ErrPolicyViolation) {
			t.Fatalf("Validate(%q without password) = %v, want ErrPolicyViolation", badBind, err)
		}
	}

	// Loopback binds allowed without password (initial bootstrap)
	for _, okBind := range []string{"127.0.0.1:8765", "localhost:8765", "[::1]:8765"} {
		good := *cfg
		good.ListenAddr = okBind
		good.Auth.PasswordHash = ""
		if err := good.Validate(); err != nil {
			t.Fatalf("Validate(%q loopback) unexpected error: %v", okBind, err)
		}
	}

	// Set password hash, test YAML roundtrip & SettingsView redaction
	hash, err := HashPasswordWithIterations("CorrectHorseBatteryStaple!", 10_000)
	if err != nil {
		t.Fatalf("HashPasswordWithIterations: %v", err)
	}
	cfg.Auth.PasswordHash = hash
	cfg.ListenAddr = "0.0.0.0:8765"
	cfg.TLS.Enabled = true
	cfg.TrustedProxies = []string{"127.0.0.1/32", "10.0.0.0/8"}
	cfg.AllowedOrigins = []string{"https://esim.local:8765"}
	cfg.CustomISDRs = []string{domain.StandardISDRAID, "A0000005591010FFFFFFFF8900000999"}

	yamlPath := filepath.Join(dir, "config.yaml")
	if err := SaveConfig(yamlPath, cfg); err != nil {
		t.Fatalf("SaveConfig(yaml): %v", err)
	}
	loadedYAML, err := LoadConfig(yamlPath)
	if err != nil {
		t.Fatalf("LoadConfig(yaml): %v", err)
	}
	if loadedYAML.ListenAddr != "0.0.0.0:8765" || !loadedYAML.TLS.Enabled {
		t.Fatalf("YAML roundtrip mismatch: %+v", loadedYAML)
	}
	if len(loadedYAML.TrustedProxies) != 2 || len(loadedYAML.CustomISDRs) != 2 {
		t.Fatalf("YAML list roundtrip mismatch: proxies=%v aids=%v", loadedYAML.TrustedProxies, loadedYAML.CustomISDRs)
	}

	// Reject unsupported YAML features
	badYAML := []byte("listenAddr: &anchor \"127.0.0.1:8765\"\n")
	if err := UnmarshalConfigYAML(badYAML, &Config{}); err == nil {
		t.Fatalf("expected error for YAML anchor")
	}

	// RedactedView must not leak hash or secret
	view := loadedYAML.RedactedView()
	viewJSON, _ := json.Marshal(view)
	if strings.Contains(string(viewJSON), hash) || strings.Contains(string(viewJSON), cfg.Auth.SessionSecret) {
		t.Fatalf("RedactedView leaked sensitive auth material: %s", string(viewJSON))
	}

	// ApplySettingsUpdate
	newTheme := UIPrefs{Theme: "dark", Language: "en-US"}
	if err := cfg.ApplySettingsUpdate(SettingsUpdate{UIPrefs: &newTheme}); err != nil {
		t.Fatalf("ApplySettingsUpdate: %v", err)
	}
	if cfg.UIPrefs.Theme != "dark" || cfg.UIPrefs.Language != "en-US" {
		t.Fatalf("UIPrefs not updated: %+v", cfg.UIPrefs)
	}
}

func TestPBKDF2AuthAndBootstrapPassword(t *testing.T) {
	pw, err := GenerateBootstrapPassword(0)
	if err != nil {
		t.Fatalf("GenerateBootstrapPassword: %v", err)
	}
	if len(pw) != DefaultPasswordLength {
		t.Fatalf("bootstrap password length = %d, want %d", len(pw), DefaultPasswordLength)
	}

	// Test production 600,000 iteration path explicitly
	encoded, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(encoded, "$pbkdf2-sha256$i=600000$") {
		t.Fatalf("unexpected hash format: %s", encoded)
	}
	ok, err := VerifyPassword(pw, encoded)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword(correct) = (%v, %v), want (true, nil)", ok, err)
	}
	okWrong, err := VerifyPassword("wrong-password", encoded)
	if err != nil || okWrong {
		t.Fatalf("VerifyPassword(wrong) = (%v, %v), want (false, nil)", okWrong, err)
	}
	if _, err := VerifyPassword("abc", "$md5$bad"); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for malformed hash, got %v", err)
	}
}

func TestSessionManagerLifecycleAndSecretRotation(t *testing.T) {
	sec1, _ := GenerateRandomSecret(32)
	mgr, err := NewSessionManager(sec1)
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	mgr.Now = func() time.Time { return now }

	tok, claims, err := mgr.Issue(SessionKindCookie, time.Hour)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if claims.CSRFToken == "" || claims.Kind != SessionKindCookie {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	verified, err := mgr.Verify(tok)
	if err != nil || verified.SID != claims.SID {
		t.Fatalf("Verify failed: claims=%+v err=%v", verified, err)
	}

	// Cookie attributes check
	cookie := BuildSessionCookie(tok, time.Unix(claims.ExpiresAt, 0), true)
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("insecure cookie attributes: %+v", cookie)
	}

	// Bearer extraction check
	req := httptest.NewRequest(http.MethodGet, "/api/v1/system/status", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	if got, ok := ExtractBearerToken(req); !ok || got != tok {
		t.Fatalf("ExtractBearerToken = (%q, %v), want (%q, true)", got, ok, tok)
	}

	// Logout revocation
	if err := mgr.Logout(tok); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, err := mgr.Verify(tok); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized after Logout, got %v", err)
	}

	// Issue another token, rotate secret -> old token immediately invalid
	tok2, _, err := mgr.Issue(SessionKindBearer, time.Hour)
	if err != nil {
		t.Fatalf("Issue tok2: %v", err)
	}
	sec2, _ := GenerateRandomSecret(32)
	if err := mgr.RotateSecret(sec2); err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}
	if _, err := mgr.Verify(tok2); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized after RotateSecret, got %v", err)
	}

	// Expiration check
	tok3, _, _ := mgr.Issue(SessionKindBearer, 10*time.Minute)
	now = now.Add(11 * time.Minute)
	if _, err := mgr.Verify(tok3); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized after expiry, got %v", err)
	}
}

func TestRateLimiterAndTrustedProxyClientIP(t *testing.T) {
	trusted, err := ParseTrustedProxies([]string{"127.0.0.1", "10.10.0.0/16"})
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}

	// Untrusted peer attempting XFF spoofing must be ignored
	if got := ClientIP("203.0.113.5:5555", "127.0.0.1, 1.2.3.4", trusted); got != "203.0.113.5" {
		t.Fatalf("untrusted peer ClientIP = %s, want 203.0.113.5", got)
	}
	// Trusted proxy chain parses right-to-left skipping trusted hops
	if got := ClientIP("127.0.0.1:4444", "198.51.100.2, 10.10.1.5", trusted); got != "198.51.100.2" {
		t.Fatalf("trusted proxy ClientIP = %s, want 198.51.100.2", got)
	}

	rl := NewRateLimiter()
	now := time.Unix(1_700_000_000, 0)
	rl.Now = func() time.Time { return now }

	key := "198.51.100.2"
	for i := 0; i < 4; i++ {
		locked, _ := rl.RecordFailure(key)
		if locked {
			t.Fatalf("should not lock on failure #%d", i+1)
		}
	}
	locked, retry := rl.RecordFailure(key)
	if !locked || retry != 60 {
		t.Fatalf("5th failure: locked=%v retry=%d, want (true, 60)", locked, retry)
	}
	if err := rl.Check(key); !errors.Is(err, domain.ErrRateLimited) {
		t.Fatalf("Check while locked = %v, want ErrRateLimited", err)
	}

	// Advance past first lockout, trigger second strike -> 120s backoff
	now = now.Add(61 * time.Second)
	for i := 0; i < 5; i++ {
		locked, retry = rl.RecordFailure(key)
	}
	if !locked || retry != 120 {
		t.Fatalf("2nd strike: locked=%v retry=%d, want (true, 120)", locked, retry)
	}

	rl.Reset(key)
	if err := rl.Check(key); err != nil {
		t.Fatalf("Check after Reset = %v, want nil", err)
	}
}

func TestCSRFValidator(t *testing.T) {
	v := NewCSRFValidator([]string{"https://remote.example.com:8443"})
	claims := &SessionClaims{CSRFToken: "secret-csrf-123"}

	// Same-host Origin + matching X-CSRF-Token passes
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/api/v1/settings", nil)
	req.Host = "127.0.0.1:8765"
	req.Header.Set("Origin", "http://127.0.0.1:8765")
	req.Header.Set(CSRFHeaderName, "secret-csrf-123")
	if err := v.ValidateCookieMutation(claims, req); err != nil {
		t.Fatalf("valid same-origin mutation failed: %v", err)
	}

	// Origin: null and * rejected
	for _, badOrigin := range []string{"null", "*", "https://evil.example.com"} {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/api/v1/settings", nil)
		r.Host = "127.0.0.1:8765"
		r.Header.Set("Origin", badOrigin)
		r.Header.Set(CSRFHeaderName, "secret-csrf-123")
		if err := v.ValidateCookieMutation(claims, r); !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("Origin %q: got %v, want ErrForbidden", badOrigin, err)
		}
	}

	// Missing or mismatched CSRF token rejected
	rNoTok := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:8765/api/v1/sms/1", nil)
	rNoTok.Host = "127.0.0.1:8765"
	rNoTok.Header.Set("Origin", "https://remote.example.com:8443")
	if err := v.ValidateCookieMutation(claims, rNoTok); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("missing CSRF token: got %v, want ErrForbidden", err)
	}

	// WebSocket Origin validation
	wsBad := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/api/v1/ws", nil)
	wsBad.Host = "127.0.0.1:8765"
	wsBad.Header.Set("Origin", "null")
	if err := v.ValidateWebSocketOrigin(wsBad); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("WS Origin null: got %v, want ErrForbidden", err)
	}
}

func TestFileNonceStoreSingleUseLoopbackAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	storePath := NonceStorePathFromConfig(cfgPath)
	store := NewFileNonceStore(storePath)

	now := time.Unix(1_700_000_000, 0).UTC()
	store.Now = func() time.Time { return now }

	nonce, err := store.Issue(60 * time.Second)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// Non-loopback remoteAddr rejected without consuming
	if err := store.Consume("192.168.1.25:41234", nonce); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("non-loopback Consume = %v, want ErrForbidden", err)
	}

	// Loopback succeeds once
	if err := store.Consume("127.0.0.1:54321", nonce); err != nil {
		t.Fatalf("first loopback Consume failed: %v", err)
	}

	// Second use fails (single-use)
	if err := store.Consume("[::1]:54321", nonce); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("replay Consume = %v, want ErrUnauthorized", err)
	}

	// Expired nonce fails
	expNonce, err := store.Issue(10 * time.Second)
	if err != nil {
		t.Fatalf("Issue expNonce: %v", err)
	}
	now = now.Add(11 * time.Second)
	if err := store.Consume("127.0.0.1:1234", expNonce); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expired Consume = %v, want ErrUnauthorized", err)
	}

	// Concurrent Issue/Consume safety check
	store.Now = time.Now
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := store.Issue(30 * time.Second)
			if err != nil {
				t.Errorf("concurrent Issue: %v", err)
				return
			}
			if err := store.Consume("127.0.0.1:9999", n); err != nil {
				t.Errorf("concurrent Consume: %v", err)
			}
		}()
	}
	wg.Wait()
}

func TestECDSATLSGenerationAndConfig(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "data", "server.crt")
	keyPath := filepath.Join(dir, "data", "server.key")

	tlsCfg := TLSConfig{
		Enabled:        true,
		AutoSelfSigned: true,
		CertFile:       certPath,
		KeyFile:        keyPath,
		SANHosts:       []string{"esim.local", "10.8.0.2"},
	}

	built, err := BuildTLSConfig(tlsCfg)
	if err != nil {
		t.Fatalf("BuildTLSConfig: %v", err)
	}
	if built == nil || len(built.Certificates) != 1 || built.MinVersion != tls.VersionTLS12 {
		t.Fatalf("unexpected built tls.Config: %+v", built)
	}

	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("Stat(key): %v", err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("key perm = %o, want 0600", keyInfo.Mode().Perm())
	}

	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("ReadFile(cert): %v", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatalf("failed to decode cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if _, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("expected ECDSA public key, got %T", cert.PublicKey)
	}

	// Verify SANs include localhost, esim.local, 127.0.0.1, ::1, 10.8.0.2
	dnsFound := map[string]bool{}
	for _, d := range cert.DNSNames {
		dnsFound[d] = true
	}
	if !dnsFound["localhost"] || !dnsFound["esim.local"] {
		t.Fatalf("missing expected DNS SANs: %v", cert.DNSNames)
	}
	ipFound := map[string]bool{}
	for _, ip := range cert.IPAddresses {
		ipFound[ip.String()] = true
	}
	if !ipFound["127.0.0.1"] || !ipFound["::1"] || !ipFound["10.8.0.2"] {
		t.Fatalf("missing expected IP SANs: %v", cert.IPAddresses)
	}

	// Calling EnsureSelfSignedCert again should reuse the existing certificate
	serialBefore := cert.SerialNumber.String()
	if err := EnsureSelfSignedCert(certPath, keyPath, tlsCfg.SANHosts); err != nil {
		t.Fatalf("EnsureSelfSignedCert reuse: %v", err)
	}
	certPEM2, _ := os.ReadFile(certPath)
	block2, _ := pem.Decode(certPEM2)
	cert2, _ := x509.ParseCertificate(block2.Bytes)
	if cert2.SerialNumber.String() != serialBefore {
		t.Fatalf("expected certificate reuse, serial changed %s -> %s", serialBefore, cert2.SerialNumber.String())
	}
}

func TestYAMLRoundtripEdgeCasesAndStrictRejections(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AudioConfig.Device = "True"
	cfg.AllowedOrigins = []string{
		"True", "False", "NULL", "null", "~",
		"yes", "no", "on", "off",
		"|", ">", "- foo", "12345",
		" leading", "trailing ",
		`C:\test\path`, "a: b", "foo #bar",
	}

	raw, err := MarshalConfigYAML(&cfg)
	if err != nil {
		t.Fatalf("MarshalConfigYAML: %v", err)
	}

	var decoded Config
	if err := UnmarshalConfigYAML(raw, &decoded); err != nil {
		t.Fatalf("UnmarshalConfigYAML roundtrip failed: %v\nYAML:\n%s", err, string(raw))
	}
	if decoded.AudioConfig.Device != "True" {
		t.Fatalf("AudioConfig.Device = %q, want %q", decoded.AudioConfig.Device, "True")
	}
	if len(decoded.AllowedOrigins) != len(cfg.AllowedOrigins) {
		t.Fatalf("AllowedOrigins len = %d, want %d", len(decoded.AllowedOrigins), len(cfg.AllowedOrigins))
	}
	for i, want := range cfg.AllowedOrigins {
		if decoded.AllowedOrigins[i] != want {
			t.Fatalf("AllowedOrigins[%d] = %q, want %q", i, decoded.AllowedOrigins[i], want)
		}
	}

	// Single document with --- and ... plus trailing comment is valid.
	validDoc := "---\nlistenAddr: \"127.0.0.1:8765\"\n...\n# trailing comment\n"
	var singleDocCfg Config
	if err := UnmarshalConfigYAML([]byte(validDoc), &singleDocCfg); err != nil {
		t.Fatalf("valid single-doc YAML failed: %v", err)
	}

	badCases := map[string]string{
		"unclosed_double_quote":      "listenAddr: \"127.0.0.1:8765\n",
		"unclosed_single_quote":      "listenAddr: '127.0.0.1:8765\n",
		"unescaped_single_quote":     "listenAddr: 'foo'bar'\n",
		"block_scalar_pipe":          "runtimeDir: |\n  /tmp/foo\n",
		"block_scalar_pipe_strip":    "runtimeDir: |-\n  /tmp/foo\n",
		"block_scalar_folded":        "runtimeDir: >+\n  /tmp/foo\n",
		"multi_doc_two_headers":      "---\nlistenAddr: \"127.0.0.1:8765\"\n---\nlistenAddr: \"0.0.0.0:9999\"\n",
		"multi_doc_after_content":    "listenAddr: \"127.0.0.1:8765\"\n---\n",
		"multi_doc_after_end_marker": "---\nlistenAddr: \"127.0.0.1:8765\"\n...\nruntimeDir: /tmp\n",
	}
	for name, src := range badCases {
		var tmp Config
		if err := UnmarshalConfigYAML([]byte(src), &tmp); err == nil {
			t.Fatalf("%s: expected error, got nil (decoded=%+v)", name, tmp)
		}
	}
}

func TestCSRFValidatorUserinfoAndNonOriginComponents(t *testing.T) {
	v := NewCSRFValidator([]string{"https://remote.example.com:8443"})
	claims := &SessionClaims{CSRFToken: "secret-csrf-123"}

	badOrigins := []string{
		"http://evil.com@127.0.0.1:8765",
		"http://user:pass@127.0.0.1:8765",
		"https://evil.com@remote.example.com:8443",
		"http://127.0.0.1:8765/",
		"http://127.0.0.1:8765/api/v1/settings",
		"http://127.0.0.1:8765?foo=bar",
		"http://127.0.0.1:8765?",
		"http://127.0.0.1:8765#frag",
		"http://127.0.0.1:8765#",
	}
	for _, origin := range badOrigins {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/api/v1/settings", nil)
		req.Host = "127.0.0.1:8765"
		req.Header.Set("Origin", origin)
		req.Header.Set(CSRFHeaderName, "secret-csrf-123")
		if err := v.ValidateCookieMutation(claims, req); !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("REST Origin %q: got %v, want ErrForbidden", origin, err)
		}

		wsReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/api/v1/ws", nil)
		wsReq.Host = "127.0.0.1:8765"
		wsReq.Header.Set("Origin", origin)
		if err := v.ValidateWebSocketOrigin(wsReq); !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("WS Origin %q: got %v, want ErrForbidden", origin, err)
		}
	}

	// Referer with path/query is allowed when Origin is absent, but userinfo in Referer is rejected.
	okRef := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/api/v1/settings", nil)
	okRef.Host = "127.0.0.1:8765"
	okRef.Header.Set("Referer", "http://127.0.0.1:8765/settings?tab=esim")
	okRef.Header.Set(CSRFHeaderName, "secret-csrf-123")
	if err := v.ValidateCookieMutation(claims, okRef); err != nil {
		t.Fatalf("valid Referer rejected: %v", err)
	}

	badRef := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/api/v1/settings", nil)
	badRef.Host = "127.0.0.1:8765"
	badRef.Header.Set("Referer", "http://evil.com@127.0.0.1:8765/settings")
	badRef.Header.Set(CSRFHeaderName, "secret-csrf-123")
	if err := v.ValidateCookieMutation(claims, badRef); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("userinfo Referer: got %v, want ErrForbidden", err)
	}
}

func TestLoadOrInitConfigPersistsMissingSessionSecret(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"config.json", "{\"listenAddr\": \"127.0.0.1:8765\"}\n"},
		{"config.yaml", "listenAddr: \"127.0.0.1:8765\"\n"},
	} {
		path := filepath.Join(dir, tc.name)
		if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg1, created, err := LoadOrInitConfig(path)
		if err != nil {
			t.Fatalf("%s LoadOrInitConfig(1): %v", tc.name, err)
		}
		if created {
			t.Fatalf("%s expected created=false on existing file", tc.name)
		}
		if cfg1.Auth.SessionSecret == "" {
			t.Fatalf("%s expected generated SessionSecret", tc.name)
		}

		// Reload (simulating daemon restart) must yield the identical persisted secret.
		cfg2, created2, err := LoadOrInitConfig(path)
		if err != nil {
			t.Fatalf("%s LoadOrInitConfig(2): %v", tc.name, err)
		}
		if created2 || cfg2.Auth.SessionSecret != cfg1.Auth.SessionSecret {
			t.Fatalf("%s secret mismatch after reload: got %q, want %q", tc.name, cfg2.Auth.SessionSecret, cfg1.Auth.SessionSecret)
		}
	}
}

func TestRateLimiterCeilingRoundingAndStaleBucketEviction(t *testing.T) {
	rl := NewRateLimiter()
	now := time.Unix(1_700_000_000, 0)
	rl.Now = func() time.Time { return now }

	// Unblocked IP with 2 failures
	rl.RecordFailure("unblocked-ip")
	rl.RecordFailure("unblocked-ip")

	// Locked IP with 5 failures -> 60s lockout
	for i := 0; i < 5; i++ {
		rl.RecordFailure("locked-ip")
	}

	// Advance to 500ms before lockout expiry: both Check and RecordFailure must ceiling-round to 1s.
	now = now.Add(59*time.Second + 500*time.Millisecond)
	locked, retry := rl.RecordFailure("locked-ip")
	if !locked || retry != 1 {
		t.Fatalf("RecordFailure with 500ms remaining: locked=%v retry=%d, want (true, 1)", locked, retry)
	}
	err := rl.Check("locked-ip")
	var appErr *domain.AppError
	if !errors.As(err, &appErr) || appErr.RetryAfterSec != 1 {
		t.Fatalf("Check with 500ms remaining: err=%v, want RetryAfterSec=1", err)
	}

	// Just after lockout expires (t = 61s, within window), strike history must still be retained.
	now = time.Unix(1_700_000_061, 0)
	for i := 0; i < 5; i++ {
		locked, retry = rl.RecordFailure("locked-ip")
	}
	if !locked || retry != 120 {
		t.Fatalf("2nd strike within window: locked=%v retry=%d, want (true, 120)", locked, retry)
	}

	// Advance past lockout (120s) + window (5m) + 1s -> both stale buckets must be evicted.
	now = now.Add(120*time.Second + rl.Window + time.Second)
	if err := rl.Check("fresh-check"); err != nil {
		t.Fatalf("Check(fresh-check): %v", err)
	}
	rl.RecordFailure("active-ip")

	rl.mu.Lock()
	count := len(rl.buckets)
	_, hasUnblocked := rl.buckets["unblocked-ip"]
	_, hasLocked := rl.buckets["locked-ip"]
	_, hasActive := rl.buckets["active-ip"]
	rl.mu.Unlock()

	if count != 1 || hasUnblocked || hasLocked || !hasActive {
		t.Fatalf("stale buckets not evicted: count=%d unblocked=%v locked=%v active=%v", count, hasUnblocked, hasLocked, hasActive)
	}
}

func TestMaskWebhookURL(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{
			"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=693a91f6-7xxx-4bc4-97a0-0ec2sifaabcd",
			"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=****abcd",
		},
		{
			"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=1234",
			"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=****",
		},
		{
			"https://user:pass@proxy.example.com/wecom/hook?token=secret9876&env=prod",
			"https://proxy.example.com/wecom/hook?env=prod&token=****9876",
		},
		{
			"https://hook.example.com/bot/mysecretvalue9999",
			"https://hook.example.com/bot/****9999",
		},
		{
			"not-a-valid-url-abcdef",
			"****cdef",
		},
	}

	for _, tc := range cases {
		if got := MaskWebhookURL(tc.in); got != tc.want {
			t.Errorf("MaskWebhookURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestWeComPushConfigDefaultsValidationRedactionAndYAML(t *testing.T) {
	// 1. Defaults
	cfg := DefaultConfig()
	if cfg.WeComPush.Enabled {
		t.Fatalf("expected wecomPush disabled by default")
	}
	if cfg.WeComPush.MsgType != WeComMsgTypeMarkdown || !cfg.WeComPush.IncludeSimInfo || cfg.WeComPush.RetryCount != 3 {
		t.Fatalf("unexpected default wecomPush: %+v", cfg.WeComPush)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config Validate failed: %v", err)
	}

	// 2. Validation rejections
	boolPtr := func(b bool) *bool { return &b }
	strPtr := func(s string) *string { return &s }
	intPtr := func(i int) *int { return &i }

	badUpdates := []struct {
		name string
		upd  *WeComPushUpdate
	}{
		{"enabled_without_url", &WeComPushUpdate{Enabled: boolPtr(true)}},
		{"bad_scheme", &WeComPushUpdate{Enabled: boolPtr(true), WebhookURL: strPtr("ftp://qyapi.weixin.qq.com/send?key=abc")}},
		{"missing_host", &WeComPushUpdate{Enabled: boolPtr(true), WebhookURL: strPtr("https:///cgi-bin/webhook/send?key=abc")}},
		{"whitespace_url", &WeComPushUpdate{Enabled: boolPtr(true), WebhookURL: strPtr("https://qyapi.weixin.qq.com/send?key=a b")}},
		{"invalid_msg_type", &WeComPushUpdate{MsgType: strPtr("html")}},
		{"retry_negative", &WeComPushUpdate{RetryCount: intPtr(-1)}},
		{"retry_too_high", &WeComPushUpdate{RetryCount: intPtr(6)}},
		{"disabled_invalid_url", &WeComPushUpdate{Enabled: boolPtr(false), WebhookURL: strPtr("javascript:alert(1)")}},
	}
	for _, tc := range badUpdates {
		c := DefaultConfig()
		if err := c.ApplySettingsUpdate(SettingsUpdate{WeComPush: tc.upd}); err == nil {
			t.Fatalf("%s: expected validation error, got nil", tc.name)
		}
	}

	// 3. ApplySettingsUpdate preserves existing webhook when omitted/empty, masks in RedactedView, and clears via ClearWebhook
	secretWebhook := "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=supersecret-token-7788"
	mentions := []string{" @all ", ""}
	mobiles := []string{"+15550001"}
	keywords := []string{" 验证码 ", "OTP"}

	if err := cfg.ApplySettingsUpdate(SettingsUpdate{
		WeComPush: &WeComPushUpdate{
			Enabled:             boolPtr(true),
			WebhookURL:          strPtr(secretWebhook),
			MsgType:             strPtr("TEXT"),
			IncludeSimInfo:      boolPtr(false),
			DeviceName:          strPtr("  Meizu-Lab  "),
			MentionedList:       &mentions,
			MentionedMobileList: &mobiles,
			FilterKeywords:      &keywords,
			RetryCount:          intPtr(0),
		},
	}); err != nil {
		t.Fatalf("valid WeCom ApplySettingsUpdate failed: %v", err)
	}

	if cfg.WeComPush.MsgType != WeComMsgTypeText || cfg.WeComPush.IncludeSimInfo || cfg.WeComPush.RetryCount != 0 {
		t.Fatalf("unexpected updated wecomPush: %+v", cfg.WeComPush)
	}
	if cfg.WeComPush.DeviceName != "Meizu-Lab" || len(cfg.WeComPush.MentionedList) != 1 || cfg.WeComPush.MentionedList[0] != "@all" {
		t.Fatalf("unexpected trimmed fields: %+v", cfg.WeComPush)
	}

	// RedactedView must NEVER leak raw webhook URL
	view := cfg.RedactedView()
	viewJSON, err := json.Marshal(view)
	if err != nil {
		t.Fatalf("marshal SettingsView: %v", err)
	}
	if strings.Contains(string(viewJSON), "supersecret-token-7788") {
		t.Fatalf("SettingsView leaked raw webhookUrl: %s", string(viewJSON))
	}
	if !view.WeComPush.WebhookConfigured || view.WeComPush.WebhookURLMasked != "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=****7788" {
		t.Fatalf("unexpected redacted WeComPushView: %+v", view.WeComPush)
	}

	// Partial update with empty WebhookURL must preserve existing secretWebhook
	if err := cfg.ApplySettingsUpdate(SettingsUpdate{
		WeComPush: &WeComPushUpdate{
			WebhookURL: strPtr(""),
			RetryCount: intPtr(5),
		},
	}); err != nil {
		t.Fatalf("preserve webhook update failed: %v", err)
	}
	if cfg.WeComPush.WebhookURL != secretWebhook || cfg.WeComPush.RetryCount != 5 {
		t.Fatalf("existing webhook was not preserved: %+v", cfg.WeComPush)
	}

	// ClearWebhook while Enabled=true must fail validation without mutating original cfg
	if err := cfg.ApplySettingsUpdate(SettingsUpdate{
		WeComPush: &WeComPushUpdate{ClearWebhook: boolPtr(true)},
	}); err == nil {
		t.Fatalf("expected ClearWebhook while enabled=true to fail validation")
	}
	if cfg.WeComPush.WebhookURL != secretWebhook {
		t.Fatalf("failed update mutated cfg.WeComPush.WebhookURL")
	}

	// 4. JSON & YAML SaveConfig/LoadConfig round-trip persistence
	dir := t.TempDir()
	for _, name := range []string{"config.json", "config.yaml"} {
		path := filepath.Join(dir, name)
		if err := SaveConfig(path, &cfg); err != nil {
			t.Fatalf("SaveConfig(%s): %v", name, err)
		}
		loaded, err := LoadConfig(path)
		if err != nil {
			t.Fatalf("LoadConfig(%s): %v", name, err)
		}
		if loaded.WeComPush.Enabled != cfg.WeComPush.Enabled ||
			loaded.WeComPush.WebhookURL != secretWebhook ||
			loaded.WeComPush.MsgType != WeComMsgTypeText ||
			loaded.WeComPush.IncludeSimInfo != false ||
			loaded.WeComPush.DeviceName != "Meizu-Lab" ||
			loaded.WeComPush.RetryCount != 5 ||
			len(loaded.WeComPush.FilterKeywords) != 2 ||
			loaded.WeComPush.FilterKeywords[0] != "验证码" {
			t.Fatalf("%s round-trip mismatch: got %+v, want %+v", name, loaded.WeComPush, cfg.WeComPush)
		}
	}

	// ClearWebhook + Enabled=false succeeds cleanly
	if err := cfg.ApplySettingsUpdate(SettingsUpdate{
		WeComPush: &WeComPushUpdate{
			Enabled:      boolPtr(false),
			ClearWebhook: boolPtr(true),
		},
	}); err != nil {
		t.Fatalf("disable + ClearWebhook failed: %v", err)
	}
	if cfg.WeComPush.WebhookURL != "" || cfg.RedactedView().WeComPush.WebhookConfigured {
		t.Fatalf("expected cleared webhook, got %+v", cfg.WeComPush)
	}
}
