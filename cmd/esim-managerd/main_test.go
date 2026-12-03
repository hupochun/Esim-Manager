package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"esim-manager/internal/config"
	"esim-manager/internal/domain"
	"esim-manager/internal/mock"
)

func TestCLIVersion(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}} {
		var stdout, stderr bytes.Buffer
		if err := run(context.Background(), args, &stdout, &stderr); err != nil {
			t.Fatalf("run(%v) failed: %v (stderr=%s)", args, err, stderr.String())
		}
		out := strings.TrimSpace(stdout.String())
		if !strings.Contains(out, Version) || !strings.Contains(out, "esim-managerd") {
			t.Fatalf("run(%v) stdout = %q, want version %q", args, out, Version)
		}
	}
}

func TestCLIAuthNonceBothOrderings(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")

	cases := [][]string{
		{"--config", cfgPath, "auth-nonce"},
		{"auth-nonce", "--config", cfgPath},
	}

	store := config.NewFileNonceStore(config.NonceStorePathFromConfig(cfgPath))

	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		if err := run(context.Background(), args, &stdout, &stderr); err != nil {
			t.Fatalf("run(%v) failed: %v (stderr=%s)", args, err, stderr.String())
		}
		nonce := strings.TrimSpace(stdout.String())
		if len(nonce) < 16 {
			t.Fatalf("run(%v) nonce too short: %q", args, nonce)
		}
		if err := store.Consume("127.0.0.1:54321", nonce); err != nil {
			t.Fatalf("Consume(nonce from %v) failed: %v", args, err)
		}
		// Replay must fail
		if err := store.Consume("127.0.0.1:54321", nonce); err == nil {
			t.Fatalf("expected replay of nonce from %v to fail", args)
		}
	}
}

func TestFailClosedNonLoopbackWithoutPassword(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")

	var stdout, stderr bytes.Buffer
	err := run(context.Background(), []string{
		"--config", cfgPath,
		"--listen", "0.0.0.0:19876",
	}, &stdout, &stderr)
	if err == nil {
		t.Fatalf("expected non-loopback bind without password to fail closed")
	}
	if _, statErr := os.Stat(cfgPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected failed non-loopback startup not to persist config %s", cfgPath)
	}
}

func TestBootstrapPasswordPrintAndStaleCleanup(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")

	// 1. First run with --print-bootstrap auto-generates strong password on loopback default.
	var stdout1, stderr1 bytes.Buffer
	if err := run(context.Background(), []string{"--config", cfgPath, "--print-bootstrap"}, &stdout1, &stderr1); err != nil {
		t.Fatalf("--print-bootstrap first init failed: %v (stderr=%s)", err, stderr1.String())
	}
	pw1 := strings.TrimSpace(stdout1.String())
	if len(pw1) < 16 {
		t.Fatalf("expected >=16-char generated bootstrap password, got %q", pw1)
	}

	// Verify config.json mode 0600 and valid PBKDF2 hash.
	cfgInfo, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("stat config.json: %v", err)
	}
	if cfgInfo.Mode().Perm() != 0o600 {
		t.Fatalf("config.json mode = %o, want 0600", cfgInfo.Mode().Perm())
	}
	loadedCfg, err := config.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if ok, err := config.VerifyPassword(pw1, loadedCfg.Auth.PasswordHash); err != nil || !ok {
		t.Fatalf("VerifyPassword(generated) = (%v, %v), want (true, nil)", ok, err)
	}

	// 2. Subsequent --print-bootstrap reads persisted 0600 bootstrap file while hash still matches.
	var stdout2, stderr2 bytes.Buffer
	if err := run(context.Background(), []string{"--config", cfgPath, "--print-bootstrap"}, &stdout2, &stderr2); err != nil {
		t.Fatalf("--print-bootstrap second call failed: %v", err)
	}
	if strings.TrimSpace(stdout2.String()) != pw1 {
		t.Fatalf("second --print-bootstrap = %q, want %q", strings.TrimSpace(stdout2.String()), pw1)
	}

	// 3. Simulate password change in config -> --print-bootstrap must NOT print stale bootstrap file.
	newHash, err := config.HashPasswordWithIterations("ChangedViaWebUI!2026", 10_000)
	if err != nil {
		t.Fatalf("HashPasswordWithIterations: %v", err)
	}
	loadedCfg.Auth.PasswordHash = newHash
	if err := config.SaveConfig(cfgPath, loadedCfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	var stdout3, stderr3 bytes.Buffer
	if err := run(context.Background(), []string{"--config", cfgPath, "--print-bootstrap"}, &stdout3, &stderr3); err != nil {
		t.Fatalf("--print-bootstrap after password change failed: %v", err)
	}
	if strings.TrimSpace(stdout3.String()) != "" {
		t.Fatalf("expected empty stdout after password rotation, got %q", stdout3.String())
	}
	bootstrapFile := filepath.Join(tmp, bootstrapPasswordRelPath)
	if _, err := os.Stat(bootstrapFile); !os.IsNotExist(err) {
		t.Fatalf("expected stale bootstrap_password.txt to be removed")
	}

	// 4. Explicit --bootstrap-password resets password and rotates session secret.
	oldSecret := loadedCfg.Auth.SessionSecret
	var stdout4, stderr4 bytes.Buffer
	if err := run(context.Background(), []string{
		"--config", cfgPath,
		"--bootstrap-password", "ExplicitResetPass#99",
		"--print-bootstrap",
	}, &stdout4, &stderr4); err != nil {
		t.Fatalf("--bootstrap-password reset failed: %v", err)
	}
	if strings.TrimSpace(stdout4.String()) != "ExplicitResetPass#99" {
		t.Fatalf("reset stdout = %q", stdout4.String())
	}
	reloaded, err := config.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if reloaded.Auth.SessionSecret == oldSecret {
		t.Fatalf("expected SessionSecret rotation on explicit password reset")
	}
	if ok, err := config.VerifyPassword("ExplicitResetPass#99", reloaded.Auth.PasswordHash); err != nil || !ok {
		t.Fatalf("VerifyPassword(reset) = (%v, %v), want (true, nil)", ok, err)
	}
}

func TestLoadAndPrepareConfigRebasesTLSPaths(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	raw := fmt.Sprintf(`{"listenAddr":"127.0.0.1:0","runtimeDir":%q,"tls":{"enabled":true}}`, tmp)
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, _, _, err := loadAndPrepareConfig(cfgPath, "", "TlsTestPass!1")
	if err != nil {
		t.Fatalf("loadAndPrepareConfig: %v", err)
	}
	wantCert := filepath.Join(tmp, config.DefaultCertRelPath)
	wantKey := filepath.Join(tmp, config.DefaultKeyRelPath)
	if cfg.TLS.CertFile != wantCert || cfg.TLS.KeyFile != wantKey {
		t.Fatalf("TLS paths = (%q, %q), want (%q, %q)", cfg.TLS.CertFile, cfg.TLS.KeyFile, wantCert, wantKey)
	}
}

func TestMockSuiteUnifiedInterfacesAndLiveDaemonLifecycle(t *testing.T) {
	// 1. Direct mock.Suite verification
	suite := mock.NewSuite(mock.SuiteOptions{AutoSendNotifications: true})
	defer suite.Close()

	chs, err := suite.ListChannels(context.Background())
	if err != nil || len(chs) < 3 {
		t.Fatalf("suite.ListChannels = (%d, %v), want >= 3 channels", len(chs), err)
	}
	sims, err := suite.ListSIMs(context.Background())
	if err != nil || len(sims) < 2 {
		t.Fatalf("suite.ListSIMs = (%d, %v), want >= 2 sims", len(sims), err)
	}
	caps, err := suite.GetAudioCapabilities(context.Background())
	if err != nil || !caps.Supported {
		t.Fatalf("suite.GetAudioCapabilities = (%+v, %v), want supported", caps, err)
	}
	suite.SetAutoNotificationPolicy(false, true)
	if len(suite.ActiveDriverNames()) < 4 {
		t.Fatalf("unexpected ActiveDriverNames: %v", suite.ActiveDriverNames())
	}

	// 2. Full daemon run with --mock on ephemeral loopback port
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	listenAddr := ln.Addr().String()
	_ = ln.Close()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr bytes.Buffer
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- run(ctx, []string{
			"--config", cfgPath,
			"--listen", listenAddr,
			"--mock",
		}, &stdout, &stderr)
	}()

	baseURL := "http://" + listenAddr
	client := &http.Client{Timeout: 3 * time.Second}

	// Wait for /api/v1/health readiness
	deadline := time.Now().Add(5 * time.Second)
	var ready bool
	for time.Now().Before(deadline) {
		resp, reqErr := client.Get(baseURL + "/api/v1/health")
		if reqErr == nil {
			var h domain.HealthStatus
			_ = json.NewDecoder(resp.Body).Decode(&h)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && h.Status == "ok" && h.MockMode {
				ready = true
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !ready {
		cancel()
		<-doneCh
		t.Fatalf("daemon did not become ready on %s (stdout=%s stderr=%s)", baseURL, stdout.String(), stderr.String())
	}

	// Verify auto-generated BOOTSTRAP_PASSWORD= line in stdout works for /api/v1/auth/login
	var bootPW string
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.HasPrefix(line, "BOOTSTRAP_PASSWORD=") {
			bootPW = strings.TrimSpace(strings.TrimPrefix(line, "BOOTSTRAP_PASSWORD="))
			break
		}
	}
	if bootPW == "" {
		t.Fatalf("expected BOOTSTRAP_PASSWORD= in stdout, got %q", stdout.String())
	}

	// Mint loopback auth-nonce via CLI and exchange via /api/v1/auth/local-exchange
	var nonceOut, nonceErr bytes.Buffer
	if err := run(context.Background(), []string{"auth-nonce", "--config", cfgPath}, &nonceOut, &nonceErr); err != nil {
		t.Fatalf("auth-nonce failed: %v", err)
	}
	nonce := strings.TrimSpace(nonceOut.String())

	exReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/auth/local-exchange",
		strings.NewReader(fmt.Sprintf(`{"nonce":%q}`, nonce)))
	exReq.Header.Set("Content-Type", "application/json")
	exReq.Header.Set("Origin", baseURL)
	exResp, err := client.Do(exReq)
	if err != nil {
		t.Fatalf("local-exchange request failed: %v", err)
	}
	var authRes domain.AuthResponse
	_ = json.NewDecoder(exResp.Body).Decode(&authRes)
	_ = exResp.Body.Close()
	if exResp.StatusCode != http.StatusOK || authRes.Token == "" {
		t.Fatalf("local-exchange = (%d, %+v), want 200 + token", exResp.StatusCode, authRes)
	}

	// Query /api/v1/system/status with Bearer token
	sysReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/system/status", nil)
	sysReq.Header.Set("Authorization", "Bearer "+authRes.Token)
	sysResp, err := client.Do(sysReq)
	if err != nil {
		t.Fatalf("system/status request failed: %v", err)
	}
	var sysStatus domain.SystemStatus
	_ = json.NewDecoder(sysResp.Body).Decode(&sysStatus)
	_ = sysResp.Body.Close()
	if sysResp.StatusCode != http.StatusOK || !sysStatus.MockMode || sysStatus.Version != Version {
		t.Fatalf("system/status = (%d, %+v)", sysResp.StatusCode, sysStatus)
	}

	// Verify WeCom push forwarder is wired end-to-end (/sms/push/wecom/status + /test)
	var wecomHits atomic.Int32
	mockWeCom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wecomHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	defer mockWeCom.Close()

	wcStatusReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/sms/push/wecom/status", nil)
	wcStatusReq.Header.Set("Authorization", "Bearer "+authRes.Token)
	wcStatusResp, err := client.Do(wcStatusReq)
	if err != nil {
		t.Fatalf("wecom status request failed: %v", err)
	}
	var wcStatusBody map[string]any
	_ = json.NewDecoder(wcStatusResp.Body).Decode(&wcStatusBody)
	_ = wcStatusResp.Body.Close()
	if wcStatusResp.StatusCode != http.StatusOK || wcStatusBody["enabled"] != false {
		t.Fatalf("wecom status = (%d, %v), want 200 enabled=false", wcStatusResp.StatusCode, wcStatusBody)
	}

	wcTestReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/sms/push/wecom/test",
		strings.NewReader(fmt.Sprintf(`{"webhookUrl":%q,"msgType":"markdown","deviceName":"UnitTest"}`, mockWeCom.URL+"/send?key=test1234")))
	wcTestReq.Header.Set("Authorization", "Bearer "+authRes.Token)
	wcTestReq.Header.Set("Content-Type", "application/json")
	wcTestResp, err := client.Do(wcTestReq)
	if err != nil {
		t.Fatalf("wecom test request failed: %v", err)
	}
	var wcTestBody map[string]any
	_ = json.NewDecoder(wcTestResp.Body).Decode(&wcTestBody)
	_ = wcTestResp.Body.Close()
	if wcTestResp.StatusCode != http.StatusOK || wcTestBody["ok"] != true || wecomHits.Load() != 1 {
		t.Fatalf("wecom test = (%d, %v, hits=%d)", wcTestResp.StatusCode, wcTestBody, wecomHits.Load())
	}
	client.CloseIdleConnections()

	// Graceful shutdown
	cancel()
	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("daemon exited with error on cancel: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("daemon did not shut down cleanly within 5s")
	}
}
