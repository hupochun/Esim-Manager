package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"esim-manager/internal/config"
	"esim-manager/internal/domain"
)

type fakeWeComPusher struct {
	mu            sync.Mutex
	cfg           config.WeComPushConfig
	updateCount   int
	sentCount     int64
	failedCount   int64
	lastSuccessAt *time.Time
	lastError     string
	lastErrorAt   *time.Time

	lastTestCfg config.WeComPushConfig
	testErrCode int
	testErrMsg  string
	testLatency int64
	testErr     error
}

func (f *fakeWeComPusher) UpdateConfig(cfg config.WeComPushConfig) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cfg = cfg.Clone()
	f.updateCount++
}

func (f *fakeWeComPusher) StatusSnapshot() (bool, bool, int64, int64, *time.Time, string, *time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var succCopy, errCopy *time.Time
	if f.lastSuccessAt != nil {
		ts := *f.lastSuccessAt
		succCopy = &ts
	}
	if f.lastErrorAt != nil {
		ts := *f.lastErrorAt
		errCopy = &ts
	}
	return f.cfg.Enabled, strings.TrimSpace(f.cfg.WebhookURL) != "", f.sentCount, f.failedCount, succCopy, f.lastError, errCopy
}

func (f *fakeWeComPusher) SendTest(_ context.Context, effectiveCfg config.WeComPushConfig) (int, string, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastTestCfg = effectiveCfg.Clone()
	if f.testErr != nil {
		return f.testErrCode, f.testErrMsg, f.testLatency, f.testErr
	}
	return f.testErrCode, f.testErrMsg, f.testLatency, nil
}

func newWeComTestEnv(t *testing.T, wecom WeComPusher) (*testEnv, string, string, *http.Cookie) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.DefaultConfig()
	cfg.RuntimeDir = dir
	cfg.TLS.CertFile = filepath.Join(dir, "data", "server.crt")
	cfg.TLS.KeyFile = filepath.Join(dir, "data", "server.key")

	pw := "WeComTestPass!2026"
	hash, err := config.HashPasswordWithIterations(pw, 10_000)
	if err != nil {
		t.Fatalf("HashPasswordWithIterations: %v", err)
	}
	cfg.Auth.PasswordHash = hash
	if err := cfg.EnsureSessionSecret(); err != nil {
		t.Fatalf("EnsureSessionSecret: %v", err)
	}
	if err := config.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	bus := domain.NewInMemoryEventBus(32)
	srv, err := NewServer(Options{
		Config:             &cfg,
		ConfigPath:         cfgPath,
		SMS:                newFakeSmsService(bus),
		Events:             bus,
		WeCom:              wecom,
		PasswordIterations: 10_000,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		ts.Close()
	})

	env := &testEnv{
		t:        t,
		dir:      dir,
		cfgPath:  cfgPath,
		srv:      srv,
		ts:       ts,
		bus:      bus,
		password: pw,
	}
	token, csrf, cookie := env.login(t)
	return env, token, csrf, cookie
}

func TestWeComSettingsRedactionHotReloadAndPersistence(t *testing.T) {
	pusher := &fakeWeComPusher{}
	env, token, _, _ := newWeComTestEnv(t, pusher)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	secretKey := "super-secret-wecom-token-9876"
	rawWebhook := "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=" + secretKey

	// 1. Save initial WeCom config via PUT /api/v1/settings
	resp, rawBytes, data := env.doJSON(http.MethodPut, "/api/v1/settings", map[string]any{
		"wecomPush": map[string]any{
			"enabled":             true,
			"webhookUrl":          rawWebhook,
			"msgType":             "text",
			"includeSimInfo":      true,
			"deviceName":          "Meizu 18 Pro",
			"mentionedList":       []string{"@all"},
			"mentionedMobileList": []string{"13800138000"},
			"filterKeywords":      []string{"验证码", "OTP"},
			"retryCount":          4,
		},
	}, authHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /settings wecomPush status=%d body=%s", resp.StatusCode, string(rawBytes))
	}
	// Secret key MUST NEVER appear in API response!
	if strings.Contains(string(rawBytes), secretKey) {
		t.Fatalf("PUT /settings leaked raw webhook secret in response: %s", string(rawBytes))
	}
	wcView, _ := data["wecomPush"].(map[string]any)
	if wcView == nil || wcView["enabled"] != true || wcView["webhookConfigured"] != true {
		t.Fatalf("unexpected wecomPush view: %v", wcView)
	}
	if masked, _ := wcView["webhookUrlMasked"].(string); !strings.HasSuffix(masked, "****9876") {
		t.Fatalf("webhookUrlMasked = %q, want suffix ****9876", masked)
	}

	// Verify live hot-reload notified WeComPusher immediately
	pusher.mu.Lock()
	gotCfg := pusher.cfg.Clone()
	gotUpdates := pusher.updateCount
	pusher.mu.Unlock()
	if gotUpdates != 1 || !gotCfg.Enabled || gotCfg.WebhookURL != rawWebhook || gotCfg.MsgType != "text" || gotCfg.RetryCount != 4 {
		t.Fatalf("live UpdateConfig mismatch: count=%d cfg=%+v", gotUpdates, gotCfg)
	}

	// Verify persisted to config.json on disk
	diskBytes, err := os.ReadFile(env.cfgPath)
	if err != nil {
		t.Fatalf("ReadFile(config.json): %v", err)
	}
	if !strings.Contains(string(diskBytes), secretKey) {
		t.Fatalf("expected raw webhookUrl persisted to 0600 config.json")
	}

	// 2. GET /api/v1/settings redacts webhookUrl
	getResp, getRaw, getData := env.doJSON(http.MethodGet, "/api/v1/settings", nil, authHdr)
	if getResp.StatusCode != http.StatusOK || strings.Contains(string(getRaw), secretKey) {
		t.Fatalf("GET /settings failed or leaked secret: status=%d body=%s", getResp.StatusCode, string(getRaw))
	}
	getWC, _ := getData["wecomPush"].(map[string]any)
	if getWC["webhookConfigured"] != true || getWC["deviceName"] != "Meizu 18 Pro" {
		t.Fatalf("GET /settings wecomPush mismatch: %v", getWC)
	}

	// 3. Partial PUT with blank webhookUrl preserves stored secret!
	updResp, updRaw, _ := env.doJSON(http.MethodPut, "/api/v1/settings", map[string]any{
		"wecomPush": map[string]any{
			"webhookUrl": "",
			"deviceName": "Backup Phone",
			"msgType":    "markdown",
		},
	}, authHdr)
	if updResp.StatusCode != http.StatusOK {
		t.Fatalf("partial PUT /settings failed: %d %s", updResp.StatusCode, string(updRaw))
	}
	pusher.mu.Lock()
	preservedURL := pusher.cfg.WebhookURL
	preservedName := pusher.cfg.DeviceName
	pusher.mu.Unlock()
	if preservedURL != rawWebhook || preservedName != "Backup Phone" {
		t.Fatalf("blank webhookUrl should preserve existing URL: url=%q name=%q", preservedURL, preservedName)
	}

	// 4. Enabling with clearWebhook=true must fail validation (400)
	badClearResp, _, _ := env.doJSON(http.MethodPut, "/api/v1/settings", map[string]any{
		"wecomPush": map[string]any{
			"enabled":      true,
			"clearWebhook": true,
		},
	}, authHdr)
	if badClearResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("enabled=true + clearWebhook=true status = %d, want 400", badClearResp.StatusCode)
	}

	// 5. Disabling with clearWebhook=true clears stored secret
	okClearResp, _, clearData := env.doJSON(http.MethodPut, "/api/v1/settings", map[string]any{
		"wecomPush": map[string]any{
			"enabled":      false,
			"clearWebhook": true,
		},
	}, authHdr)
	if okClearResp.StatusCode != http.StatusOK {
		t.Fatalf("enabled=false + clearWebhook=true status = %d, want 200", okClearResp.StatusCode)
	}
	clearWC, _ := clearData["wecomPush"].(map[string]any)
	if clearWC["webhookConfigured"] != false {
		t.Fatalf("expected webhookConfigured=false after clearWebhook, got %v", clearWC)
	}
}

func TestWeComStatusAndTestEndpoints(t *testing.T) {
	now := time.Date(2026, 12, 4, 3, 55, 0, 0, time.UTC)
	pusher := &fakeWeComPusher{
		sentCount:     12,
		failedCount:   1,
		lastSuccessAt: &now,
		lastError:     "temporary timeout",
		lastErrorAt:   &now,
		testErrCode:   0,
		testErrMsg:    "ok",
		testLatency:   87,
	}
	env, token, csrf, cookie := newWeComTestEnv(t, pusher)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	// Unauthenticated requests -> 401
	if r, _, _ := env.doJSON(http.MethodGet, "/api/v1/sms/push/wecom/status", nil, nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/sms/push/wecom/test", map[string]any{}, nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth test = %d, want 401", r.StatusCode)
	}

	// Cookie POST without CSRF -> 403
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/sms/push/wecom/test", map[string]any{}, map[string]string{
		"Origin": env.ts.URL,
	}, cookie); r.StatusCode != http.StatusForbidden {
		t.Fatalf("cookie test without CSRF = %d, want 403", r.StatusCode)
	}

	// Non-object body -> 400
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/sms/push/wecom/test", "[]", authHdr); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("non-object body test = %d, want 400", r.StatusCode)
	}

	// Test with no saved URL and no override URL -> 400
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/sms/push/wecom/test", map[string]any{}, authHdr); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty webhook test = %d, want 400", r.StatusCode)
	}

	// Test with unsaved webhookUrl override (BEFORE saving!) succeeds with cookie + CSRF
	unsavedURL := "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=unsaved-key-1234"
	testResp, rawTest, testData := env.doJSON(http.MethodPost, "/api/v1/sms/push/wecom/test", map[string]any{
		"webhookUrl":    unsavedURL,
		"msgType":       "text",
		"deviceName":    "Pre-Save Test",
		"mentionedList": []string{"@all"},
	}, map[string]string{
		"Origin":              env.ts.URL,
		config.CSRFHeaderName: csrf,
	}, cookie)
	if testResp.StatusCode != http.StatusOK {
		t.Fatalf("unsaved test push failed: status=%d body=%s", testResp.StatusCode, string(rawTest))
	}
	if testData["ok"] != true || int(testData["errcode"].(float64)) != 0 || testData["errmsg"] != "ok" || int(testData["latencyMs"].(float64)) != 87 {
		t.Fatalf("unexpected test push response: %v", testData)
	}
	pusher.mu.Lock()
	sentTestCfg := pusher.lastTestCfg.Clone()
	pusher.mu.Unlock()
	if sentTestCfg.WebhookURL != unsavedURL || sentTestCfg.MsgType != "text" || sentTestCfg.DeviceName != "Pre-Save Test" || len(sentTestCfg.MentionedList) != 1 || sentTestCfg.MentionedList[0] != "@all" {
		t.Fatalf("unexpected effective config passed to SendTest: %+v", sentTestCfg)
	}

	// Invalid msgType or scheme -> 400
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/sms/push/wecom/test", map[string]any{
		"webhookUrl": unsavedURL,
		"msgType":    "html",
	}, authHdr); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid msgType test = %d, want 400", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/sms/push/wecom/test", map[string]any{
		"webhookUrl": "ftp://example.com/hook",
	}, authHdr); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid scheme test = %d, want 400", r.StatusCode)
	}

	// Save webhook via PUT /settings, then test with empty body {} -> uses saved webhook!
	savedURL := "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=saved-key-5678"
	if r, b, _ := env.doJSON(http.MethodPut, "/api/v1/settings", map[string]any{
		"wecomPush": map[string]any{
			"enabled":    true,
			"webhookUrl": savedURL,
			"msgType":    "markdown",
			"deviceName": "Saved Phone",
		},
	}, authHdr); r.StatusCode != http.StatusOK {
		t.Fatalf("save settings failed: %d %s", r.StatusCode, string(b))
	}

	// Status endpoint returns live metrics from WeComPusher
	stResp, _, stData := env.doJSON(http.MethodGet, "/api/v1/sms/push/wecom/status", nil, authHdr)
	if stResp.StatusCode != http.StatusOK {
		t.Fatalf("GET wecom status = %d", stResp.StatusCode)
	}
	if stData["enabled"] != true || stData["webhookConfigured"] != true || int(stData["sentCount"].(float64)) != 12 || int(stData["failedCount"].(float64)) != 1 || stData["lastError"] != "temporary timeout" {
		t.Fatalf("unexpected status payload: %v", stData)
	}

	// Test push with empty body uses saved URL
	savedTestResp, _, _ := env.doJSON(http.MethodPost, "/api/v1/sms/push/wecom/test", map[string]any{}, authHdr)
	if savedTestResp.StatusCode != http.StatusOK {
		t.Fatalf("saved-URL test push status = %d, want 200", savedTestResp.StatusCode)
	}
	pusher.mu.Lock()
	usedSavedURL := pusher.lastTestCfg.WebhookURL
	pusher.mu.Unlock()
	if usedSavedURL != savedURL {
		t.Fatalf("SendTest used %q, want saved %q", usedSavedURL, savedURL)
	}

	// Propagate structured AppError from WeCom failure (e.g. non-zero errcode -> 502/503)
	pusher.mu.Lock()
	pusher.testErrCode = 93000
	pusher.testErrMsg = "invalid webhook url"
	pusher.testErr = domain.NewError(domain.ErrSMDP, "WECOM_WEBHOOK_ERROR", "WeCom error 93000: invalid webhook url")
	pusher.mu.Unlock()
	failResp, _, failBody := env.doJSON(http.MethodPost, "/api/v1/sms/push/wecom/test", map[string]any{}, authHdr)
	if failResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("WeCom upstream AppError status = %d, want 502 (%v)", failResp.StatusCode, failBody)
	}
	errObj, _ := failBody["error"].(map[string]any)
	if !strings.Contains(errObj["message"].(string), "93000") {
		t.Fatalf("expected WeCom errcode in error message, got %v", errObj)
	}

	// Plain error with errcode/errmsg wraps cleanly into structured JSON error
	pusher.mu.Lock()
	pusher.testErr = errors.New("upstream rejected")
	pusher.mu.Unlock()
	plainFailResp, _, plainFailBody := env.doJSON(http.MethodPost, "/api/v1/sms/push/wecom/test", map[string]any{}, authHdr)
	if plainFailResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("plain WeCom error status = %d, want 503 (%v)", plainFailResp.StatusCode, plainFailBody)
	}
	var envCheck ErrorEnvelope
	rawPlain, _ := json.Marshal(plainFailBody)
	_ = json.Unmarshal(rawPlain, &envCheck)
	if !strings.Contains(envCheck.Error.Message, "93000") {
		t.Fatalf("expected errcode 93000 in wrapped error message, got %+v", envCheck)
	}
}

func TestWeComNilPusherFallbackBehavior(t *testing.T) {
	env, token, _, _ := newWeComTestEnv(t, nil)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	// Status works gracefully from config even when WeComPusher is nil
	stResp, _, stData := env.doJSON(http.MethodGet, "/api/v1/sms/push/wecom/status", nil, authHdr)
	if stResp.StatusCode != http.StatusOK || stData["enabled"] != false || stData["webhookConfigured"] != false {
		t.Fatalf("nil-pusher status = (%d, %v)", stResp.StatusCode, stData)
	}

	// Test returns 503 SERVICE_UNAVAILABLE when WeComPusher is nil (after validating URL)
	testResp, _, _ := env.doJSON(http.MethodPost, "/api/v1/sms/push/wecom/test", map[string]any{
		"webhookUrl": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-1234",
	}, authHdr)
	if testResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("nil-pusher test status = %d, want 503", testResp.StatusCode)
	}
}
