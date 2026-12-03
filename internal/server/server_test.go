package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"esim-manager/internal/config"
	"esim-manager/internal/domain"
)

type testEnv struct {
	t        *testing.T
	dir      string
	cfgPath  string
	srv      *Server
	ts       *httptest.Server
	bus      *domain.InMemoryEventBus
	euicc    *fakeEuiccService
	sms      *fakeSmsService
	calls    *fakeCallService
	mockCtrl *fakeMockControl
	password string
}

func newTestEnv(t *testing.T, mockMode bool) *testEnv {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.DefaultConfig()
	cfg.RuntimeDir = dir
	cfg.TLS.CertFile = filepath.Join(dir, "data", "server.crt")
	cfg.TLS.KeyFile = filepath.Join(dir, "data", "server.key")
	cfg.TrustedProxies = []string{"10.99.0.0/16"}

	pw := "InitialTestPass!2026"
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

	bus := domain.NewInMemoryEventBus(64)
	euicc := newFakeEuiccService(bus)
	sms := newFakeSmsService(bus)
	calls := newFakeCallService(bus)
	mockCtrl := &fakeMockControl{sms: sms, calls: calls, bus: bus}

	var mockSvc domain.MockControlService
	if mockMode {
		mockSvc = mockCtrl
	}

	srv, err := NewServer(Options{
		Config:             &cfg,
		ConfigPath:         cfgPath,
		Euicc:              euicc,
		SMS:                sms,
		Calls:              calls,
		Events:             bus,
		Mock:               mockSvc,
		PasswordIterations: 10_000,
		System: SystemMetadata{
			Version:     "v0.1.0-test",
			MockMode:    mockMode,
			RootManager: domain.RootManagerKernelSU,
			Arch:        "arm64",
			AndroidABI:  "arm64-v8a",
			AndroidAPI:  34,
			StartedAt:   time.Now().Add(-42 * time.Second),
		},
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

	return &testEnv{
		t:        t,
		dir:      dir,
		cfgPath:  cfgPath,
		srv:      srv,
		ts:       ts,
		bus:      bus,
		euicc:    euicc,
		sms:      sms,
		calls:    calls,
		mockCtrl: mockCtrl,
		password: pw,
	}
}

func (e *testEnv) doJSON(method, path string, body any, headers map[string]string, cookies ...*http.Cookie) (*http.Response, []byte, map[string]any) {
	e.t.Helper()
	var reader io.Reader
	if body != nil {
		switch b := body.(type) {
		case []byte:
			reader = bytes.NewReader(b)
		case string:
			reader = strings.NewReader(b)
		default:
			raw, err := json.Marshal(body)
			if err != nil {
				e.t.Fatalf("json.Marshal: %v", err)
			}
			reader = bytes.NewReader(raw)
		}
	}

	req, err := http.NewRequest(method, e.ts.URL+path, reader)
	if err != nil {
		e.t.Fatalf("http.NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("Do(%s %s): %v", method, path, err)
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(resp.Body)

	var decoded map[string]any
	_ = json.Unmarshal(respBytes, &decoded)
	return resp, respBytes, decoded
}

func (e *testEnv) login(t *testing.T) (token, csrf string, cookie *http.Cookie) {
	t.Helper()
	resp, _, data := e.doJSON(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"password": e.password,
	}, map[string]string{
		"Origin": e.ts.URL,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d, want 200 (data=%v)", resp.StatusCode, data)
	}
	token, _ = data["token"].(string)
	csrf, _ = data["csrfToken"].(string)
	for _, c := range resp.Cookies() {
		if c.Name == config.SessionCookieName {
			cookie = c
		}
	}
	if token == "" || csrf == "" || cookie == nil {
		t.Fatalf("incomplete login response: token=%q csrf=%q cookie=%v", token, csrf, cookie)
	}
	return token, csrf, cookie
}

func TestSecurityHeadersEmbeddedSPAAndMethodNotAllowed(t *testing.T) {
	env := newTestEnv(t, true)

	// 1. Public health + security headers
	resp, _, data := env.doJSON(http.MethodGet, "/api/v1/health", nil, nil)
	if resp.StatusCode != http.StatusOK || data["status"] != "ok" || data["mockMode"] != true {
		t.Fatalf("health = (%d, %v)", resp.StatusCode, data)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options: nosniff")
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options: DENY")
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("missing CSP header: %q", resp.Header.Get("Content-Security-Policy"))
	}

	// 2. Embedded SPA root + client-side fallback + missing asset 404
	rootResp, rootBody, _ := env.doJSON(http.MethodGet, "/", nil, nil)
	if rootResp.StatusCode != http.StatusOK || !strings.Contains(string(rootBody), "Esim-Manager") {
		t.Fatalf("GET / failed: status=%d body=%s", rootResp.StatusCode, string(rootBody))
	}
	idxResp, idxBody, _ := env.doJSON(http.MethodGet, "/index.html", nil, nil)
	if idxResp.StatusCode != http.StatusOK || !strings.Contains(string(idxBody), "Esim-Manager") {
		t.Fatalf("GET /index.html failed: status=%d", idxResp.StatusCode)
	}
	spaFallback, spaBody, _ := env.doJSON(http.MethodGet, "/esim/channels", nil, nil)
	if spaFallback.StatusCode != http.StatusOK || !bytes.Equal(spaBody, rootBody) || !strings.Contains(string(spaBody), "Esim-Manager") {
		t.Fatalf("SPA fallback failed: status=%d bodyLen=%d rootLen=%d", spaFallback.StatusCode, len(spaBody), len(rootBody))
	}
	missingAsset, _, _ := env.doJSON(http.MethodGet, "/assets/nonexistent.js", nil, nil)
	if missingAsset.StatusCode != http.StatusNotFound {
		t.Fatalf("missing .js asset status = %d, want 404", missingAsset.StatusCode)
	}

	// 3. API 405 Method Not Allowed vs 404 Not Found
	wrongMethod, _, errMap := env.doJSON(http.MethodDelete, "/api/v1/health", nil, nil)
	if wrongMethod.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE /api/v1/health status = %d, want 405", wrongMethod.StatusCode)
	}
	if !strings.Contains(wrongMethod.Header.Get("Allow"), "GET") {
		t.Fatalf("Allow header = %q, expected GET", wrongMethod.Header.Get("Allow"))
	}
	if _, ok := errMap["error"].(map[string]any); !ok {
		t.Fatalf("expected structured error envelope on 405, got %v", errMap)
	}

	notFoundAPI, _, nfMap := env.doJSON(http.MethodGet, "/api/v1/does-not-exist", nil, nil)
	if notFoundAPI.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown API route status = %d, want 404 (%v)", notFoundAPI.StatusCode, nfMap)
	}
}

func TestAuthCSRFOriginRateLimitLoopbackNonceAndTrustedProxy(t *testing.T) {
	env := newTestEnv(t, true)

	// Unauthenticated protected endpoint -> 401
	unauth, _, _ := env.doJSON(http.MethodGet, "/api/v1/system/status", nil, nil)
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", unauth.StatusCode)
	}

	// Forged Origin on login -> 403
	badLoginOrigin, _, _ := env.doJSON(http.MethodPost, "/api/v1/auth/login", map[string]any{"password": env.password}, map[string]string{
		"Origin": "https://evil.example.com",
	})
	if badLoginOrigin.StatusCode != http.StatusForbidden {
		t.Fatalf("forged Origin login = %d, want 403", badLoginOrigin.StatusCode)
	}

	// Rate limit: 5 failures -> 401; 6th attempt -> 429 + Retry-After + structured retryAfterSec
	for i := 0; i < 5; i++ {
		r, _, _ := env.doJSON(http.MethodPost, "/api/v1/auth/login", map[string]any{"password": "wrong"}, nil)
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("failure #%d status = %d, want 401", i+1, r.StatusCode)
		}
	}
	rlResp, _, rlBody := env.doJSON(http.MethodPost, "/api/v1/auth/login", map[string]any{"password": "wrong"}, nil)
	if rlResp.StatusCode != http.StatusTooManyRequests || rlResp.Header.Get("Retry-After") == "" {
		t.Fatalf("6th attempt = (%d, Retry-After=%q), want 429", rlResp.StatusCode, rlResp.Header.Get("Retry-After"))
	}
	errObj, _ := rlBody["error"].(map[string]any)
	if errObj["code"] != string(domain.CodeRateLimited) {
		t.Fatalf("rate-limit error code = %v, want %s", errObj["code"], domain.CodeRateLimited)
	}

	// Reset rate limiter for subsequent auth checks
	env.srv.RateLimiter().Reset("127.0.0.1")

	token, csrf, cookie := env.login(t)
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("insecure cookie flags: %+v", cookie)
	}

	// Trusted proxy X-Forwarded-Proto: https sets Secure cookie flag
	rec := httptest.NewRecorder()
	reqProxy := httptest.NewRequest(http.MethodPost, "http://esim.internal/api/v1/auth/login", strings.NewReader(`{"password":"`+env.password+`"}`))
	reqProxy.RemoteAddr = "10.99.1.5:40000"
	reqProxy.Header.Set("X-Forwarded-For", "198.51.100.77")
	reqProxy.Header.Set("X-Forwarded-Proto", "https")
	env.srv.Handler().ServeHTTP(rec, reqProxy)
	if rec.Code != http.StatusOK {
		t.Fatalf("trusted proxy login = %d, body=%s", rec.Code, rec.Body.String())
	}
	proxyCookies := rec.Result().Cookies()
	if len(proxyCookies) == 0 || !proxyCookies[0].Secure {
		t.Fatalf("expected Secure=true cookie behind trusted HTTPS proxy, got %+v", proxyCookies)
	}

	// Cookie auth on state-changing POST:
	// - missing CSRF -> 403
	noCSRF, _, _ := env.doJSON(http.MethodPost, "/api/v1/sms/segments/preview", map[string]any{"body": "hi"}, map[string]string{
		"Origin": env.ts.URL,
	}, cookie)
	if noCSRF.StatusCode != http.StatusForbidden {
		t.Fatalf("cookie POST without X-CSRF-Token = %d, want 403", noCSRF.StatusCode)
	}
	// - wrong Origin -> 403
	badOrig, _, _ := env.doJSON(http.MethodPost, "/api/v1/sms/segments/preview", map[string]any{"body": "hi"}, map[string]string{
		"Origin":              "https://evil.example.com",
		config.CSRFHeaderName: csrf,
	}, cookie)
	if badOrig.StatusCode != http.StatusForbidden {
		t.Fatalf("cookie POST with bad Origin = %d, want 403", badOrig.StatusCode)
	}
	// - valid Origin + X-CSRF-Token -> 200
	okCookie, _, _ := env.doJSON(http.MethodPost, "/api/v1/sms/segments/preview", map[string]any{"body": "hi"}, map[string]string{
		"Origin":              env.ts.URL,
		config.CSRFHeaderName: csrf,
	}, cookie)
	if okCookie.StatusCode != http.StatusOK {
		t.Fatalf("valid cookie POST = %d, want 200", okCookie.StatusCode)
	}

	// Bearer token client works cleanly without Origin or X-CSRF-Token
	okBearer, _, _ := env.doJSON(http.MethodPost, "/api/v1/sms/segments/preview", map[string]any{"body": "hi"}, map[string]string{
		"Authorization": "Bearer " + token,
	})
	if okBearer.StatusCode != http.StatusOK {
		t.Fatalf("Bearer POST = %d, want 200", okBearer.StatusCode)
	}

	// ?token= query parameter MUST NOT be accepted on regular REST endpoints
	qDisallowed, _, _ := env.doJSON(http.MethodGet, "/api/v1/system/status?token="+token, nil, nil)
	if qDisallowed.StatusCode != http.StatusUnauthorized {
		t.Fatalf("REST endpoint with ?token= = %d, want 401", qDisallowed.StatusCode)
	}

	// Loopback local-exchange:
	// - non-loopback peer IP rejected with 403 even if X-Forwarded-For claims 127.0.0.1!
	nonce, err := env.srv.NonceStore().Issue(time.Minute)
	if err != nil {
		t.Fatalf("Issue nonce: %v", err)
	}
	recNonLoop := httptest.NewRecorder()
	reqNonLoop := httptest.NewRequest(http.MethodPost, "http://192.168.1.10:8765/api/v1/auth/local-exchange",
		strings.NewReader(`{"nonce":"`+nonce+`"}`))
	reqNonLoop.RemoteAddr = "192.168.1.50:55555"
	reqNonLoop.Header.Set("X-Forwarded-For", "127.0.0.1")
	env.srv.Handler().ServeHTTP(recNonLoop, reqNonLoop)
	if recNonLoop.Code != http.StatusForbidden {
		t.Fatalf("non-loopback local-exchange = %d, want 403", recNonLoop.Code)
	}

	// - loopback peer IP succeeds once, replay fails with 401
	ex1, _, exData := env.doJSON(http.MethodPost, "/api/v1/auth/local-exchange", map[string]any{"nonce": nonce}, nil)
	if ex1.StatusCode != http.StatusOK || exData["token"] == "" {
		t.Fatalf("loopback local-exchange = (%d, %v), want 200", ex1.StatusCode, exData)
	}
	ex2, _, _ := env.doJSON(http.MethodPost, "/api/v1/auth/local-exchange", map[string]any{"nonce": nonce}, nil)
	if ex2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed nonce local-exchange = %d, want 401", ex2.StatusCode)
	}
}

func TestAllRESTEndpointsAndStructuredErrorEnvelopes(t *testing.T) {
	env := newTestEnv(t, true)
	token, _, _ := env.login(t)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	// Non-object JSON payloads return 400 (never 500)
	for _, raw := range []string{"[]", "null", "123", `"hello"`, "true"} {
		r, _, _ := env.doJSON(http.MethodPost, "/api/v1/sms/send", raw, authHdr)
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST /api/v1/sms/send with %s = %d, want 400", raw, r.StatusCode)
		}
	}

	// System status & Settings
	stResp, _, stData := env.doJSON(http.MethodGet, "/api/v1/system/status", nil, authHdr)
	if stResp.StatusCode != http.StatusOK || stData["rootManager"] != "KernelSU" {
		t.Fatalf("system/status = (%d, %v)", stResp.StatusCode, stData)
	}

	getSetResp, _, setView := env.doJSON(http.MethodGet, "/api/v1/settings", nil, authHdr)
	if getSetResp.StatusCode != http.StatusOK || setView["passwordInitialized"] != true {
		t.Fatalf("GET settings = (%d, %v)", getSetResp.StatusCode, setView)
	}
	putSetResp, _, putView := env.doJSON(http.MethodPut, "/api/v1/settings", map[string]any{
		"bindAddress":                      "127.0.0.1",
		"port":                             9090,
		"autoSendNotifications":            false,
		"autoDeleteNotificationsAfterSend": true,
		"customIsdrAids":                   []string{"a0000005591010ffffffff8900000100"},
	}, authHdr)
	if putSetResp.StatusCode != http.StatusOK || putView["listenAddr"] != "127.0.0.1:9090" {
		t.Fatalf("PUT settings = (%d, %v)", putSetResp.StatusCode, putView)
	}
	env.euicc.mu.Lock()
	polUpdated := env.euicc.autoNotifPolicyUpdated
	polSend := env.euicc.autoSendNotif
	polDel := env.euicc.autoDeleteNotifAfter
	env.euicc.mu.Unlock()
	if !polUpdated || polSend != false || polDel != true {
		t.Fatalf("expected live auto-notification policy propagation (false, true), got updated=%v (%v, %v)", polUpdated, polSend, polDel)
	}

	// eUICC endpoints
	if r, _, d := env.doJSON(http.MethodGet, "/api/v1/euicc/channels", nil, authHdr); r.StatusCode != 200 || len(d["channels"].([]any)) != 1 {
		t.Fatalf("channels failed: %d %v", r.StatusCode, d)
	}
	if r, _, _ := env.doJSON(http.MethodGet, "/api/v1/euicc/compatibility", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("compatibility failed: %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodGet, "/api/v1/euicc/channels/slot-0/info", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("chip info failed: %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPut, "/api/v1/euicc/channels/slot-0/default-dp", map[string]any{"smdpAddress": "dp.test.com"}, authHdr); r.StatusCode != 200 {
		t.Fatalf("default-dp failed: %d", r.StatusCode)
	}
	_, _, profFilt := env.doJSON(http.MethodGet, "/api/v1/euicc/channels/slot-0/profiles?unfiltered=false", nil, authHdr)
	_, _, profUnfilt := env.doJSON(http.MethodGet, "/api/v1/euicc/channels/slot-0/profiles?unfiltered=true", nil, authHdr)
	if len(profFilt["profiles"].([]any)) != 1 || len(profUnfilt["profiles"].([]any)) != 2 {
		t.Fatalf("profile unfiltered toggle mismatch: filt=%v unfilt=%v", profFilt, profUnfilt)
	}
	if r, _, ac := env.doJSON(http.MethodPost, "/api/v1/euicc/activation-code/parse", map[string]any{"raw": "LPA:1$smdp.example.com$M1$$1"}, authHdr); r.StatusCode != 200 || ac["confCodeRequired"] != true {
		t.Fatalf("parse activation code = (%d, %v)", r.StatusCode, ac)
	}

	// Structured SM-DP+ (502 + subjectCode/reasonCode) & APDU (502 + sw1/sw2) errors
	smdpResp, _, smdpErr := env.doJSON(http.MethodPost, "/api/v1/euicc/channels/slot-0/download/initiate", map[string]any{
		"smdpAddress": "smdp.example.com", "matchingId": "SMDP-FAIL",
	}, authHdr)
	if smdpResp.StatusCode != http.StatusBadGateway || smdpErr["error"].(map[string]any)["subjectCode"] != "8.2.6" {
		t.Fatalf("SMDP error = (%d, %v)", smdpResp.StatusCode, smdpErr)
	}
	apduResp, _, apduErr := env.doJSON(http.MethodPost, "/api/v1/euicc/channels/slot-0/download/initiate", map[string]any{
		"smdpAddress": "smdp.example.com", "matchingId": "APDU-FAIL",
	}, authHdr)
	if apduResp.StatusCode != http.StatusBadGateway || int(apduErr["error"].(map[string]any)["sw1"].(float64)) != 0x6A {
		t.Fatalf("APDU error = (%d, %v)", apduResp.StatusCode, apduErr)
	}

	// Initiate -> Confirm & Initiate -> Cancel
	initResp, _, initData := env.doJSON(http.MethodPost, "/api/v1/euicc/channels/slot-0/download/initiate", map[string]any{
		"smdpAddress": "smdp.example.com", "matchingId": "M-OK",
	}, authHdr)
	if initResp.StatusCode != 200 {
		t.Fatalf("initiate download = %d", initResp.StatusCode)
	}
	confResp, _, confData := env.doJSON(http.MethodPost, "/api/v1/euicc/download/"+initData["sessionId"].(string)+"/confirm", map[string]any{
		"confirm": true,
	}, authHdr)
	if confResp.StatusCode != 200 || confData["status"] != "installed" {
		t.Fatalf("confirm download = (%d, %v)", confResp.StatusCode, confData)
	}

	init2, _, initData2 := env.doJSON(http.MethodPost, "/api/v1/euicc/channels/slot-0/download/initiate", map[string]any{
		"smdpAddress": "smdp.example.com", "matchingId": "M-CANCEL",
	}, authHdr)
	if init2.StatusCode != 200 {
		t.Fatal(init2.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/euicc/download/"+initData2["sessionId"].(string)+"/cancel", map[string]any{"reason": nil}, authHdr); r.StatusCode != 200 {
		t.Fatalf("cancel download = %d", r.StatusCode)
	}

	// SM-DS, profile lifecycle, PPR 422, nickname UTF-8 >64B check, notifications, memory reset, diagnostics, ISD-R
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/euicc/channels/slot-0/smds/discover", map[string]any{}, authHdr); r.StatusCode != 200 {
		t.Fatalf("smds discover = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/euicc/channels/slot-0/profiles/8901/enable", map[string]any{"portId": 0}, authHdr); r.StatusCode != 200 {
		t.Fatalf("enable = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/euicc/channels/slot-0/profiles/ppr1-locked/disable", map[string]any{"force": false}, authHdr); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("PPR1 disable = %d, want 422", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodDelete, "/api/v1/euicc/channels/slot-0/profiles/enabled-profile", nil, authHdr); r.StatusCode != http.StatusConflict {
		t.Fatalf("delete enabled profile = %d, want 409", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodDelete, "/api/v1/euicc/channels/slot-0/profiles/8902", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("delete disabled profile = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPatch, "/api/v1/euicc/channels/slot-0/profiles/8901/nickname", map[string]any{"nickname": strings.Repeat("你", 22)}, authHdr); r.StatusCode != 400 {
		t.Fatalf("66-byte UTF-8 nickname = %d, want 400", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPatch, "/api/v1/euicc/channels/slot-0/profiles/8901/nickname", map[string]any{"nickname": "Work"}, authHdr); r.StatusCode != 200 {
		t.Fatalf("valid nickname = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodGet, "/api/v1/euicc/channels/slot-0/notifications", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("notifications list = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/euicc/channels/slot-0/notifications/1/process", map[string]any{"removeAfter": true}, authHdr); r.StatusCode != 200 {
		t.Fatalf("notification process = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/euicc/channels/slot-0/notifications/process-all", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("notifications process-all = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodDelete, "/api/v1/euicc/channels/slot-0/notifications/1", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("notification delete = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/euicc/channels/slot-0/memory-reset", map[string]any{"resetOptions": 1, "confirmEidSuffix": "0000"}, authHdr); r.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong EID memory-reset = %d, want 403", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/euicc/channels/slot-0/memory-reset", map[string]any{"resetOptions": map[string]any{"deleteOperationalProfiles": true}, "confirmEidSuffix": "678901"}, authHdr); r.StatusCode != 200 {
		t.Fatalf("valid memory-reset = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodGet, "/api/v1/euicc/channels/slot-0/apdu-log?limit=10", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("apdu-log = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodGet, "/api/v1/euicc/channels/slot-0/diagnostics/export", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("diagnostics export = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPut, "/api/v1/euicc/isdr-aids", `["A0000005591010FFFFFFFF8900000100"]`, authHdr); r.StatusCode != 200 {
		t.Fatalf("PUT isdr-aids array = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodGet, "/api/v1/euicc/isdr-aids", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("GET isdr-aids = %d", r.StatusCode)
	}

	// SMS endpoints
	if r, _, _ := env.doJSON(http.MethodGet, "/api/v1/sms/sims", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("sms sims = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodGet, "/api/v1/sms/conversations?limit=10", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("sms conversations = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodGet, "/api/v1/sms/threads/10", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("sms thread = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodGet, "/api/v1/sms/messages?box=invalid", nil, authHdr); r.StatusCode != 400 {
		t.Fatalf("sms invalid box = %d, want 400", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodGet, "/api/v1/sms/messages?box=inbox", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("sms messages = %d", r.StatusCode)
	}
	sendResp, _, sentMsg := env.doJSON(http.MethodPost, "/api/v1/sms/send", map[string]any{"to": "+15550999", "body": "Test SMS"}, authHdr)
	if sendResp.StatusCode != 200 || sentMsg["body"] != "Test SMS" {
		t.Fatalf("sms send = (%d, %v)", sendResp.StatusCode, sentMsg)
	}
	if r, _, _ := env.doJSON(http.MethodPatch, "/api/v1/sms/messages/1/read", map[string]any{"read": true}, authHdr); r.StatusCode != 200 {
		t.Fatalf("mark read = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPatch, "/api/v1/sms/threads/10/read", map[string]any{"read": true}, authHdr); r.StatusCode != 200 {
		t.Fatalf("mark thread read = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodDelete, "/api/v1/sms/messages/1", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("delete message = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodDelete, "/api/v1/sms/threads/10", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("delete thread = %d", r.StatusCode)
	}

	// Calls & Mock endpoints
	dialResp, _, dialData := env.doJSON(http.MethodPost, "/api/v1/calls/dial", map[string]any{"number": "+15552223333"}, authHdr)
	if dialResp.StatusCode != 200 {
		t.Fatalf("dial = %d", dialResp.StatusCode)
	}
	callID := dialData["callId"].(string)
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/mock/calls/"+callID+"/remote-answer", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("mock remote-answer = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/calls/"+callID+"/dtmf", map[string]any{"digit": "9"}, authHdr); r.StatusCode != 200 {
		t.Fatalf("dtmf = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/calls/"+callID+"/dtmf", map[string]any{"digit": "ZZ"}, authHdr); r.StatusCode != 400 {
		t.Fatalf("invalid dtmf = %d, want 400", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/calls/"+callID+"/control", map[string]any{"muted": true, "onHold": true}, authHdr); r.StatusCode != 200 {
		t.Fatalf("call control = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodGet, "/api/v1/calls/active", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("active calls = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodPost, "/api/v1/calls/"+callID+"/hangup", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("hangup = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodGet, "/api/v1/calls/history?type=incoming", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("call history string filter = %d", r.StatusCode)
	}
	if r, _, _ := env.doJSON(http.MethodDelete, "/api/v1/calls/history/1", nil, authHdr); r.StatusCode != 200 {
		t.Fatalf("delete call history = %d", r.StatusCode)
	}

	// Verify /api/v1/mock/* returns 404 when MockMode is false
	prodEnv := newTestEnv(t, false)
	prodTok, _, _ := prodEnv.login(t)
	mockDisabledResp, _, _ := prodEnv.doJSON(http.MethodPost, "/api/v1/mock/sms/receive",
		map[string]any{"from": "+1", "body": "x"},
		map[string]string{"Authorization": "Bearer " + prodTok})
	if mockDisabledResp.StatusCode != http.StatusNotFound {
		t.Fatalf("mock route with MockMode=false = %d, want 404", mockDisabledResp.StatusCode)
	}
}

func TestRealtimeWSSSEBinaryAudioAndImmediateSessionRevocation(t *testing.T) {
	env := newTestEnv(t, true)
	tokUser, _, _ := env.login(t)
	tokAdmin, _, _ := env.login(t)

	wsBase := "ws" + strings.TrimPrefix(env.ts.URL, "http")

	// Start an active call so we can open /api/v1/calls/{callId}/audio
	_, _, callData := env.doJSON(http.MethodPost, "/api/v1/mock/calls/incoming",
		map[string]any{"number": "+15558880000"},
		map[string]string{"Authorization": "Bearer " + tokAdmin})
	callID := callData["callId"].(string)
	env.doJSON(http.MethodPost, "/api/v1/calls/"+callID+"/answer", nil, map[string]string{"Authorization": "Bearer " + tokAdmin})

	// 1. Connect /api/v1/ws using ?token= query parameter fallback
	wsEvents, status, _, err := dialTestWS(wsBase+"/api/v1/ws?token="+tokUser, http.Header{"Origin": {env.ts.URL}})
	if err != nil || status != 101 {
		t.Fatalf("dial /api/v1/ws?token= failed: status=%d err=%v", status, err)
	}
	defer wsEvents.conn.Close()

	// 2. Connect /api/v1/events SSE using ?token= query parameter
	sseCtx, cancelSSE := context.WithCancel(context.Background())
	defer cancelSSE()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, env.ts.URL+"/api/v1/events?token="+tokUser, nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != 200 {
		t.Fatalf("SSE connect failed: %v", err)
	}
	defer sseResp.Body.Close()
	sseReader := bufio.NewReader(sseResp.Body)

	// 3. Connect binary PCM audio WebSocket /api/v1/calls/{callId}/audio
	wsAudio, statusAud, _, err := dialTestWS(wsBase+"/api/v1/calls/"+callID+"/audio", http.Header{
		"Authorization": {"Bearer " + tokUser},
		"Origin":        {env.ts.URL},
	})
	if err != nil || statusAud != 101 {
		t.Fatalf("dial audio WS failed: status=%d err=%v", statusAud, err)
	}
	defer wsAudio.conn.Close()

	// Read initial downlink greeting frame & test uplink->downlink PCM echo
	opGreet, greetBytes, err := wsAudio.readServerFrame(2 * time.Second)
	if err != nil || opGreet != WSOpcodeBinary {
		t.Fatalf("expected initial binary audio frame, got op=0x%x err=%v", opGreet, err)
	}
	greetFrame, err := domain.DecodeAudioFrame(greetBytes)
	if err != nil || greetFrame.Seq != 1 {
		t.Fatalf("DecodeAudioFrame(greet): frame=%+v err=%v", greetFrame, err)
	}

	uplink := domain.AudioFrame{
		Type:      domain.AudioFrameTypeUplink,
		Seq:       77,
		Timestamp: 98765,
		Payload:   []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06},
	}
	if err := wsAudio.writeMaskedFrame(true, WSOpcodeBinary, domain.EncodeAudioFrame(uplink)); err != nil {
		t.Fatalf("write uplink audio frame: %v", err)
	}
	opEcho, echoBytes, err := wsAudio.readServerFrame(2 * time.Second)
	if err != nil || opEcho != WSOpcodeBinary {
		t.Fatalf("read echoed audio frame: op=0x%x err=%v", opEcho, err)
	}
	echoFrame, err := domain.DecodeAudioFrame(echoBytes)
	if err != nil || echoFrame.Seq != 77 || echoFrame.Timestamp != 98765 || !bytes.Equal(echoFrame.Payload, uplink.Payload) {
		t.Fatalf("echoed audio frame mismatch: %+v err=%v", echoFrame, err)
	}

	// Trigger mock incoming SMS -> verify BOTH WS and SSE receive sms.received event!
	env.doJSON(http.MethodPost, "/api/v1/mock/sms/receive",
		map[string]any{"from": "+15557776666", "body": "Live event push!"},
		map[string]string{"Authorization": "Bearer " + tokAdmin})

	var wsEvt domain.Event
	if err := wsEvents.readJSON(2*time.Second, &wsEvt); err != nil {
		t.Fatalf("wsEvents.readJSON: %v", err)
	}
	if wsEvt.Topic != domain.TopicSmsReceived {
		t.Fatalf("wsEvt.Topic = %q, want %q", wsEvt.Topic, domain.TopicSmsReceived)
	}

	// Read SSE lines until data: line containing Live event push!
	foundSSE := false
	sseDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(sseDeadline) {
		line, rErr := sseReader.ReadString('\n')
		if rErr != nil {
			t.Fatalf("SSE read error before event: %v", rErr)
		}
		if strings.HasPrefix(line, "data: ") && strings.Contains(line, "Live event push!") {
			foundSSE = true
			break
		}
	}
	if !foundSSE {
		t.Fatalf("did not receive sms.received over SSE")
	}

	// 4. Test HAL_VOICE_PATH_ISOLATED returns HTTP 501 before WebSocket hijack!
	env.calls.setIsolatedHAL(true)
	_, statusIso, _, err := dialTestWS(wsBase+"/api/v1/calls/"+callID+"/audio", http.Header{
		"Authorization": {"Bearer " + tokAdmin},
		"Origin":        {env.ts.URL},
	})
	if err == nil || statusIso != http.StatusNotImplemented {
		t.Fatalf("isolated HAL audio WS status = %d, want 501 (err=%v)", statusIso, err)
	}
	env.calls.setIsolatedHAL(false)

	// 5. Logout tokUser -> immediately closes tokUser's WS and Audio WS with Close 1008 and ends SSE!
	logoutResp, _, _ := env.doJSON(http.MethodPost, "/api/v1/auth/logout", nil, map[string]string{
		"Authorization": "Bearer " + tokUser,
	})
	if logoutResp.StatusCode != 200 {
		t.Fatalf("logout = %d", logoutResp.StatusCode)
	}

	var dummy domain.Event
	errEvClose := wsEvents.readJSON(2*time.Second, &dummy)
	var closeErr *WSCloseError
	if !errors.As(errEvClose, &closeErr) || closeErr.Code != WSClosePolicyViolation {
		t.Fatalf("expected WSClosePolicyViolation (1008) on logged-out /ws, got %v", errEvClose)
	}

	opAudClose, audCloseBytes, err := wsAudio.readServerFrame(2 * time.Second)
	if err != nil || opAudClose != WSOpcodeClose || len(audCloseBytes) < 2 || binary.BigEndian.Uint16(audCloseBytes[:2]) != WSClosePolicyViolation {
		t.Fatalf("expected 1008 close on logged-out audio WS, got op=0x%x err=%v", opAudClose, err)
	}

	// 6. Password rotation invalidates tokAdmin and closes active WS with 1008
	wsAdmin, _, _, err := dialTestWS(wsBase+"/api/v1/ws", http.Header{
		"Authorization": {"Bearer " + tokAdmin},
		"Origin":        {env.ts.URL},
	})
	if err != nil {
		t.Fatalf("dial wsAdmin: %v", err)
	}
	defer wsAdmin.conn.Close()

	rotResp, _, _ := env.doJSON(http.MethodPost, "/api/v1/auth/change-password", map[string]any{
		"currentPassword": env.password,
		"newPassword":     "NewRotatedPass!2027",
	}, map[string]string{"Authorization": "Bearer " + tokAdmin})
	if rotResp.StatusCode != 200 {
		t.Fatalf("change-password = %d", rotResp.StatusCode)
	}
	clearedCookie := false
	for _, c := range rotResp.Cookies() {
		if c.Name == config.SessionCookieName && c.Value == "" && c.MaxAge < 0 {
			clearedCookie = true
		}
	}
	if !clearedCookie {
		t.Fatalf("expected change-password to clear %s cookie, got cookies=%+v", config.SessionCookieName, rotResp.Cookies())
	}

	errAdminClose := wsAdmin.readJSON(2*time.Second, &dummy)
	if !errors.As(errAdminClose, &closeErr) || closeErr.Code != WSClosePolicyViolation {
		t.Fatalf("expected 1008 close after password change, got %v", errAdminClose)
	}
	oldCheck, _, _ := env.doJSON(http.MethodGet, "/api/v1/system/status", nil, map[string]string{
		"Authorization": "Bearer " + tokAdmin,
	})
	if oldCheck.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old token after rotation = %d, want 401", oldCheck.StatusCode)
	}
}

func TestAutoTLSHTTPSListenAndServeLifecycle(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.DefaultConfig()
	cfg.RuntimeDir = dir
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.TLS.Enabled = true
	cfg.TLS.AutoSelfSigned = true
	cfg.TLS.CertFile = filepath.Join(dir, "data", "server.crt")
	cfg.TLS.KeyFile = filepath.Join(dir, "data", "server.key")
	hash, _ := config.HashPasswordWithIterations("TLS Test Pass!", 10_000)
	cfg.Auth.PasswordHash = hash
	_ = cfg.EnsureSessionSecret()

	srv, err := NewServer(Options{
		Config:             &cfg,
		ConfigPath:         cfgPath,
		PasswordIterations: 10_000,
	})
	if err != nil {
		t.Fatalf("NewServer(TLS): %v", err)
	}

	tlsCfg, err := config.BuildTLSConfig(srv.ConfigSnapshot().TLS)
	if err != nil {
		t.Fatalf("BuildTLSConfig: %v", err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := rawLn.Addr().String()
	tlsLn := tls.NewListener(rawLn, tlsCfg)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, tlsLn)
	}()

	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 3 * time.Second,
	}

	resp, err := httpsClient.Get("https://" + addr + "/api/v1/health")
	if err != nil {
		cancel()
		t.Fatalf("HTTPS GET /api/v1/health: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("HTTPS health status = %d, want 200", resp.StatusCode)
	}

	cancel()
	select {
	case serveErr := <-done:
		if serveErr != nil {
			t.Fatalf("Serve returned error on clean cancel: %v", serveErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Serve did not shut down within 3s")
	}
}
