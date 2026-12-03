package sms

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"esim-manager/internal/config"
	"esim-manager/internal/domain"
)

type stubSIMLister struct {
	domain.SmsService
	sims []domain.SIMSubscription
	err  error
}

func (s *stubSIMLister) ListSIMs(ctx context.Context) ([]domain.SIMSubscription, error) {
	if s.err != nil {
		return nil, s.err
	}
	out := make([]domain.SIMSubscription, len(s.sims))
	copy(out, s.sims)
	return out, nil
}

func TestWeComPayloadFormattingAndUTF8Truncation(t *testing.T) {
	now := time.Date(2026, 12, 4, 4, 0, 0, 0, time.UTC)

	t.Run("markdown_format_and_4096_byte_truncation", func(t *testing.T) {
		longBody := strings.Repeat("验证码😀", 1200) // > 4096 UTF-8 bytes with 3-byte CJK + 4-byte emoji
		cfg := config.WeComPushConfig{
			Enabled:        true,
			MsgType:        config.WeComMsgTypeMarkdown,
			IncludeSimInfo: true,
			DeviceName:     "Meizu 18 Pro",
		}
		msg := domain.SMSMessage{
			ID:      42,
			Address: "+447700900123",
			Date:    now.UnixMilli(),
			Body:    longBody,
			SubID:   8,
		}

		raw, err := buildWeComSMSPayload(cfg, msg, "SIM 2 · vodafone UK (#8)", now)
		if err != nil {
			t.Fatalf("buildWeComSMSPayload markdown: %v", err)
		}

		var decoded wecomMarkdownPayload
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("unmarshal markdown payload: %v", err)
		}
		if decoded.MsgType != "markdown" {
			t.Fatalf("msgtype = %q, want markdown", decoded.MsgType)
		}
		c := decoded.Markdown.Content
		if !utf8.ValidString(c) {
			t.Fatalf("truncated markdown content is not valid UTF-8")
		}
		if len(c) > wecomMarkdownMaxBytes {
			t.Fatalf("markdown content bytes = %d, exceeds %d", len(c), wecomMarkdownMaxBytes)
		}
		if !strings.HasSuffix(c, "...") {
			t.Fatalf("expected truncated markdown content to end with '...'")
		}
		if !strings.Contains(c, "Meizu 18 Pro") || !strings.Contains(c, "+447700900123") || !strings.Contains(c, "SIM 2 · vodafone UK (#8)") {
			t.Fatalf("markdown content missing expected headers: %s", c[:200])
		}
	})

	t.Run("text_format_mentions_and_2048_byte_truncation", func(t *testing.T) {
		longBody := strings.Repeat("中文通知🚀", 500) // > 2048 UTF-8 bytes
		cfg := config.WeComPushConfig{
			Enabled:             true,
			MsgType:             config.WeComMsgTypeText,
			IncludeSimInfo:      true,
			DeviceName:          "Pixel",
			MentionedList:       []string{"@all", "alice"},
			MentionedMobileList: []string{"13800138000"},
		}
		msg := domain.SMSMessage{
			ID:      43,
			Address: "BankOTP",
			Date:    now.UnixMilli(),
			Body:    longBody,
			SubID:   1,
		}

		raw, err := buildWeComSMSPayload(cfg, msg, "SIM 1 · Carrier A (#1)", now)
		if err != nil {
			t.Fatalf("buildWeComSMSPayload text: %v", err)
		}

		var decoded wecomTextPayload
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("unmarshal text payload: %v", err)
		}
		if decoded.MsgType != "text" {
			t.Fatalf("msgtype = %q, want text", decoded.MsgType)
		}
		c := decoded.Text.Content
		if !utf8.ValidString(c) {
			t.Fatalf("truncated text content is not valid UTF-8")
		}
		if len(c) > wecomTextMaxBytes {
			t.Fatalf("text content bytes = %d, exceeds %d", len(c), wecomTextMaxBytes)
		}
		if len(decoded.Text.MentionedList) != 2 || decoded.Text.MentionedList[0] != "@all" {
			t.Fatalf("unexpected mentioned_list: %v", decoded.Text.MentionedList)
		}
		if len(decoded.Text.MentionedMobileList) != 1 || decoded.Text.MentionedMobileList[0] != "13800138000" {
			t.Fatalf("unexpected mentioned_mobile_list: %v", decoded.Text.MentionedMobileList)
		}
	})
}

func TestWeComForwarderEventBusKeywordFilterRetryAndLiveUpdate(t *testing.T) {
	var (
		mu       sync.Mutex
		received []map[string]any
		attempts atomic.Int32
		failNext atomic.Int32
	)
	receivedCh := make(chan map[string]any, 16)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(r.Body)
		n := attempts.Add(1)
		if rem := failNext.Add(-1); rem >= 0 {
			if n%2 == 1 {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`internal error`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"errcode":45009,"errmsg":"api freq out of limit"}`))
			return
		}

		var payload map[string]any
		_ = json.Unmarshal(body, &payload)
		mu.Lock()
		received = append(received, payload)
		mu.Unlock()
		receivedCh <- payload

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	defer srv.Close()

	bus := domain.NewInMemoryEventBus(32)
	sims := &stubSIMLister{
		sims: []domain.SIMSubscription{
			{SubID: 8, SlotIndex: 1, DisplayName: "vodafone UK", CarrierName: "vodafone UK", IsActive: true},
		},
	}

	// Start DISABLED first to test live hot-reload via UpdateConfig.
	cfg := config.DefaultWeComPushConfig()
	cfg.Enabled = false
	cfg.WebhookURL = srv.URL + "/cgi-bin/webhook/send?key=SECRETKEY9999"

	fwd := NewWeComForwarder(cfg, bus, sims, srv.Client())
	fwd.SetRetryBaseDelay(5 * time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fwd.Start(ctx)
	defer fwd.Stop()

	// Publish while disabled -> must NOT deliver.
	bus.Publish(domain.Event{
		Topic: domain.TopicSmsReceived,
		Data:  domain.SMSMessage{ID: 1, Address: "+15550101", Body: "Ignored while disabled", SubID: 8},
	})
	// Non-SMS topic -> must NOT deliver.
	bus.Publish(domain.Event{
		Topic: domain.TopicSmsStatus,
		Data:  domain.SMSStatusEvent{MessageID: 1, Status: "sent"},
	})
	select {
	case p := <-receivedCh:
		t.Fatalf("unexpected push while disabled: %+v", p)
	case <-time.After(40 * time.Millisecond):
	}

	// Hot-reload via UpdateConfig: enable with keyword filter ["OTP", "验证码"] and retry=3.
	cfg.Enabled = true
	cfg.MsgType = config.WeComMsgTypeMarkdown
	cfg.IncludeSimInfo = true
	cfg.DeviceName = "TestPhone"
	cfg.FilterKeywords = []string{"OTP", "验证码"}
	cfg.RetryCount = 3
	fwd.UpdateConfig(cfg)

	// 1. Non-matching SMS -> filtered out silently (no webhook attempt).
	bus.Publish(domain.Event{
		Topic: domain.TopicSmsReceived,
		Data:  domain.SMSMessage{ID: 2, Address: "+15550102", Body: "Lunch at noon?", SubID: 8},
	})
	select {
	case p := <-receivedCh:
		t.Fatalf("unexpected push for non-matching keyword: %+v", p)
	case <-time.After(40 * time.Millisecond):
	}

	// 2. Matching SMS with 2 transient failures (HTTP 500 + errcode 45009) -> succeeds on 3rd attempt!
	failNext.Store(2)
	bus.Publish(domain.Event{
		Topic: domain.TopicSmsReceived,
		Data:  domain.SMSMessage{ID: 3, Address: "+447700900123", Body: "Your login otp is 849201", SubID: 8, Date: time.Now().UnixMilli()},
	})

	select {
	case p := <-receivedCh:
		if p["msgtype"] != "markdown" {
			t.Fatalf("expected markdown payload, got %+v", p)
		}
		md := p["markdown"].(map[string]any)["content"].(string)
		if !strings.Contains(md, "849201") || !strings.Contains(md, "SIM 2 · vodafone UK (#8)") || !strings.Contains(md, "TestPhone") {
			t.Fatalf("unexpected markdown body: %s", md)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for retried WeCom markdown push")
	}

	// 3. Switch live to text mode with @all and send pointer *domain.SMSMessage matching by address keyword.
	cfg.MsgType = config.WeComMsgTypeText
	cfg.MentionedList = []string{"@all"}
	cfg.FilterKeywords = []string{"bank"}
	fwd.UpdateConfig(cfg)

	ptrMsg := &domain.SMSMessage{ID: 4, Address: "MyBankAlert", Body: "Balance updated", SubID: 8}
	bus.Publish(domain.Event{
		Topic: domain.TopicSmsReceived,
		Data:  ptrMsg,
	})

	select {
	case p := <-receivedCh:
		if p["msgtype"] != "text" {
			t.Fatalf("expected text payload after hot-reload, got %+v", p)
		}
		txt := p["text"].(map[string]any)
		if !strings.Contains(txt["content"].(string), "Balance updated") {
			t.Fatalf("unexpected text content: %+v", txt)
		}
		ml := txt["mentioned_list"].([]any)
		if len(ml) != 1 || ml[0] != "@all" {
			t.Fatalf("expected mentioned_list [@all], got %+v", ml)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for text WeCom push")
	}

	// Verify StatusSnapshot counters after retries & deliveries.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		enabled, configured, sent, failed, lastOK, lastErr, _ := fwd.StatusSnapshot()
		if enabled && configured && sent == 2 && failed == 0 && lastOK != nil && lastErr == "" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	enabled, configured, sent, failed, lastOK, lastErr, lastErrAt := fwd.StatusSnapshot()
	t.Fatalf("unexpected StatusSnapshot: enabled=%v configured=%v sent=%d failed=%d lastOK=%v lastErr=%q lastErrAt=%v",
		enabled, configured, sent, failed, lastOK, lastErr, lastErrAt)
}

func TestWeComSendTestAndFailureRedaction(t *testing.T) {
	ctx := context.Background()

	t.Run("send_test_success_and_errcode_failure", func(t *testing.T) {
		reject := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if reject {
				_, _ = w.Write([]byte(`{"errcode":93000,"errmsg":"invalid webhook url"}`))
				return
			}
			_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
		}))
		defer srv.Close()

		fwd := NewWeComForwarder(config.DefaultWeComPushConfig(), nil, nil, srv.Client())

		// Invalid URL -> 400 ErrInvalidArgument
		if _, _, _, err := fwd.SendTest(ctx, config.WeComPushConfig{WebhookURL: "ftp://bad.local"}); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument for bad scheme, got %v", err)
		}

		// Valid test call -> errcode 0, errmsg "ok"
		code, msg, latencyMs, err := fwd.SendTest(ctx, config.WeComPushConfig{
			WebhookURL: srv.URL + "/cgi-bin/webhook/send?key=TESTSECRET1234",
			MsgType:    config.WeComMsgTypeMarkdown,
			DeviceName: "LabPhone",
		})
		if err != nil || code != 0 || msg != "ok" || latencyMs < 0 {
			t.Fatalf("SendTest success mismatch: code=%d msg=%q latency=%d err=%v", code, msg, latencyMs, err)
		}

		// WeCom non-zero errcode -> ErrUnavailable with errcode/errmsg in error
		reject = true
		code, msg, _, err = fwd.SendTest(ctx, config.WeComPushConfig{
			WebhookURL: srv.URL + "/cgi-bin/webhook/send?key=TESTSECRET1234",
			MsgType:    config.WeComMsgTypeText,
		})
		if !errors.Is(err, domain.ErrUnavailable) || code != 93000 || msg != "invalid webhook url" {
			t.Fatalf("SendTest errcode mismatch: code=%d msg=%q err=%v", code, msg, err)
		}
		if !strings.Contains(err.Error(), "93000") || !strings.Contains(err.Error(), "invalid webhook url") {
			t.Fatalf("expected errcode and errmsg in error string, got %q", err.Error())
		}
	})

	t.Run("network_failure_masks_secret_key_in_last_error", func(t *testing.T) {
		// Create and immediately close an httptest server to guarantee a deterministic connection-refused URL error.
		deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		deadURL := deadSrv.URL + "/cgi-bin/webhook/send?key=TOPSECRETKEY5678"
		deadSrv.Close()

		bus := domain.NewInMemoryEventBus(16)
		cfg := config.WeComPushConfig{
			Enabled:    true,
			WebhookURL: deadURL,
			MsgType:    config.WeComMsgTypeMarkdown,
			RetryCount: 1,
		}
		fwd := NewWeComForwarder(cfg, bus, nil, &http.Client{Timeout: time.Second})
		fwd.SetRetryBaseDelay(2 * time.Millisecond)

		fwd.forwardMessage(ctx, domain.SMSMessage{ID: 99, Address: "+15550199", Body: "Test error masking"})

		_, _, sent, failed, _, lastErr, lastErrAt := fwd.StatusSnapshot()
		if sent != 0 || failed != 1 || lastErr == "" || lastErrAt == nil {
			t.Fatalf("expected failed=1 with lastError populated, got sent=%d failed=%d lastErr=%q", sent, failed, lastErr)
		}
		if strings.Contains(lastErr, "TOPSECRETKEY5678") {
			t.Fatalf("lastError leaked raw webhook secret key: %q", lastErr)
		}
	})
}
