package sms

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"esim-manager/internal/android"
	"esim-manager/internal/config"
	"esim-manager/internal/domain"
)

const (
	wecomQueueSize        = 64
	wecomHTTPTimeout      = 15 * time.Second
	wecomSIMLookupTimeout = 2 * time.Second
	wecomMarkdownMaxBytes = 4096
	wecomTextMaxBytes     = 2048
	wecomMaxRespBodyBytes = 64 * 1024
	wecomDefaultRetryBase = 500 * time.Millisecond
	wecomMaxRetryBackoff  = 5 * time.Second
)

type wecomMarkdownPayload struct {
	MsgType  string               `json:"msgtype"`
	Markdown wecomMarkdownContent `json:"markdown"`
}

type wecomMarkdownContent struct {
	Content string `json:"content"`
}

type wecomTextPayload struct {
	MsgType string           `json:"msgtype"`
	Text    wecomTextContent `json:"text"`
}

type wecomTextContent struct {
	Content             string   `json:"content"`
	MentionedList       []string `json:"mentioned_list,omitempty"`
	MentionedMobileList []string `json:"mentioned_mobile_list,omitempty"`
}

type wecomAPIResponse struct {
	ErrCode int    `json:"errcode"`
	ErrMsg  string `json:"errmsg"`
}

// WeComForwarder subscribes to domain.TopicSmsReceived on EventBus and forwards incoming
// SMS messages to a WeCom (企业微信) group robot webhook with keyword filtering, SIM info
// enrichment, UTF-8 byte-safe truncation, bounded non-blocking queuing, retries, and live
// hot-reloaded configuration.
type WeComForwarder struct {
	bus    domain.EventBus
	smsSvc domain.SmsService
	client *http.Client

	mu             sync.Mutex
	cfg            config.WeComPushConfig
	retryBaseDelay time.Duration
	nowFn          func() time.Time

	sentCount     int64
	failedCount   int64
	lastSuccessAt *time.Time
	lastError     string
	lastErrorAt   *time.Time

	stopFn context.CancelFunc
	doneCh chan struct{}
}

// NewWeComForwarder constructs a WeComForwarder. When httpClient is nil, it builds an
// Android-aware pure-Go HTTP client via internal/android (dnsproxyd/getprop DNS + Conscrypt/system CAs)
// so https://qyapi.weixin.qq.com works reliably on rooted Android under CGO_ENABLED=0.
func NewWeComForwarder(
	cfg config.WeComPushConfig,
	bus domain.EventBus,
	smsSvc domain.SmsService,
	httpClient *http.Client,
) *WeComForwarder {
	norm := cfg.Clone()
	norm.ApplyDefaults()

	if httpClient == nil {
		resolver := android.NewAndroidResolver(android.NewShellRunner())
		if c, err := android.NewHTTPClient(resolver, android.DefaultTrustPoolOptions(), wecomHTTPTimeout); err == nil && c != nil {
			httpClient = c
		} else {
			httpClient = &http.Client{Timeout: wecomHTTPTimeout}
		}
	}

	return &WeComForwarder{
		bus:            bus,
		smsSvc:         smsSvc,
		client:         httpClient,
		cfg:            norm,
		retryBaseDelay: wecomDefaultRetryBase,
		nowFn:          time.Now,
	}
}

// SetRetryBaseDelay overrides the initial exponential backoff delay for retries (useful in tests).
func (f *WeComForwarder) SetRetryBaseDelay(d time.Duration) {
	if f == nil || d <= 0 {
		return
	}
	f.mu.Lock()
	f.retryBaseDelay = d
	f.mu.Unlock()
}

// SetClock overrides time.Now for deterministic timestamps in tests.
func (f *WeComForwarder) SetClock(fn func() time.Time) {
	if f == nil || fn == nil {
		return
	}
	f.mu.Lock()
	f.nowFn = fn
	f.mu.Unlock()
}

func (f *WeComForwarder) now() time.Time {
	f.mu.Lock()
	fn := f.nowFn
	f.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return time.Now()
}

// UpdateConfig hot-reloads WeComPushConfig live without restarting the forwarder.
func (f *WeComForwarder) UpdateConfig(cfg config.WeComPushConfig) {
	if f == nil {
		return
	}
	norm := cfg.Clone()
	norm.ApplyDefaults()
	f.mu.Lock()
	f.cfg = norm
	f.mu.Unlock()
}

// StatusSnapshot returns a thread-safe snapshot of runtime forwarding status and counters.
func (f *WeComForwarder) StatusSnapshot() (
	enabled bool,
	webhookConfigured bool,
	sentCount int64,
	failedCount int64,
	lastSuccessAt *time.Time,
	lastError string,
	lastErrorAt *time.Time,
) {
	if f == nil {
		return false, false, 0, 0, nil, "", nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	enabled = f.cfg.Enabled
	webhookConfigured = strings.TrimSpace(f.cfg.WebhookURL) != ""
	sentCount = f.sentCount
	failedCount = f.failedCount
	lastError = f.lastError
	if f.lastSuccessAt != nil {
		cp := *f.lastSuccessAt
		lastSuccessAt = &cp
	}
	if f.lastErrorAt != nil {
		cp := *f.lastErrorAt
		lastErrorAt = &cp
	}
	return
}

// Start subscribes to domain.TopicSmsReceived on EventBus and launches the bounded non-blocking
// forwarding worker. Start is idempotent while running and stops when ctx is cancelled or Stop is called.
func (f *WeComForwarder) Start(ctx context.Context) {
	if f == nil || f.bus == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}

	f.mu.Lock()
	if f.doneCh != nil {
		select {
		case <-f.doneCh:
			// Previous run finished; allow starting fresh.
		default:
			f.mu.Unlock()
			return
		}
	}

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	f.stopFn = cancel
	f.doneCh = done
	f.mu.Unlock()

	evCh, unsub := f.bus.Subscribe()
	queue := make(chan domain.SMSMessage, wecomQueueSize)

	var wg sync.WaitGroup
	wg.Add(2)

	// EventBus reader goroutine: never blocks EventBus delivery.
	go func() {
		defer wg.Done()
		defer unsub()
		defer close(queue)

		for {
			select {
			case <-runCtx.Done():
				return
			case evt, ok := <-evCh:
				if !ok {
					return
				}
				if evt.Topic != domain.TopicSmsReceived {
					continue
				}
				msg, ok := extractSMSMessage(evt.Data)
				if !ok {
					continue
				}
				if !f.isActiveForEnqueue() {
					continue
				}
				select {
				case queue <- msg:
				default:
					f.recordFailure("wecom push queue full; incoming sms dropped")
				}
			}
		}
	}()

	// Webhook dispatch worker goroutine.
	go func() {
		defer wg.Done()
		for msg := range queue {
			if runCtx.Err() != nil {
				return
			}
			f.forwardMessage(runCtx, msg)
		}
	}()

	go func() {
		wg.Wait()
		close(done)
	}()
}

// Stop cancels the running forwarder and waits for its goroutines to exit cleanly.
func (f *WeComForwarder) Stop() {
	if f == nil {
		return
	}
	f.mu.Lock()
	stop := f.stopFn
	done := f.doneCh
	f.stopFn = nil
	f.mu.Unlock()

	if stop != nil {
		stop()
	}
	if done != nil {
		<-done
	}
}

func (f *WeComForwarder) isActiveForEnqueue() bool {
	f.mu.Lock()
	active := f.cfg.Enabled && strings.TrimSpace(f.cfg.WebhookURL) != ""
	f.mu.Unlock()
	return active
}

func extractSMSMessage(data any) (domain.SMSMessage, bool) {
	switch v := data.(type) {
	case domain.SMSMessage:
		return v, true
	case *domain.SMSMessage:
		if v == nil {
			return domain.SMSMessage{}, false
		}
		return *v, true
	default:
		return domain.SMSMessage{}, false
	}
}

// SendTest validates effectiveCfg and sends a single WeCom test message without retries.
func (f *WeComForwarder) SendTest(ctx context.Context, effectiveCfg config.WeComPushConfig) (int, string, int64, error) {
	if f == nil {
		return 0, "", 0, domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "wecom forwarder is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	cfg := effectiveCfg.Clone()
	cfg.ApplyDefaults()
	if err := config.ValidateWeComWebhookURL(cfg.WebhookURL); err != nil {
		return 0, "", 0, err
	}
	if cfg.MsgType != config.WeComMsgTypeMarkdown && cfg.MsgType != config.WeComMsgTypeText {
		return 0, "", 0, domain.NewError(
			domain.ErrInvalidArgument,
			domain.CodeInvalidArgument,
			fmt.Sprintf("invalid wecomPush.msgType %q (must be %q or %q)", cfg.MsgType, config.WeComMsgTypeMarkdown, config.WeComMsgTypeText),
		)
	}

	payload, err := buildWeComTestPayload(cfg, f.now())
	if err != nil {
		return 0, "", 0, domain.WrapError(domain.ErrInternal, domain.CodeInternal, "failed to encode wecom test payload", err)
	}

	errCode, errMsg, latencyMs, err := f.postWebhook(ctx, cfg.WebhookURL, payload)
	if err != nil {
		return errCode, errMsg, latencyMs, err
	}
	if errMsg == "" {
		errMsg = "ok"
	}
	return errCode, errMsg, latencyMs, nil
}

func (f *WeComForwarder) forwardMessage(ctx context.Context, msg domain.SMSMessage) {
	f.mu.Lock()
	cfg := f.cfg.Clone()
	baseDelay := f.retryBaseDelay
	f.mu.Unlock()

	if !cfg.Enabled || strings.TrimSpace(cfg.WebhookURL) == "" {
		return
	}
	if !matchesWeComKeywords(msg, cfg.FilterKeywords) {
		return
	}

	simLabel := ""
	if cfg.IncludeSimInfo && msg.SubID > 0 {
		simLabel = f.resolveSIMLabel(ctx, msg.SubID)
	}

	payload, err := buildWeComSMSPayload(cfg, msg, simLabel, f.now())
	if err != nil {
		f.recordFailure(fmt.Sprintf("encode wecom payload: %v", err))
		return
	}

	retries := cfg.RetryCount
	if retries < 0 {
		retries = 0
	} else if retries > config.MaxWeComRetry {
		retries = config.MaxWeComRetry
	}
	maxAttempts := 1 + retries
	if baseDelay <= 0 {
		baseDelay = wecomDefaultRetryBase
	}

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return
		}
		_, _, _, err := f.postWebhook(ctx, cfg.WebhookURL, payload)
		if err == nil {
			f.recordSuccess()
			return
		}
		lastErr = err

		if attempt+1 < maxAttempts {
			delay := baseDelay << attempt
			if delay > wecomMaxRetryBackoff {
				delay = wecomMaxRetryBackoff
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}

	if lastErr != nil {
		f.recordFailure(sanitizeWebhookError(lastErr, cfg.WebhookURL))
	}
}

func (f *WeComForwarder) recordSuccess() {
	now := f.now().UTC()
	f.mu.Lock()
	f.sentCount++
	f.lastSuccessAt = &now
	f.lastError = ""
	f.mu.Unlock()
}

func (f *WeComForwarder) recordFailure(errMsg string) {
	now := f.now().UTC()
	f.mu.Lock()
	f.failedCount++
	f.lastError = errMsg
	f.lastErrorAt = &now
	f.mu.Unlock()
}

func (f *WeComForwarder) resolveSIMLabel(ctx context.Context, subID int) string {
	fallback := fmt.Sprintf("SIM #%d", subID)
	if f.smsSvc == nil {
		return fallback
	}
	simCtx, cancel := context.WithTimeout(ctx, wecomSIMLookupTimeout)
	defer cancel()

	sims, err := f.smsSvc.ListSIMs(simCtx)
	if err != nil {
		return fallback
	}
	for _, sim := range sims {
		if sim.SubID != subID {
			continue
		}
		name := strings.TrimSpace(sim.DisplayName)
		if name == "" {
			name = strings.TrimSpace(sim.CarrierName)
		}
		switch {
		case sim.SlotIndex >= 0 && name != "":
			return fmt.Sprintf("SIM %d · %s (#%d)", sim.SlotIndex+1, name, sim.SubID)
		case sim.SlotIndex >= 0:
			return fmt.Sprintf("SIM %d (#%d)", sim.SlotIndex+1, sim.SubID)
		case name != "":
			return fmt.Sprintf("%s (#%d)", name, sim.SubID)
		default:
			return fallback
		}
	}
	return fallback
}

func (f *WeComForwarder) postWebhook(ctx context.Context, webhookURL string, payload []byte) (int, string, int64, error) {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(payload))
	if err != nil {
		return 0, "", time.Since(start).Milliseconds(), domain.NewError(
			domain.ErrInvalidArgument,
			domain.CodeInvalidArgument,
			fmt.Sprintf("invalid wecom webhook request: %s", sanitizeWebhookError(err, webhookURL)),
		)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")

	resp, err := f.client.Do(req)
	latencyMs := time.Since(start).Milliseconds()
	if err != nil {
		sanitized := sanitizeWebhookError(err, webhookURL)
		appErr := domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "failed to reach wecom webhook")
		appErr.Detail = sanitized
		return 0, "", latencyMs, appErr
	}
	defer resp.Body.Close()

	respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, wecomMaxRespBodyBytes))
	if readErr != nil {
		appErr := domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "failed to read wecom webhook response")
		appErr.Detail = readErr.Error()
		return 0, "", latencyMs, appErr
	}

	var apiResp wecomAPIResponse
	jsonErr := json.Unmarshal(respBytes, &apiResp)

	if resp.StatusCode != http.StatusOK {
		detail := strings.TrimSpace(string(respBytes))
		if jsonErr == nil && (apiResp.ErrCode != 0 || apiResp.ErrMsg != "") {
			detail = fmt.Sprintf("http=%d errcode=%d errmsg=%s", resp.StatusCode, apiResp.ErrCode, apiResp.ErrMsg)
		}
		appErr := domain.NewError(
			domain.ErrUnavailable,
			domain.CodeUnavailable,
			fmt.Sprintf("wecom webhook returned HTTP %d", resp.StatusCode),
		)
		appErr.Detail = truncateUTF8Bytes(detail, 512)
		return apiResp.ErrCode, apiResp.ErrMsg, latencyMs, appErr
	}

	if jsonErr != nil {
		appErr := domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "wecom webhook returned invalid JSON response")
		appErr.Detail = truncateUTF8Bytes(strings.TrimSpace(string(respBytes)), 256)
		return 0, "", latencyMs, appErr
	}

	if apiResp.ErrCode != 0 {
		msg := fmt.Sprintf("wecom webhook rejected message (errcode=%d): %s", apiResp.ErrCode, apiResp.ErrMsg)
		appErr := domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, msg)
		appErr.Detail = fmt.Sprintf("errcode=%d errmsg=%s", apiResp.ErrCode, apiResp.ErrMsg)
		return apiResp.ErrCode, apiResp.ErrMsg, latencyMs, appErr
	}

	return 0, apiResp.ErrMsg, latencyMs, nil
}

func matchesWeComKeywords(msg domain.SMSMessage, keywords []string) bool {
	var clean []string
	for _, kw := range keywords {
		if trimmed := strings.TrimSpace(kw); trimmed != "" {
			clean = append(clean, strings.ToLower(trimmed))
		}
	}
	if len(clean) == 0 {
		return true
	}
	bodyLower := strings.ToLower(msg.Body)
	addrLower := strings.ToLower(msg.Address)
	for _, kw := range clean {
		if strings.Contains(bodyLower, kw) || strings.Contains(addrLower, kw) {
			return true
		}
	}
	return false
}

func buildWeComSMSPayload(cfg config.WeComPushConfig, msg domain.SMSMessage, simLabel string, fallbackNow time.Time) ([]byte, error) {
	ts := fallbackNow
	if msg.Date > 0 {
		ts = time.UnixMilli(msg.Date)
	}
	timeStr := ts.In(time.Local).Format("2006-01-02 15:04:05")

	sender := strings.TrimSpace(msg.Address)
	if sender == "" {
		sender = "Unknown"
	}

	if cfg.MsgType == config.WeComMsgTypeText {
		var sb strings.Builder
		sb.WriteString("📩 新短信通知")
		if cfg.DeviceName != "" {
			sb.WriteString(" [")
			sb.WriteString(cfg.DeviceName)
			sb.WriteString("]")
		}
		sb.WriteString("\n发件人: ")
		sb.WriteString(sender)
		if simLabel != "" {
			sb.WriteString("\n接收卡: ")
			sb.WriteString(simLabel)
		}
		sb.WriteString("\n时间: ")
		sb.WriteString(timeStr)
		sb.WriteString("\n\n")
		sb.WriteString(msg.Body)

		content := truncateUTF8Bytes(sb.String(), wecomTextMaxBytes)
		return json.Marshal(wecomTextPayload{
			MsgType: config.WeComMsgTypeText,
			Text: wecomTextContent{
				Content:             content,
				MentionedList:       cfg.MentionedList,
				MentionedMobileList: cfg.MentionedMobileList,
			},
		})
	}

	// Default: markdown mode (<= 4096 UTF-8 bytes)
	var sb strings.Builder
	sb.WriteString("### 📩 新短信通知")
	if cfg.DeviceName != "" {
		sb.WriteString(" [")
		sb.WriteString(cfg.DeviceName)
		sb.WriteString("]")
	}
	sb.WriteString("\n> **发件人**: `")
	sb.WriteString(strings.ReplaceAll(sender, "`", "'"))
	sb.WriteString("`")
	if simLabel != "" {
		sb.WriteString("\n> **接收卡**: ")
		sb.WriteString(simLabel)
	}
	sb.WriteString("\n> **时间**: ")
	sb.WriteString(timeStr)
	sb.WriteString("\n\n")
	sb.WriteString(msg.Body)

	content := truncateUTF8Bytes(sb.String(), wecomMarkdownMaxBytes)
	return json.Marshal(wecomMarkdownPayload{
		MsgType: config.WeComMsgTypeMarkdown,
		Markdown: wecomMarkdownContent{
			Content: content,
		},
	})
}

func buildWeComTestPayload(cfg config.WeComPushConfig, now time.Time) ([]byte, error) {
	timeStr := now.In(time.Local).Format("2006-01-02 15:04:05")
	if cfg.MsgType == config.WeComMsgTypeText {
		var sb strings.Builder
		sb.WriteString("✅ Esim-Manager 企业微信短信推送测试成功")
		if cfg.DeviceName != "" {
			sb.WriteString("\n设备: ")
			sb.WriteString(cfg.DeviceName)
		}
		sb.WriteString("\n时间: ")
		sb.WriteString(timeStr)
		return json.Marshal(wecomTextPayload{
			MsgType: config.WeComMsgTypeText,
			Text: wecomTextContent{
				Content:             truncateUTF8Bytes(sb.String(), wecomTextMaxBytes),
				MentionedList:       cfg.MentionedList,
				MentionedMobileList: cfg.MentionedMobileList,
			},
		})
	}

	var sb strings.Builder
	sb.WriteString("### ✅ Esim-Manager 企业微信短信推送测试成功")
	if cfg.DeviceName != "" {
		sb.WriteString("\n> **设备**: ")
		sb.WriteString(cfg.DeviceName)
	}
	sb.WriteString("\n> **时间**: ")
	sb.WriteString(timeStr)
	return json.Marshal(wecomMarkdownPayload{
		MsgType: config.WeComMsgTypeMarkdown,
		Markdown: wecomMarkdownContent{
			Content: truncateUTF8Bytes(sb.String(), wecomMarkdownMaxBytes),
		},
	})
}

// truncateUTF8Bytes truncates s so len([]byte(out)) <= maxBytes without ever splitting a
// multi-byte UTF-8 rune. When truncation occurs and maxBytes > 3, appends "...".
func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	const ellipsis = "..."
	if maxBytes <= len(ellipsis) {
		return sliceUTF8Prefix(s, maxBytes)
	}
	return sliceUTF8Prefix(s, maxBytes-len(ellipsis)) + ellipsis
}

func sliceUTF8Prefix(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(s) <= limit {
		return s
	}
	cut := 0
	for idx, r := range s {
		next := idx + utf8.RuneLen(r)
		if next > limit {
			break
		}
		cut = next
	}
	return s[:cut]
}

// sanitizeWebhookError masks any raw webhook secret key inside URL errors before exposing
// error details to StatusSnapshot or API callers.
func sanitizeWebhookError(err error, rawWebhookURL string) string {
	if err == nil {
		return ""
	}
	masked := config.MaskWebhookURL(rawWebhookURL)
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr != nil {
		if urlErr.URL != "" {
			return fmt.Sprintf("%s %q: %v", urlErr.Op, config.MaskWebhookURL(urlErr.URL), urlErr.Err)
		}
	}
	msg := err.Error()
	if rawWebhookURL != "" && masked != "" {
		msg = strings.ReplaceAll(msg, rawWebhookURL, masked)
	}
	return msg
}
