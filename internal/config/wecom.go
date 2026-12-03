package config

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"esim-manager/internal/domain"
)

const (
	WeComMsgTypeMarkdown  = "markdown"
	WeComMsgTypeText      = "text"
	DefaultWeComRetry     = 3
	MaxWeComRetry         = 5
)

// WeComPushConfig configures incoming SMS forwarding to a WeCom (企业微信) group bot webhook.
type WeComPushConfig struct {
	Enabled             bool     `json:"enabled"`
	WebhookURL          string   `json:"webhookUrl,omitempty"`
	MsgType             string   `json:"msgType"`
	IncludeSimInfo      bool     `json:"includeSimInfo"`
	DeviceName          string   `json:"deviceName,omitempty"`
	MentionedList       []string `json:"mentionedList,omitempty"`
	MentionedMobileList []string `json:"mentionedMobileList,omitempty"`
	FilterKeywords      []string `json:"filterKeywords,omitempty"`
	RetryCount          int      `json:"retryCount"`
}

// WeComPushView is the redacted view of WeComPushConfig returned by GET /api/v1/settings.
// It never exposes the raw WebhookURL secret key.
type WeComPushView struct {
	Enabled             bool     `json:"enabled"`
	WebhookConfigured   bool     `json:"webhookConfigured"`
	WebhookURLMasked    string   `json:"webhookUrlMasked,omitempty"`
	MsgType             string   `json:"msgType"`
	IncludeSimInfo      bool     `json:"includeSimInfo"`
	DeviceName          string   `json:"deviceName,omitempty"`
	MentionedList       []string `json:"mentionedList,omitempty"`
	MentionedMobileList []string `json:"mentionedMobileList,omitempty"`
	FilterKeywords      []string `json:"filterKeywords,omitempty"`
	RetryCount          int      `json:"retryCount"`
}

// WeComPushUpdate captures partial mutable updates for WeComPushConfig in PUT /api/v1/settings.
type WeComPushUpdate struct {
	Enabled             *bool     `json:"enabled,omitempty"`
	WebhookURL          *string   `json:"webhookUrl,omitempty"`
	ClearWebhook        *bool     `json:"clearWebhook,omitempty"`
	MsgType             *string   `json:"msgType,omitempty"`
	IncludeSimInfo      *bool     `json:"includeSimInfo,omitempty"`
	DeviceName          *string   `json:"deviceName,omitempty"`
	MentionedList       *[]string `json:"mentionedList,omitempty"`
	MentionedMobileList *[]string `json:"mentionedMobileList,omitempty"`
	FilterKeywords      *[]string `json:"filterKeywords,omitempty"`
	RetryCount          *int      `json:"retryCount,omitempty"`
}

// DefaultWeComPushConfig returns the safe disabled baseline WeCom push configuration.
func DefaultWeComPushConfig() WeComPushConfig {
	return WeComPushConfig{
		Enabled:        false,
		MsgType:        WeComMsgTypeMarkdown,
		IncludeSimInfo: true,
		RetryCount:     DefaultWeComRetry,
	}
}

// Clone returns a deep copy of WeComPushConfig.
func (w WeComPushConfig) Clone() WeComPushConfig {
	out := w
	if w.MentionedList != nil {
		out.MentionedList = append([]string(nil), w.MentionedList...)
	}
	if w.MentionedMobileList != nil {
		out.MentionedMobileList = append([]string(nil), w.MentionedMobileList...)
	}
	if w.FilterKeywords != nil {
		out.FilterKeywords = append([]string(nil), w.FilterKeywords...)
	}
	return out
}

// ApplyDefaults normalizes missing/blank WeCom push fields without overwriting explicit valid values.
func (w *WeComPushConfig) ApplyDefaults() {
	w.WebhookURL = strings.TrimSpace(w.WebhookURL)
	w.DeviceName = strings.TrimSpace(w.DeviceName)
	w.MsgType = strings.ToLower(strings.TrimSpace(w.MsgType))
	if w.MsgType == "" {
		w.MsgType = WeComMsgTypeMarkdown
	}
	w.MentionedList = cleanNonEmptyStrings(w.MentionedList)
	w.MentionedMobileList = cleanNonEmptyStrings(w.MentionedMobileList)
	w.FilterKeywords = cleanNonEmptyStrings(w.FilterKeywords)
}

// Validate verifies WeComPushConfig invariants.
func (w *WeComPushConfig) Validate() error {
	msgType := strings.ToLower(strings.TrimSpace(w.MsgType))
	if msgType != WeComMsgTypeMarkdown && msgType != WeComMsgTypeText {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid wecomPush.msgType %q (must be %q or %q)", w.MsgType, WeComMsgTypeMarkdown, WeComMsgTypeText))
	}
	if w.RetryCount < 0 || w.RetryCount > MaxWeComRetry {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid wecomPush.retryCount %d (must be between 0 and %d)", w.RetryCount, MaxWeComRetry))
	}
	urlStr := strings.TrimSpace(w.WebhookURL)
	if w.Enabled {
		if urlStr == "" {
			return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
				"wecomPush.webhookUrl is required when wecomPush.enabled=true")
		}
		if err := ValidateWeComWebhookURL(urlStr); err != nil {
			return err
		}
	} else if urlStr != "" {
		if err := ValidateWeComWebhookURL(urlStr); err != nil {
			return err
		}
	}
	return nil
}

// ValidateWeComWebhookURL checks that raw is a valid http:// or https:// URL with a non-empty host.
func ValidateWeComWebhookURL(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "webhookUrl cannot be empty")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "webhookUrl must not contain whitespace")
	}
	u, err := url.Parse(s)
	if err != nil {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid webhookUrl: %v", err))
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid webhookUrl scheme %q (must be http or https)", u.Scheme))
	}
	if strings.TrimSpace(u.Host) == "" || strings.TrimSpace(u.Hostname()) == "" {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			"webhookUrl must include a non-empty host")
	}
	return nil
}

// RedactedView returns a secret-safe view of WeComPushConfig with the webhook key masked.
func (w WeComPushConfig) RedactedView() WeComPushView {
	trimmed := strings.TrimSpace(w.WebhookURL)
	return WeComPushView{
		Enabled:             w.Enabled,
		WebhookConfigured:   trimmed != "",
		WebhookURLMasked:    MaskWebhookURL(trimmed),
		MsgType:             w.MsgType,
		IncludeSimInfo:      w.IncludeSimInfo,
		DeviceName:          w.DeviceName,
		MentionedList:       append([]string(nil), w.MentionedList...),
		MentionedMobileList: append([]string(nil), w.MentionedMobileList...),
		FilterKeywords:      append([]string(nil), w.FilterKeywords...),
		RetryCount:          w.RetryCount,
	}
}

// ApplyUpdate merges a partial WeComPushUpdate into w.
// When upd.WebhookURL is nil or blank and ClearWebhook is not true, the existing WebhookURL is preserved.
func (w *WeComPushConfig) ApplyUpdate(upd *WeComPushUpdate) {
	if upd == nil {
		return
	}
	if upd.Enabled != nil {
		w.Enabled = *upd.Enabled
	}
	if upd.ClearWebhook != nil && *upd.ClearWebhook {
		w.WebhookURL = ""
	} else if upd.WebhookURL != nil {
		if trimmed := strings.TrimSpace(*upd.WebhookURL); trimmed != "" {
			w.WebhookURL = trimmed
		}
	}
	if upd.MsgType != nil {
		w.MsgType = strings.ToLower(strings.TrimSpace(*upd.MsgType))
	}
	if upd.IncludeSimInfo != nil {
		w.IncludeSimInfo = *upd.IncludeSimInfo
	}
	if upd.DeviceName != nil {
		w.DeviceName = strings.TrimSpace(*upd.DeviceName)
	}
	if upd.MentionedList != nil {
		w.MentionedList = cleanNonEmptyStrings(*upd.MentionedList)
	}
	if upd.MentionedMobileList != nil {
		w.MentionedMobileList = cleanNonEmptyStrings(*upd.MentionedMobileList)
	}
	if upd.FilterKeywords != nil {
		w.FilterKeywords = cleanNonEmptyStrings(*upd.FilterKeywords)
	}
	if upd.RetryCount != nil {
		w.RetryCount = *upd.RetryCount
	}
}

// MaskWebhookURL masks secret tokens/keys inside a webhook URL while keeping scheme, host,
// path, and the final 4 characters of the secret recognizable for UI display.
// Example: https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=****abcd
func MaskWebhookURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return maskSecretTail(s)
	}

	u.User = nil
	u.Fragment = ""

	if u.RawQuery != "" {
		q := u.Query()
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		maskedAnyQuery := false
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			vals := q[k]
			lk := strings.ToLower(k)
			isSecretKey := lk == "key" || lk == "token" || lk == "secret" || lk == "access_token"
			for _, v := range vals {
				if isSecretKey {
					maskedAnyQuery = true
					parts = append(parts, url.QueryEscape(k)+"="+maskSecretTail(v))
				} else {
					parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
				}
			}
		}
		if maskedAnyQuery {
			return fmt.Sprintf("%s://%s%s?%s", strings.ToLower(u.Scheme), u.Host, u.EscapedPath(), strings.Join(parts, "&"))
		}
	}

	// No secret query parameter found: mask the final non-empty path segment if present.
	p := u.EscapedPath()
	if p != "" && p != "/" {
		trimmedPath := strings.TrimRight(p, "/")
		if idx := strings.LastIndexByte(trimmedPath, '/'); idx >= 0 && idx+1 < len(trimmedPath) {
			seg := trimmedPath[idx+1:]
			p = trimmedPath[:idx+1] + maskSecretTail(seg)
		}
	}
	if u.RawQuery != "" {
		return fmt.Sprintf("%s://%s%s?%s", strings.ToLower(u.Scheme), u.Host, p, u.RawQuery)
	}
	return fmt.Sprintf("%s://%s%s", strings.ToLower(u.Scheme), u.Host, p)
}

func maskSecretTail(secret string) string {
	s := strings.TrimSpace(secret)
	if len(s) <= 4 {
		return "****"
	}
	return "****" + s[len(s)-4:]
}

func cleanNonEmptyStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, item := range in {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
