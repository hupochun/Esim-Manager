package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"esim-manager/internal/config"
	"esim-manager/internal/domain"
)

// WeComPusher is satisfied directly by *sms.WeComForwarder via structural typing,
// allowing live config hot-reload, runtime status inspection, and test push delivery
// without coupling internal/server to internal/sms.
type WeComPusher interface {
	UpdateConfig(cfg config.WeComPushConfig)
	StatusSnapshot() (enabled bool, webhookConfigured bool, sentCount, failedCount int64, lastSuccessAt *time.Time, lastError string, lastErrorAt *time.Time)
	SendTest(ctx context.Context, effectiveCfg config.WeComPushConfig) (errCode int, errMsg string, latencyMs int64, err error)
}

// WeComPushStatus is the JSON response for GET /api/v1/sms/push/wecom/status.
type WeComPushStatus struct {
	Enabled           bool       `json:"enabled"`
	WebhookConfigured bool       `json:"webhookConfigured"`
	SentCount         int64      `json:"sentCount"`
	FailedCount       int64      `json:"failedCount"`
	LastSuccessAt     *time.Time `json:"lastSuccessAt,omitempty"`
	LastError         string     `json:"lastError,omitempty"`
	LastErrorAt       *time.Time `json:"lastErrorAt,omitempty"`
}

// WeComTestResult is the JSON response for POST /api/v1/sms/push/wecom/test.
type WeComTestResult struct {
	OK        bool   `json:"ok"`
	ErrCode   int    `json:"errcode"`
	ErrMsg    string `json:"errmsg"`
	LatencyMs int64  `json:"latencyMs"`
}

func (s *Server) handleWeComPushStatus(w http.ResponseWriter, _ *http.Request) {
	if s.wecom != nil {
		enabled, configured, sent, failed, lastSuccessAt, lastErr, lastErrAt := s.wecom.StatusSnapshot()
		writeJSON(w, http.StatusOK, WeComPushStatus{
			Enabled:           enabled,
			WebhookConfigured: configured,
			SentCount:         sent,
			FailedCount:       failed,
			LastSuccessAt:     lastSuccessAt,
			LastError:         lastErr,
			LastErrorAt:       lastErrAt,
		})
		return
	}

	s.cfgMu.RLock()
	wc := s.cfg.WeComPush.Clone()
	s.cfgMu.RUnlock()

	writeJSON(w, http.StatusOK, WeComPushStatus{
		Enabled:           wc.Enabled,
		WebhookConfigured: strings.TrimSpace(wc.WebhookURL) != "",
	})
}

func (s *Server) handleWeComPushTest(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		WebhookURL          *string   `json:"webhookUrl"`
		MsgType             *string   `json:"msgType"`
		DeviceName          *string   `json:"deviceName"`
		MentionedList       *[]string `json:"mentionedList"`
		MentionedMobileList *[]string `json:"mentionedMobileList"`
	}
	if err := decodeJSONObject(r, &payload, true); err != nil {
		writeError(w, err)
		return
	}

	s.cfgMu.RLock()
	effective := s.cfg.WeComPush.Clone()
	s.cfgMu.RUnlock()

	if payload.WebhookURL != nil {
		if trimmed := strings.TrimSpace(*payload.WebhookURL); trimmed != "" {
			effective.WebhookURL = trimmed
		}
	}
	if payload.MsgType != nil {
		if trimmed := strings.ToLower(strings.TrimSpace(*payload.MsgType)); trimmed != "" {
			effective.MsgType = trimmed
		}
	}
	if payload.DeviceName != nil {
		effective.DeviceName = strings.TrimSpace(*payload.DeviceName)
	}
	if payload.MentionedList != nil {
		effective.MentionedList = append([]string(nil), (*payload.MentionedList)...)
	}
	if payload.MentionedMobileList != nil {
		effective.MentionedMobileList = append([]string(nil), (*payload.MentionedMobileList)...)
	}
	effective.ApplyDefaults()

	if effective.MsgType != config.WeComMsgTypeMarkdown && effective.MsgType != config.WeComMsgTypeText {
		writeError(w, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid msgType %q (must be %q or %q)", effective.MsgType, config.WeComMsgTypeMarkdown, config.WeComMsgTypeText)))
		return
	}
	if strings.TrimSpace(effective.WebhookURL) == "" {
		writeError(w, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			"wecomPush.webhookUrl is required to send a test message"))
		return
	}
	if err := config.ValidateWeComWebhookURL(effective.WebhookURL); err != nil {
		writeError(w, err)
		return
	}

	if s.wecom == nil {
		writeError(w, domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable,
			"WeCom push service is not configured"))
		return
	}

	errCode, errMsg, latencyMs, err := s.wecom.SendTest(r.Context(), effective)
	if err != nil {
		var appErr *domain.AppError
		if errors.As(err, &appErr) {
			writeError(w, err)
			return
		}
		msg := "WeCom test push failed"
		if errCode != 0 || errMsg != "" {
			msg = fmt.Sprintf("WeCom webhook error (errcode=%d, errmsg=%s)", errCode, errMsg)
		}
		writeError(w, domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, msg, err))
		return
	}

	if errMsg == "" {
		errMsg = "ok"
	}
	writeJSON(w, http.StatusOK, WeComTestResult{
		OK:        true,
		ErrCode:   errCode,
		ErrMsg:    errMsg,
		LatencyMs: latencyMs,
	})
}
