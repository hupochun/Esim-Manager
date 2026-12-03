package server

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"esim-manager/internal/config"
	"esim-manager/internal/domain"
)

type settingsResponse struct {
	config.SettingsView
	BindAddress         string `json:"bindAddress"`
	Port                int    `json:"port"`
	AutoDeleteAfterSend bool   `json:"autoDeleteAfterSend"`
}

func toSettingsResponse(v config.SettingsView) settingsResponse {
	if v.TrustedProxies == nil {
		v.TrustedProxies = []string{}
	}
	if v.AllowedOrigins == nil {
		v.AllowedOrigins = []string{}
	}
	if v.CustomISDRs == nil {
		v.CustomISDRs = []string{}
	}
	host, portStr, err := net.SplitHostPort(v.ListenAddr)
	port := 8765
	if err == nil {
		if p, pErr := strconv.Atoi(portStr); pErr == nil {
			port = p
		}
	}
	return settingsResponse{
		SettingsView:        v,
		BindAddress:         host,
		Port:                port,
		AutoDeleteAfterSend: v.AutoDeleteNotificationsAfterSend,
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, domain.HealthStatus{
		Status:   "ok",
		Version:  s.sys.Version,
		MockMode: s.sys.MockMode,
	})
}

func (s *Server) handleSystemStatus(w http.ResponseWriter, r *http.Request) {
	uptime := int64(time.Since(s.sys.StartedAt).Seconds())
	if uptime < 0 {
		uptime = 0
	}

	drivers := append([]string(nil), s.sys.ActiveDrivers...)
	if len(drivers) == 0 && s.euicc != nil {
		if chs, err := s.euicc.ListChannels(r.Context()); err == nil {
			seen := make(map[string]struct{})
			for _, ch := range chs {
				if ch.Driver != "" {
					if _, exists := seen[ch.Driver]; !exists {
						seen[ch.Driver] = struct{}{}
						drivers = append(drivers, ch.Driver)
					}
				}
			}
		}
	}
	if drivers == nil {
		drivers = []string{}
	}

	var audioCaps *domain.AudioCapabilities
	if s.calls != nil {
		if caps, err := s.calls.GetAudioCapabilities(r.Context()); err == nil {
			audioCaps = caps
		}
	}

	writeJSON(w, http.StatusOK, domain.SystemStatus{
		Version:           s.sys.Version,
		MockMode:          s.sys.MockMode,
		RootManager:       s.sys.RootManager,
		Arch:              s.sys.Arch,
		AndroidABI:        s.sys.AndroidABI,
		AndroidAPI:        s.sys.AndroidAPI,
		UptimeSec:         uptime,
		ActiveDrivers:     drivers,
		AudioCapabilities: audioCaps,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if err := s.validatePublicMutationOrigin(r); err != nil {
		writeError(w, err)
		return
	}

	var req domain.LoginRequest
	if err := decodeJSONObject(r, &req, false); err != nil {
		writeError(w, err)
		return
	}

	ip := s.clientIP(r)
	if err := s.rateLimiter.Check(ip); err != nil {
		writeError(w, err)
		return
	}

	pwHash := s.passwordHashSnapshot()
	if strings.TrimSpace(pwHash) == "" {
		_, _ = s.rateLimiter.RecordFailure(ip)
		writeError(w, domain.NewError(domain.ErrUnauthorized, domain.CodeUnauthorized, "password authentication is not initialized"))
		return
	}

	ok, err := config.VerifyPassword(req.Password, pwHash)
	if err != nil || !ok {
		_, _ = s.rateLimiter.RecordFailure(ip)
		writeError(w, domain.NewError(domain.ErrUnauthorized, domain.CodeUnauthorized, "invalid credentials"))
		return
	}

	s.rateLimiter.Reset(ip)
	s.issueSessionResponse(w, r)
}

func (s *Server) handleLocalExchange(w http.ResponseWriter, r *http.Request) {
	// Strictly check direct TCP peer IP (never X-Forwarded-For).
	if !config.IsLoopbackRemoteAddr(r.RemoteAddr) {
		writeError(w, domain.NewError(domain.ErrForbidden, domain.CodeForbidden, "local-exchange is restricted to loopback addresses"))
		return
	}
	if err := s.validatePublicMutationOrigin(r); err != nil {
		writeError(w, err)
		return
	}

	var req domain.LocalExchangeRequest
	if err := decodeJSONObject(r, &req, false); err != nil {
		writeError(w, err)
		return
	}

	if s.nonces == nil {
		writeError(w, domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "local nonce exchange is not configured"))
		return
	}
	if err := s.nonces.Consume(r.RemoteAddr, req.Nonce); err != nil {
		writeError(w, err)
		return
	}

	s.issueSessionResponse(w, r)
}

func (s *Server) issueSessionResponse(w http.ResponseWriter, r *http.Request) {
	ttl := s.sessionTTLSnapshot()
	token, claims, err := s.sessions.Issue(config.SessionKindCookie, ttl)
	if err != nil {
		writeError(w, domain.WrapError(domain.ErrInternal, domain.CodeInternal, "failed to issue session", err))
		return
	}
	expTime := time.Unix(claims.ExpiresAt, 0).UTC()
	http.SetCookie(w, config.BuildSessionCookie(token, expTime, s.isSecureRequest(r)))
	writeJSON(w, http.StatusOK, domain.AuthResponse{
		Token:     token,
		CSRFToken: claims.CSRFToken,
		ExpiresAt: expTime,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := decodeJSONObject(r, &body, true); err != nil {
		writeError(w, err)
		return
	}

	if sess, ok := AuthSessionFromContext(r.Context()); ok {
		_ = s.sessions.Logout(sess.Token)
		if sess.Claims != nil {
			s.streams.RevokeSession(sess.Claims.SID)
		}
	}

	http.SetCookie(w, config.ClearSessionCookie(s.isSecureRequest(r)))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req domain.ChangePasswordRequest
	if err := decodeJSONObject(r, &req, false); err != nil {
		writeError(w, err)
		return
	}

	pwHash := s.passwordHashSnapshot()
	if strings.TrimSpace(pwHash) == "" {
		writeError(w, domain.NewError(domain.ErrUnauthorized, domain.CodeUnauthorized, "password authentication is not initialized"))
		return
	}
	ok, err := config.VerifyPassword(req.CurrentPassword, pwHash)
	if err != nil || !ok {
		writeError(w, domain.NewError(domain.ErrUnauthorized, domain.CodeUnauthorized, "invalid current password"))
		return
	}

	if len(req.NewPassword) < 4 {
		writeError(w, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "newPassword must be at least 4 characters"))
		return
	}

	newHash, err := config.HashPasswordWithIterations(req.NewPassword, s.pbkdf2Iter)
	if err != nil {
		writeError(w, err)
		return
	}
	newSecretRaw, err := config.GenerateRandomSecret(32)
	if err != nil {
		writeError(w, domain.WrapError(domain.ErrInternal, domain.CodeInternal, "failed to rotate session secret", err))
		return
	}
	newSecretEnc := base64.RawURLEncoding.EncodeToString(newSecretRaw)

	s.cfgMu.Lock()
	prevHash := s.cfg.Auth.PasswordHash
	prevSecret := s.cfg.Auth.SessionSecret
	s.cfg.Auth.PasswordHash = newHash
	s.cfg.Auth.SessionSecret = newSecretEnc
	if s.cfgPath != "" {
		if saveErr := config.SaveConfig(s.cfgPath, &s.cfg); saveErr != nil {
			s.cfg.Auth.PasswordHash = prevHash
			s.cfg.Auth.SessionSecret = prevSecret
			s.cfgMu.Unlock()
			writeError(w, domain.WrapError(domain.ErrInternal, domain.CodeInternal, "failed to persist updated password", saveErr))
			return
		}
	}
	s.cfgMu.Unlock()

	if err := s.sessions.RotateSecret(newSecretRaw); err != nil {
		writeError(w, err)
		return
	}
	s.streams.RevokeAll()

	http.SetCookie(w, config.ClearSessionCookie(s.isSecureRequest(r)))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, _ *http.Request) {
	s.cfgMu.RLock()
	view := s.cfg.RedactedView()
	s.cfgMu.RUnlock()
	writeJSON(w, http.StatusOK, toSettingsResponse(view))
}

type flexibleTLSUpdate struct {
	Enabled        *bool     `json:"enabled,omitempty"`
	AutoSelfSigned *bool     `json:"autoSelfSigned,omitempty"`
	CertFile       *string   `json:"certFile,omitempty"`
	KeyFile        *string   `json:"keyFile,omitempty"`
	CertPath       *string   `json:"certPath,omitempty"`
	KeyPath        *string   `json:"keyPath,omitempty"`
	SANHosts       *[]string `json:"sanHosts,omitempty"`
}

type flexibleUIPrefsUpdate struct {
	Theme    *string `json:"theme,omitempty"`
	Language *string `json:"language,omitempty"`
	Locale   *string `json:"locale,omitempty"`
}

type flexibleSettingsUpdate struct {
	ListenAddr                       *string                `json:"listenAddr,omitempty"`
	BindAddress                      *string                `json:"bindAddress,omitempty"`
	Port                             *int                   `json:"port,omitempty"`
	TLS                              *flexibleTLSUpdate     `json:"tls,omitempty"`
	SessionTTLMinutes                *int                   `json:"sessionTtlMinutes,omitempty"`
	TrustedProxies                   *[]string              `json:"trustedProxies,omitempty"`
	AllowedOrigins                   *[]string              `json:"allowedOrigins,omitempty"`
	AutoSendNotifications            *bool                  `json:"autoSendNotifications,omitempty"`
	AutoDeleteNotificationsAfterSend *bool                  `json:"autoDeleteNotificationsAfterSend,omitempty"`
	AutoDeleteAfterSend              *bool                  `json:"autoDeleteAfterSend,omitempty"`
	CustomISDRs                      *[]string              `json:"customIsdrAids,omitempty"`
	UIPrefs                          *flexibleUIPrefsUpdate  `json:"uiPrefs,omitempty"`
	AudioConfig                      *config.AudioConfig     `json:"audioConfig,omitempty"`
	WeComPush                        *config.WeComPushUpdate `json:"wecomPush,omitempty"`
}

type autoNotificationPolicySetter interface {
	SetAutoNotificationPolicy(autoSend, autoDeleteAfterSend bool)
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var rawUpd flexibleSettingsUpdate
	if err := decodeJSONObject(r, &rawUpd, false); err != nil {
		writeError(w, err)
		return
	}

	s.cfgMu.Lock()
	cur := s.cfg

	upd := config.SettingsUpdate{
		ListenAddr:                       rawUpd.ListenAddr,
		SessionTTLMinutes:                rawUpd.SessionTTLMinutes,
		TrustedProxies:                   rawUpd.TrustedProxies,
		AllowedOrigins:                   rawUpd.AllowedOrigins,
		AutoSendNotifications:            rawUpd.AutoSendNotifications,
		AutoDeleteNotificationsAfterSend: rawUpd.AutoDeleteNotificationsAfterSend,
		AudioConfig:                      rawUpd.AudioConfig,
		WeComPush:                        rawUpd.WeComPush,
	}

	if upd.AutoDeleteNotificationsAfterSend == nil && rawUpd.AutoDeleteAfterSend != nil {
		upd.AutoDeleteNotificationsAfterSend = rawUpd.AutoDeleteAfterSend
	}

	// Support bindAddress + port aliases when listenAddr is not explicitly provided.
	if upd.ListenAddr == nil && (rawUpd.BindAddress != nil || rawUpd.Port != nil) {
		curHost, curPortStr, splitErr := net.SplitHostPort(cur.ListenAddr)
		if splitErr != nil {
			curHost = "127.0.0.1"
			curPortStr = "8765"
		}
		if rawUpd.BindAddress != nil {
			h := strings.TrimSpace(*rawUpd.BindAddress)
			if h == "" {
				s.cfgMu.Unlock()
				writeError(w, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "bindAddress cannot be empty"))
				return
			}
			curHost = h
		}
		if rawUpd.Port != nil {
			p := *rawUpd.Port
			if p < 1 || p > 65535 {
				s.cfgMu.Unlock()
				writeError(w, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
					fmt.Sprintf("invalid port %d (must be 1..65535)", p)))
				return
			}
			curPortStr = strconv.Itoa(p)
		}
		joined := net.JoinHostPort(curHost, curPortStr)
		upd.ListenAddr = &joined
	}

	if rawUpd.TLS != nil {
		mergedTLS := cur.TLS
		if rawUpd.TLS.Enabled != nil {
			mergedTLS.Enabled = *rawUpd.TLS.Enabled
		}
		if rawUpd.TLS.AutoSelfSigned != nil {
			mergedTLS.AutoSelfSigned = *rawUpd.TLS.AutoSelfSigned
		}
		if rawUpd.TLS.CertFile != nil {
			mergedTLS.CertFile = *rawUpd.TLS.CertFile
		} else if rawUpd.TLS.CertPath != nil {
			mergedTLS.CertFile = *rawUpd.TLS.CertPath
		}
		if rawUpd.TLS.KeyFile != nil {
			mergedTLS.KeyFile = *rawUpd.TLS.KeyFile
		} else if rawUpd.TLS.KeyPath != nil {
			mergedTLS.KeyFile = *rawUpd.TLS.KeyPath
		}
		if rawUpd.TLS.SANHosts != nil {
			mergedTLS.SANHosts = append([]string(nil), (*rawUpd.TLS.SANHosts)...)
		}
		upd.TLS = &mergedTLS
	}

	if rawUpd.UIPrefs != nil {
		mergedUI := cur.UIPrefs
		if rawUpd.UIPrefs.Theme != nil {
			mergedUI.Theme = *rawUpd.UIPrefs.Theme
		}
		if rawUpd.UIPrefs.Language != nil {
			mergedUI.Language = *rawUpd.UIPrefs.Language
		} else if rawUpd.UIPrefs.Locale != nil {
			mergedUI.Language = *rawUpd.UIPrefs.Locale
		}
		upd.UIPrefs = &mergedUI
	}

	if rawUpd.CustomISDRs != nil {
		normAIDs, aidErr := normalizeAndValidateISDRAIDs(*rawUpd.CustomISDRs)
		if aidErr != nil {
			s.cfgMu.Unlock()
			writeError(w, aidErr)
			return
		}
		upd.CustomISDRs = &normAIDs
	}

	candidate := cur
	if err := candidate.ApplySettingsUpdate(upd); err != nil {
		s.cfgMu.Unlock()
		writeError(w, err)
		return
	}

	newTrusted, err := config.ParseTrustedProxies(candidate.TrustedProxies)
	if err != nil {
		s.cfgMu.Unlock()
		writeError(w, err)
		return
	}

	if s.cfgPath != "" {
		if err := config.SaveConfig(s.cfgPath, &candidate); err != nil {
			s.cfgMu.Unlock()
			writeError(w, domain.WrapError(domain.ErrInternal, domain.CodeInternal, "failed to persist settings", err))
			return
		}
	}

	s.cfg = candidate
	s.trustedProxies = newTrusted
	s.csrf = config.NewCSRFValidator(candidate.AllowedOrigins)
	view := s.cfg.RedactedView()
	s.cfgMu.Unlock()

	if upd.CustomISDRs != nil && s.euicc != nil {
		_ = s.euicc.SetCustomISDRs(r.Context(), *upd.CustomISDRs)
	}
	if (upd.AutoSendNotifications != nil || upd.AutoDeleteNotificationsAfterSend != nil) && s.euicc != nil {
		if setter, ok := s.euicc.(autoNotificationPolicySetter); ok {
			setter.SetAutoNotificationPolicy(candidate.AutoSendNotifications, candidate.AutoDeleteNotificationsAfterSend)
		}
	}
	if upd.WeComPush != nil && s.wecom != nil {
		s.wecom.UpdateConfig(candidate.WeComPush.Clone())
	}

	writeJSON(w, http.StatusOK, toSettingsResponse(view))
}

func normalizeAndValidateISDRAIDs(aids []string) ([]string, error) {
	if len(aids) == 0 {
		return []string{}, nil
	}
	out := make([]string, 0, len(aids))
	for _, raw := range aids {
		s := strings.ToUpper(strings.TrimSpace(raw))
		if len(s) < 10 || len(s) > 32 || len(s)%2 != 0 {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
				fmt.Sprintf("invalid ISD-R AID %q (expected 10..32 even hex chars)", raw))
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			isHex := (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')
			if !isHex {
				return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
					fmt.Sprintf("invalid hex character in ISD-R AID %q", raw))
			}
		}
		out = append(out, s)
	}
	return out, nil
}
