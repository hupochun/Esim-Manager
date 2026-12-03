package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"esim-manager/internal/domain"
)

const (
	DefaultRuntimeDir  = "/data/adb/esim_manager"
	DefaultConfigPath  = "/data/adb/esim_manager/config.json"
	DefaultListenAddr  = "127.0.0.1:8765"
	DefaultSessionTTL  = 24 * 60 // 24 hours in minutes
	DefaultCertRelPath = "data/server.crt"
	DefaultKeyRelPath  = "data/server.key"
)

type TLSConfig struct {
	Enabled        bool     `json:"enabled"`
	AutoSelfSigned bool     `json:"autoSelfSigned"`
	CertFile       string   `json:"certFile,omitempty"`
	KeyFile        string   `json:"keyFile,omitempty"`
	SANHosts       []string `json:"sanHosts,omitempty"`
}

type AuthConfig struct {
	PasswordHash      string `json:"passwordHash,omitempty"`
	SessionSecret     string `json:"sessionSecret,omitempty"`
	SessionTTLMinutes int    `json:"sessionTtlMinutes"`
}

type UIPrefs struct {
	Theme    string `json:"theme"`
	Language string `json:"language"`
}

type AudioConfig struct {
	Enabled         bool   `json:"enabled"`
	Driver          string `json:"driver"`
	Device          string `json:"device,omitempty"`
	CaptureCard     int    `json:"captureCard"`
	PlaybackCard    int    `json:"playbackCard"`
	SampleRateHz    int    `json:"sampleRateHz"`
	Channels        int    `json:"channels"`
	BitDepth        int    `json:"bitDepth"`
	FrameDurationMs int    `json:"frameDurationMs"`
}

type Config struct {
	ListenAddr                       string          `json:"listenAddr"`
	RuntimeDir                       string          `json:"runtimeDir"`
	TLS                              TLSConfig       `json:"tls"`
	Auth                             AuthConfig      `json:"auth"`
	TrustedProxies                   []string        `json:"trustedProxies,omitempty"`
	AllowedOrigins                   []string        `json:"allowedOrigins,omitempty"`
	AutoSendNotifications            bool            `json:"autoSendNotifications"`
	AutoDeleteNotificationsAfterSend bool            `json:"autoDeleteNotificationsAfterSend"`
	CustomISDRs                      []string        `json:"customIsdrAids,omitempty"`
	UIPrefs                          UIPrefs         `json:"uiPrefs"`
	AudioConfig                      AudioConfig     `json:"audioConfig"`
	WeComPush                        WeComPushConfig `json:"wecomPush"`
}

// SettingsView is the redacted configuration DTO returned by GET /api/v1/settings.
type SettingsView struct {
	ListenAddr                       string        `json:"listenAddr"`
	RuntimeDir                       string        `json:"runtimeDir"`
	TLS                              TLSConfig     `json:"tls"`
	SessionTTLMinutes                int           `json:"sessionTtlMinutes"`
	PasswordInitialized              bool          `json:"passwordInitialized"`
	TrustedProxies                   []string      `json:"trustedProxies,omitempty"`
	AllowedOrigins                   []string      `json:"allowedOrigins,omitempty"`
	AutoSendNotifications            bool          `json:"autoSendNotifications"`
	AutoDeleteNotificationsAfterSend bool          `json:"autoDeleteNotificationsAfterSend"`
	CustomISDRs                      []string      `json:"customIsdrAids,omitempty"`
	UIPrefs                          UIPrefs       `json:"uiPrefs"`
	AudioConfig                      AudioConfig   `json:"audioConfig"`
	WeComPush                        WeComPushView `json:"wecomPush"`
}

// SettingsUpdate captures mutable fields accepted by PUT /api/v1/settings.
type SettingsUpdate struct {
	ListenAddr                       *string          `json:"listenAddr,omitempty"`
	TLS                              *TLSConfig       `json:"tls,omitempty"`
	SessionTTLMinutes                *int             `json:"sessionTtlMinutes,omitempty"`
	TrustedProxies                   *[]string        `json:"trustedProxies,omitempty"`
	AllowedOrigins                   *[]string        `json:"allowedOrigins,omitempty"`
	AutoSendNotifications            *bool            `json:"autoSendNotifications,omitempty"`
	AutoDeleteNotificationsAfterSend *bool            `json:"autoDeleteNotificationsAfterSend,omitempty"`
	CustomISDRs                      *[]string        `json:"customIsdrAids,omitempty"`
	UIPrefs                          *UIPrefs         `json:"uiPrefs,omitempty"`
	AudioConfig                      *AudioConfig     `json:"audioConfig,omitempty"`
	WeComPush                        *WeComPushUpdate `json:"wecomPush,omitempty"`
}

// DefaultConfig returns a secure loopback-only baseline configuration.
func DefaultConfig() Config {
	return Config{
		ListenAddr: DefaultListenAddr,
		RuntimeDir: DefaultRuntimeDir,
		TLS: TLSConfig{
			Enabled:        false,
			AutoSelfSigned: true,
			CertFile:       filepath.Join(DefaultRuntimeDir, DefaultCertRelPath),
			KeyFile:        filepath.Join(DefaultRuntimeDir, DefaultKeyRelPath),
		},
		Auth: AuthConfig{
			SessionTTLMinutes: DefaultSessionTTL,
		},
		AutoSendNotifications:            true,
		AutoDeleteNotificationsAfterSend: false,
		CustomISDRs:                      []string{domain.StandardISDRAID},
		UIPrefs: UIPrefs{
			Theme:    "system",
			Language: "zh-CN",
		},
		AudioConfig: AudioConfig{
			Enabled:         false,
			Driver:          "auto",
			SampleRateHz:    16000,
			Channels:        1,
			BitDepth:        16,
			FrameDurationMs: 20,
		},
		WeComPush: DefaultWeComPushConfig(),
	}
}

// ApplyDefaults fills missing zero-value fields without overwriting explicit values.
func (c *Config) ApplyDefaults() {
	def := DefaultConfig()
	if strings.TrimSpace(c.ListenAddr) == "" {
		c.ListenAddr = def.ListenAddr
	}
	if strings.TrimSpace(c.RuntimeDir) == "" {
		c.RuntimeDir = def.RuntimeDir
	}
	if c.TLS.CertFile == "" {
		c.TLS.CertFile = filepath.Join(c.RuntimeDir, DefaultCertRelPath)
	}
	if c.TLS.KeyFile == "" {
		c.TLS.KeyFile = filepath.Join(c.RuntimeDir, DefaultKeyRelPath)
	}
	if c.Auth.SessionTTLMinutes <= 0 {
		c.Auth.SessionTTLMinutes = def.Auth.SessionTTLMinutes
	}
	if c.UIPrefs.Theme == "" {
		c.UIPrefs.Theme = def.UIPrefs.Theme
	}
	if c.UIPrefs.Language == "" {
		c.UIPrefs.Language = def.UIPrefs.Language
	}
	if c.AudioConfig.Driver == "" {
		c.AudioConfig.Driver = def.AudioConfig.Driver
	}
	if c.AudioConfig.SampleRateHz <= 0 {
		c.AudioConfig.SampleRateHz = def.AudioConfig.SampleRateHz
	}
	if c.AudioConfig.Channels <= 0 {
		c.AudioConfig.Channels = def.AudioConfig.Channels
	}
	if c.AudioConfig.BitDepth <= 0 {
		c.AudioConfig.BitDepth = def.AudioConfig.BitDepth
	}
	if c.AudioConfig.FrameDurationMs <= 0 {
		c.AudioConfig.FrameDurationMs = def.AudioConfig.FrameDurationMs
	}
	c.WeComPush.ApplyDefaults()
}

// EnsureSessionSecret generates a cryptographically random SessionSecret if empty.
func (c *Config) EnsureSessionSecret() error {
	if strings.TrimSpace(c.Auth.SessionSecret) != "" {
		return nil
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Errorf("generate session secret: %w", err)
	}
	c.Auth.SessionSecret = base64.RawURLEncoding.EncodeToString(buf)
	return nil
}

// SessionSecretBytes decodes the base64url session secret (or raw bytes fallback).
func (c *Config) SessionSecretBytes() ([]byte, error) {
	s := strings.TrimSpace(c.Auth.SessionSecret)
	if s == "" {
		return nil, domain.NewError(domain.ErrInternal, domain.CodeInternal, "session secret is empty")
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(b) >= 16 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) >= 16 {
		return b, nil
	}
	return []byte(s), nil
}

// IsLoopbackBind reports whether addr resolves strictly to a loopback interface.
// Empty host (":8765"), "0.0.0.0", "[::]", or LAN/VPN IPs return false.
func IsLoopbackBind(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	// Strip IPv6 zone if any before parsing.
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return ip.IsLoopback()
}

// Validate checks configuration invariants, rejecting unsafe non-loopback binds without password.
func (c *Config) Validate() error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(c.ListenAddr))
	if err != nil {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid listenAddr %q: %v", c.ListenAddr, err))
	}
	_ = host
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid listenAddr port %q", portStr))
	}

	if !IsLoopbackBind(c.ListenAddr) && strings.TrimSpace(c.Auth.PasswordHash) == "" {
		return domain.NewError(domain.ErrPolicyViolation, domain.CodePolicyViolation,
			"refusing non-loopback bind without initialized password hash")
	}

	if c.Auth.SessionTTLMinutes <= 0 {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			"sessionTtlMinutes must be positive")
	}

	if _, err := ParseTrustedProxies(c.TrustedProxies); err != nil {
		return err
	}

	if c.TLS.Enabled && !c.TLS.AutoSelfSigned {
		if strings.TrimSpace(c.TLS.CertFile) == "" || strings.TrimSpace(c.TLS.KeyFile) == "" {
			return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
				"tls.certFile and tls.keyFile are required when tls.enabled=true and autoSelfSigned=false")
		}
	}

	if err := c.WeComPush.Validate(); err != nil {
		return err
	}

	return nil
}

// RedactedView returns a settings view safe for API responses (no secrets or hashes).
func (c *Config) RedactedView() SettingsView {
	return SettingsView{
		ListenAddr:                       c.ListenAddr,
		RuntimeDir:                       c.RuntimeDir,
		TLS:                              c.TLS,
		SessionTTLMinutes:                c.Auth.SessionTTLMinutes,
		PasswordInitialized:              strings.TrimSpace(c.Auth.PasswordHash) != "",
		TrustedProxies:                   append([]string(nil), c.TrustedProxies...),
		AllowedOrigins:                   append([]string(nil), c.AllowedOrigins...),
		AutoSendNotifications:            c.AutoSendNotifications,
		AutoDeleteNotificationsAfterSend: c.AutoDeleteNotificationsAfterSend,
		CustomISDRs:                      append([]string(nil), c.CustomISDRs...),
		UIPrefs:                          c.UIPrefs,
		AudioConfig:                      c.AudioConfig,
		WeComPush:                        c.WeComPush.RedactedView(),
	}
}

// ApplySettingsUpdate applies a partial settings update and validates the resulting config.
func (c *Config) ApplySettingsUpdate(upd SettingsUpdate) error {
	clone := *c
	clone.TrustedProxies = append([]string(nil), c.TrustedProxies...)
	clone.AllowedOrigins = append([]string(nil), c.AllowedOrigins...)
	clone.CustomISDRs = append([]string(nil), c.CustomISDRs...)
	clone.TLS.SANHosts = append([]string(nil), c.TLS.SANHosts...)
	clone.WeComPush = c.WeComPush.Clone()

	if upd.ListenAddr != nil {
		clone.ListenAddr = strings.TrimSpace(*upd.ListenAddr)
	}
	if upd.TLS != nil {
		clone.TLS = *upd.TLS
		clone.TLS.SANHosts = append([]string(nil), upd.TLS.SANHosts...)
		if clone.TLS.CertFile == "" {
			clone.TLS.CertFile = filepath.Join(clone.RuntimeDir, DefaultCertRelPath)
		}
		if clone.TLS.KeyFile == "" {
			clone.TLS.KeyFile = filepath.Join(clone.RuntimeDir, DefaultKeyRelPath)
		}
	}
	if upd.SessionTTLMinutes != nil {
		clone.Auth.SessionTTLMinutes = *upd.SessionTTLMinutes
	}
	if upd.TrustedProxies != nil {
		clone.TrustedProxies = append([]string(nil), (*upd.TrustedProxies)...)
	}
	if upd.AllowedOrigins != nil {
		clone.AllowedOrigins = append([]string(nil), (*upd.AllowedOrigins)...)
	}
	if upd.AutoSendNotifications != nil {
		clone.AutoSendNotifications = *upd.AutoSendNotifications
	}
	if upd.AutoDeleteNotificationsAfterSend != nil {
		clone.AutoDeleteNotificationsAfterSend = *upd.AutoDeleteNotificationsAfterSend
	}
	if upd.CustomISDRs != nil {
		clone.CustomISDRs = append([]string(nil), (*upd.CustomISDRs)...)
	}
	if upd.UIPrefs != nil {
		clone.UIPrefs = *upd.UIPrefs
	}
	if upd.AudioConfig != nil {
		clone.AudioConfig = *upd.AudioConfig
	}
	if upd.WeComPush != nil {
		clone.WeComPush.ApplyUpdate(upd.WeComPush)
	}
	clone.ApplyDefaults()
	if err := clone.Validate(); err != nil {
		return err
	}
	*c = clone
	return nil
}

func isYAMLPath(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".yaml" || ext == ".yml"
}

// LoadConfig loads a Config from JSON or YAML file, applying defaults and validating it.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := DefaultConfig()
	if isYAMLPath(path) {
		if err := UnmarshalConfigYAML(data, &cfg); err != nil {
			return nil, domain.WrapError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid YAML config", err)
		}
	} else {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return nil, domain.WrapError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid JSON config", err)
		}
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// SaveConfig validates and atomically writes cfg to path (mode 0600) in JSON or YAML format.
func SaveConfig(path string, cfg *Config) error {
	if cfg == nil {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "nil config")
	}
	copyCfg := *cfg
	copyCfg.ApplyDefaults()
	if err := copyCfg.Validate(); err != nil {
		return err
	}

	var data []byte
	var err error
	if isYAMLPath(path) {
		data, err = MarshalConfigYAML(&copyCfg)
	} else {
		data, err = json.MarshalIndent(&copyCfg, "", "  ")
		if err == nil {
			data = append(data, '\n')
		}
	}
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	if err := AtomicWriteFile(path, data, 0o600); err != nil {
		return err
	}
	*cfg = copyCfg
	return nil
}

// LoadOrInitConfig loads an existing config or initializes a new one with a random session secret.
func LoadOrInitConfig(path string) (*Config, bool, error) {
	cfg, err := LoadConfig(path)
	if err == nil {
		needsSecretSave := strings.TrimSpace(cfg.Auth.SessionSecret) == ""
		if err := cfg.EnsureSessionSecret(); err != nil {
			return nil, false, err
		}
		if needsSecretSave {
			if err := SaveConfig(path, cfg); err != nil {
				return nil, false, err
			}
		}
		return cfg, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}

	def := DefaultConfig()
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		// If saving outside DefaultRuntimeDir (e.g. test temp dir), keep runtimeDir sensible if unset.
		if path != DefaultConfigPath {
			def.RuntimeDir = dir
			def.TLS.CertFile = filepath.Join(dir, DefaultCertRelPath)
			def.TLS.KeyFile = filepath.Join(dir, DefaultKeyRelPath)
		}
	}
	if err := def.EnsureSessionSecret(); err != nil {
		return nil, false, err
	}
	if err := SaveConfig(path, &def); err != nil {
		return nil, false, err
	}
	return &def, true, nil
}

// AtomicWriteFile writes data to a temporary file in the target directory, syncs, chmods, and renames.
func AtomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Chmod(mode); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename temp file to %s: %w", path, err)
	}
	cleanup = false
	return nil
}
