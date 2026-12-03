package server

import (
	"context"
	"crypto/tls"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"esim-manager/internal/config"
	"esim-manager/internal/domain"
)

// SystemMetadata provides static and runtime daemon metadata exposed via /api/v1/health and /api/v1/system/status.
type SystemMetadata struct {
	Version       string
	MockMode      bool
	RootManager   domain.RootManager
	Arch          string
	AndroidABI    string
	AndroidAPI    int
	ActiveDrivers []string
	StartedAt     time.Time
}

// Options configures a dependency-injected HTTP/HTTPS + WebSocket + SPA Server.
type Options struct {
	Config     *config.Config
	ConfigPath string

	Euicc  domain.EuiccService
	SMS    domain.SmsService
	Calls  domain.CallService
	Events domain.EventBus
	Mock   domain.MockControlService
	WeCom  WeComPusher
	System SystemMetadata

	// Optional security component overrides (auto-constructed from Config if nil).
	Sessions           *config.SessionManager
	RateLimiter        *config.RateLimiter
	NonceStore         *config.FileNonceStore
	StaticFS           fs.FS
	PasswordIterations int
}

// Server serves the Esim-Manager REST API, RFC 6455 WebSockets, SSE stream, and embedded WebUI SPA.
type Server struct {
	cfgMu          sync.RWMutex
	cfg            config.Config
	cfgPath        string
	trustedProxies []netip.Prefix
	csrf           *config.CSRFValidator

	euicc  domain.EuiccService
	sms    domain.SmsService
	calls  domain.CallService
	events domain.EventBus
	mock   domain.MockControlService
	wecom  WeComPusher
	sys    SystemMetadata

	sessions    *config.SessionManager
	rateLimiter *config.RateLimiter
	nonces      *config.FileNonceStore
	streams     *sessionStreamRegistry
	pbkdf2Iter  int

	handler        http.Handler
	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc

	httpMu  sync.Mutex
	httpSrv *http.Server
}

// New constructs and validates a new Server instance from opts.
func New(opts Options) (*Server, error) {
	var cfg config.Config
	if opts.Config != nil {
		cfg = *opts.Config
	} else {
		cfg = config.DefaultConfig()
	}
	cfg.ApplyDefaults()
	if err := cfg.EnsureSessionSecret(); err != nil {
		return nil, err
	}

	trusted, err := config.ParseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}

	sessions := opts.Sessions
	if sessions == nil {
		secBytes, err := cfg.SessionSecretBytes()
		if err != nil {
			return nil, err
		}
		sessions, err = config.NewSessionManager(secBytes)
		if err != nil {
			return nil, err
		}
	}

	rl := opts.RateLimiter
	if rl == nil {
		rl = config.NewRateLimiter()
	}

	nonces := opts.NonceStore
	if nonces == nil {
		if strings.TrimSpace(opts.ConfigPath) != "" {
			nonces = config.NewFileNonceStore(config.NonceStorePathFromConfig(opts.ConfigPath))
		} else if strings.TrimSpace(cfg.RuntimeDir) != "" {
			nonces = config.NewFileNonceStore(filepath.Join(cfg.RuntimeDir, "tmp", "nonces.json"))
		}
	}

	evBus := opts.Events
	if evBus == nil {
		evBus = domain.NewInMemoryEventBus(64)
	}

	sys := opts.System
	if strings.TrimSpace(sys.Version) == "" {
		sys.Version = "v0.1.0"
	}
	if strings.TrimSpace(sys.Arch) == "" {
		sys.Arch = runtime.GOARCH
	}
	if sys.RootManager == "" {
		sys.RootManager = domain.RootManagerNone
	}
	if sys.StartedAt.IsZero() {
		sys.StartedAt = time.Now()
	}

	pbkdf2Iter := opts.PasswordIterations
	if pbkdf2Iter <= 0 {
		pbkdf2Iter = config.DefaultPBKDF2Iterations
	}

	shutdownCtx, shutdownCancel := context.WithCancel(context.Background())

	s := &Server{
		cfg:            cfg,
		cfgPath:        strings.TrimSpace(opts.ConfigPath),
		trustedProxies: trusted,
		csrf:           config.NewCSRFValidator(cfg.AllowedOrigins),
		euicc:          opts.Euicc,
		sms:            opts.SMS,
		calls:          opts.Calls,
		events:         evBus,
		mock:           opts.Mock,
		wecom:          opts.WeCom,
		sys:            sys,
		sessions:       sessions,
		rateLimiter:    rl,
		nonces:         nonces,
		streams:        newSessionStreamRegistry(),
		pbkdf2Iter:     pbkdf2Iter,
		shutdownCtx:    shutdownCtx,
		shutdownCancel: shutdownCancel,
	}

	s.handler = s.buildHandler(opts.StaticFS)
	return s, nil
}

// NewServer is an alias for New for convenience in daemon wiring.
func NewServer(opts Options) (*Server, error) {
	return New(opts)
}

// Handler returns the root http.Handler with security headers, API routes, and embedded SPA serving.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// Sessions returns the active SessionManager.
func (s *Server) Sessions() *config.SessionManager {
	return s.sessions
}

// NonceStore returns the active FileNonceStore.
func (s *Server) NonceStore() *config.FileNonceStore {
	return s.nonces
}

// RateLimiter returns the active login RateLimiter.
func (s *Server) RateLimiter() *config.RateLimiter {
	return s.rateLimiter
}

// ConfigSnapshot returns a thread-safe copy of the current server configuration.
func (s *Server) ConfigSnapshot() config.Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	clone := s.cfg
	clone.TrustedProxies = append([]string(nil), s.cfg.TrustedProxies...)
	clone.AllowedOrigins = append([]string(nil), s.cfg.AllowedOrigins...)
	clone.CustomISDRs = append([]string(nil), s.cfg.CustomISDRs...)
	clone.TLS.SANHosts = append([]string(nil), s.cfg.TLS.SANHosts...)
	clone.WeComPush = s.cfg.WeComPush.Clone()
	return clone
}

func (s *Server) trustedProxiesSnapshot() []netip.Prefix {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.trustedProxies
}

func (s *Server) csrfValidatorSnapshot() *config.CSRFValidator {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.csrf
}

func (s *Server) passwordHashSnapshot() string {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg.Auth.PasswordHash
}

func (s *Server) sessionTTLSnapshot() time.Duration {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	mins := s.cfg.Auth.SessionTTLMinutes
	if mins <= 0 {
		mins = config.DefaultSessionTTL
	}
	return time.Duration(mins) * time.Minute
}

func (s *Server) tlsEnabledSnapshot() bool {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg.TLS.Enabled
}

// ListenAndServe starts the HTTP or HTTPS server on cfg.ListenAddr and blocks until ctx is cancelled or Shutdown is called.
func (s *Server) ListenAndServe(ctx context.Context) error {
	cfg := s.ConfigSnapshot()
	if err := cfg.Validate(); err != nil {
		return err
	}

	var tlsCfg *tls.Config
	if cfg.TLS.Enabled {
		var err error
		tlsCfg, err = config.BuildTLSConfig(cfg.TLS)
		if err != nil {
			return err
		}
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	return s.Serve(ctx, ln)
}

// Serve accepts connections on ln (plain TCP or TLS-wrapped) until ctx is cancelled or Shutdown is called.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	httpSrv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	s.httpMu.Lock()
	if s.shutdownCtx.Err() != nil {
		s.httpMu.Unlock()
		_ = ln.Close()
		return nil
	}
	s.httpSrv = httpSrv
	s.httpMu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.Shutdown(shutCtx)
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-errCh:
		s.shutdownCancel()
		s.streams.RevokeAll()
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// Shutdown gracefully terminates all active realtime streams and shuts down the HTTP server.
func (s *Server) Shutdown(ctx context.Context) error {
	s.shutdownCancel()
	s.streams.RevokeAll()

	s.httpMu.Lock()
	httpSrv := s.httpSrv
	s.httpMu.Unlock()

	if httpSrv != nil {
		return httpSrv.Shutdown(ctx)
	}
	return nil
}

func (s *Server) buildHandler(staticFS fs.FS) http.Handler {
	apiMux := http.NewServeMux()
	s.registerRoutes(apiMux)

	spaHandler := buildSPAHandler(staticFS)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		applySecurityHeaders(w)

		p := r.URL.Path
		if p == "/api" || strings.HasPrefix(p, "/api/") {
			s.serveAPI(apiMux, w, r)
			return
		}

		spaHandler.ServeHTTP(w, r)
	})
}

func (s *Server) serveAPI(apiMux *http.ServeMux, w http.ResponseWriter, r *http.Request) {
	_, pattern := apiMux.Handler(r)
	if pattern != "" {
		apiMux.ServeHTTP(w, r)
		return
	}

	// Distinguish 405 Method Not Allowed from 404 Not Found with structured JSON responses.
	var allowed []string
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if m == r.Method {
			continue
		}
		probe := r.Clone(r.Context())
		probe.Method = m
		if _, p := apiMux.Handler(probe); p != "" {
			allowed = append(allowed, m)
			if m == http.MethodGet {
				allowed = append(allowed, http.MethodHead)
			}
		}
	}
	if len(allowed) > 0 {
		w.Header().Set("Allow", strings.Join(allowed, ", "))
		writeError(w, methodNotAllowedError(r.Method))
		return
	}

	writeError(w, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "API endpoint not found: "+r.URL.Path))
}

func (s *Server) registerRoutes(mux *http.ServeMux) {
	// System & Auth (public)
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/local-exchange", s.handleLocalExchange)

	// System, Auth & Settings (protected)
	mux.HandleFunc("GET /api/v1/system/status", s.requireAuth(false, s.handleSystemStatus))
	mux.HandleFunc("POST /api/v1/auth/logout", s.requireAuth(false, s.handleLogout))
	mux.HandleFunc("POST /api/v1/auth/change-password", s.requireAuth(false, s.handleChangePassword))
	mux.HandleFunc("GET /api/v1/settings", s.requireAuth(false, s.handleGetSettings))
	mux.HandleFunc("PUT /api/v1/settings", s.requireAuth(false, s.handleUpdateSettings))

	// eSIM / OpenEUICC (protected)
	mux.HandleFunc("GET /api/v1/euicc/channels", s.requireAuth(false, s.handleEuiccListChannels))
	mux.HandleFunc("GET /api/v1/euicc/compatibility", s.requireAuth(false, s.handleEuiccCompatibility))
	mux.HandleFunc("GET /api/v1/euicc/channels/{channelId}/info", s.requireAuth(false, s.handleEuiccChipInfo))
	mux.HandleFunc("PUT /api/v1/euicc/channels/{channelId}/default-dp", s.requireAuth(false, s.handleEuiccSetDefaultDP))
	mux.HandleFunc("GET /api/v1/euicc/channels/{channelId}/profiles", s.requireAuth(false, s.handleEuiccListProfiles))
	mux.HandleFunc("POST /api/v1/euicc/activation-code/parse", s.requireAuth(false, s.handleEuiccParseActivationCode))
	mux.HandleFunc("POST /api/v1/euicc/channels/{channelId}/download/initiate", s.requireAuth(false, s.handleEuiccInitiateDownload))
	mux.HandleFunc("POST /api/v1/euicc/download/{sessionId}/confirm", s.requireAuth(false, s.handleEuiccConfirmDownload))
	mux.HandleFunc("POST /api/v1/euicc/download/{sessionId}/cancel", s.requireAuth(false, s.handleEuiccCancelDownload))
	mux.HandleFunc("POST /api/v1/euicc/channels/{channelId}/smds/discover", s.requireAuth(false, s.handleEuiccDiscoverSMDS))
	mux.HandleFunc("POST /api/v1/euicc/channels/{channelId}/profiles/{iccid}/enable", s.requireAuth(false, s.handleEuiccEnableProfile))
	mux.HandleFunc("POST /api/v1/euicc/channels/{channelId}/profiles/{iccid}/disable", s.requireAuth(false, s.handleEuiccDisableProfile))
	mux.HandleFunc("DELETE /api/v1/euicc/channels/{channelId}/profiles/{iccid}", s.requireAuth(false, s.handleEuiccDeleteProfile))
	mux.HandleFunc("PATCH /api/v1/euicc/channels/{channelId}/profiles/{iccid}/nickname", s.requireAuth(false, s.handleEuiccSetNickname))
	mux.HandleFunc("GET /api/v1/euicc/channels/{channelId}/notifications", s.requireAuth(false, s.handleEuiccListNotifications))
	mux.HandleFunc("POST /api/v1/euicc/channels/{channelId}/notifications/{seq}/process", s.requireAuth(false, s.handleEuiccProcessNotification))
	mux.HandleFunc("POST /api/v1/euicc/channels/{channelId}/notifications/process-all", s.requireAuth(false, s.handleEuiccProcessAllNotifications))
	mux.HandleFunc("DELETE /api/v1/euicc/channels/{channelId}/notifications/{seq}", s.requireAuth(false, s.handleEuiccDeleteNotification))
	mux.HandleFunc("POST /api/v1/euicc/channels/{channelId}/memory-reset", s.requireAuth(false, s.handleEuiccMemoryReset))
	mux.HandleFunc("GET /api/v1/euicc/channels/{channelId}/apdu-log", s.requireAuth(false, s.handleEuiccAPDULog))
	mux.HandleFunc("GET /api/v1/euicc/channels/{channelId}/diagnostics/export", s.requireAuth(false, s.handleEuiccDiagnosticsExport))
	mux.HandleFunc("GET /api/v1/euicc/isdr-aids", s.requireAuth(false, s.handleEuiccGetISDRAIDs))
	mux.HandleFunc("PUT /api/v1/euicc/isdr-aids", s.requireAuth(false, s.handleEuiccSetISDRAIDs))

	// SMS (protected)
	mux.HandleFunc("GET /api/v1/sms/sims", s.requireAuth(false, s.handleSMSListSIMs))
	mux.HandleFunc("GET /api/v1/sms/conversations", s.requireAuth(false, s.handleSMSListConversations))
	mux.HandleFunc("GET /api/v1/sms/threads/{threadId}", s.requireAuth(false, s.handleSMSGetThread))
	mux.HandleFunc("GET /api/v1/sms/messages", s.requireAuth(false, s.handleSMSListMessages))
	mux.HandleFunc("POST /api/v1/sms/segments/preview", s.requireAuth(false, s.handleSMSPreviewSegments))
	mux.HandleFunc("POST /api/v1/sms/send", s.requireAuth(false, s.handleSMSSend))
	mux.HandleFunc("PATCH /api/v1/sms/messages/{id}/read", s.requireAuth(false, s.handleSMSMarkRead))
	mux.HandleFunc("PATCH /api/v1/sms/threads/{threadId}/read", s.requireAuth(false, s.handleSMSMarkThreadRead))
	mux.HandleFunc("DELETE /api/v1/sms/messages/{id}", s.requireAuth(false, s.handleSMSDeleteMessage))
	mux.HandleFunc("DELETE /api/v1/sms/threads/{threadId}", s.requireAuth(false, s.handleSMSDeleteThread))
	mux.HandleFunc("GET /api/v1/sms/push/wecom/status", s.requireAuth(false, s.handleWeComPushStatus))
	mux.HandleFunc("POST /api/v1/sms/push/wecom/test", s.requireAuth(false, s.handleWeComPushTest))

	// Calls & Voice Audio (protected)
	mux.HandleFunc("GET /api/v1/calls/active", s.requireAuth(false, s.handleCallsActive))
	mux.HandleFunc("GET /api/v1/calls/history", s.requireAuth(false, s.handleCallsHistory))
	mux.HandleFunc("DELETE /api/v1/calls/history/{id}", s.requireAuth(false, s.handleCallsDeleteHistory))
	mux.HandleFunc("POST /api/v1/calls/dial", s.requireAuth(false, s.handleCallsDial))
	mux.HandleFunc("POST /api/v1/calls/{callId}/answer", s.requireAuth(false, s.handleCallsAnswer))
	mux.HandleFunc("POST /api/v1/calls/{callId}/hangup", s.requireAuth(false, s.handleCallsHangup))
	mux.HandleFunc("POST /api/v1/calls/{callId}/dtmf", s.requireAuth(false, s.handleCallsDTMF))
	mux.HandleFunc("POST /api/v1/calls/{callId}/control", s.requireAuth(false, s.handleCallsControl))
	mux.HandleFunc("GET /api/v1/calls/audio/capabilities", s.requireAuth(false, s.handleCallsAudioCapabilities))
	mux.HandleFunc("GET /api/v1/calls/{callId}/audio", s.requireAuth(true, s.handleCallsAudioWS))

	// Real-time event streams (protected; ?token= fallback allowed)
	mux.HandleFunc("GET /api/v1/ws", s.requireAuth(true, s.handleEventsWS))
	mux.HandleFunc("GET /api/v1/events", s.requireAuth(true, s.handleEventsSSE))

	// Mock Test Control (returns 404 when mockMode is off; protected when mockMode is on)
	mux.HandleFunc("POST /api/v1/mock/sms/receive", s.mockGate(s.requireAuth(false, s.handleMockSMSReceive)))
	mux.HandleFunc("POST /api/v1/mock/calls/incoming", s.mockGate(s.requireAuth(false, s.handleMockCallsIncoming)))
	mux.HandleFunc("POST /api/v1/mock/calls/{callId}/remote-answer", s.mockGate(s.requireAuth(false, s.handleMockCallsRemoteAnswer)))
	mux.HandleFunc("POST /api/v1/mock/calls/{callId}/remote-hangup", s.mockGate(s.requireAuth(false, s.handleMockCallsRemoteHangup)))
}

func (s *Server) mockGate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.ensureMock(); err != nil {
			writeError(w, err)
			return
		}
		next(w, r)
	}
}
