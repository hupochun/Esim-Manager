package call

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"esim-manager/internal/android"
	"esim-manager/internal/config"
	"esim-manager/internal/domain"
)

const (
	DefaultSampleRateHz    = 16000
	DefaultChannels        = 1
	DefaultBitDepth        = 16
	DefaultFrameDurationMs = 20
	DefaultCodecPCM16LE    = "pcm_s16le"
	DefaultPCMFrameBytes   = 640 // 16000 Hz * 1 ch * 2 bytes * 20ms / 1000 = 640 bytes
	wavHeaderBytes         = 44
)

// MixerControl represents a single tinymix control assignment.
type MixerControl struct {
	Control string `json:"control"`
	Value   string `json:"value"`
}

// VoiceMixerProfile defines device-specific ALSA/TinyALSA PCM routing and mixer controls
// needed to expose in-call downlink/uplink audio on rooted Android hardware.
type VoiceMixerProfile struct {
	Name             string         `json:"name,omitempty"`
	CaptureCard      int            `json:"captureCard"`
	CaptureDevice    int            `json:"captureDevice"`
	PlaybackCard     int            `json:"playbackCard"`
	PlaybackDevice   int            `json:"playbackDevice"`
	SetupControls    []MixerControl `json:"setupControls,omitempty"`
	TeardownControls []MixerControl `json:"teardownControls,omitempty"`
}

// PCMTransport abstracts bidirectional raw PCM pipes attached to TinyALSA capture/playback endpoints.
type PCMTransport interface {
	io.ReadWriteCloser
}

// PCMStreamFactory opens a bidirectional raw PCM transport for a resolved TinyALSA profile.
type PCMStreamFactory func(ctx context.Context, resolved resolvedALSAEndpoints, caps domain.AudioCapabilities) (PCMTransport, error)

type resolvedALSAEndpoints struct {
	tinycapBin       string
	tinyplayBin      string
	tinymixBin       string
	captureCard      int
	captureDevice    int
	playbackCard     int
	playbackDevice   int
	setupControls    []MixerControl
	teardownControls []MixerControl
}

// TinyALSAConfig configures the TinyALSAAudioBridge hardware probe and PCM streamer.
type TinyALSAConfig struct {
	Enabled           bool
	Driver            string
	Device            string
	DevSndDir         string
	ProcAsoundPCMPath string
	MixerProfilePath  string
	Profile           *VoiceMixerProfile
	CaptureCard       int
	CaptureDevice     int
	PlaybackCard      int
	PlaybackDevice    int
	SampleRateHz      int
	Channels          int
	BitDepth          int
	FrameDurationMs   int
	Exec              android.CmdExec
	LookPath          func(name string) (string, error)
	Stat              func(path string) (os.FileInfo, error)
	ReadFile          func(path string) ([]byte, error)
	Glob              func(pattern string) ([]string, error)
	StreamFactory     PCMStreamFactory
}

// TinyALSAAudioBridge implements domain.AudioBridge for rooted Android devices using TinyALSA.
// When the modem/DSP voice path is hardware-isolated or unconfigured, it explicitly reports
// Reason: "HAL_VOICE_PATH_ISOLATED" and ControlOnly: true.
type TinyALSAAudioBridge struct {
	mu  sync.RWMutex
	cfg TinyALSAConfig
}

var _ domain.AudioBridge = (*TinyALSAAudioBridge)(nil)

// NewTinyALSAAudioBridge constructs a TinyALSAAudioBridge from TinyALSAConfig with safe defaults.
func NewTinyALSAAudioBridge(cfg TinyALSAConfig) *TinyALSAAudioBridge {
	if cfg.DevSndDir == "" {
		cfg.DevSndDir = "/dev/snd"
	}
	if cfg.ProcAsoundPCMPath == "" {
		cfg.ProcAsoundPCMPath = "/proc/asound/pcm"
	}
	if cfg.SampleRateHz <= 0 {
		cfg.SampleRateHz = DefaultSampleRateHz
	}
	if cfg.Channels <= 0 {
		cfg.Channels = DefaultChannels
	}
	if cfg.BitDepth <= 0 {
		cfg.BitDepth = DefaultBitDepth
	}
	if cfg.FrameDurationMs <= 0 {
		cfg.FrameDurationMs = DefaultFrameDurationMs
	}
	if cfg.Exec == nil {
		cfg.Exec = android.NewShellRunner()
	}
	if cfg.Stat == nil {
		cfg.Stat = os.Stat
	}
	if cfg.ReadFile == nil {
		cfg.ReadFile = os.ReadFile
	}
	if cfg.Glob == nil {
		cfg.Glob = filepath.Glob
	}
	if cfg.LookPath == nil {
		cfg.LookPath = defaultAndroidLookPath(cfg.Stat)
	}
	b := &TinyALSAAudioBridge{cfg: cfg}
	if b.cfg.StreamFactory == nil {
		b.cfg.StreamFactory = b.defaultSubprocessStreamFactory
	}
	return b
}

// NewTinyALSAAudioBridgeFromAudioConfig constructs a TinyALSAAudioBridge from config.AudioConfig.
func NewTinyALSAAudioBridgeFromAudioConfig(execer android.CmdExec, audioCfg config.AudioConfig, runtimeDir string) *TinyALSAAudioBridge {
	profilePath := ""
	if strings.TrimSpace(runtimeDir) != "" {
		profilePath = filepath.Join(strings.TrimSpace(runtimeDir), "voice_mixer.json")
	}
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(audioCfg.Device)), ".json") {
		profilePath = strings.TrimSpace(audioCfg.Device)
	}
	return NewTinyALSAAudioBridge(TinyALSAConfig{
		Enabled:          audioCfg.Enabled,
		Driver:           audioCfg.Driver,
		Device:           audioCfg.Device,
		MixerProfilePath: profilePath,
		CaptureCard:      audioCfg.CaptureCard,
		PlaybackCard:     audioCfg.PlaybackCard,
		SampleRateHz:     audioCfg.SampleRateHz,
		Channels:         audioCfg.Channels,
		BitDepth:         audioCfg.BitDepth,
		FrameDurationMs:  audioCfg.FrameDurationMs,
		Exec:             execer,
	})
}

func defaultAndroidLookPath(statFn func(string) (os.FileInfo, error)) func(string) (string, error) {
	searchDirs := []string{"/system/bin", "/vendor/bin", "/system/xbin", "/odm/bin"}
	return func(name string) (string, error) {
		for _, dir := range searchDirs {
			cand := filepath.Join(dir, name)
			if info, err := statFn(cand); err == nil && !info.IsDir() {
				return cand, nil
			}
		}
		return exec.LookPath(name)
	}
}

func (b *TinyALSAAudioBridge) baseCapabilities() domain.AudioCapabilities {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return domain.AudioCapabilities{
		SampleRateHz:    b.cfg.SampleRateHz,
		Channels:        b.cfg.Channels,
		BitDepth:        b.cfg.BitDepth,
		FrameDurationMs: b.cfg.FrameDurationMs,
		Codec:           DefaultCodecPCM16LE,
	}
}

func isolatedCapabilities(base domain.AudioCapabilities) *domain.AudioCapabilities {
	out := base
	out.Supported = false
	out.Driver = "tinyalsa"
	out.ControlOnly = true
	out.Reason = string(domain.CodeHALVoicePathIsolated)
	return &out
}

// UpdateConfig replaces the TinyALSAConfig dynamically (e.g. when settings change).
func (b *TinyALSAAudioBridge) UpdateConfig(cfg TinyALSAConfig) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if cfg.DevSndDir == "" {
		cfg.DevSndDir = b.cfg.DevSndDir
	}
	if cfg.ProcAsoundPCMPath == "" {
		cfg.ProcAsoundPCMPath = b.cfg.ProcAsoundPCMPath
	}
	if cfg.SampleRateHz <= 0 {
		cfg.SampleRateHz = DefaultSampleRateHz
	}
	if cfg.Channels <= 0 {
		cfg.Channels = DefaultChannels
	}
	if cfg.BitDepth <= 0 {
		cfg.BitDepth = DefaultBitDepth
	}
	if cfg.FrameDurationMs <= 0 {
		cfg.FrameDurationMs = DefaultFrameDurationMs
	}
	if cfg.Exec == nil {
		cfg.Exec = b.cfg.Exec
	}
	if cfg.LookPath == nil {
		cfg.LookPath = b.cfg.LookPath
	}
	if cfg.Stat == nil {
		cfg.Stat = b.cfg.Stat
	}
	if cfg.ReadFile == nil {
		cfg.ReadFile = b.cfg.ReadFile
	}
	if cfg.Glob == nil {
		cfg.Glob = b.cfg.Glob
	}
	if cfg.StreamFactory == nil {
		cfg.StreamFactory = b.cfg.StreamFactory
	}
	b.cfg = cfg
}

func (b *TinyALSAAudioBridge) probe(ctx context.Context) (*domain.AudioCapabilities, resolvedALSAEndpoints, bool) {
	_ = ctx
	b.mu.RLock()
	cfg := b.cfg
	b.mu.RUnlock()

	base := domain.AudioCapabilities{
		SampleRateHz:    cfg.SampleRateHz,
		Channels:        cfg.Channels,
		BitDepth:        cfg.BitDepth,
		FrameDurationMs: cfg.FrameDurationMs,
		Codec:           DefaultCodecPCM16LE,
	}

	drv := strings.ToLower(strings.TrimSpace(cfg.Driver))
	if drv == "disabled" || drv == "none" || drv == "isolated" {
		return isolatedCapabilities(base), resolvedALSAEndpoints{}, false
	}

	// Load optional VoiceMixerProfile from inline config or MixerProfilePath.
	var prof *VoiceMixerProfile
	if cfg.Profile != nil {
		cp := *cfg.Profile
		prof = &cp
	} else if strings.TrimSpace(cfg.MixerProfilePath) != "" {
		if raw, err := cfg.ReadFile(cfg.MixerProfilePath); err == nil && len(raw) > 0 {
			var loaded VoiceMixerProfile
			if json.Unmarshal(raw, &loaded) == nil {
				prof = &loaded
			}
		}
	}

	// If neither explicit AudioConfig.Enabled nor a voice mixer profile is configured,
	// treat the voice path as hardware-isolated/unconfigured rather than blindly opening random PCM nodes.
	if !cfg.Enabled && prof == nil {
		return isolatedCapabilities(base), resolvedALSAEndpoints{}, false
	}

	// Verify /dev/snd/pcmC*D* nodes exist.
	pcmNodes, err := cfg.Glob(filepath.Join(cfg.DevSndDir, "pcmC*D*"))
	if err != nil || len(pcmNodes) == 0 {
		return isolatedCapabilities(base), resolvedALSAEndpoints{}, false
	}

	capCard := cfg.CaptureCard
	capDev := cfg.CaptureDevice
	playCard := cfg.PlaybackCard
	playDev := cfg.PlaybackDevice
	var setupCtrls, teardownCtrls []MixerControl

	if prof != nil {
		capCard = prof.CaptureCard
		capDev = prof.CaptureDevice
		playCard = prof.PlaybackCard
		playDev = prof.PlaybackDevice
		setupCtrls = append([]MixerControl(nil), prof.SetupControls...)
		teardownCtrls = append([]MixerControl(nil), prof.TeardownControls...)
	} else if cCard, cDev, ok := parsePCMDeviceSpec(cfg.Device); ok {
		capCard, capDev = cCard, cDev
		playCard, playDev = cCard, cDev
	}

	// Check specific capture (`c`) and playback (`p`) PCM character devices exist.
	capNode := filepath.Join(cfg.DevSndDir, fmt.Sprintf("pcmC%dD%dc", capCard, capDev))
	playNode := filepath.Join(cfg.DevSndDir, fmt.Sprintf("pcmC%dD%dp", playCard, playDev))
	if _, err := cfg.Stat(capNode); err != nil {
		return isolatedCapabilities(base), resolvedALSAEndpoints{}, false
	}
	if _, err := cfg.Stat(playNode); err != nil {
		return isolatedCapabilities(base), resolvedALSAEndpoints{}, false
	}

	// If /proc/asound/pcm exists and no explicit mixer profile was given, check whether the selected
	// PCM device is a hostless DSP stub (which cannot stream CPU PCM without mixer routing).
	if prof == nil {
		if rawPCM, err := cfg.ReadFile(cfg.ProcAsoundPCMPath); err == nil && len(rawPCM) > 0 {
			if isHostlessVoiceStub(string(rawPCM), capCard, capDev) {
				return isolatedCapabilities(base), resolvedALSAEndpoints{}, false
			}
		}
	}

	// Locate tinycap / tinyplay (and tinymix when mixer controls are configured).
	tinycapBin, err := cfg.LookPath("tinycap")
	if err != nil || tinycapBin == "" {
		return isolatedCapabilities(base), resolvedALSAEndpoints{}, false
	}
	tinyplayBin, err := cfg.LookPath("tinyplay")
	if err != nil || tinyplayBin == "" {
		return isolatedCapabilities(base), resolvedALSAEndpoints{}, false
	}
	tinymixBin := ""
	if len(setupCtrls) > 0 || len(teardownCtrls) > 0 {
		tinymixBin, err = cfg.LookPath("tinymix")
		if err != nil || tinymixBin == "" {
			return isolatedCapabilities(base), resolvedALSAEndpoints{}, false
		}
	} else if tm, err := cfg.LookPath("tinymix"); err == nil {
		tinymixBin = tm
	}

	caps := base
	caps.Supported = true
	caps.Driver = "tinyalsa"
	caps.ControlOnly = false
	caps.Reason = ""

	endpoints := resolvedALSAEndpoints{
		tinycapBin:       tinycapBin,
		tinyplayBin:      tinyplayBin,
		tinymixBin:       tinymixBin,
		captureCard:      capCard,
		captureDevice:    capDev,
		playbackCard:     playCard,
		playbackDevice:   playDev,
		setupControls:    setupCtrls,
		teardownControls: teardownCtrls,
	}
	return &caps, endpoints, true
}

func parsePCMDeviceSpec(spec string) (int, int, bool) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return 0, 0, false
	}
	// Accept "hw:0,1" or "0,1" or "pcmC0D1"
	lower := strings.ToLower(s)
	lower = strings.TrimPrefix(lower, "hw:")
	if strings.HasPrefix(lower, "pcmc") {
		rest := lower[len("pcmc"):]
		rest = strings.TrimRight(rest, "cp")
		parts := strings.SplitN(rest, "d", 2)
		if len(parts) == 2 {
			c, err1 := strconv.Atoi(parts[0])
			d, err2 := strconv.Atoi(parts[1])
			if err1 == nil && err2 == nil && c >= 0 && d >= 0 {
				return c, d, true
			}
		}
		return 0, 0, false
	}
	parts := strings.SplitN(lower, ",", 2)
	if len(parts) == 2 {
		c, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		d, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 == nil && err2 == nil && c >= 0 && d >= 0 {
			return c, d, true
		}
	}
	return 0, 0, false
}

func isHostlessVoiceStub(procPCM string, card, dev int) bool {
	prefix := fmt.Sprintf("%02d-%02d:", card, dev)
	for _, line := range strings.Split(procPCM, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, prefix) {
			lower := strings.ToLower(trimmed)
			if strings.Contains(lower, "hostless") || strings.Contains(lower, "afe-pcm") || strings.Contains(lower, "no-host") {
				return true
			}
		}
	}
	return false
}

// Capabilities probes TinyALSA voice capture/playback readiness and returns the HAL contract.
func (b *TinyALSAAudioBridge) Capabilities(ctx context.Context) (*domain.AudioCapabilities, error) {
	caps, _, _ := b.probe(ctx)
	return caps, nil
}

// OpenSession opens a live 16kHz 16-bit mono 20ms (640-byte) bidirectional PCM stream for callID.
func (b *TinyALSAAudioBridge) OpenSession(ctx context.Context, callID string) (domain.AudioStream, error) {
	if strings.TrimSpace(callID) == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "callId is required")
	}

	caps, endpoints, ok := b.probe(ctx)
	if !ok || !caps.Supported {
		return nil, domain.NewError(
			domain.ErrUnsupportedHAL,
			domain.CodeHALVoicePathIsolated,
			"device voice DSP path is hardware-isolated or TinyALSA voice profile is unconfigured",
		)
	}

	b.mu.RLock()
	execer := b.cfg.Exec
	factory := b.cfg.StreamFactory
	b.mu.RUnlock()

	// Apply voice mixer setup controls before opening PCM stream.
	for _, ctrl := range endpoints.setupControls {
		if strings.TrimSpace(ctrl.Control) == "" {
			continue
		}
		_, err := execer.Run(ctx, endpoints.tinymixBin, "-D", strconv.Itoa(endpoints.captureCard), ctrl.Control, ctrl.Value)
		if err != nil {
			return nil, domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable,
				fmt.Sprintf("apply tinymix control %q failed", ctrl.Control), err)
		}
	}

	streamCtx, cancel := context.WithCancel(context.Background())
	transport, err := factory(streamCtx, endpoints, *caps)
	if err != nil {
		cancel()
		b.runTeardownControls(execer, endpoints)
		return nil, domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "open TinyALSA PCM stream failed", err)
	}

	frameBytes := pcmFrameByteSize(*caps)
	return &tinyALSAStream{
		callID:     callID,
		caps:       *caps,
		frameBytes: frameBytes,
		transport:  transport,
		cancel:     cancel,
		onClose: func() {
			b.runTeardownControls(execer, endpoints)
		},
	}, nil
}

func (b *TinyALSAAudioBridge) runTeardownControls(execer android.CmdExec, endpoints resolvedALSAEndpoints) {
	if execer == nil || endpoints.tinymixBin == "" || len(endpoints.teardownControls) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, ctrl := range endpoints.teardownControls {
		if strings.TrimSpace(ctrl.Control) == "" {
			continue
		}
		_, _ = execer.Run(ctx, endpoints.tinymixBin, "-D", strconv.Itoa(endpoints.captureCard), ctrl.Control, ctrl.Value)
	}
}

func pcmFrameByteSize(caps domain.AudioCapabilities) int {
	bytesPerSample := caps.BitDepth / 8
	if bytesPerSample <= 0 {
		bytesPerSample = 2
	}
	ch := caps.Channels
	if ch <= 0 {
		ch = 1
	}
	rate := caps.SampleRateHz
	if rate <= 0 {
		rate = DefaultSampleRateHz
	}
	dur := caps.FrameDurationMs
	if dur <= 0 {
		dur = DefaultFrameDurationMs
	}
	n := (rate * ch * bytesPerSample * dur) / 1000
	if n <= 0 {
		return DefaultPCMFrameBytes
	}
	return n
}

func buildStreamingWAVHeader(caps domain.AudioCapabilities) []byte {
	hdr := make([]byte, wavHeaderBytes)
	rate := uint32(caps.SampleRateHz)
	ch := uint16(caps.Channels)
	bits := uint16(caps.BitDepth)
	byteRate := rate * uint32(ch) * uint32(bits/8)
	blockAlign := ch * (bits / 8)

	copy(hdr[0:4], "RIFF")
	binary.LittleEndian.PutUint32(hdr[4:8], 0xFFFFFFFF)
	copy(hdr[8:12], "WAVE")
	copy(hdr[12:16], "fmt ")
	binary.LittleEndian.PutUint32(hdr[16:20], 16) // PCM fmt chunk size
	binary.LittleEndian.PutUint16(hdr[20:22], 1)  // AudioFormat = 1 (PCM)
	binary.LittleEndian.PutUint16(hdr[22:24], ch)
	binary.LittleEndian.PutUint32(hdr[24:28], rate)
	binary.LittleEndian.PutUint32(hdr[28:32], byteRate)
	binary.LittleEndian.PutUint16(hdr[32:34], blockAlign)
	binary.LittleEndian.PutUint16(hdr[34:36], bits)
	copy(hdr[36:40], "data")
	binary.LittleEndian.PutUint32(hdr[40:44], 0xFFFFFFFF)
	return hdr
}

type subprocessPCMTransport struct {
	capCmd   *exec.Cmd
	playCmd  *exec.Cmd
	capR     *os.File
	playW    *os.File
	readMu   sync.Mutex
	writeMu  sync.Mutex
	closed   atomic.Bool
	closeOne sync.Once
}

func (t *subprocessPCMTransport) Read(p []byte) (int, error) {
	t.readMu.Lock()
	defer t.readMu.Unlock()
	if t.closed.Load() {
		return 0, io.EOF
	}
	n, err := t.capR.Read(p)
	if t.closed.Load() && err != nil {
		return n, io.EOF
	}
	return n, err
}

func (t *subprocessPCMTransport) Write(p []byte) (int, error) {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if t.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	n, err := t.playW.Write(p)
	if t.closed.Load() && err != nil {
		return n, io.ErrClosedPipe
	}
	return n, err
}

func (t *subprocessPCMTransport) Close() error {
	t.closeOne.Do(func() {
		t.closed.Store(true)

		// Interrupt any in-flight Read/Write cleanly before acquiring I/O locks and reaping children.
		if t.capR != nil {
			_ = t.capR.SetReadDeadline(time.Now())
		}
		if t.playW != nil {
			_ = t.playW.SetWriteDeadline(time.Now())
		}
		if t.capCmd != nil && t.capCmd.Process != nil {
			_ = t.capCmd.Process.Kill()
		}
		if t.playCmd != nil && t.playCmd.Process != nil {
			_ = t.playCmd.Process.Kill()
		}

		t.writeMu.Lock()
		if t.playW != nil {
			_ = t.playW.Close()
		}
		t.writeMu.Unlock()

		t.readMu.Lock()
		if t.capR != nil {
			_ = t.capR.Close()
		}
		t.readMu.Unlock()

		if t.capCmd != nil && t.capCmd.Process != nil {
			_ = t.capCmd.Wait()
		}
		if t.playCmd != nil && t.playCmd.Process != nil {
			_ = t.playCmd.Wait()
		}
	})
	return nil
}

func (b *TinyALSAAudioBridge) defaultSubprocessStreamFactory(ctx context.Context, endpoints resolvedALSAEndpoints, caps domain.AudioCapabilities) (PCMTransport, error) {
	capR, capW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create tinycap stdout pipe: %w", err)
	}
	playR, playW, err := os.Pipe()
	if err != nil {
		_ = capR.Close()
		_ = capW.Close()
		return nil, fmt.Errorf("create tinyplay stdin pipe: %w", err)
	}

	capCmd := exec.CommandContext(
		ctx,
		endpoints.tinycapBin,
		"/proc/self/fd/1",
		"-D", strconv.Itoa(endpoints.captureCard),
		"-d", strconv.Itoa(endpoints.captureDevice),
		"-c", strconv.Itoa(caps.Channels),
		"-r", strconv.Itoa(caps.SampleRateHz),
		"-b", strconv.Itoa(caps.BitDepth),
	)
	capCmd.Stdout = capW

	playCmd := exec.CommandContext(
		ctx,
		endpoints.tinyplayBin,
		"/proc/self/fd/0",
		"-D", strconv.Itoa(endpoints.playbackCard),
		"-d", strconv.Itoa(endpoints.playbackDevice),
		"-c", strconv.Itoa(caps.Channels),
		"-r", strconv.Itoa(caps.SampleRateHz),
		"-b", strconv.Itoa(caps.BitDepth),
	)
	playCmd.Stdin = playR

	if err := capCmd.Start(); err != nil {
		_ = capR.Close()
		_ = capW.Close()
		_ = playR.Close()
		_ = playW.Close()
		return nil, fmt.Errorf("start tinycap: %w", err)
	}
	_ = capW.Close()

	if err := playCmd.Start(); err != nil {
		_ = playR.Close()
		_ = playW.Close()
		_ = capR.Close()
		if capCmd.Process != nil {
			_ = capCmd.Process.Kill()
			_ = capCmd.Wait()
		}
		return nil, fmt.Errorf("start tinyplay: %w", err)
	}
	_ = playR.Close()

	tp := &subprocessPCMTransport{
		capCmd:  capCmd,
		playCmd: playCmd,
		capR:    capR,
		playW:   playW,
	}

	// Prime tinyplay stdin with a streaming RIFF WAV header so subsequent raw PCM writes play immediately.
	if _, err := tp.Write(buildStreamingWAVHeader(caps)); err != nil {
		_ = tp.Close()
		return nil, fmt.Errorf("prime tinyplay wav header: %w", err)
	}

	return tp, nil
}

type tinyALSAStream struct {
	callID     string
	caps       domain.AudioCapabilities
	frameBytes int
	transport  PCMTransport
	cancel     context.CancelFunc
	onClose    func()

	readMu      sync.Mutex
	wavChecked  bool
	downlinkSeq atomic.Uint32

	writeMu sync.Mutex
	closed  atomic.Bool
	once    sync.Once
}

var _ domain.AudioStream = (*tinyALSAStream)(nil)

func (s *tinyALSAStream) CallID() string {
	return s.callID
}

func (s *tinyALSAStream) Format() domain.AudioCapabilities {
	return s.caps
}

func (s *tinyALSAStream) ReadFrame(ctx context.Context) (domain.AudioFrame, error) {
	if s.closed.Load() {
		return domain.AudioFrame{}, io.EOF
	}
	if err := ctx.Err(); err != nil {
		return domain.AudioFrame{}, err
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-done:
		}
	}()

	s.readMu.Lock()
	defer s.readMu.Unlock()

	buf := make([]byte, s.frameBytes)
	offset := 0

	// On the first read, check if tinycap emitted a 44-byte RIFF WAV header and skip it cleanly.
	if !s.wavChecked {
		s.wavChecked = true
		var probe [4]byte
		if _, err := io.ReadFull(s.transport, probe[:]); err != nil {
			if ctx.Err() != nil {
				return domain.AudioFrame{}, ctx.Err()
			}
			return domain.AudioFrame{}, err
		}
		if string(probe[:]) == "RIFF" {
			discard := make([]byte, wavHeaderBytes-4)
			if _, err := io.ReadFull(s.transport, discard); err != nil {
				if ctx.Err() != nil {
					return domain.AudioFrame{}, ctx.Err()
				}
				return domain.AudioFrame{}, err
			}
		} else {
			copy(buf[:4], probe[:])
			offset = 4
		}
	}

	if _, err := io.ReadFull(s.transport, buf[offset:]); err != nil {
		if ctx.Err() != nil {
			return domain.AudioFrame{}, ctx.Err()
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return domain.AudioFrame{}, io.EOF
		}
		return domain.AudioFrame{}, err
	}

	seq := s.downlinkSeq.Add(1) - 1
	ts := seq * uint32(s.caps.FrameDurationMs)
	return domain.AudioFrame{
		Type:      domain.AudioFrameTypeDownlink,
		Seq:       seq,
		Timestamp: ts,
		Payload:   buf,
	}, nil
}

func (s *tinyALSAStream) WriteFrame(ctx context.Context, frame domain.AudioFrame) error {
	if s.closed.Load() {
		return io.ErrClosedPipe
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if frame.Type != domain.AudioFrameTypeUplink && frame.Type != domain.AudioFrameTypeControl {
		return domain.NewError(
			domain.ErrInvalidArgument,
			domain.CodeInvalidArgument,
			fmt.Sprintf("unsupported uplink audio frame type 0x%02x", frame.Type),
		)
	}
	if frame.Type == domain.AudioFrameTypeControl || len(frame.Payload) == 0 {
		return nil
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.closed.Load() {
		return io.ErrClosedPipe
	}
	_, err := s.transport.Write(frame.Payload)
	return err
}

func (s *tinyALSAStream) Close() error {
	var closeErr error
	s.once.Do(func() {
		s.closed.Store(true)
		if s.cancel != nil {
			s.cancel()
		}
		if s.transport != nil {
			closeErr = s.transport.Close()
		}
		if s.onClose != nil {
			s.onClose()
		}
	})
	return closeErr
}
