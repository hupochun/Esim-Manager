package call

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"esim-manager/internal/domain"
)

type memoryPCMTransport struct {
	reader  *bytes.Reader
	mu      sync.Mutex
	written bytes.Buffer
	closed  bool
}

func (m *memoryPCMTransport) Read(p []byte) (int, error) {
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return 0, io.EOF
	}
	return m.reader.Read(p)
}

func (m *memoryPCMTransport) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, io.ErrClosedPipe
	}
	return m.written.Write(p)
}

func (m *memoryPCMTransport) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}

func TestTinyALSAAudioBridgeIsolatedFallback(t *testing.T) {
	ctx := context.Background()
	bridge := NewTinyALSAAudioBridge(TinyALSAConfig{
		DevSndDir: filepath.Join(t.TempDir(), "nonexistent-snd"),
	})

	caps, err := bridge.Capabilities(ctx)
	if err != nil {
		t.Fatalf("Capabilities error: %v", err)
	}
	if caps.Supported || !caps.ControlOnly || caps.Reason != string(domain.CodeHALVoicePathIsolated) {
		t.Fatalf("expected HAL_VOICE_PATH_ISOLATED capabilities, got %+v", caps)
	}

	_, err = bridge.OpenSession(ctx, "call-1")
	if !errors.Is(err, domain.ErrUnsupportedHAL) {
		t.Fatalf("OpenSession error = %v, want ErrUnsupportedHAL", err)
	}
	if domain.HTTPStatus(err) != http.StatusNotImplemented {
		t.Fatalf("HTTPStatus(err) = %d, want 501", domain.HTTPStatus(err))
	}

	// Hostless DSP PCM node without explicit VoiceMixerProfile must also report HAL_VOICE_PATH_ISOLATED.
	tmp := t.TempDir()
	sndDir := filepath.Join(tmp, "snd")
	if err := os.MkdirAll(sndDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"pcmC0D0c", "pcmC0D0p"} {
		if err := os.WriteFile(filepath.Join(sndDir, f), []byte{}, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	procPCM := filepath.Join(tmp, "pcm")
	if err := os.WriteFile(procPCM, []byte("00-00: VoiceMMode1 (*): : playback 1 : capture 1 : hostless\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	hostlessBridge := NewTinyALSAAudioBridge(TinyALSAConfig{
		Enabled:           true,
		DevSndDir:         sndDir,
		ProcAsoundPCMPath: procPCM,
		LookPath:          func(name string) (string, error) { return "/system/bin/" + name, nil },
	})
	caps2, err := hostlessBridge.Capabilities(ctx)
	if err != nil {
		t.Fatalf("Capabilities error: %v", err)
	}
	if caps2.Supported || caps2.Reason != "HAL_VOICE_PATH_ISOLATED" {
		t.Fatalf("expected hostless stub to report HAL_VOICE_PATH_ISOLATED, got %+v", caps2)
	}
}

func TestTinyALSAAudioBridgeConfiguredWAVStripAndMixerProfile(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	sndDir := filepath.Join(tmp, "snd")
	if err := os.MkdirAll(sndDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"pcmC0D2c", "pcmC0D2p"} {
		if err := os.WriteFile(filepath.Join(sndDir, f), []byte{}, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	prof := VoiceMixerProfile{
		Name:           "qualcomm-incall-pcm",
		CaptureCard:    0,
		CaptureDevice:  2,
		PlaybackCard:   0,
		PlaybackDevice: 2,
		SetupControls: []MixerControl{
			{Control: "Incall_Music Audio Mixer MultiMedia3", Value: "1"},
			{Control: "MultiMedia3 Mixer VOC_REC_DL", Value: "1"},
		},
		TeardownControls: []MixerControl{
			{Control: "Incall_Music Audio Mixer MultiMedia3", Value: "0"},
			{Control: "MultiMedia3 Mixer VOC_REC_DL", Value: "0"},
		},
	}
	profBytes, _ := json.Marshal(prof)
	profPath := filepath.Join(tmp, "voice_mixer.json")
	if err := os.WriteFile(profPath, profBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	execer := &fakeCmdExec{}

	// Build simulated tinycap output: 44-byte RIFF WAV header + two 640-byte PCM frames.
	frame0 := bytes.Repeat([]byte{0x11, 0x22}, DefaultPCMFrameBytes/2)
	frame1 := bytes.Repeat([]byte{0x33, 0x44}, DefaultPCMFrameBytes/2)
	var capStream bytes.Buffer
	capStream.Write(buildStreamingWAVHeader(domain.AudioCapabilities{
		SampleRateHz: 16000,
		Channels:     1,
		BitDepth:     16,
	}))
	capStream.Write(frame0)
	capStream.Write(frame1)

	tp := &memoryPCMTransport{reader: bytes.NewReader(capStream.Bytes())}

	bridge := NewTinyALSAAudioBridge(TinyALSAConfig{
		DevSndDir:        sndDir,
		MixerProfilePath: profPath,
		Exec:             execer,
		LookPath:         func(name string) (string, error) { return "/system/bin/" + name, nil },
		StreamFactory: func(_ context.Context, _ resolvedALSAEndpoints, _ domain.AudioCapabilities) (PCMTransport, error) {
			return tp, nil
		},
	})

	caps, err := bridge.Capabilities(ctx)
	if err != nil {
		t.Fatalf("Capabilities error: %v", err)
	}
	if !caps.Supported || caps.ControlOnly || caps.Driver != "tinyalsa" || caps.SampleRateHz != 16000 || caps.FrameDurationMs != 20 {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	stream, err := bridge.OpenSession(ctx, "call-42")
	if err != nil {
		t.Fatalf("OpenSession error: %v", err)
	}
	if stream.CallID() != "call-42" {
		t.Fatalf("CallID() = %s, want call-42", stream.CallID())
	}

	// Read 2 downlink frames and verify 44-byte WAV header was stripped cleanly.
	got0, err := stream.ReadFrame(ctx)
	if err != nil {
		t.Fatalf("ReadFrame 0 error: %v", err)
	}
	if got0.Type != domain.AudioFrameTypeDownlink || got0.Seq != 0 || got0.Timestamp != 0 || !bytes.Equal(got0.Payload, frame0) {
		t.Fatalf("unexpected frame 0: seq=%d ts=%d len=%d", got0.Seq, got0.Timestamp, len(got0.Payload))
	}

	got1, err := stream.ReadFrame(ctx)
	if err != nil {
		t.Fatalf("ReadFrame 1 error: %v", err)
	}
	if got1.Type != domain.AudioFrameTypeDownlink || got1.Seq != 1 || got1.Timestamp != 20 || !bytes.Equal(got1.Payload, frame1) {
		t.Fatalf("unexpected frame 1: seq=%d ts=%d len=%d", got1.Seq, got1.Timestamp, len(got1.Payload))
	}

	// Write uplink frame and verify raw PCM reaches transport.
	uplinkPCM := bytes.Repeat([]byte{0x55, 0x66}, DefaultPCMFrameBytes/2)
	err = stream.WriteFrame(ctx, domain.AudioFrame{
		Type:      domain.AudioFrameTypeUplink,
		Seq:       0,
		Timestamp: 0,
		Payload:   uplinkPCM,
	})
	if err != nil {
		t.Fatalf("WriteFrame error: %v", err)
	}
	if !bytes.Equal(tp.written.Bytes(), uplinkPCM) {
		t.Fatalf("uplink written bytes mismatch: got %d bytes", tp.written.Len())
	}

	// Invalid frame type must return ErrInvalidArgument.
	if err := stream.WriteFrame(ctx, domain.AudioFrame{Type: domain.AudioFrameTypeDownlink, Payload: uplinkPCM}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("WriteFrame(downlink) = %v, want ErrInvalidArgument", err)
	}

	if err := stream.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}

	// Verify both SetupControls (2) and TeardownControls (2) ran via tinymix.
	cmds := execer.recordedCalls()
	if len(cmds) != 4 {
		t.Fatalf("expected 4 tinymix invocations (2 setup + 2 teardown), got %d: %v", len(cmds), cmds)
	}
}

func TestTinyALSAAudioBridgeSubprocessStreamFactory(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	sndDir := filepath.Join(tmp, "snd")
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(sndDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"pcmC0D0c", "pcmC0D0p"} {
		if err := os.WriteFile(filepath.Join(sndDir, f), []byte{}, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Fake tinycap binary outputting deterministic raw PCM bytes to stdout.
	pcmFixture := filepath.Join(tmp, "cap_fixture.pcm")
	rawPCM := bytes.Repeat([]byte{0x7A, 0x1B}, DefaultPCMFrameBytes) // 2 frames (1280 bytes)
	if err := os.WriteFile(pcmFixture, rawPCM, 0o644); err != nil {
		t.Fatal(err)
	}
	tinycapScript := filepath.Join(binDir, "tinycap")
	if err := os.WriteFile(tinycapScript, []byte("#!/bin/sh\ncat "+shellSingleQuote(pcmFixture)+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	playSink := filepath.Join(tmp, "play_sink.wav")
	tinyplayScript := filepath.Join(binDir, "tinyplay")
	if err := os.WriteFile(tinyplayScript, []byte("#!/bin/sh\ncat > "+shellSingleQuote(playSink)+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	bridge := NewTinyALSAAudioBridge(TinyALSAConfig{
		Enabled:   true,
		DevSndDir: sndDir,
		LookPath: func(name string) (string, error) {
			return filepath.Join(binDir, name), nil
		},
	})

	stream, err := bridge.OpenSession(ctx, "call-subproc")
	if err != nil {
		t.Fatalf("OpenSession subprocess error: %v", err)
	}

	f0, err := stream.ReadFrame(ctx)
	if err != nil {
		t.Fatalf("ReadFrame 0 error: %v", err)
	}
	if len(f0.Payload) != DefaultPCMFrameBytes || f0.Payload[0] != 0x7A || f0.Payload[1] != 0x1B {
		t.Fatalf("unexpected subprocess frame payload: len=%d", len(f0.Payload))
	}

	uplink := bytes.Repeat([]byte{0x01, 0x02}, DefaultPCMFrameBytes/2)
	if err := stream.WriteFrame(ctx, domain.AudioFrame{Type: domain.AudioFrameTypeUplink, Payload: uplink}); err != nil {
		t.Fatalf("WriteFrame subprocess error: %v", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("Close subprocess error: %v", err)
	}
}

func TestTinyALSAAudioBridgeConcurrentReadFrameAndCancelClose(t *testing.T) {
	tmp := t.TempDir()
	sndDir := filepath.Join(tmp, "snd")
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(sndDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"pcmC0D0c", "pcmC0D0p"} {
		if err := os.WriteFile(filepath.Join(sndDir, f), []byte{}, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Blocking tinycap & tinyplay scripts so ReadFrame is actively blocked in Read when Close/cancel fires.
	tinycapScript := filepath.Join(binDir, "tinycap")
	if err := os.WriteFile(tinycapScript, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	tinyplayScript := filepath.Join(binDir, "tinyplay")
	if err := os.WriteFile(tinyplayScript, []byte("#!/bin/sh\nexec cat >/dev/null\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	bridge := NewTinyALSAAudioBridge(TinyALSAConfig{
		Enabled:   true,
		DevSndDir: sndDir,
		LookPath: func(name string) (string, error) {
			return filepath.Join(binDir, name), nil
		},
	})

	// Subcase A: Context cancellation while blocked in ReadFrame.
	streamA, err := bridge.OpenSession(context.Background(), "call-cancel")
	if err != nil {
		t.Fatalf("OpenSession A error: %v", err)
	}
	readCtx, cancelRead := context.WithCancel(context.Background())
	errChA := make(chan error, 1)
	go func() {
		_, rErr := streamA.ReadFrame(readCtx)
		errChA <- rErr
	}()
	time.Sleep(50 * time.Millisecond)
	cancelRead()
	select {
	case rErr := <-errChA:
		if rErr == nil {
			t.Fatal("expected error from canceled ReadFrame, got nil")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadFrame did not unblock after context cancellation")
	}
	_ = streamA.Close()

	// Subcase B: Direct concurrent Close() while blocked in ReadFrame (e.g. remote hangup).
	streamB, err := bridge.OpenSession(context.Background(), "call-close")
	if err != nil {
		t.Fatalf("OpenSession B error: %v", err)
	}
	errChB := make(chan error, 1)
	go func() {
		_, rErr := streamB.ReadFrame(context.Background())
		errChB <- rErr
	}()
	time.Sleep(50 * time.Millisecond)
	if err := streamB.Close(); err != nil {
		t.Fatalf("Close B error: %v", err)
	}
	select {
	case rErr := <-errChB:
		if rErr == nil {
			t.Fatal("expected EOF/error from closed ReadFrame, got nil")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadFrame did not unblock after concurrent Close()")
	}
}

