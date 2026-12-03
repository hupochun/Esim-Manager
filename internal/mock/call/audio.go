package call

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	icall "esim-manager/internal/call"
	"esim-manager/internal/domain"
)

const (
	mockDriverName = "mock-pcm16"
	toneFreqHz     = 440.0
	toneAmplitude  = 8000.0
)

// MockAudioBridge implements domain.AudioBridge for deterministic --mock mode testing.
// By default it supports 16kHz 16-bit mono 20ms (640-byte) bidirectional PCM streaming,
// and supports SetForceIsolatedHAL(true) to exercise the HAL_VOICE_PATH_ISOLATED fallback.
type MockAudioBridge struct {
	forceIsolated atomic.Bool

	mu            sync.Mutex
	activeStreams map[string][]*mockAudioStream
	totalSessions uint64
}

var _ domain.AudioBridge = (*MockAudioBridge)(nil)

// NewMockAudioBridge creates a MockAudioBridge with 16kHz mono PCM16LE enabled by default.
func NewMockAudioBridge() *MockAudioBridge {
	return &MockAudioBridge{
		activeStreams: make(map[string][]*mockAudioStream),
	}
}

// NewAudioBridge is an alias for NewMockAudioBridge.
func NewAudioBridge() *MockAudioBridge {
	return NewMockAudioBridge()
}

// SetForceIsolatedHAL toggles simulated hardware voice DSP isolation (`HAL_VOICE_PATH_ISOLATED`).
func (b *MockAudioBridge) SetForceIsolatedHAL(isolated bool) {
	b.forceIsolated.Store(isolated)
}

// IsForceIsolatedHAL reports whether simulated HAL voice isolation is currently active.
func (b *MockAudioBridge) IsForceIsolatedHAL() bool {
	return b.forceIsolated.Load()
}

// Capabilities returns the mock audio HAL capabilities (or HAL_VOICE_PATH_ISOLATED when toggled).
func (b *MockAudioBridge) Capabilities(ctx context.Context) (*domain.AudioCapabilities, error) {
	_ = ctx
	if b.forceIsolated.Load() {
		return &domain.AudioCapabilities{
			Supported:       false,
			Driver:          mockDriverName,
			Reason:          string(domain.CodeHALVoicePathIsolated),
			ControlOnly:     true,
			SampleRateHz:    icall.DefaultSampleRateHz,
			Channels:        icall.DefaultChannels,
			BitDepth:        icall.DefaultBitDepth,
			FrameDurationMs: icall.DefaultFrameDurationMs,
			Codec:           icall.DefaultCodecPCM16LE,
		}, nil
	}
	return &domain.AudioCapabilities{
		Supported:       true,
		Driver:          mockDriverName,
		ControlOnly:     false,
		SampleRateHz:    icall.DefaultSampleRateHz,
		Channels:        icall.DefaultChannels,
		BitDepth:        icall.DefaultBitDepth,
		FrameDurationMs: icall.DefaultFrameDurationMs,
		Codec:           icall.DefaultCodecPCM16LE,
	}, nil
}

// OpenSession opens a live bidirectional AudioStream emitting 20ms 640-byte PCM tone frames
// and echoing incoming uplink frames deterministically.
func (b *MockAudioBridge) OpenSession(ctx context.Context, callID string) (domain.AudioStream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "callId is required")
	}
	caps, err := b.Capabilities(ctx)
	if err != nil {
		return nil, err
	}
	if !caps.Supported {
		return nil, domain.NewError(
			domain.ErrUnsupportedHAL,
			domain.CodeHALVoicePathIsolated,
			"voice DSP audio path is isolated (HAL_VOICE_PATH_ISOLATED)",
		)
	}

	st := &mockAudioStream{
		callID:    callID,
		caps:      *caps,
		echoQueue: make(chan []byte, 128),
		ctrlQueue: make(chan []byte, 32),
		closedCh:  make(chan struct{}),
		nextTone:  time.Now(),
	}
	st.onClose = func() {
		b.removeStream(callID, st)
	}

	b.mu.Lock()
	b.totalSessions++
	b.activeStreams[callID] = append(b.activeStreams[callID], st)
	b.mu.Unlock()

	return st, nil
}

func (b *MockAudioBridge) removeStream(callID string, target *mockAudioStream) {
	b.mu.Lock()
	defer b.mu.Unlock()
	list := b.activeStreams[callID]
	kept := list[:0]
	for _, s := range list {
		if s != target {
			kept = append(kept, s)
		}
	}
	if len(kept) == 0 {
		delete(b.activeStreams, callID)
	} else {
		b.activeStreams[callID] = kept
	}
}

// CloseCallSessions closes all open audio streams associated with callID.
func (b *MockAudioBridge) CloseCallSessions(callID string) {
	b.mu.Lock()
	list := append([]*mockAudioStream(nil), b.activeStreams[callID]...)
	delete(b.activeStreams, callID)
	b.mu.Unlock()

	for _, s := range list {
		_ = s.Close()
	}
}

type mockAudioStream struct {
	callID    string
	caps      domain.AudioCapabilities
	echoQueue chan []byte
	ctrlQueue chan []byte
	closedCh  chan struct{}
	onClose   func()

	readMu      sync.Mutex
	nextTone    time.Time
	samplePhase uint64
	downlinkSeq atomic.Uint32

	uplinkFrames  atomic.Uint64
	uplinkBytes   atomic.Uint64
	controlFrames atomic.Uint64

	closed atomic.Bool
	once   sync.Once
}

var _ domain.AudioStream = (*mockAudioStream)(nil)

func (s *mockAudioStream) CallID() string {
	return s.callID
}

func (s *mockAudioStream) Format() domain.AudioCapabilities {
	return s.caps
}

func (s *mockAudioStream) UplinkFramesReceived() uint64 {
	return s.uplinkFrames.Load()
}

func (s *mockAudioStream) UplinkBytesReceived() uint64 {
	return s.uplinkBytes.Load()
}

func (s *mockAudioStream) nextDownlinkFrame(frameType byte, payload []byte) domain.AudioFrame {
	seq := s.downlinkSeq.Add(1) - 1
	ts := seq * uint32(s.caps.FrameDurationMs)
	return domain.AudioFrame{
		Type:      frameType,
		Seq:       seq,
		Timestamp: ts,
		Payload:   payload,
	}
}

func (s *mockAudioStream) generateTonePCM() []byte {
	samplesPerFrame := (s.caps.SampleRateHz * s.caps.FrameDurationMs) / 1000
	if samplesPerFrame <= 0 {
		samplesPerFrame = 320
	}
	buf := make([]byte, samplesPerFrame*2)
	twoPiFreqOverRate := 2.0 * math.Pi * toneFreqHz / float64(s.caps.SampleRateHz)

	for i := 0; i < samplesPerFrame; i++ {
		sampleIdx := s.samplePhase + uint64(i)
		val := int16(toneAmplitude * math.Sin(float64(sampleIdx)*twoPiFreqOverRate))
		binary.LittleEndian.PutUint16(buf[i*2:i*2+2], uint16(val))
	}
	s.samplePhase += uint64(samplesPerFrame)
	return buf
}

func (s *mockAudioStream) ReadFrame(ctx context.Context) (domain.AudioFrame, error) {
	if s.closed.Load() {
		return domain.AudioFrame{}, io.EOF
	}
	if err := ctx.Err(); err != nil {
		return domain.AudioFrame{}, err
	}

	s.readMu.Lock()
	defer s.readMu.Unlock()

	// Fast path: prioritize pending control acks and echoed uplink PCM frames.
	select {
	case <-s.closedCh:
		return domain.AudioFrame{}, io.EOF
	case <-ctx.Done():
		return domain.AudioFrame{}, ctx.Err()
	case ctrlPayload := <-s.ctrlQueue:
		return s.nextDownlinkFrame(domain.AudioFrameTypeControl, ctrlPayload), nil
	case echoPayload := <-s.echoQueue:
		return s.nextDownlinkFrame(domain.AudioFrameTypeDownlink, echoPayload), nil
	default:
	}

	frameDur := time.Duration(s.caps.FrameDurationMs) * time.Millisecond
	if frameDur <= 0 {
		frameDur = 20 * time.Millisecond
	}

	wait := time.Until(s.nextTone)
	if wait <= 0 {
		now := time.Now()
		if now.Sub(s.nextTone) > 5*frameDur {
			s.nextTone = now.Add(frameDur)
		} else {
			s.nextTone = s.nextTone.Add(frameDur)
		}
		return s.nextDownlinkFrame(domain.AudioFrameTypeDownlink, s.generateTonePCM()), nil
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()

	select {
	case <-s.closedCh:
		return domain.AudioFrame{}, io.EOF
	case <-ctx.Done():
		return domain.AudioFrame{}, ctx.Err()
	case ctrlPayload := <-s.ctrlQueue:
		return s.nextDownlinkFrame(domain.AudioFrameTypeControl, ctrlPayload), nil
	case echoPayload := <-s.echoQueue:
		return s.nextDownlinkFrame(domain.AudioFrameTypeDownlink, echoPayload), nil
	case <-timer.C:
		s.nextTone = s.nextTone.Add(frameDur)
		return s.nextDownlinkFrame(domain.AudioFrameTypeDownlink, s.generateTonePCM()), nil
	}
}

func (s *mockAudioStream) WriteFrame(ctx context.Context, frame domain.AudioFrame) error {
	if s.closed.Load() {
		return io.ErrClosedPipe
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	switch frame.Type {
	case domain.AudioFrameTypeUplink:
		s.uplinkFrames.Add(1)
		s.uplinkBytes.Add(uint64(len(frame.Payload)))

		var echoed []byte
		if len(frame.Payload) > 0 {
			echoed = make([]byte, len(frame.Payload))
			copy(echoed, frame.Payload)
		} else {
			echoed = make([]byte, icall.DefaultPCMFrameBytes)
		}
		enqueueNonBlocking(s.echoQueue, echoed)
		return nil

	case domain.AudioFrameTypeControl:
		s.controlFrames.Add(1)
		ack := []byte("ACK")
		if len(frame.Payload) > 0 {
			ack = make([]byte, len(frame.Payload))
			copy(ack, frame.Payload)
		}
		enqueueNonBlocking(s.ctrlQueue, ack)
		return nil

	default:
		return domain.NewError(
			domain.ErrInvalidArgument,
			domain.CodeInvalidArgument,
			fmt.Sprintf("invalid uplink audio frame type 0x%02x: expected uplink (0x02) or control (0x03)", frame.Type),
		)
	}
}

func enqueueNonBlocking(ch chan []byte, item []byte) {
	select {
	case ch <- item:
	default:
		// Drop oldest buffered item so fast writers never block.
		select {
		case <-ch:
		default:
		}
		select {
		case ch <- item:
		default:
		}
	}
}

func (s *mockAudioStream) Close() error {
	s.once.Do(func() {
		s.closed.Store(true)
		close(s.closedCh)
		if s.onClose != nil {
			s.onClose()
		}
	})
	return nil
}
