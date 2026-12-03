package domain

import (
	"context"
	"encoding/binary"
	"fmt"
	"time"
)

type CallState string

const (
	CallStateIdle            CallState = "IDLE"
	CallStateRingingIncoming CallState = "RINGING_INCOMING"
	CallStateDialingOutgoing CallState = "DIALING_OUTGOING"
	CallStateActive          CallState = "ACTIVE"
	CallStateHolding         CallState = "HOLDING"
	CallStateDisconnected    CallState = "DISCONNECTED"
)

type CallDirection string

const (
	CallDirectionIncoming CallDirection = "incoming"
	CallDirectionOutgoing CallDirection = "outgoing"
)

// Android CallLog.Calls type constants.
const (
	CallHistoryIncoming         = 1
	CallHistoryOutgoing         = 2
	CallHistoryMissed           = 3
	CallHistoryVoicemail        = 4
	CallHistoryRejected         = 5
	CallHistoryBlocked          = 6
	CallHistoryAnsweredExternal = 7
)

// CallHistoryTypeLabel returns a human-readable label for Android CallLog.Calls type integers.
func CallHistoryTypeLabel(t int) string {
	switch t {
	case CallHistoryIncoming:
		return "incoming"
	case CallHistoryOutgoing:
		return "outgoing"
	case CallHistoryMissed:
		return "missed"
	case CallHistoryVoicemail:
		return "voicemail"
	case CallHistoryRejected:
		return "rejected"
	case CallHistoryBlocked:
		return "blocked"
	case CallHistoryAnsweredExternal:
		return "answered_externally"
	default:
		return "unknown"
	}
}

// Binary WebSocket audio frame layout: type(1B) | seq(4B LE) | timestamp(4B LE) | payload.
const (
	AudioFrameHeaderSize = 9

	AudioFrameTypeDownlink byte = 0x01
	AudioFrameTypeUplink   byte = 0x02
	AudioFrameTypeControl  byte = 0x03
)

type AudioFrame struct {
	Type      byte   `json:"type"`
	Seq       uint32 `json:"seq"`
	Timestamp uint32 `json:"timestamp"`
	Payload   []byte `json:"payload"`
}

// EncodeAudioFrame serializes an AudioFrame into the 9-byte binary header + PCM payload format.
func EncodeAudioFrame(frame AudioFrame) []byte {
	buf := make([]byte, AudioFrameHeaderSize+len(frame.Payload))
	buf[0] = frame.Type
	binary.LittleEndian.PutUint32(buf[1:5], frame.Seq)
	binary.LittleEndian.PutUint32(buf[5:9], frame.Timestamp)
	copy(buf[AudioFrameHeaderSize:], frame.Payload)
	return buf
}

// DecodeAudioFrame parses a binary WebSocket audio frame into an AudioFrame.
func DecodeAudioFrame(data []byte) (AudioFrame, error) {
	if len(data) < AudioFrameHeaderSize {
		return AudioFrame{}, NewError(ErrInvalidArgument, CodeInvalidArgument,
			fmt.Sprintf("audio frame too short: got %d bytes, want >= %d", len(data), AudioFrameHeaderSize))
	}
	payload := make([]byte, len(data)-AudioFrameHeaderSize)
	copy(payload, data[AudioFrameHeaderSize:])
	return AudioFrame{
		Type:      data[0],
		Seq:       binary.LittleEndian.Uint32(data[1:5]),
		Timestamp: binary.LittleEndian.Uint32(data[5:9]),
		Payload:   payload,
	}, nil
}

type CallInfo struct {
	CallID          string        `json:"callId"`
	Direction       CallDirection `json:"direction"`
	Number          string        `json:"number"`
	ContactName     string        `json:"contactName,omitempty"`
	State           CallState     `json:"state"`
	SubID           int           `json:"subId"`
	PhoneAccountID  string        `json:"phoneAccountId,omitempty"`
	StartedAt       time.Time     `json:"startedAt"`
	ConnectedAt     *time.Time    `json:"connectedAt,omitempty"`
	EndedAt         *time.Time    `json:"endedAt,omitempty"`
	DurationSec     int64         `json:"durationSec"`
	Muted           bool          `json:"muted"`
	SpeakerOn       bool          `json:"speakerOn"`
	OnHold          bool          `json:"onHold"`
	DisconnectCause string        `json:"disconnectCause,omitempty"`
}

type CallHistoryEntry struct {
	ID               int64  `json:"id"`
	Number           string `json:"number"`
	Name             string `json:"name,omitempty"`
	Type             int    `json:"type"`
	TypeLabel        string `json:"typeLabel"`
	Date             int64  `json:"date"`
	Duration         int64  `json:"duration"`
	New              bool   `json:"new"`
	SubID            int    `json:"subId"`
	PhoneAccountID   string `json:"phoneAccountId,omitempty"`
	GeocodedLocation string `json:"geocodedLocation,omitempty"`
}

type CallHistoryFilter struct {
	Type   *int   `json:"type,omitempty"`
	SubID  *int   `json:"subId,omitempty"`
	Query  string `json:"q,omitempty"`
	Limit  int    `json:"limit"`
	Offset int    `json:"offset"`
}

type CallHistoryPage struct {
	Items  []CallHistoryEntry `json:"items"`
	Total  int                `json:"total"`
	Limit  int                `json:"limit"`
	Offset int                `json:"offset"`
}

type DialRequest struct {
	Number string `json:"number"`
	SubID  *int   `json:"subId,omitempty"`
}

type CallControlRequest struct {
	Muted     *bool `json:"muted,omitempty"`
	SpeakerOn *bool `json:"speakerOn,omitempty"`
	OnHold    *bool `json:"onHold,omitempty"`
}

type AudioCapabilities struct {
	Supported       bool   `json:"supported"`
	Driver          string `json:"driver"`
	Reason          string `json:"reason,omitempty"`
	ControlOnly     bool   `json:"controlOnly"`
	SampleRateHz    int    `json:"sampleRateHz"`
	Channels        int    `json:"channels"`
	BitDepth        int    `json:"bitDepth"`
	FrameDurationMs int    `json:"frameDurationMs"`
	Codec           string `json:"codec"`
}

// AudioStream transports bidirectional PCM audio frames for an active call.
type AudioStream interface {
	CallID() string
	Format() AudioCapabilities
	ReadFrame(ctx context.Context) (AudioFrame, error)
	WriteFrame(ctx context.Context, frame AudioFrame) error
	Close() error
}

// AudioBridge discovers voice HAL capabilities and opens per-call audio sessions.
type AudioBridge interface {
	Capabilities(ctx context.Context) (*AudioCapabilities, error)
	OpenSession(ctx context.Context, callID string) (AudioStream, error)
}

// CallService controls Android telephony calls, history, and voice audio streaming.
type CallService interface {
	GetActiveCalls(ctx context.Context) ([]CallInfo, error)
	GetHistory(ctx context.Context, filter CallHistoryFilter) (*CallHistoryPage, error)
	DeleteHistory(ctx context.Context, id int64) error
	Dial(ctx context.Context, req DialRequest) (*CallInfo, error)
	Answer(ctx context.Context, callID string) error
	Hangup(ctx context.Context, callID string) error
	SendDTMF(ctx context.Context, callID, digit string) error
	Control(ctx context.Context, callID string, req CallControlRequest) (*CallInfo, error)
	GetAudioCapabilities(ctx context.Context) (*AudioCapabilities, error)
	OpenAudioSession(ctx context.Context, callID string) (AudioStream, error)
}
