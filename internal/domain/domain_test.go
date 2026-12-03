package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestAppErrorAndHTTPStatus(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		target error
		status int
	}{
		{"nil", nil, nil, http.StatusOK},
		{"not_found", NewError(ErrNotFound, CodeNotFound, "missing"), ErrNotFound, http.StatusNotFound},
		{"invalid_arg", NewError(ErrInvalidArgument, CodeInvalidArgument, "bad"), ErrInvalidArgument, http.StatusBadRequest},
		{"conflict", NewError(ErrConflict, CodeConflict, "dup"), ErrConflict, http.StatusConflict},
		{"unauthorized", NewError(ErrUnauthorized, CodeUnauthorized, "auth"), ErrUnauthorized, http.StatusUnauthorized},
		{"forbidden", NewError(ErrForbidden, CodeForbidden, "deny"), ErrForbidden, http.StatusForbidden},
		{"rate_limited", NewRateLimitError(60, "slow down"), ErrRateLimited, http.StatusTooManyRequests},
		{"policy", NewError(ErrPolicyViolation, CodePPRDisallowed, "ppr"), ErrPolicyViolation, http.StatusUnprocessableEntity},
		{"unsupported_hal", NewError(ErrUnsupportedHAL, CodeHALVoicePathIsolated, "isolated"), ErrUnsupportedHAL, http.StatusNotImplemented},
		{"smdp", NewSMDPError("8.1", "3.8", "smdp fail"), ErrSMDP, http.StatusBadGateway},
		{"apdu", NewAPDUError(0x6A, 0x82, "file not found"), ErrAPDU, http.StatusBadGateway},
		{"unavailable", NewError(ErrUnavailable, CodeUnavailable, "offline"), ErrUnavailable, http.StatusServiceUnavailable},
		{"internal", NewError(ErrInternal, CodeInternal, "boom"), ErrInternal, http.StatusInternalServerError},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := HTTPStatus(tc.err); got != tc.status {
				t.Fatalf("HTTPStatus(%v) = %d, want %d", tc.err, got, tc.status)
			}
			if tc.target != nil && !errors.Is(tc.err, tc.target) {
				t.Fatalf("errors.Is(%v, %v) = false, want true", tc.err, tc.target)
			}
		})
	}

	cause := errors.New("underlying io error")
	wrapped := WrapError(ErrUnavailable, CodeUnavailable, "io failed", cause)
	if !errors.Is(wrapped, ErrUnavailable) {
		t.Fatalf("wrapped error should match Kind ErrUnavailable")
	}
	if !errors.Is(wrapped, cause) {
		t.Fatalf("wrapped error should match Cause")
	}
	if wrapped.Unwrap() != cause {
		t.Fatalf("Unwrap() = %v, want %v", wrapped.Unwrap(), cause)
	}

	apduErr := NewAPDUError(0x69, 0x85, "conditions not satisfied")
	if apduErr.Unwrap() != ErrAPDU {
		t.Fatalf("Unwrap() without Cause should return Kind")
	}
	raw, err := json.Marshal(apduErr)
	if err != nil {
		t.Fatalf("json.Marshal(AppError): %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if decoded["code"] != string(CodeAPDU) {
		t.Fatalf("code = %v, want %s", decoded["code"], CodeAPDU)
	}
}

func TestInMemoryEventBusConcurrentAndSlowDrop(t *testing.T) {
	bus := NewInMemoryEventBus(2)

	ch1, unsub1 := bus.Subscribe()
	ch2, unsub2 := bus.Subscribe()
	defer unsub2()

	if got := bus.SubscriberCount(); got != 2 {
		t.Fatalf("SubscriberCount() = %d, want 2", got)
	}

	// Fill ch2 without reading (buffer 2) and ensure Publish never blocks.
	for i := 0; i < 5; i++ {
		bus.Publish(Event{
			Topic: TopicEuiccDownloadProgress,
			Data: DownloadProgressEvent{
				SessionID: "sess-1",
				ChannelID: "mock-0",
				Stage:     "downloading",
				Progress:  i * 20,
			},
		})
	}

	if got := bus.DroppedCount(); got < 3 {
		t.Fatalf("DroppedCount() = %d, want >= 3", got)
	}
	if len(ch2) != 2 {
		t.Fatalf("len(ch2) = %d, want 2 buffered events", len(ch2))
	}
	<-ch2

	evt := <-ch1
	if evt.ID == "" || evt.Timestamp.IsZero() {
		t.Fatalf("expected auto-populated ID and Timestamp, got %+v", evt)
	}
	if evt.Topic != TopicEuiccDownloadProgress {
		t.Fatalf("Topic = %s, want %s", evt.Topic, TopicEuiccDownloadProgress)
	}

	// Idempotent unsubscribe
	unsub1()
	unsub1()
	if _, ok := <-ch1; ok {
		// Drain remaining buffered event if any, then expect closed
		for range ch1 {
		}
	}

	// Concurrent publish + subscribe/unsubscribe stress test (must not panic or race)
	var wg sync.WaitGroup
	for p := 0; p < 4; p++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				bus.Publish(Event{Topic: TopicSmsReceived, Data: i})
			}
		}()
	}
	for s := 0; s < 4; s++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ch, unsub := bus.Subscribe()
			time.Sleep(time.Millisecond)
			unsub()
			for range ch {
			}
		}()
	}
	wg.Wait()
}

func TestAudioFrameEncodeDecode(t *testing.T) {
	payload := []byte{0x01, 0x02, 0x7f, 0x80, 0xff}
	in := AudioFrame{
		Type:      AudioFrameTypeDownlink,
		Seq:       0x12345678,
		Timestamp: 0x9abcdef0,
		Payload:   payload,
	}

	encoded := EncodeAudioFrame(in)
	if len(encoded) != AudioFrameHeaderSize+len(payload) {
		t.Fatalf("encoded length = %d, want %d", len(encoded), AudioFrameHeaderSize+len(payload))
	}
	if encoded[0] != AudioFrameTypeDownlink {
		t.Fatalf("frame type byte = %x, want %x", encoded[0], AudioFrameTypeDownlink)
	}

	out, err := DecodeAudioFrame(encoded)
	if err != nil {
		t.Fatalf("DecodeAudioFrame error: %v", err)
	}
	if out.Type != in.Type || out.Seq != in.Seq || out.Timestamp != in.Timestamp {
		t.Fatalf("decoded header mismatch: got %+v, want %+v", out, in)
	}
	if !bytes.Equal(out.Payload, payload) {
		t.Fatalf("decoded payload = %x, want %x", out.Payload, payload)
	}

	// Ensure decoded payload is copied, not aliased to encoded slice
	encoded[AudioFrameHeaderSize] = 0xAA
	if out.Payload[0] == 0xAA {
		t.Fatalf("decoded payload aliases input buffer")
	}

	if _, err := DecodeAudioFrame([]byte{1, 2, 3}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for short frame, got %v", err)
	}
}

func TestSMSBoxAndCallHistoryMappings(t *testing.T) {
	types := []struct {
		typ int
		box SMSBox
	}{
		{SMSTypeInbox, SMSBoxInbox},
		{SMSTypeSent, SMSBoxSent},
		{SMSTypeDraft, SMSBoxDraft},
		{SMSTypeOutbox, SMSBoxOutbox},
		{SMSTypeFailed, SMSBoxFailed},
		{SMSTypeQueued, SMSBoxQueued},
	}
	for _, tc := range types {
		if got := SMSBoxFromType(tc.typ); got != tc.box {
			t.Fatalf("SMSBoxFromType(%d) = %s, want %s", tc.typ, got, tc.box)
		}
		gotType, ok := SMSTypeFromBox(tc.box)
		if !ok || gotType != tc.typ {
			t.Fatalf("SMSTypeFromBox(%s) = (%d, %v), want (%d, true)", tc.box, gotType, ok, tc.typ)
		}
	}
	if got := SMSBoxFromType(999); got != SMSBoxAll {
		t.Fatalf("SMSBoxFromType(999) = %s, want %s", got, SMSBoxAll)
	}
	if _, ok := SMSTypeFromBox(SMSBoxAll); ok {
		t.Fatalf("SMSTypeFromBox(all) should return false")
	}

	if CallHistoryTypeLabel(CallHistoryMissed) != "missed" {
		t.Fatalf("CallHistoryTypeLabel(missed) mismatch")
	}
	if CallHistoryTypeLabel(99) != "unknown" {
		t.Fatalf("CallHistoryTypeLabel(99) mismatch")
	}
}
