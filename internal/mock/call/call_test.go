package call

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"esim-manager/internal/domain"
)

func TestMockCallServicePreSeededHistoryAndFilters(t *testing.T) {
	ctx := context.Background()
	bus := domain.NewInMemoryEventBus(32)
	svc := NewService(bus)

	// Verify pre-seeded history includes incoming, outgoing, and missed entries.
	page, err := svc.GetHistory(ctx, domain.CallHistoryFilter{})
	if err != nil {
		t.Fatalf("GetHistory error: %v", err)
	}
	if page.Total < 3 || len(page.Items) != page.Total {
		t.Fatalf("expected >= 3 pre-seeded history items, got %+v", page)
	}

	seenTypes := make(map[int]bool)
	for _, item := range page.Items {
		seenTypes[item.Type] = true
	}
	for _, reqType := range []int{domain.CallHistoryIncoming, domain.CallHistoryOutgoing, domain.CallHistoryMissed} {
		if !seenTypes[reqType] {
			t.Fatalf("missing pre-seeded call history type %d in %+v", reqType, page.Items)
		}
	}

	// Filter by type = Missed (3)
	missedType := domain.CallHistoryMissed
	missedPage, err := svc.GetHistory(ctx, domain.CallHistoryFilter{Type: &missedType})
	if err != nil || missedPage.Total != 1 || missedPage.Items[0].TypeLabel != "missed" {
		t.Fatalf("unexpected missed filter result: %+v, err=%v", missedPage, err)
	}

	// Filter by query
	qPage, err := svc.GetHistory(ctx, domain.CallHistoryFilter{Query: "alice"})
	if err != nil || qPage.Total != 1 || qPage.Items[0].Name != "Alice Chen" {
		t.Fatalf("unexpected query filter result: %+v, err=%v", qPage, err)
	}

	// Delete entry and verify removal + 404 on repeat delete
	targetID := qPage.Items[0].ID
	if err := svc.DeleteHistory(ctx, targetID); err != nil {
		t.Fatalf("DeleteHistory(%d) error: %v", targetID, err)
	}
	if err := svc.DeleteHistory(ctx, targetID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("second DeleteHistory(%d) = %v, want ErrNotFound", targetID, err)
	}
}

func TestMockCallServiceFullStateMachineAndEvents(t *testing.T) {
	ctx := context.Background()
	bus := domain.NewInMemoryEventBus(128)
	subCh, unsub := bus.Subscribe()
	defer unsub()

	svc := NewService(bus)

	// 1. Outgoing flow: Dial -> DIALING_OUTGOING -> SimulateRemoteAnswer -> ACTIVE -> DTMF -> Control -> Hangup
	sub2 := 2
	outCall, err := svc.Dial(ctx, domain.DialRequest{Number: "+1 415 555 9000", SubID: &sub2})
	if err != nil {
		t.Fatalf("Dial error: %v", err)
	}
	if outCall.State != domain.CallStateDialingOutgoing || outCall.Direction != domain.CallDirectionOutgoing || outCall.SubID != 2 {
		t.Fatalf("unexpected dialed call: %+v", outCall)
	}

	// DTMF and Audio must reject non-ACTIVE (DIALING_OUTGOING) with 409 Conflict.
	if err := svc.SendDTMF(ctx, outCall.CallID, "1"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("SendDTMF while dialing = %v, want ErrConflict", err)
	}
	if _, err := svc.OpenAudioSession(ctx, outCall.CallID); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("OpenAudioSession while dialing = %v, want ErrConflict", err)
	}

	// Simulate remote answer -> ACTIVE
	ansCall, err := svc.SimulateRemoteAnswer(ctx, outCall.CallID)
	if err != nil {
		t.Fatalf("SimulateRemoteAnswer error: %v", err)
	}
	if ansCall.State != domain.CallStateActive || ansCall.ConnectedAt == nil {
		t.Fatalf("expected ACTIVE with ConnectedAt, got %+v", ansCall)
	}

	// Valid & invalid DTMF
	for _, d := range []string{"1", "*", "#", "a"} {
		if err := svc.SendDTMF(ctx, outCall.CallID, d); err != nil {
			t.Fatalf("SendDTMF(%q) error: %v", d, err)
		}
	}
	if got := svc.DTMFDigits(outCall.CallID); len(got) != 4 || got[3] != "A" {
		t.Fatalf("DTMFDigits = %v, want [1 * # A]", got)
	}
	if err := svc.SendDTMF(ctx, outCall.CallID, "Z"); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("SendDTMF(Z) = %v, want ErrInvalidArgument", err)
	}

	// Mute, Speaker, Hold, Unhold
	tr, fl := true, false
	ctrlCall, err := svc.Control(ctx, outCall.CallID, domain.CallControlRequest{Muted: &tr, SpeakerOn: &tr, OnHold: &tr})
	if err != nil {
		t.Fatalf("Control hold error: %v", err)
	}
	if ctrlCall.State != domain.CallStateHolding || !ctrlCall.OnHold || !ctrlCall.Muted || !ctrlCall.SpeakerOn {
		t.Fatalf("unexpected held state: %+v", ctrlCall)
	}
	ctrlCall, err = svc.Control(ctx, outCall.CallID, domain.CallControlRequest{OnHold: &fl})
	if err != nil || ctrlCall.State != domain.CallStateActive || ctrlCall.OnHold {
		t.Fatalf("Control unhold = (%+v, %v)", ctrlCall, err)
	}

	// Hangup -> DISCONNECTED + appended to history + idempotent repeat Hangup
	if err := svc.Hangup(ctx, outCall.CallID); err != nil {
		t.Fatalf("Hangup error: %v", err)
	}
	if err := svc.Hangup(ctx, outCall.CallID); err != nil {
		t.Fatalf("idempotent Hangup error: %v", err)
	}
	active, err := svc.GetActiveCalls(ctx)
	if err != nil || len(active) != 0 {
		t.Fatalf("GetActiveCalls after hangup = (%+v, %v), want empty", active, err)
	}

	hist, err := svc.GetHistory(ctx, domain.CallHistoryFilter{Limit: 1})
	if err != nil || len(hist.Items) != 1 || hist.Items[0].Number != "+14155559000" || hist.Items[0].Type != domain.CallHistoryOutgoing {
		t.Fatalf("expected newest history entry to be outgoing +14155559000, got %+v", hist)
	}

	// 2. Incoming flow: SimulateIncomingCall -> RINGING_INCOMING -> Answer -> ACTIVE -> SimulateRemoteHangup
	for len(subCh) > 0 {
		<-subCh
	}

	inCall, err := svc.SimulateIncomingCall(ctx, domain.SimulateCallRequest{Number: "+819011112222", SubID: &sub2})
	if err != nil {
		t.Fatalf("SimulateIncomingCall error: %v", err)
	}
	if inCall.State != domain.CallStateRingingIncoming || inCall.Direction != domain.CallDirectionIncoming {
		t.Fatalf("unexpected incoming call: %+v", inCall)
	}

	// Check TopicCallIncoming & TopicCallState events were emitted.
	var sawIncoming, sawState bool
	for len(subCh) > 0 {
		evt := <-subCh
		if evt.Topic == domain.TopicCallIncoming {
			sawIncoming = true
		}
		if evt.Topic == domain.TopicCallState {
			sawState = true
		}
	}
	if !sawIncoming || !sawState {
		t.Fatalf("expected both TopicCallIncoming (%v) and TopicCallState (%v)", sawIncoming, sawState)
	}

	if err := svc.Answer(ctx, inCall.CallID); err != nil {
		t.Fatalf("Answer error: %v", err)
	}
	discCall, err := svc.SimulateRemoteHangup(ctx, inCall.CallID)
	if err != nil {
		t.Fatalf("SimulateRemoteHangup error: %v", err)
	}
	if discCall.State != domain.CallStateDisconnected || discCall.DisconnectCause != "REMOTE_HANGUP" {
		t.Fatalf("unexpected remote hangup result: %+v", discCall)
	}

	// 3. Unanswered incoming call + SimulateRemoteHangup -> recorded as MISSED (New: true).
	missedCall, err := svc.SimulateIncomingCall(ctx, domain.SimulateCallRequest{Number: "+33123456789"})
	if err != nil {
		t.Fatalf("SimulateIncomingCall error: %v", err)
	}
	if _, err := svc.SimulateRemoteHangup(ctx, missedCall.CallID); err != nil {
		t.Fatalf("SimulateRemoteHangup on ringing call error: %v", err)
	}
	latestHist, err := svc.GetHistory(ctx, domain.CallHistoryFilter{Limit: 1})
	if err != nil || latestHist.Items[0].Type != domain.CallHistoryMissed || !latestHist.Items[0].New {
		t.Fatalf("expected MISSED history record, got %+v", latestHist)
	}
}

func TestMockAudioBridgeBidirectionalPCMAndIsolatedToggle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	svc := NewService(domain.NewInMemoryEventBus(32))

	caps, err := svc.GetAudioCapabilities(ctx)
	if err != nil {
		t.Fatalf("GetAudioCapabilities error: %v", err)
	}
	if !caps.Supported || caps.ControlOnly || caps.Driver != "mock-pcm16" ||
		caps.SampleRateHz != 16000 || caps.Channels != 1 || caps.BitDepth != 16 ||
		caps.FrameDurationMs != 20 || caps.Codec != "pcm_s16le" {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	// Bring a call to ACTIVE state.
	c, err := svc.Dial(ctx, domain.DialRequest{Number: "+15550177"})
	if err != nil {
		t.Fatalf("Dial error: %v", err)
	}
	if _, err := svc.SimulateRemoteAnswer(ctx, c.CallID); err != nil {
		t.Fatalf("SimulateRemoteAnswer error: %v", err)
	}

	stream, err := svc.OpenAudioSession(ctx, c.CallID)
	if err != nil {
		t.Fatalf("OpenAudioSession error: %v", err)
	}
	defer stream.Close()

	// 1. Read periodic 20ms downlink 640-byte tone frame & verify binary WebSocket wire framing round-trip.
	dl0, err := stream.ReadFrame(ctx)
	if err != nil {
		t.Fatalf("ReadFrame 0 error: %v", err)
	}
	if dl0.Type != domain.AudioFrameTypeDownlink || dl0.Seq != 0 || dl0.Timestamp != 0 || len(dl0.Payload) != 640 {
		t.Fatalf("unexpected downlink frame 0: type=%x seq=%d ts=%d len=%d", dl0.Type, dl0.Seq, dl0.Timestamp, len(dl0.Payload))
	}
	nonZero := false
	for _, b := range dl0.Payload {
		if b != 0 {
			nonZero = true
			break
		}
	}
	if !nonZero {
		t.Fatal("expected non-silent PCM sine wave payload")
	}

	wire := domain.EncodeAudioFrame(dl0)
	if len(wire) != 9+640 {
		t.Fatalf("wire frame length = %d, want 649", len(wire))
	}
	decoded, err := domain.DecodeAudioFrame(wire)
	if err != nil || !bytes.Equal(decoded.Payload, dl0.Payload) {
		t.Fatalf("DecodeAudioFrame mismatch: %v", err)
	}

	// 2. Write custom uplink PCM frame and verify deterministic echo in next ReadFrame.
	uplinkPattern := bytes.Repeat([]byte{0xCA, 0xFE, 0xBA, 0xBE}, 160) // 640 bytes
	if err := stream.WriteFrame(ctx, domain.AudioFrame{
		Type:      domain.AudioFrameTypeUplink,
		Seq:       7,
		Timestamp: 140,
		Payload:   uplinkPattern,
	}); err != nil {
		t.Fatalf("WriteFrame uplink error: %v", err)
	}

	echoFrame, err := stream.ReadFrame(ctx)
	if err != nil {
		t.Fatalf("ReadFrame echo error: %v", err)
	}
	if echoFrame.Type != domain.AudioFrameTypeDownlink || echoFrame.Seq != 1 || echoFrame.Timestamp != 20 || !bytes.Equal(echoFrame.Payload, uplinkPattern) {
		t.Fatalf("expected echoed uplink pattern in downlink frame 1, got type=%x seq=%d len=%d", echoFrame.Type, echoFrame.Seq, len(echoFrame.Payload))
	}

	// 3. Hanging up the call automatically closes open audio streams.
	if err := svc.Hangup(ctx, c.CallID); err != nil {
		t.Fatalf("Hangup error: %v", err)
	}
	if _, err := stream.ReadFrame(ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("ReadFrame after Hangup = %v, want io.EOF", err)
	}

	// 4. Toggle SetForceIsolatedHAL(true) -> verify HAL_VOICE_PATH_ISOLATED & 501 while call signaling still works!
	svc.SetForceIsolatedHAL(true)
	isoCaps, err := svc.GetAudioCapabilities(ctx)
	if err != nil {
		t.Fatalf("GetAudioCapabilities(isolated) error: %v", err)
	}
	if isoCaps.Supported || !isoCaps.ControlOnly || isoCaps.Reason != string(domain.CodeHALVoicePathIsolated) {
		t.Fatalf("expected isolated capabilities, got %+v", isoCaps)
	}

	c2, err := svc.Dial(ctx, domain.DialRequest{Number: "+15550188"})
	if err != nil {
		t.Fatalf("Dial under isolated HAL failed: %v", err)
	}
	if _, err := svc.SimulateRemoteAnswer(ctx, c2.CallID); err != nil {
		t.Fatalf("SimulateRemoteAnswer under isolated HAL failed: %v", err)
	}
	_, err = svc.OpenAudioSession(ctx, c2.CallID)
	if !errors.Is(err, domain.ErrUnsupportedHAL) || domain.HTTPStatus(err) != http.StatusNotImplemented {
		t.Fatalf("OpenAudioSession(isolated) = %v (HTTP %d), want ErrUnsupportedHAL / 501", err, domain.HTTPStatus(err))
	}
	if err := svc.SendDTMF(ctx, c2.CallID, "5"); err != nil {
		t.Fatalf("SendDTMF under isolated HAL failed: %v", err)
	}
	if err := svc.Hangup(ctx, c2.CallID); err != nil {
		t.Fatalf("Hangup under isolated HAL failed: %v", err)
	}
}

func TestMockCallServiceConcurrentRaceSafety(t *testing.T) {
	ctx := context.Background()
	svc := NewService(domain.NewInMemoryEventBus(64))

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			num := "+1555010" + string(rune('0'+idx))
			c, err := svc.SimulateIncomingCall(ctx, domain.SimulateCallRequest{Number: num})
			if err != nil {
				return
			}
			_ = svc.Answer(ctx, c.CallID)
			_, _ = svc.GetActiveCalls(ctx)
			_ = svc.SendDTMF(ctx, c.CallID, "1")
			tr := true
			_, _ = svc.Control(ctx, c.CallID, domain.CallControlRequest{Muted: &tr})
			if st, err := svc.OpenAudioSession(ctx, c.CallID); err == nil {
				_, _ = st.ReadFrame(ctx)
				_ = st.WriteFrame(ctx, domain.AudioFrame{Type: domain.AudioFrameTypeUplink, Payload: []byte{1, 2, 3, 4}})
				_ = st.Close()
			}
			_ = svc.Hangup(ctx, c.CallID)
			_, _ = svc.GetHistory(ctx, domain.CallHistoryFilter{Limit: 10})
		}(g)
	}
	wg.Wait()
}
