package call

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	icall "esim-manager/internal/call"
	"esim-manager/internal/domain"
)

const defaultMockSubID = 1

// Service is a deterministic, thread-safe in-memory CallService + simulation controller for --mock mode.
type Service struct {
	mu            sync.Mutex
	bus           domain.EventBus
	audio         *MockAudioBridge
	nextCallSeq   uint64
	nextHistoryID int64
	activeCalls   map[string]*domain.CallInfo
	recentCalls   map[string]domain.CallInfo
	history       []domain.CallHistoryEntry
	dtmfDigits    map[string][]string
	nowFn         func() time.Time
}

var _ domain.CallService = (*Service)(nil)

// NewService creates a pre-seeded Mock CallService with a default MockAudioBridge.
func NewService(bus domain.EventBus) *Service {
	return NewServiceWithAudio(bus, NewMockAudioBridge())
}

// NewServiceWithAudio creates a pre-seeded Mock CallService wired to the given MockAudioBridge.
func NewServiceWithAudio(bus domain.EventBus, audio *MockAudioBridge) *Service {
	if audio == nil {
		audio = NewMockAudioBridge()
	}
	now := time.Now().UTC()
	seed := []domain.CallHistoryEntry{
		{
			ID:               1,
			Number:           "+14155550101",
			Name:             "Alice Chen",
			Type:             domain.CallHistoryIncoming,
			TypeLabel:        domain.CallHistoryTypeLabel(domain.CallHistoryIncoming),
			Date:             now.Add(-4 * time.Hour).UnixMilli(),
			Duration:         184,
			New:              false,
			SubID:            1,
			PhoneAccountID:   "sub-1",
			GeocodedLocation: "San Francisco, CA",
		},
		{
			ID:               2,
			Number:           "+14155550102",
			Name:             "Carrier Customer Care",
			Type:             domain.CallHistoryOutgoing,
			TypeLabel:        domain.CallHistoryTypeLabel(domain.CallHistoryOutgoing),
			Date:             now.Add(-2 * time.Hour).UnixMilli(),
			Duration:         95,
			New:              false,
			SubID:            1,
			PhoneAccountID:   "sub-1",
			GeocodedLocation: "United States",
		},
		{
			ID:               3,
			Number:           "+8613800138000",
			Name:             "",
			Type:             domain.CallHistoryMissed,
			TypeLabel:        domain.CallHistoryTypeLabel(domain.CallHistoryMissed),
			Date:             now.Add(-45 * time.Minute).UnixMilli(),
			Duration:         0,
			New:              true,
			SubID:            2,
			PhoneAccountID:   "sub-2",
			GeocodedLocation: "Beijing",
		},
		{
			ID:               4,
			Number:           "+442079460958",
			Name:             "Courier Dispatch",
			Type:             domain.CallHistoryRejected,
			TypeLabel:        domain.CallHistoryTypeLabel(domain.CallHistoryRejected),
			Date:             now.Add(-10 * time.Minute).UnixMilli(),
			Duration:         0,
			New:              false,
			SubID:            2,
			PhoneAccountID:   "sub-2",
			GeocodedLocation: "London",
		},
	}

	return &Service{
		bus:           bus,
		audio:         audio,
		nextHistoryID: 5,
		activeCalls:   make(map[string]*domain.CallInfo),
		recentCalls:   make(map[string]domain.CallInfo),
		history:       seed,
		dtmfDigits:    make(map[string][]string),
		nowFn:         func() time.Time { return time.Now().UTC() },
	}
}

func (s *Service) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now().UTC()
}

// AudioBridge returns the underlying MockAudioBridge.
func (s *Service) AudioBridge() *MockAudioBridge {
	return s.audio
}

// SetForceIsolatedHAL toggles simulated HAL voice DSP isolation (`HAL_VOICE_PATH_ISOLATED`).
func (s *Service) SetForceIsolatedHAL(isolated bool) {
	s.audio.SetForceIsolatedHAL(isolated)
}

// DTMFDigits returns a copy of all DTMF digits sent on callID.
func (s *Service) DTMFDigits(callID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.dtmfDigits[strings.TrimSpace(callID)]...)
}

func (s *Service) publishEvents(evts []domain.Event) {
	if s.bus == nil {
		return
	}
	for _, evt := range evts {
		s.bus.Publish(evt)
	}
}

func snapshotCall(c *domain.CallInfo, now time.Time) domain.CallInfo {
	out := *c
	if c.ConnectedAt != nil {
		t := *c.ConnectedAt
		out.ConnectedAt = &t
		if c.EndedAt == nil && (c.State == domain.CallStateActive || c.State == domain.CallStateHolding) {
			dur := int64(now.Sub(t).Seconds())
			if dur < 0 {
				dur = 0
			}
			out.DurationSec = dur
		}
	}
	if c.EndedAt != nil {
		t := *c.EndedAt
		out.EndedAt = &t
	}
	return out
}

// GetActiveCalls returns all currently non-disconnected calls ordered by StartedAt ascending.
func (s *Service) GetActiveCalls(ctx context.Context) ([]domain.CallInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	now := s.now()
	out := make([]domain.CallInfo, 0, len(s.activeCalls))
	for _, c := range s.activeCalls {
		out = append(out, snapshotCall(c, now))
	}
	s.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.Before(out[j].StartedAt)
		}
		return out[i].CallID < out[j].CallID
	})
	return out, nil
}

// GetHistory returns filtered, paginated call history entries ordered by Date DESC, ID DESC.
func (s *Service) GetHistory(ctx context.Context, filter domain.CallHistoryFilter) (*domain.CallHistoryPage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	snapshot := make([]domain.CallHistoryEntry, len(s.history))
	copy(snapshot, s.history)
	s.mu.Unlock()

	return icall.FilterAndPaginateHistory(snapshot, filter)
}

// DeleteHistory removes a call history entry by ID.
func (s *Service) DeleteHistory(ctx context.Context, id int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if id <= 0 {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "call history id must be positive")
	}

	s.mu.Lock()
	idx := -1
	for i, e := range s.history {
		if e.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		s.mu.Unlock()
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call history entry %d not found", id))
	}
	s.history = append(s.history[:idx], s.history[idx+1:]...)
	now := s.now()
	s.mu.Unlock()

	s.publishEvents([]domain.Event{
		{
			Topic:     domain.TopicCallHistoryChanged,
			Timestamp: now,
			Data: map[string]any{
				"action": "deleted",
				"id":     id,
			},
		},
	})
	return nil
}

// Dial initiates an outgoing call in DIALING_OUTGOING state.
func (s *Service) Dial(ctx context.Context, req domain.DialRequest) (*domain.CallInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	normalized, err := icall.ValidateDialNumber(req.Number)
	if err != nil {
		return nil, err
	}

	subID := defaultMockSubID
	if req.SubID != nil {
		if *req.SubID <= 0 {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "subId must be positive")
		}
		subID = *req.SubID
	}

	s.mu.Lock()
	for _, existing := range s.activeCalls {
		if existing.State == domain.CallStateDialingOutgoing {
			s.mu.Unlock()
			return nil, domain.NewError(
				domain.ErrConflict,
				domain.CodeConflict,
				fmt.Sprintf("another outgoing call (%s) is already dialing", existing.CallID),
			)
		}
	}

	now := s.now()
	var evts []domain.Event

	// Automatically place any currently ACTIVE call on hold when placing a second call.
	for _, existing := range s.activeCalls {
		if existing.State == domain.CallStateActive {
			prev := existing.State
			existing.State = domain.CallStateHolding
			existing.OnHold = true
			evts = append(evts, domain.Event{
				Topic:     domain.TopicCallState,
				Timestamp: now,
				Data: domain.CallStateEvent{
					Call:          snapshotCall(existing, now),
					PreviousState: prev,
				},
			})
		}
	}

	s.nextCallSeq++
	callID := fmt.Sprintf("call-%d", s.nextCallSeq)
	call := &domain.CallInfo{
		CallID:         callID,
		Direction:      domain.CallDirectionOutgoing,
		Number:         normalized,
		State:          domain.CallStateDialingOutgoing,
		SubID:          subID,
		PhoneAccountID: fmt.Sprintf("sub-%d", subID),
		StartedAt:      now,
	}
	s.activeCalls[callID] = call
	cloned := snapshotCall(call, now)
	evts = append(evts, domain.Event{
		Topic:     domain.TopicCallState,
		Timestamp: now,
		Data: domain.CallStateEvent{
			Call:          cloned,
			PreviousState: domain.CallStateIdle,
		},
	})
	s.mu.Unlock()

	s.publishEvents(evts)
	return &cloned, nil
}

// SimulateIncomingCall injects an incoming ringing call (`RINGING_INCOMING`) and emits
// both `call.incoming` and `call.state` events on EventBus.
func (s *Service) SimulateIncomingCall(ctx context.Context, req domain.SimulateCallRequest) (*domain.CallInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	normalized, err := icall.ValidateDialNumber(req.Number)
	if err != nil {
		return nil, err
	}

	subID := defaultMockSubID
	if req.SubID != nil {
		if *req.SubID <= 0 {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "subId must be positive")
		}
		subID = *req.SubID
	}

	s.mu.Lock()
	now := s.now()
	s.nextCallSeq++
	callID := fmt.Sprintf("call-%d", s.nextCallSeq)
	call := &domain.CallInfo{
		CallID:         callID,
		Direction:      domain.CallDirectionIncoming,
		Number:         normalized,
		State:          domain.CallStateRingingIncoming,
		SubID:          subID,
		PhoneAccountID: fmt.Sprintf("sub-%d", subID),
		StartedAt:      now,
	}
	s.activeCalls[callID] = call
	cloned := snapshotCall(call, now)
	s.mu.Unlock()

	s.publishEvents([]domain.Event{
		{
			Topic:     domain.TopicCallIncoming,
			Timestamp: now,
			Data:      icall.NewIncomingCallPayload(cloned, domain.CallStateIdle),
		},
		{
			Topic:     domain.TopicCallState,
			Timestamp: now,
			Data: domain.CallStateEvent{
				Call:          cloned,
				PreviousState: domain.CallStateIdle,
			},
		},
	})
	return &cloned, nil
}

// SimulateRemoteAnswer transitions an outgoing DIALING_OUTGOING call to ACTIVE.
func (s *Service) SimulateRemoteAnswer(ctx context.Context, callID string) (*domain.CallInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "callId is required")
	}

	s.mu.Lock()
	c, ok := s.activeCalls[callID]
	if !ok {
		if rec, wasRecent := s.recentCalls[callID]; wasRecent {
			s.mu.Unlock()
			return nil, domain.NewError(
				domain.ErrConflict,
				domain.CodeConflict,
				fmt.Sprintf("cannot remote-answer call %q in state %s", callID, rec.State),
			)
		}
		s.mu.Unlock()
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call %q not found", callID))
	}
	if c.State != domain.CallStateDialingOutgoing {
		st := c.State
		s.mu.Unlock()
		return nil, domain.NewError(
			domain.ErrConflict,
			domain.CodeConflict,
			fmt.Sprintf("cannot remote-answer call %q in state %s (must be DIALING_OUTGOING)", callID, st),
		)
	}

	now := s.now()
	prev := c.State
	c.State = domain.CallStateActive
	c.OnHold = false
	conn := now
	c.ConnectedAt = &conn
	cloned := snapshotCall(c, now)
	s.mu.Unlock()

	s.publishEvents([]domain.Event{
		{
			Topic:     domain.TopicCallState,
			Timestamp: now,
			Data: domain.CallStateEvent{
				Call:          cloned,
				PreviousState: prev,
			},
		},
	})
	return &cloned, nil
}

// Answer accepts an incoming RINGING_INCOMING call and transitions it to ACTIVE.
func (s *Service) Answer(ctx context.Context, callID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "callId is required")
	}

	s.mu.Lock()
	c, ok := s.activeCalls[callID]
	if !ok {
		if rec, wasRecent := s.recentCalls[callID]; wasRecent {
			s.mu.Unlock()
			return domain.NewError(
				domain.ErrConflict,
				domain.CodeConflict,
				fmt.Sprintf("cannot answer call %q in state %s", callID, rec.State),
			)
		}
		s.mu.Unlock()
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call %q not found", callID))
	}
	if c.State != domain.CallStateRingingIncoming {
		st := c.State
		s.mu.Unlock()
		return domain.NewError(
			domain.ErrConflict,
			domain.CodeConflict,
			fmt.Sprintf("cannot answer call %q in state %s (must be RINGING_INCOMING)", callID, st),
		)
	}

	now := s.now()
	var evts []domain.Event
	for id, other := range s.activeCalls {
		if id != callID && other.State == domain.CallStateActive {
			otherPrev := other.State
			other.State = domain.CallStateHolding
			other.OnHold = true
			evts = append(evts, domain.Event{
				Topic:     domain.TopicCallState,
				Timestamp: now,
				Data: domain.CallStateEvent{
					Call:          snapshotCall(other, now),
					PreviousState: otherPrev,
				},
			})
		}
	}

	prev := c.State
	c.State = domain.CallStateActive
	c.OnHold = false
	conn := now
	c.ConnectedAt = &conn
	cloned := snapshotCall(c, now)
	evts = append(evts, domain.Event{
		Topic:     domain.TopicCallState,
		Timestamp: now,
		Data: domain.CallStateEvent{
			Call:          cloned,
			PreviousState: prev,
		},
	})
	s.mu.Unlock()

	s.publishEvents(evts)
	return nil
}

// Hangup disconnects or rejects callID idempotently, recording a call history entry on transition.
func (s *Service) Hangup(ctx context.Context, callID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := s.terminateCall(callID, false)
	return err
}

// SimulateRemoteHangup simulates the remote party ending or abandoning callID.
func (s *Service) SimulateRemoteHangup(ctx context.Context, callID string) (*domain.CallInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.terminateCall(callID, true)
}

func (s *Service) terminateCall(callID string, isRemote bool) (*domain.CallInfo, error) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "callId is required")
	}

	s.mu.Lock()
	c, ok := s.activeCalls[callID]
	if !ok {
		if rec, wasRecent := s.recentCalls[callID]; wasRecent {
			cp := rec
			s.mu.Unlock()
			s.audio.CloseCallSessions(callID)
			return &cp, nil
		}
		s.mu.Unlock()
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call %q not found", callID))
	}

	now := s.now()
	prev := c.State
	ended := now
	c.EndedAt = &ended
	c.State = domain.CallStateDisconnected
	c.OnHold = false

	var durSec int64
	if c.ConnectedAt != nil {
		durSec = int64(ended.Sub(*c.ConnectedAt).Seconds())
		if durSec < 0 {
			durSec = 0
		}
	}
	c.DurationSec = durSec

	var histType int
	var isNew bool
	switch {
	case c.Direction == domain.CallDirectionIncoming && c.ConnectedAt == nil:
		if isRemote {
			c.DisconnectCause = "MISSED"
			histType = domain.CallHistoryMissed
			isNew = true
		} else {
			c.DisconnectCause = "REJECTED"
			histType = domain.CallHistoryRejected
		}
	case c.Direction == domain.CallDirectionIncoming:
		if isRemote {
			c.DisconnectCause = "REMOTE_HANGUP"
		} else {
			c.DisconnectCause = "LOCAL_HANGUP"
		}
		histType = domain.CallHistoryIncoming
	default:
		if isRemote {
			c.DisconnectCause = "REMOTE_HANGUP"
		} else {
			c.DisconnectCause = "LOCAL_HANGUP"
		}
		histType = domain.CallHistoryOutgoing
	}

	histEntry := domain.CallHistoryEntry{
		ID:             s.nextHistoryID,
		Number:         c.Number,
		Name:           c.ContactName,
		Type:           histType,
		TypeLabel:      domain.CallHistoryTypeLabel(histType),
		Date:           now.UnixMilli(),
		Duration:       durSec,
		New:            isNew,
		SubID:          c.SubID,
		PhoneAccountID: c.PhoneAccountID,
	}
	s.nextHistoryID++
	s.history = append(s.history, histEntry)

	cloned := snapshotCall(c, now)
	delete(s.activeCalls, callID)
	s.recentCalls[callID] = cloned
	s.mu.Unlock()

	s.audio.CloseCallSessions(callID)
	s.publishEvents([]domain.Event{
		{
			Topic:     domain.TopicCallState,
			Timestamp: now,
			Data: domain.CallStateEvent{
				Call:          cloned,
				PreviousState: prev,
			},
		},
		{
			Topic:     domain.TopicCallHistoryChanged,
			Timestamp: now,
			Data: map[string]any{
				"action": "added",
				"entry":  histEntry,
			},
		},
	})
	return &cloned, nil
}

// SendDTMF validates a single DTMF tone digit (0-9, *, #, A-D) and records it on an ACTIVE call.
func (s *Service) SendDTMF(ctx context.Context, callID, digit string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "callId is required")
	}
	normDigit, err := icall.ValidateDTMF(digit)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	c, ok := s.activeCalls[callID]
	if !ok {
		if rec, wasRecent := s.recentCalls[callID]; wasRecent {
			return domain.NewError(
				domain.ErrConflict,
				domain.CodeConflict,
				fmt.Sprintf("cannot send DTMF on call %q in state %s", callID, rec.State),
			)
		}
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call %q not found", callID))
	}
	if c.State != domain.CallStateActive {
		return domain.NewError(
			domain.ErrConflict,
			domain.CodeConflict,
			fmt.Sprintf("cannot send DTMF on call %q in state %s (must be ACTIVE)", callID, c.State),
		)
	}
	s.dtmfDigits[callID] = append(s.dtmfDigits[callID], normDigit)
	return nil
}

// Control updates Muted, SpeakerOn, and OnHold flags (and ACTIVE <-> HOLDING state) on callID.
func (s *Service) Control(ctx context.Context, callID string, req domain.CallControlRequest) (*domain.CallInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "callId is required")
	}

	s.mu.Lock()
	c, ok := s.activeCalls[callID]
	if !ok {
		if rec, wasRecent := s.recentCalls[callID]; wasRecent {
			s.mu.Unlock()
			return nil, domain.NewError(
				domain.ErrConflict,
				domain.CodeConflict,
				fmt.Sprintf("cannot control call %q in state %s", callID, rec.State),
			)
		}
		s.mu.Unlock()
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call %q not found", callID))
	}

	if req.OnHold != nil && c.State != domain.CallStateActive && c.State != domain.CallStateHolding {
		st := c.State
		s.mu.Unlock()
		return nil, domain.NewError(
			domain.ErrConflict,
			domain.CodeConflict,
			fmt.Sprintf("cannot change hold state while call %q is in state %s", callID, st),
		)
	}

	now := s.now()
	prev := c.State
	if req.Muted != nil {
		c.Muted = *req.Muted
	}
	if req.SpeakerOn != nil {
		c.SpeakerOn = *req.SpeakerOn
	}
	if req.OnHold != nil {
		c.OnHold = *req.OnHold
		if *req.OnHold {
			c.State = domain.CallStateHolding
		} else {
			c.State = domain.CallStateActive
		}
	}
	cloned := snapshotCall(c, now)
	s.mu.Unlock()

	s.publishEvents([]domain.Event{
		{
			Topic:     domain.TopicCallState,
			Timestamp: now,
			Data: domain.CallStateEvent{
				Call:          cloned,
				PreviousState: prev,
			},
		},
	})
	return &cloned, nil
}

// GetAudioCapabilities returns the MockAudioBridge capability contract.
func (s *Service) GetAudioCapabilities(ctx context.Context) (*domain.AudioCapabilities, error) {
	return s.audio.Capabilities(ctx)
}

// OpenAudioSession opens a bidirectional PCM AudioStream when voice HAL is enabled and callID is ACTIVE.
func (s *Service) OpenAudioSession(ctx context.Context, callID string) (domain.AudioStream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "callId is required")
	}

	caps, err := s.audio.Capabilities(ctx)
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

	s.mu.Lock()
	c, ok := s.activeCalls[callID]
	if !ok {
		if rec, wasRecent := s.recentCalls[callID]; wasRecent {
			s.mu.Unlock()
			return nil, domain.NewError(
				domain.ErrConflict,
				domain.CodeConflict,
				fmt.Sprintf("cannot open audio session for call %q in state %s (must be ACTIVE)", callID, rec.State),
			)
		}
		s.mu.Unlock()
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call %q not found", callID))
	}
	if c.State != domain.CallStateActive {
		st := c.State
		s.mu.Unlock()
		return nil, domain.NewError(
			domain.ErrConflict,
			domain.CodeConflict,
			fmt.Sprintf("cannot open audio session for call %q in state %s (must be ACTIVE)", callID, st),
		)
	}
	s.mu.Unlock()

	return s.audio.OpenSession(ctx, callID)
}
