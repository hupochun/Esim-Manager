package call

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"esim-manager/internal/domain"
)

const maxRecentCalls = 128

// IncomingCallPayload serializes both top-level CallInfo fields and nested CallStateEvent fields
// so consumers of `call.incoming` reading either `data.callId` or `data.call.callId` succeed.
type IncomingCallPayload struct {
	domain.CallInfo
	Call          domain.CallInfo  `json:"call"`
	PreviousState domain.CallState `json:"previousState,omitempty"`
}

// NewIncomingCallPayload constructs a dual-compatible incoming call event payload.
func NewIncomingCallPayload(info domain.CallInfo, prev domain.CallState) IncomingCallPayload {
	return IncomingCallPayload{
		CallInfo:      info,
		Call:          info,
		PreviousState: prev,
	}
}

type trackedCall struct {
	info               domain.CallInfo
	telecomID          string
	lastLocalControlAt time.Time
}

// StateMachine tracks live and recently disconnected calls, reconciling Android telecom/registry
// snapshots with locally initiated actions and producing domain events.
type StateMachine struct {
	mu          sync.Mutex
	seq         uint64
	active      map[string]*trackedCall // canonical CallID -> trackedCall
	telecomToID map[string]string       // Telecom TC@N -> canonical CallID
	recentOrder []string
	recent      map[string]domain.CallInfo
	nowFn       func() time.Time
}

// NewStateMachine creates an initialized call state machine.
func NewStateMachine() *StateMachine {
	return &StateMachine{
		active:      make(map[string]*trackedCall),
		telecomToID: make(map[string]string),
		recent:      make(map[string]domain.CallInfo),
		nowFn:       func() time.Time { return time.Now().UTC() },
	}
}

func (sm *StateMachine) now() time.Time {
	if sm.nowFn != nil {
		return sm.nowFn()
	}
	return time.Now().UTC()
}

func cloneCallInfo(c domain.CallInfo, now time.Time) domain.CallInfo {
	out := c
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

func (sm *StateMachine) resolveIDLocked(id string) string {
	if canonical, ok := sm.telecomToID[id]; ok {
		return canonical
	}
	return id
}

func (sm *StateMachine) recordRecentLocked(info domain.CallInfo) {
	sm.recordRecentKeyLocked(info.CallID, info)
}

func (sm *StateMachine) recordRecentKeyLocked(key string, info domain.CallInfo) {
	if key == "" {
		return
	}
	if _, exists := sm.recent[key]; !exists {
		sm.recentOrder = append(sm.recentOrder, key)
		for len(sm.recentOrder) > maxRecentCalls {
			oldest := sm.recentOrder[0]
			sm.recentOrder = sm.recentOrder[1:]
			delete(sm.recent, oldest)
		}
	}
	sm.recent[key] = info
}

func (sm *StateMachine) deleteRecentKeyLocked(key string) {
	if key == "" {
		return
	}
	if _, exists := sm.recent[key]; !exists {
		return
	}
	delete(sm.recent, key)
	for i, k := range sm.recentOrder {
		if k == key {
			sm.recentOrder = append(sm.recentOrder[:i], sm.recentOrder[i+1:]...)
			break
		}
	}
}

func (sm *StateMachine) archiveDisconnectedLocked(canonical string, tc *trackedCall, cloned domain.CallInfo) {
	delete(sm.active, canonical)
	if tc.telecomID != "" {
		if sm.telecomToID[tc.telecomID] == canonical {
			delete(sm.telecomToID, tc.telecomID)
		}
		if tc.telecomID != canonical {
			sm.recordRecentKeyLocked(tc.telecomID, cloned)
		}
	}
	sm.recordRecentKeyLocked(canonical, cloned)
}

// ActiveCalls returns all non-disconnected calls ordered by StartedAt ascending.
func (sm *StateMachine) ActiveCalls() []domain.CallInfo {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	now := sm.now()
	out := make([]domain.CallInfo, 0, len(sm.active))
	for _, tc := range sm.active {
		if tc.info.State == domain.CallStateIdle || tc.info.State == domain.CallStateDisconnected {
			continue
		}
		out = append(out, cloneCallInfo(tc.info, now))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.Before(out[j].StartedAt)
		}
		return out[i].CallID < out[j].CallID
	})
	return out
}

// Lookup finds a call by canonical ID or Telecom ID, returning (info, isActive, isKnown).
func (sm *StateMachine) Lookup(callID string) (domain.CallInfo, bool, bool) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	now := sm.now()
	canonical := sm.resolveIDLocked(callID)
	if tc, ok := sm.active[canonical]; ok {
		return cloneCallInfo(tc.info, now), true, true
	}
	if rec, ok := sm.recent[canonical]; ok {
		return cloneCallInfo(rec, now), false, true
	}
	return domain.CallInfo{}, false, false
}

// TelecomIDFor returns the underlying Android Telecom ID (e.g. TC@1) if known for callID.
func (sm *StateMachine) TelecomIDFor(callID string) string {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	canonical := sm.resolveIDLocked(callID)
	if tc, ok := sm.active[canonical]; ok && tc.telecomID != "" {
		return tc.telecomID
	}
	return callID
}

// RegisterOutgoing records a newly placed outgoing call before or alongside dumpsys confirmation.
func (sm *StateMachine) RegisterOutgoing(number string, subID int) (domain.CallInfo, []domain.Event) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	now := sm.now()
	sm.seq++
	id := fmt.Sprintf("call-%d", sm.seq)
	acct := ""
	if subID > 0 {
		acct = fmt.Sprintf("%d", subID)
	}
	info := domain.CallInfo{
		CallID:         id,
		Direction:      domain.CallDirectionOutgoing,
		Number:         number,
		State:          domain.CallStateDialingOutgoing,
		SubID:          subID,
		PhoneAccountID: acct,
		StartedAt:      now,
	}
	sm.active[id] = &trackedCall{info: info}
	cloned := cloneCallInfo(info, now)
	evts := []domain.Event{
		{
			Topic:     domain.TopicCallState,
			Timestamp: now,
			Data: domain.CallStateEvent{
				Call:          cloned,
				PreviousState: domain.CallStateIdle,
			},
		},
	}
	return cloned, evts
}

// MarkAnswered transitions a ringing call to ACTIVE.
func (sm *StateMachine) MarkAnswered(callID string) (domain.CallInfo, []domain.Event, error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	now := sm.now()
	canonical := sm.resolveIDLocked(callID)
	tc, ok := sm.active[canonical]
	if !ok {
		if rec, wasRecent := sm.recent[canonical]; wasRecent {
			return domain.CallInfo{}, nil, domain.NewError(
				domain.ErrConflict,
				domain.CodeConflict,
				fmt.Sprintf("cannot answer call %q in state %s", callID, rec.State),
			)
		}
		return domain.CallInfo{}, nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call %q not found", callID))
	}
	if tc.info.State != domain.CallStateRingingIncoming {
		return domain.CallInfo{}, nil, domain.NewError(
			domain.ErrConflict,
			domain.CodeConflict,
			fmt.Sprintf("cannot answer call %q in state %s", callID, tc.info.State),
		)
	}

	prev := tc.info.State
	tc.info.State = domain.CallStateActive
	tc.info.OnHold = false
	if tc.info.ConnectedAt == nil {
		conn := now
		tc.info.ConnectedAt = &conn
	}
	cloned := cloneCallInfo(tc.info, now)
	evts := []domain.Event{
		{
			Topic:     domain.TopicCallState,
			Timestamp: now,
			Data: domain.CallStateEvent{
				Call:          cloned,
				PreviousState: prev,
			},
		},
	}
	return cloned, evts, nil
}

// MarkDisconnected transitions an active call to DISCONNECTED and archives it as recent.
func (sm *StateMachine) MarkDisconnected(callID, cause string) (domain.CallInfo, []domain.Event, bool, error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	now := sm.now()
	canonical := sm.resolveIDLocked(callID)
	tc, ok := sm.active[canonical]
	if !ok {
		if rec, wasRecent := sm.recent[canonical]; wasRecent {
			return cloneCallInfo(rec, now), nil, true, nil
		}
		return domain.CallInfo{}, nil, false, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call %q not found", callID))
	}

	prev := tc.info.State
	tc.info.State = domain.CallStateDisconnected
	tc.info.OnHold = false
	ended := now
	tc.info.EndedAt = &ended
	if tc.info.ConnectedAt != nil {
		dur := int64(ended.Sub(*tc.info.ConnectedAt).Seconds())
		if dur < 0 {
			dur = 0
		}
		tc.info.DurationSec = dur
	}
	if cause != "" {
		tc.info.DisconnectCause = cause
	}
	cloned := cloneCallInfo(tc.info, now)

	sm.archiveDisconnectedLocked(canonical, tc, cloned)

	evts := []domain.Event{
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
				"action": "updated",
				"callId": cloned.CallID,
			},
		},
	}
	return cloned, evts, false, nil
}

// ApplyControl mutates Muted, SpeakerOn, and OnHold state on an active call.
func (sm *StateMachine) ApplyControl(callID string, req domain.CallControlRequest) (domain.CallInfo, []domain.Event, error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	now := sm.now()
	canonical := sm.resolveIDLocked(callID)
	tc, ok := sm.active[canonical]
	if !ok {
		if rec, wasRecent := sm.recent[canonical]; wasRecent {
			return domain.CallInfo{}, nil, domain.NewError(
				domain.ErrConflict,
				domain.CodeConflict,
				fmt.Sprintf("cannot control call %q in state %s", callID, rec.State),
			)
		}
		return domain.CallInfo{}, nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call %q not found", callID))
	}

	if req.OnHold != nil && tc.info.State != domain.CallStateActive && tc.info.State != domain.CallStateHolding {
		return domain.CallInfo{}, nil, domain.NewError(
			domain.ErrConflict,
			domain.CodeConflict,
			fmt.Sprintf("cannot change hold state while call %q is in state %s", callID, tc.info.State),
		)
	}

	prev := tc.info.State
	if req.Muted != nil {
		tc.info.Muted = *req.Muted
	}
	if req.SpeakerOn != nil {
		tc.info.SpeakerOn = *req.SpeakerOn
	}
	if req.OnHold != nil {
		tc.info.OnHold = *req.OnHold
		if *req.OnHold {
			tc.info.State = domain.CallStateHolding
		} else {
			tc.info.State = domain.CallStateActive
		}
	}
	tc.lastLocalControlAt = now

	cloned := cloneCallInfo(tc.info, now)
	evts := []domain.Event{
		{
			Topic:     domain.TopicCallState,
			Timestamp: now,
			Data: domain.CallStateEvent{
				Call:          cloned,
				PreviousState: prev,
			},
		},
	}
	return cloned, evts, nil
}

// Reconcile updates tracked calls from a parsed TelecomSnapshot (and optional registry fallback)
// and returns all resulting domain events to publish.
func (sm *StateMachine) Reconcile(snap TelecomSnapshot, regCalls []RegistrySlotCall) ([]domain.Event, []string) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	now := sm.now()
	parsed := snap.Calls
	if len(parsed) == 0 && len(regCalls) > 0 {
		for _, rc := range regCalls {
			id := fmt.Sprintf("slot-%d", rc.SlotIndex)
			parsed = append(parsed, ParsedCall{
				CallID:          id,
				Direction:       rc.Direction,
				Number:          rc.Number,
				State:           rc.State,
				SubID:           rc.SubID,
				OnHold:          rc.State == domain.CallStateHolding,
				DisconnectCause: rc.DisconnectCause,
			})
		}
	}

	var evts []domain.Event
	var disconnectedIDs []string
	seenCanonical := make(map[string]bool, len(parsed))

	for _, pc := range parsed {
		if pc.State == "" || pc.State == domain.CallStateIdle {
			continue
		}

		canonical := sm.resolveIDLocked(pc.CallID)
		tc, exists := sm.active[canonical]

		// Bind a newly seen outgoing Telecom call (e.g. TC@1) to a pending local RegisterOutgoing call.
		if !exists && pc.Direction == domain.CallDirectionOutgoing && pc.State != domain.CallStateDisconnected {
			for id, cand := range sm.active {
				if cand.telecomID == "" && cand.info.Direction == domain.CallDirectionOutgoing &&
					(pc.Number == "" || cand.info.Number == pc.Number) {
					cand.telecomID = pc.CallID
					sm.telecomToID[pc.CallID] = id
					sm.deleteRecentKeyLocked(pc.CallID)
					canonical = id
					tc = cand
					exists = true
					break
				}
			}
		}

		if pc.State == domain.CallStateDisconnected {
			if exists {
				prev := tc.info.State
				tc.info.State = domain.CallStateDisconnected
				tc.info.OnHold = false
				ended := now
				tc.info.EndedAt = &ended
				if tc.info.ConnectedAt != nil {
					dur := int64(ended.Sub(*tc.info.ConnectedAt).Seconds())
					if dur < 0 {
						dur = 0
					}
					tc.info.DurationSec = dur
				}
				if pc.DisconnectCause != "" {
					tc.info.DisconnectCause = pc.DisconnectCause
				}
				cloned := cloneCallInfo(tc.info, now)
				sm.archiveDisconnectedLocked(canonical, tc, cloned)
				disconnectedIDs = append(disconnectedIDs, canonical)
				evts = append(evts,
					domain.Event{
						Topic:     domain.TopicCallState,
						Timestamp: now,
						Data: domain.CallStateEvent{
							Call:          cloned,
							PreviousState: prev,
						},
					},
					domain.Event{
						Topic:     domain.TopicCallHistoryChanged,
						Timestamp: now,
						Data: map[string]any{
							"action": "updated",
							"callId": cloned.CallID,
						},
					},
				)
			}
			continue
		}

		seenCanonical[canonical] = true
		if !exists {
			info := domain.CallInfo{
				CallID:         canonical,
				Direction:      pc.Direction,
				Number:         pc.Number,
				ContactName:    pc.ContactName,
				State:          pc.State,
				SubID:          pc.SubID,
				PhoneAccountID: pc.PhoneAccountID,
				StartedAt:      now,
				OnHold:         pc.OnHold,
			}
			if snap.HasAudioState {
				info.Muted = snap.Muted
				info.SpeakerOn = snap.SpeakerOn
			}
			if pc.State == domain.CallStateActive || pc.State == domain.CallStateHolding {
				conn := now
				info.ConnectedAt = &conn
			}
			sm.deleteRecentKeyLocked(canonical)
			sm.deleteRecentKeyLocked(pc.CallID)
			sm.active[canonical] = &trackedCall{
				info:      info,
				telecomID: pc.CallID,
			}
			sm.telecomToID[pc.CallID] = canonical
			cloned := cloneCallInfo(info, now)
			if pc.State == domain.CallStateRingingIncoming {
				evts = append(evts, domain.Event{
					Topic:     domain.TopicCallIncoming,
					Timestamp: now,
					Data:      NewIncomingCallPayload(cloned, domain.CallStateIdle),
				})
			}
			evts = append(evts, domain.Event{
				Topic:     domain.TopicCallState,
				Timestamp: now,
				Data: domain.CallStateEvent{
					Call:          cloned,
					PreviousState: domain.CallStateIdle,
				},
			})
			continue
		}

		// Existing call: check for state or metadata updates.
		prev := tc.info.State
		changed := false
		if pc.Number != "" && tc.info.Number == "" {
			tc.info.Number = pc.Number
			changed = true
		}
		if pc.ContactName != "" && tc.info.ContactName != pc.ContactName {
			tc.info.ContactName = pc.ContactName
			changed = true
		}
		if pc.SubID > 0 && tc.info.SubID == 0 {
			tc.info.SubID = pc.SubID
			changed = true
		}
		if pc.PhoneAccountID != "" && tc.info.PhoneAccountID == "" {
			tc.info.PhoneAccountID = pc.PhoneAccountID
			changed = true
		}
		inControlGrace := !tc.lastLocalControlAt.IsZero() && now.Sub(tc.lastLocalControlAt) < 1500*time.Millisecond
		if snap.HasAudioState && !inControlGrace {
			if tc.info.Muted != snap.Muted {
				tc.info.Muted = snap.Muted
				changed = true
			}
			if tc.info.SpeakerOn != snap.SpeakerOn {
				tc.info.SpeakerOn = snap.SpeakerOn
				changed = true
			}
		}

		// Prevent stale dumpsys snapshots from regressing an already connected call (ACTIVE/HOLDING)
		// backwards into RINGING_INCOMING or DIALING_OUTGOING, or reverting a fresh hold toggle.
		isBackwardRegression := (tc.info.State == domain.CallStateActive || tc.info.State == domain.CallStateHolding) &&
			(pc.State == domain.CallStateRingingIncoming || pc.State == domain.CallStateDialingOutgoing)
		isHoldGraceRevert := inControlGrace &&
			((tc.info.State == domain.CallStateHolding && pc.State == domain.CallStateActive) ||
				(tc.info.State == domain.CallStateActive && pc.State == domain.CallStateHolding))

		if !isBackwardRegression && !isHoldGraceRevert && (tc.info.State != pc.State || tc.info.OnHold != pc.OnHold) {
			tc.info.State = pc.State
			tc.info.OnHold = pc.OnHold
			if (pc.State == domain.CallStateActive || pc.State == domain.CallStateHolding) && tc.info.ConnectedAt == nil {
				conn := now
				tc.info.ConnectedAt = &conn
			}
			changed = true
		}
		if changed {
			cloned := cloneCallInfo(tc.info, now)
			if pc.State == domain.CallStateRingingIncoming && prev != domain.CallStateRingingIncoming {
				evts = append(evts, domain.Event{
					Topic:     domain.TopicCallIncoming,
					Timestamp: now,
					Data:      NewIncomingCallPayload(cloned, prev),
				})
			}
			evts = append(evts, domain.Event{
				Topic:     domain.TopicCallState,
				Timestamp: now,
				Data: domain.CallStateEvent{
					Call:          cloned,
					PreviousState: prev,
				},
			})
		}
	}

	// Any previously active call no longer reported by telecom/registry has ended -> transition to DISCONNECTED.
	for id, tc := range sm.active {
		if seenCanonical[id] {
			continue
		}
		// Give newly registered local outgoing calls a brief grace window (2s) before dumpsys catches up.
		if tc.telecomID == "" && tc.info.State == domain.CallStateDialingOutgoing && now.Sub(tc.info.StartedAt) < 2*time.Second {
			continue
		}
		prev := tc.info.State
		tc.info.State = domain.CallStateDisconnected
		tc.info.OnHold = false
		ended := now
		tc.info.EndedAt = &ended
		if tc.info.ConnectedAt != nil {
			dur := int64(ended.Sub(*tc.info.ConnectedAt).Seconds())
			if dur < 0 {
				dur = 0
			}
			tc.info.DurationSec = dur
		}
		if tc.info.DisconnectCause == "" {
			tc.info.DisconnectCause = "DISCONNECTED"
		}
		cloned := cloneCallInfo(tc.info, now)
		sm.archiveDisconnectedLocked(id, tc, cloned)
		disconnectedIDs = append(disconnectedIDs, id)
		evts = append(evts,
			domain.Event{
				Topic:     domain.TopicCallState,
				Timestamp: now,
				Data: domain.CallStateEvent{
					Call:          cloned,
					PreviousState: prev,
				},
			},
			domain.Event{
				Topic:     domain.TopicCallHistoryChanged,
				Timestamp: now,
				Data: map[string]any{
					"action": "updated",
					"callId": cloned.CallID,
				},
			},
		)
	}

	return evts, disconnectedIDs
}
