package sms

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"esim-manager/internal/domain"
)

const maxEmittedHistory = 512

// StartWatcher launches a background goroutine that polls content://sms (inbox, with sqlite3 fallback)
// for high-water _id advances and emits domain.TopicSmsReceived on EventBus without duplicates.
// StartWatcher is idempotent while a watcher is active and stops automatically when ctx is cancelled
// or StopWatcher is called.
func (s *Service) StartWatcher(ctx context.Context) error {
	if s == nil {
		return fmt.Errorf("nil sms service")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	if s.watcherDone != nil {
		select {
		case <-s.watcherDone:
			// Previous watcher finished; allow starting a fresh one.
		default:
			s.mu.Unlock()
			return nil
		}
	}

	watchCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.watcherStop = cancel
	s.watcherDone = done
	interval := s.cfg.PollInterval
	s.mu.Unlock()

	// Seed baseline high-water _id synchronously on startup when provider is ready
	// so messages arriving immediately after StartWatcher returns are never missed.
	_, _ = s.PollOnce(watchCtx)

	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-watchCtx.Done():
				return
			case <-ticker.C:
				if watchCtx.Err() != nil {
					return
				}
				_, _ = s.PollOnce(watchCtx)
			}
		}
	}()

	return nil
}

// StopWatcher cancels any running background inbox watcher and blocks until its goroutine exits.
func (s *Service) StopWatcher() {
	if s == nil {
		return
	}
	s.mu.Lock()
	stop := s.watcherStop
	done := s.watcherDone
	s.watcherStop = nil
	s.mu.Unlock()

	if stop != nil {
		stop()
	}
	if done != nil {
		<-done
	}
}

// PollOnce performs a single inbox high-water _id check and an outbound status transition check.
// On the first successful poll, it seeds existing inbox and outbound high-water marks without
// re-emitting historical events. On subsequent polls:
//   - Newly arrived inbox messages (type=1, _id > highWaterID) are published once in ascending _id
//     order on TopicSmsReceived.
//   - Newly persisted outbound rows (type IN (2,4,5,6), _id > outboundHighWaterID) or tracked
//     outbox(4)/queued(6) rows transitioning to sent(2)/failed(5) are published on TopicSmsStatus.
func (s *Service) PollOnce(ctx context.Context) ([]domain.SMSMessage, error) {
	emitted, err := s.pollInboxOnce(ctx)
	if err != nil {
		return nil, err
	}
	s.pollOutboundOnce(ctx)
	return emitted, nil
}

func (s *Service) pollInboxOnce(ctx context.Context) ([]domain.SMSMessage, error) {
	s.mu.Lock()
	initialized := s.watcherInit
	hwm := s.highWaterID
	s.mu.Unlock()

	if !initialized {
		msgs, err := s.fetchAllSMSMessages(ctx, fmt.Sprintf("type=%d", domain.SMSTypeInbox))
		if err != nil {
			return nil, err
		}
		var maxID int64
		for _, m := range msgs {
			if m.Type == domain.SMSTypeInbox && m.ID > maxID {
				maxID = m.ID
			}
		}

		s.mu.Lock()
		if !s.watcherInit {
			s.highWaterID = maxID
			s.watcherInit = true
			for _, m := range msgs {
				if m.Type == domain.SMSTypeInbox {
					s.recordEmittedLocked(m.ID)
				}
			}
		}
		s.mu.Unlock()
		return []domain.SMSMessage{}, nil
	}

	where := fmt.Sprintf("type=%d AND _id>%d", domain.SMSTypeInbox, hwm)
	msgs, err := s.fetchAllSMSMessages(ctx, where)
	if err != nil {
		return nil, err
	}

	// Filter strictly to inbox messages above highWaterID and sort ascending by ID.
	candidates := make([]domain.SMSMessage, 0, len(msgs))
	for _, m := range msgs {
		if m.Type == domain.SMSTypeInbox && m.ID > hwm {
			candidates = append(candidates, m)
		}
	}
	if len(candidates) == 0 {
		return []domain.SMSMessage{}, nil
	}

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].ID < candidates[j].ID
	})

	emitted := make([]domain.SMSMessage, 0, len(candidates))
	s.mu.Lock()
	for _, m := range candidates {
		if m.ID <= s.highWaterID && s.highWaterID-m.ID >= maxEmittedHistory {
			continue
		}
		if _, seen := s.emittedSet[m.ID]; seen {
			continue
		}
		s.recordEmittedLocked(m.ID)
		if m.ID > s.highWaterID {
			s.highWaterID = m.ID
		}
		emitted = append(emitted, m)
	}
	s.mu.Unlock()

	if s.bus != nil {
		for _, m := range emitted {
			s.bus.Publish(domain.Event{
				Topic:     domain.TopicSmsReceived,
				Timestamp: s.now().UTC(),
				Data:      m,
			})
		}
	}
	return emitted, nil
}

func (s *Service) pollOutboundOnce(ctx context.Context) {
	s.mu.Lock()
	initialized := s.outboundInit
	hwm := s.outboundHighWaterID
	var pendingIDs []int64
	pendingSet := make(map[int64]bool)
	for id, typ := range s.outboundTypes {
		if typ == domain.SMSTypeOutbox || typ == domain.SMSTypeQueued {
			pendingIDs = append(pendingIDs, id)
			pendingSet[id] = true
		}
	}
	s.mu.Unlock()

	outboundTypesClause := fmt.Sprintf("type IN (%d,%d,%d,%d)", domain.SMSTypeSent, domain.SMSTypeOutbox, domain.SMSTypeFailed, domain.SMSTypeQueued)

	if !initialized {
		msgs, err := s.fetchAllSMSMessages(ctx, outboundTypesClause)
		if err != nil {
			return
		}
		var maxID int64
		for _, m := range msgs {
			if isOutboundSMSType(m.Type) && m.ID > maxID {
				maxID = m.ID
			}
		}
		s.mu.Lock()
		if !s.outboundInit {
			if maxID > s.outboundHighWaterID {
				s.outboundHighWaterID = maxID
			}
			s.outboundInit = true
			for _, m := range msgs {
				if isOutboundSMSType(m.Type) {
					s.recordOutboundStateLocked(m.ID, m.Type)
				}
			}
		}
		s.mu.Unlock()
		return
	}

	where := fmt.Sprintf("%s AND _id>%d", outboundTypesClause, hwm)
	if len(pendingIDs) > 0 {
		sort.Slice(pendingIDs, func(i, j int) bool { return pendingIDs[i] < pendingIDs[j] })
		parts := make([]string, len(pendingIDs))
		for i, id := range pendingIDs {
			parts[i] = strconv.FormatInt(id, 10)
		}
		where = fmt.Sprintf("%s AND (_id>%d OR _id IN (%s))", outboundTypesClause, hwm, strings.Join(parts, ","))
	}

	msgs, err := s.fetchAllSMSMessages(ctx, where)
	if err != nil {
		return
	}

	candidates := make([]domain.SMSMessage, 0, len(msgs))
	for _, m := range msgs {
		if !isOutboundSMSType(m.Type) {
			continue
		}
		if m.ID > hwm || pendingSet[m.ID] {
			candidates = append(candidates, m)
		}
	}
	if len(candidates) == 0 {
		return
	}

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].ID < candidates[j].ID
	})

	var statusEvents []domain.SMSStatusEvent
	s.mu.Lock()
	for _, m := range candidates {
		prevType, tracked := s.outboundTypes[m.ID]
		if tracked {
			if (prevType == domain.SMSTypeOutbox || prevType == domain.SMSTypeQueued) &&
				(m.Type == domain.SMSTypeSent || m.Type == domain.SMSTypeFailed) {
				s.recordOutboundStateLocked(m.ID, m.Type)
				statusEvents = append(statusEvents, domain.SMSStatusEvent{
					MessageID: m.ID,
					ThreadID:  m.ThreadID,
					SubID:     m.SubID,
					Status:    smsStatusFromType(m.Type),
					ErrorCode: m.ErrorCode,
				})
			}
			if m.ID > s.outboundHighWaterID {
				s.outboundHighWaterID = m.ID
			}
			continue
		}

		if m.ID <= s.outboundHighWaterID {
			continue
		}
		s.outboundHighWaterID = m.ID
		s.recordOutboundStateLocked(m.ID, m.Type)
		statusEvents = append(statusEvents, domain.SMSStatusEvent{
			MessageID: m.ID,
			ThreadID:  m.ThreadID,
			SubID:     m.SubID,
			Status:    smsStatusFromType(m.Type),
			ErrorCode: m.ErrorCode,
		})
	}
	s.mu.Unlock()

	for _, evt := range statusEvents {
		s.emitStatus(evt)
	}
}

func (s *Service) recordOutboundState(id int64, smsType int) {
	if id <= 0 {
		return
	}
	s.mu.Lock()
	s.recordOutboundStateLocked(id, smsType)
	if id > s.outboundHighWaterID {
		s.outboundHighWaterID = id
	}
	s.mu.Unlock()
}

func (s *Service) recordOutboundStateLocked(id int64, smsType int) {
	if s.outboundTypes == nil {
		s.outboundTypes = make(map[int64]int)
	}
	if _, exists := s.outboundTypes[id]; exists {
		s.outboundTypes[id] = smsType
		return
	}
	if len(s.outboundRing) >= maxEmittedHistory {
		// Evict the oldest non-pending entry first (or oldest entry if all are pending).
		evictIdx := 0
		for i, candID := range s.outboundRing {
			t := s.outboundTypes[candID]
			if t != domain.SMSTypeOutbox && t != domain.SMSTypeQueued {
				evictIdx = i
				break
			}
		}
		evictID := s.outboundRing[evictIdx]
		s.outboundRing = append(s.outboundRing[:evictIdx], s.outboundRing[evictIdx+1:]...)
		delete(s.outboundTypes, evictID)
	}
	s.outboundRing = append(s.outboundRing, id)
	s.outboundTypes[id] = smsType
}

func (s *Service) recordEmittedLocked(id int64) {
	if _, exists := s.emittedSet[id]; exists {
		return
	}
	if len(s.emittedRing) >= maxEmittedHistory {
		evict := s.emittedRing[0]
		s.emittedRing = s.emittedRing[1:]
		delete(s.emittedSet, evict)
	}
	s.emittedRing = append(s.emittedRing, id)
	s.emittedSet[id] = struct{}{}
}
