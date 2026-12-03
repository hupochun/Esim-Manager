package sms

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"esim-manager/internal/domain"
	prodsms "esim-manager/internal/sms"
)

type threadMeta struct {
	threadID    int64
	address     string
	contactName string
}

// Option customizes the Mock SMS Service.
type Option func(*Service)

// WithClock overrides time.Now for deterministic timestamps in tests.
func WithClock(nowFn func() time.Time) Option {
	return func(s *Service) {
		if nowFn != nil {
			s.nowFn = nowFn
		}
	}
}

// Service is a thread-safe, deterministic in-memory implementation of domain.SmsService
// and SimulateIncomingSMS (for domain.MockControlService).
type Service struct {
	mu            sync.RWMutex
	bus           domain.EventBus
	nowFn         func() time.Time
	sims          []domain.SIMSubscription
	threads       map[int64]*threadMeta
	messages      []domain.SMSMessage
	nextMessageID int64
	nextThreadID  int64
	lastDateMs    int64
}

var _ domain.SmsService = (*Service)(nil)

// NewService creates a pre-seeded deterministic Mock SMS service with 2 active SIM subscriptions
// (subId=1 Carrier A eSIM, subId=2 Carrier B SIM) and realistic threads/messages across
// inbox, sent, draft, and failed boxes.
func NewService(bus domain.EventBus, opts ...Option) *Service {
	s := &Service{
		bus:     bus,
		nowFn:   time.Now,
		threads: make(map[int64]*threadMeta),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	s.seedLocked()
	return s
}

// Reset restores the mock SMS store to its initial pre-seeded state.
func (s *Service) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seedLocked()
}

// SetSIMs replaces the simulated SIM subscription list (useful for testing multi-SIM edge cases).
func (s *Service) SetSIMs(sims []domain.SIMSubscription) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sims = make([]domain.SIMSubscription, len(sims))
	copy(s.sims, sims)
}

func (s *Service) seedLocked() {
	baseMs := s.nowFn().UnixMilli()

	s.sims = []domain.SIMSubscription{
		{
			SubID:       1,
			SlotIndex:   0,
			DisplayName: "Carrier A eSIM",
			CarrierName: "Carrier A",
			Number:      "+15550100",
			ICCID:       "8901260000000000001",
			MCCMNC:      "310260",
			IsEmbedded:  true,
			IsActive:    true,
		},
		{
			SubID:       2,
			SlotIndex:   1,
			DisplayName: "Carrier B SIM",
			CarrierName: "Carrier B",
			Number:      "+15550200",
			ICCID:       "8901260000000000011",
			MCCMNC:      "310410",
			IsEmbedded:  false,
			IsActive:    true,
		},
	}

	s.threads = map[int64]*threadMeta{
		101: {threadID: 101, address: "+15550101", contactName: "Carrier A"},
		102: {threadID: 102, address: "+15550202", contactName: "Alice"},
		103: {threadID: 103, address: "+15550303", contactName: "Carrier B Gateway"},
	}

	s.messages = []domain.SMSMessage{
		{
			ID:       1,
			ThreadID: 101,
			Address:  "+15550101",
			Date:     baseMs - 600_000,
			DateSent: baseMs - 601_000,
			Read:     true,
			Seen:     true,
			Type:     domain.SMSTypeInbox,
			Box:      domain.SMSBoxInbox,
			Status:   domain.SMSStatusNone,
			Body:     "Welcome to Carrier A eSIM! Your data plan is active.",
			SubID:    1,
		},
		{
			ID:       2,
			ThreadID: 101,
			Address:  "+15550101",
			Date:     baseMs - 500_000,
			DateSent: baseMs - 500_000,
			Read:     true,
			Seen:     true,
			Type:     domain.SMSTypeSent,
			Box:      domain.SMSBoxSent,
			Status:   domain.SMSStatusComplete,
			Body:     "Thanks, eSIM data is working great.",
			SubID:    1,
		},
		{
			ID:       3,
			ThreadID: 101,
			Address:  "+15550101",
			Date:     baseMs - 400_000,
			DateSent: baseMs - 401_000,
			Read:     false,
			Seen:     false,
			Type:     domain.SMSTypeInbox,
			Box:      domain.SMSBoxInbox,
			Status:   domain.SMSStatusNone,
			Body:     "Your Carrier A verification code is 482910.",
			SubID:    1,
		},
		{
			ID:       4,
			ThreadID: 102,
			Address:  "+15550202",
			Date:     baseMs - 300_000,
			DateSent: baseMs - 301_000,
			Read:     false,
			Seen:     false,
			Type:     domain.SMSTypeInbox,
			Box:      domain.SMSBoxInbox,
			Status:   domain.SMSStatusNone,
			Body:     "Hey, can you review the deployment checklist?",
			SubID:    2,
		},
		{
			ID:       5,
			ThreadID: 102,
			Address:  "+15550202",
			Date:     baseMs - 250_000,
			DateSent: baseMs - 250_000,
			Read:     true,
			Seen:     true,
			Type:     domain.SMSTypeSent,
			Box:      domain.SMSBoxSent,
			Status:   domain.SMSStatusComplete,
			Body:     "On it! Will send updates shortly.",
			SubID:    2,
		},
		{
			ID:       6,
			ThreadID: 102,
			Address:  "+15550202",
			Date:     baseMs - 200_000,
			DateSent: 0,
			Read:     true,
			Seen:     true,
			Type:     domain.SMSTypeDraft,
			Box:      domain.SMSBoxDraft,
			Status:   domain.SMSStatusNone,
			Body:     "Draft: checklist looks good to ship",
			SubID:    2,
		},
		{
			ID:        7,
			ThreadID:  103,
			Address:   "+15550303",
			Date:      baseMs - 100_000,
			DateSent:  baseMs - 100_000,
			Read:      true,
			Seen:      true,
			Type:      domain.SMSTypeFailed,
			Box:       domain.SMSBoxFailed,
			Status:    domain.SMSStatusFailed,
			Body:      "Roaming status check",
			SubID:     2,
			ErrorCode: 38,
		},
	}

	s.nextMessageID = 8
	s.nextThreadID = 104
	s.lastDateMs = baseMs - 100_000
}

func (s *Service) nextTimestampLocked() int64 {
	nowMs := s.nowFn().UnixMilli()
	if nowMs <= s.lastDateMs {
		nowMs = s.lastDateMs + 1
	}
	s.lastDateMs = nowMs
	return nowMs
}

func normalizePagination(limit, offset int) (int, int) {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = prodsms.DefaultPageLimit
	} else if limit > prodsms.MaxPageLimit {
		limit = prodsms.MaxPageLimit
	}
	return limit, offset
}

func truncateSnippet(s string, maxRunes int) string {
	count := 0
	for idx := range s {
		if count == maxRunes {
			return s[:idx]
		}
		count++
	}
	return s
}

// ComputeSegments delegates directly to internal/sms.ComputeSegments.
func (s *Service) ComputeSegments(body string) domain.SMSSegmentInfo {
	return prodsms.ComputeSegments(body)
}

// ListSIMs returns all pre-seeded SIM subscriptions.
func (s *Service) ListSIMs(ctx context.Context) ([]domain.SIMSubscription, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]domain.SIMSubscription, len(s.sims))
	copy(out, s.sims)
	return out, nil
}

// ListConversations returns filtered and paginated SMS conversation summaries ordered by date DESC.
func (s *Service) ListConversations(ctx context.Context, filter domain.ConversationFilter) (*domain.ConversationPage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	limit, offset := normalizePagination(filter.Limit, filter.Offset)
	qLower := strings.ToLower(strings.TrimSpace(filter.Query))

	s.mu.RLock()
	grouped := make(map[int64][]domain.SMSMessage, len(s.threads))
	for _, m := range s.messages {
		if filter.SubID != nil && m.SubID != *filter.SubID {
			continue
		}
		grouped[m.ThreadID] = append(grouped[m.ThreadID], m)
	}

	convs := make([]domain.SMSConversation, 0, len(grouped))
	for tid, msgs := range grouped {
		if len(msgs) == 0 {
			continue
		}
		sort.Slice(msgs, func(i, j int) bool {
			if msgs[i].Date != msgs[j].Date {
				return msgs[i].Date > msgs[j].Date
			}
			return msgs[i].ID > msgs[j].ID
		})
		latest := msgs[0]
		unread := 0
		for _, m := range msgs {
			if !m.Read {
				unread++
			}
		}

		addr := latest.Address
		contact := ""
		if meta, ok := s.threads[tid]; ok {
			if meta.address != "" {
				addr = meta.address
			}
			contact = meta.contactName
		}
		snippet := truncateSnippet(latest.Body, 120)

		if qLower != "" {
			matched := strings.Contains(strings.ToLower(addr), qLower) ||
				strings.Contains(strings.ToLower(contact), qLower) ||
				strings.Contains(strings.ToLower(snippet), qLower)
			if !matched {
				for _, m := range msgs {
					if strings.Contains(strings.ToLower(m.Body), qLower) ||
						strings.Contains(strings.ToLower(m.Subject), qLower) ||
						strings.Contains(strings.ToLower(m.Address), qLower) {
						matched = true
						break
					}
				}
			}
			if !matched {
				continue
			}
		}

		convs = append(convs, domain.SMSConversation{
			ThreadID:     tid,
			Address:      addr,
			ContactName:  contact,
			Snippet:      snippet,
			Date:         latest.Date,
			MessageCount: len(msgs),
			UnreadCount:  unread,
			SubID:        latest.SubID,
		})
	}
	s.mu.RUnlock()

	sort.Slice(convs, func(i, j int) bool {
		if convs[i].Date != convs[j].Date {
			return convs[i].Date > convs[j].Date
		}
		return convs[i].ThreadID > convs[j].ThreadID
	})

	total := len(convs)
	items := make([]domain.SMSConversation, 0)
	if offset < total {
		end := offset + limit
		if end > total {
			end = total
		}
		items = append(items, convs[offset:end]...)
	}

	return &domain.ConversationPage{
		Items:  items,
		Total:  total,
		Limit:  limit,
		Offset: offset,
	}, nil
}

// ListMessages returns filtered and paginated messages ordered newest-first (date DESC, id DESC).
func (s *Service) ListMessages(ctx context.Context, filter domain.MessageFilter) (*domain.MessagePage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	limit, offset := normalizePagination(filter.Limit, filter.Offset)

	var wantType *int
	if filter.Box != "" && filter.Box != domain.SMSBoxAll {
		t, ok := domain.SMSTypeFromBox(filter.Box)
		if !ok {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, fmt.Sprintf("invalid sms box %q", filter.Box))
		}
		wantType = &t
	}

	qLower := strings.ToLower(strings.TrimSpace(filter.Query))
	addrRaw := strings.TrimSpace(filter.Address)
	addrNorm := ""
	if addrRaw != "" {
		addrNorm = prodsms.NormalizeAddress(addrRaw)
	}

	s.mu.RLock()
	matched := make([]domain.SMSMessage, 0, len(s.messages))
	for _, m := range s.messages {
		if wantType != nil && m.Type != *wantType {
			continue
		}
		if filter.ThreadID != nil && m.ThreadID != *filter.ThreadID {
			continue
		}
		if filter.SubID != nil && m.SubID != *filter.SubID {
			continue
		}
		if filter.Read != nil && m.Read != *filter.Read {
			continue
		}
		if addrRaw != "" {
			mNorm := prodsms.NormalizeAddress(m.Address)
			if mNorm != addrNorm && !strings.EqualFold(strings.TrimSpace(m.Address), addrRaw) {
				continue
			}
		}
		if filter.DateFrom != nil && m.Date < *filter.DateFrom {
			continue
		}
		if filter.DateTo != nil && m.Date > *filter.DateTo {
			continue
		}
		if qLower != "" {
			if !strings.Contains(strings.ToLower(m.Body), qLower) &&
				!strings.Contains(strings.ToLower(m.Address), qLower) &&
				!strings.Contains(strings.ToLower(m.Subject), qLower) {
				continue
			}
		}
		matched = append(matched, m)
	}
	s.mu.RUnlock()

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].Date != matched[j].Date {
			return matched[i].Date > matched[j].Date
		}
		return matched[i].ID > matched[j].ID
	})

	total := len(matched)
	items := make([]domain.SMSMessage, 0)
	if offset < total {
		end := offset + limit
		if end > total {
			end = total
		}
		items = append(items, matched[offset:end]...)
	}

	return &domain.MessagePage{
		Items:  items,
		Total:  total,
		Limit:  limit,
		Offset: offset,
	}, nil
}

// GetThreadMessages returns messages in threadID ordered chronologically (date ASC, id ASC).
func (s *Service) GetThreadMessages(ctx context.Context, threadID int64, limit, offset int) (*domain.MessagePage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if threadID <= 0 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "threadId must be positive")
	}
	limit, offset = normalizePagination(limit, offset)

	s.mu.RLock()
	_, threadKnown := s.threads[threadID]
	var msgs []domain.SMSMessage
	for _, m := range s.messages {
		if m.ThreadID == threadID {
			msgs = append(msgs, m)
		}
	}
	s.mu.RUnlock()

	if len(msgs) == 0 && !threadKnown {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("sms thread %d not found", threadID))
	}

	sort.Slice(msgs, func(i, j int) bool {
		if msgs[i].Date != msgs[j].Date {
			return msgs[i].Date < msgs[j].Date
		}
		return msgs[i].ID < msgs[j].ID
	})

	total := len(msgs)
	items := make([]domain.SMSMessage, 0)
	if offset < total {
		end := offset + limit
		if end > total {
			end = total
		}
		items = append(items, msgs[offset:end]...)
	}

	return &domain.MessagePage{
		Items:  items,
		Total:  total,
		Limit:  limit,
		Offset: offset,
	}, nil
}

func (s *Service) resolveSubIDLocked(reqSubID *int) (int, error) {
	if reqSubID != nil {
		if *reqSubID <= 0 {
			return 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, fmt.Sprintf("invalid subId %d", *reqSubID))
		}
		for _, sim := range s.sims {
			if sim.SubID == *reqSubID {
				if !sim.IsActive {
					return 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, fmt.Sprintf("SIM subscription %d is inactive", *reqSubID))
				}
				return *reqSubID, nil
			}
		}
		return 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, fmt.Sprintf("unknown subId %d", *reqSubID))
	}

	for _, sim := range s.sims {
		if sim.IsActive {
			return sim.SubID, nil
		}
	}
	return 0, domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "no active SIM subscription available")
}

func (s *Service) findOrCreateThreadLocked(address string) int64 {
	norm := prodsms.NormalizeAddress(address)
	for tid, meta := range s.threads {
		if prodsms.NormalizeAddress(meta.address) == norm {
			return tid
		}
	}
	for _, m := range s.messages {
		if prodsms.NormalizeAddress(m.Address) == norm {
			if _, exists := s.threads[m.ThreadID]; !exists {
				s.threads[m.ThreadID] = &threadMeta{
					threadID: m.ThreadID,
					address:  address,
				}
			}
			return m.ThreadID
		}
	}
	tid := s.nextThreadID
	s.nextThreadID++
	s.threads[tid] = &threadMeta{
		threadID: tid,
		address:  address,
	}
	return tid
}

// SendSMS validates the request, persists the message in the sent box (creating or updating
// its conversation thread), and emits TopicSmsStatus events on EventBus.
func (s *Service) SendSMS(ctx context.Context, req domain.SendSMSRequest) (*domain.SMSMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	to, err := prodsms.ValidateDestination(req.To)
	if err != nil {
		return nil, err
	}
	if req.Body == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "sms body is required")
	}
	if strings.ContainsRune(req.Body, '\x00') {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "sms body must not contain NUL bytes")
	}

	// Exercise multipart split so segment logic is validated identically to production.
	if parts := prodsms.SplitMultipart(req.Body); len(parts) == 0 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "sms body produced zero segments")
	}

	s.mu.Lock()
	subID, err := s.resolveSubIDLocked(req.SubID)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}

	tid := s.findOrCreateThreadLocked(to)
	mid := s.nextMessageID
	s.nextMessageID++
	nowMs := s.nextTimestampLocked()

	status := domain.SMSStatusNone
	if req.RequestDeliveryReport {
		status = domain.SMSStatusComplete
	}

	msg := domain.SMSMessage{
		ID:       mid,
		ThreadID: tid,
		Address:  to,
		Date:     nowMs,
		DateSent: nowMs,
		Read:     true,
		Seen:     true,
		Type:     domain.SMSTypeSent,
		Box:      domain.SMSBoxSent,
		Status:   status,
		Body:     req.Body,
		SubID:    subID,
	}
	s.messages = append(s.messages, msg)
	evtTime := s.nowFn().UTC()
	s.mu.Unlock()

	if s.bus != nil {
		s.bus.Publish(domain.Event{
			Topic:     domain.TopicSmsStatus,
			Timestamp: evtTime,
			Data: domain.SMSStatusEvent{
				MessageID: mid,
				ThreadID:  tid,
				SubID:     subID,
				Status:    "sending",
			},
		})
		s.bus.Publish(domain.Event{
			Topic:     domain.TopicSmsStatus,
			Timestamp: evtTime,
			Data: domain.SMSStatusEvent{
				MessageID: mid,
				ThreadID:  tid,
				SubID:     subID,
				Status:    "sent",
			},
		})
		if req.RequestDeliveryReport {
			s.bus.Publish(domain.Event{
				Topic:     domain.TopicSmsStatus,
				Timestamp: evtTime,
				Data: domain.SMSStatusEvent{
					MessageID: mid,
					ThreadID:  tid,
					SubID:     subID,
					Status:    "delivered",
				},
			})
		}
	}

	cp := msg
	return &cp, nil
}

// MarkRead updates read and seen=true for messageID.
func (s *Service) MarkRead(ctx context.Context, messageID int64, read bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if messageID <= 0 {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "messageId must be positive")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for i := range s.messages {
		if s.messages[i].ID == messageID {
			s.messages[i].Read = read
			s.messages[i].Seen = true
			return nil
		}
	}
	return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("sms message %d not found", messageID))
}

// MarkThreadRead updates read and seen=true for every message in threadID.
func (s *Service) MarkThreadRead(ctx context.Context, threadID int64, read bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if threadID <= 0 {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "threadId must be positive")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	_, threadKnown := s.threads[threadID]
	matched := 0
	for i := range s.messages {
		if s.messages[i].ThreadID == threadID {
			s.messages[i].Read = read
			s.messages[i].Seen = true
			matched++
		}
	}
	if matched == 0 && !threadKnown {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("sms thread %d not found", threadID))
	}
	return nil
}

// DeleteMessage deletes messageID and cleans up its parent thread if it becomes empty.
func (s *Service) DeleteMessage(ctx context.Context, messageID int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if messageID <= 0 {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "messageId must be positive")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	var tid int64
	for i, m := range s.messages {
		if m.ID == messageID {
			idx = i
			tid = m.ThreadID
			break
		}
	}
	if idx < 0 {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("sms message %d not found", messageID))
	}

	s.messages = append(s.messages[:idx], s.messages[idx+1:]...)

	stillHasMsgs := false
	for _, m := range s.messages {
		if m.ThreadID == tid {
			stillHasMsgs = true
			break
		}
	}
	if !stillHasMsgs {
		delete(s.threads, tid)
	}
	return nil
}

// DeleteThread deletes all messages in threadID and removes the thread, returning deleted count.
func (s *Service) DeleteThread(ctx context.Context, threadID int64) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if threadID <= 0 {
		return 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "threadId must be positive")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	_, threadKnown := s.threads[threadID]
	kept := make([]domain.SMSMessage, 0, len(s.messages))
	var deleted int64
	for _, m := range s.messages {
		if m.ThreadID == threadID {
			deleted++
			continue
		}
		kept = append(kept, m)
	}
	if deleted == 0 && !threadKnown {
		return 0, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("sms thread %d not found", threadID))
	}

	s.messages = kept
	delete(s.threads, threadID)
	if deleted == 0 {
		return 1, nil
	}
	return deleted, nil
}

// SimulateIncomingSMS inserts a new unread inbox message from req.From, updates/creates
// its conversation thread (snippet, date, unreadCount), and publishes TopicSmsReceived on EventBus.
func (s *Service) SimulateIncomingSMS(ctx context.Context, req domain.SimulateSMSRequest) (*domain.SMSMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	from := strings.TrimSpace(req.From)
	if from == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "sender 'from' is required")
	}
	for _, r := range from {
		if unicode.IsControl(r) {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "sender 'from' must not contain control characters")
		}
	}
	if strings.ContainsRune(req.Body, '\x00') {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "sms body must not contain NUL bytes")
	}

	s.mu.Lock()
	subID, err := s.resolveSubIDLocked(req.SubID)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}

	tid := s.findOrCreateThreadLocked(from)
	mid := s.nextMessageID
	s.nextMessageID++
	nowMs := s.nextTimestampLocked()

	msg := domain.SMSMessage{
		ID:       mid,
		ThreadID: tid,
		Address:  from,
		Date:     nowMs,
		DateSent: nowMs,
		Read:     false,
		Seen:     false,
		Type:     domain.SMSTypeInbox,
		Box:      domain.SMSBoxInbox,
		Status:   domain.SMSStatusNone,
		Body:     req.Body,
		SubID:    subID,
	}
	s.messages = append(s.messages, msg)
	evtTime := s.nowFn().UTC()
	s.mu.Unlock()

	if s.bus != nil {
		s.bus.Publish(domain.Event{
			Topic:     domain.TopicSmsReceived,
			Timestamp: evtTime,
			Data:      msg,
		})
	}

	cp := msg
	return &cp, nil
}
