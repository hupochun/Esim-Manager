package sms

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"esim-manager/internal/android"
	"esim-manager/internal/domain"
)

const (
	DefaultPageLimit    = 50
	MaxPageLimit        = 500
	DefaultPollInterval = 2 * time.Second

	contentSMSBreakerTTL = 10 * time.Minute
	sqlitePathCacheTTL   = 60 * time.Second

	uriSimInfo            = "content://telephony/siminfo"
	simInfoProjection     = "_id:sim_id:display_name:carrier_name:icc_id:mcc:mnc:mcc_string:mnc_string:is_embedded:number:phone_number_source_ims:uicc_applications_enabled:port_index"
	uriConversations      = "content://mms-sms/conversations?simple=true"
	uriConversationsBase  = "content://mms-sms/conversations"
	uriCanonicalAddresses = "content://mms-sms/canonical-addresses"
	uriSMS                = "content://sms"
)

var (
	DefaultSMSDBPaths = []string{
		"/data/user_de/0/com.android.providers.telephony/databases/mmssms.db",
		"/data/data/com.android.providers.telephony/databases/mmssms.db",
	}

	DefaultSIMInfoDBPaths = []string{
		"/data/user_de/0/com.android.providers.telephony/databases/telephony.db",
		"/data/data/com.android.providers.telephony/databases/telephony.db",
	}

	DefaultATDevicePaths = []string{
		"/dev/smd7",
		"/dev/smd0",
		"/dev/ttyUSB2",
		"/dev/ttyUSB0",
		"/dev/at_mdm0",
		"/dev/radio/atci1",
	}
)

// Config configures the Android production SmsService.
type Config struct {
	SMSDBPaths     []string
	SIMInfoDBPaths []string
	ATDevicePaths  []string
	PollInterval   time.Duration
	CallingPackage string
	NowFunc        func() time.Time
}

// Option customizes a Service instance.
type Option func(*Config)

// WithSMSDBPaths overrides the fallback SQLite database paths for mmssms.db.
func WithSMSDBPaths(paths ...string) Option {
	return func(c *Config) {
		c.SMSDBPaths = append([]string(nil), paths...)
	}
}

// WithSIMInfoDBPaths overrides the fallback SQLite database paths for telephony.db (siminfo).
func WithSIMInfoDBPaths(paths ...string) Option {
	return func(c *Config) {
		c.SIMInfoDBPaths = append([]string(nil), paths...)
	}
}

// WithATDevicePaths overrides the fallback AT modem device nodes for AT+CMGS dispatch.
func WithATDevicePaths(paths ...string) Option {
	return func(c *Config) {
		c.ATDevicePaths = append([]string(nil), paths...)
	}
}

// WithPollInterval configures the inbox watcher polling interval.
func WithPollInterval(d time.Duration) Option {
	return func(c *Config) {
		if d > 0 {
			c.PollInterval = d
		}
	}
}

// WithCallingPackage overrides the Android package name passed to ISms binder calls.
func WithCallingPackage(pkg string) Option {
	return func(c *Config) {
		if strings.TrimSpace(pkg) != "" {
			c.CallingPackage = strings.TrimSpace(pkg)
		}
	}
}

// WithClock overrides time.Now for deterministic testing.
func WithClock(nowFn func() time.Time) Option {
	return func(c *Config) {
		if nowFn != nil {
			c.NowFunc = nowFn
		}
	}
}

// Service implements domain.SmsService for rooted Android devices using content:// providers,
// sqlite3 DE fallback, ISms / AT+CMGS dispatch, and high-water inbox polling.
type Service struct {
	execer android.CmdExec
	bus    domain.EventBus
	cfg    Config

	mu                    sync.Mutex
	cachedAPI             int
	contentSMSBrokenUntil time.Time
	cachedSMSDBPath       string
	cachedSMSDBExpiry     time.Time
	cachedSIMDBPath       string
	cachedSIMDBExpiry     time.Time
	cmdISmsUnsupported    bool
	preferredISmsPkg      string
	watcherStop           context.CancelFunc
	watcherDone           chan struct{}
	watcherInit           bool
	highWaterID           int64
	emittedRing           []int64
	emittedSet            map[int64]struct{}
	outboundInit          bool
	outboundHighWaterID   int64
	outboundTypes         map[int64]int
	outboundRing          []int64
}

var _ domain.SmsService = (*Service)(nil)

// NewService constructs a production Android SmsService.
func NewService(execer android.CmdExec, bus domain.EventBus, opts ...Option) *Service {
	cfg := Config{
		SMSDBPaths:     append([]string(nil), DefaultSMSDBPaths...),
		SIMInfoDBPaths: append([]string(nil), DefaultSIMInfoDBPaths...),
		ATDevicePaths:  append([]string(nil), DefaultATDevicePaths...),
		PollInterval:   DefaultPollInterval,
		CallingPackage: "com.android.shell",
		NowFunc:        time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return NewServiceWithConfig(execer, bus, cfg)
}

// NewServiceWithConfig constructs a production Android SmsService from an explicit Config.
func NewServiceWithConfig(execer android.CmdExec, bus domain.EventBus, cfg Config) *Service {
	if execer == nil {
		execer = android.NewShellRunner()
	}
	if len(cfg.SMSDBPaths) == 0 {
		cfg.SMSDBPaths = append([]string(nil), DefaultSMSDBPaths...)
	}
	if len(cfg.SIMInfoDBPaths) == 0 {
		cfg.SIMInfoDBPaths = append([]string(nil), DefaultSIMInfoDBPaths...)
	}
	if len(cfg.ATDevicePaths) == 0 {
		cfg.ATDevicePaths = append([]string(nil), DefaultATDevicePaths...)
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultPollInterval
	}
	if strings.TrimSpace(cfg.CallingPackage) == "" {
		cfg.CallingPackage = "com.android.shell"
	}
	if cfg.NowFunc == nil {
		cfg.NowFunc = time.Now
	}
	return &Service{
		execer:        execer,
		bus:           bus,
		cfg:           cfg,
		emittedSet:    make(map[int64]struct{}),
		outboundTypes: make(map[int64]int),
	}
}

func (s *Service) now() time.Time {
	return s.cfg.NowFunc()
}

// ComputeSegments calculates GSM-7 vs UCS-2 segment metrics for body.
func (s *Service) ComputeSegments(body string) domain.SMSSegmentInfo {
	return ComputeSegments(body)
}

func normalizePagination(limit, offset int) (int, int) {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = DefaultPageLimit
	} else if limit > MaxPageLimit {
		limit = MaxPageLimit
	}
	return limit, offset
}

// ListSIMs queries active and known SIM/eSIM subscriptions.
// When a live readable telephony.db exists on disk, it reads siminfo directly via embedded
// pure-Go SQLite (~2ms, avoiding a ~1s Android ART `content` JVM spawn), falling back to
// `content://telephony/siminfo` (projected then unprojected) and sqlite3 CLI if SQLite returns
// an error or empty result.
func (s *Service) ListSIMs(ctx context.Context) ([]domain.SIMSubscription, error) {
	var (
		rows            []map[string]string
		embeddedEmptyOK bool
	)

	if bestPath := s.pickSIMInfoDBPath(); bestPath != "" {
		sqlRows, err := s.queryEmbeddedSQLite(ctx, bestPath, "SELECT * FROM siminfo ORDER BY _id ASC;")
		if err != nil {
			s.invalidateSIMInfoDBPathCache()
		} else if len(sqlRows) > 0 {
			rows = sqlRows
		} else {
			embeddedEmptyOK = true
		}
	}

	if len(rows) == 0 {
		contentRows, contentErr := s.queryContentProviderWithProjection(ctx, uriSimInfo, "", simInfoProjection, KnownSIMInfoColumns)
		if contentErr != nil {
			contentRows, contentErr = s.queryContentProvider(ctx, uriSimInfo, "", KnownSIMInfoColumns)
		}
		if contentErr == nil {
			rows = contentRows
		} else if embeddedEmptyOK {
			rows = []map[string]string{}
		} else {
			sqlRows, sqlErr := s.querySQLiteCLI(ctx, s.cfg.SIMInfoDBPaths, "SELECT * FROM siminfo ORDER BY _id ASC;")
			if sqlErr != nil {
				return nil, domain.WrapError(
					domain.ErrUnavailable,
					domain.CodeUnavailable,
					fmt.Sprintf("sms provider %s and sqlite fallback unavailable", uriSimInfo),
					fmt.Errorf("content: %v; sqlite: %w", contentErr, sqlErr),
				)
			}
			rows = sqlRows
		}
	}

	sims := make([]domain.SIMSubscription, 0, len(rows))
	for _, r := range rows {
		if sim, ok := mapSIMRow(r); ok {
			sims = append(sims, sim)
		}
	}

	sort.Slice(sims, func(i, j int) bool {
		if sims[i].IsActive != sims[j].IsActive {
			return sims[i].IsActive
		}
		si, sj := sims[i].SlotIndex, sims[j].SlotIndex
		if si >= 0 && sj >= 0 && si != sj {
			return si < sj
		}
		return sims[i].SubID < sims[j].SubID
	})
	return sims, nil
}

// ListConversations returns paginated conversation threads ordered by latest date DESC.
func (s *Service) ListConversations(ctx context.Context, filter domain.ConversationFilter) (*domain.ConversationPage, error) {
	limit, offset := normalizePagination(filter.Limit, filter.Offset)

	convs, msgsByThread, err := s.loadConversationsAndMessages(ctx)
	if err != nil {
		return nil, err
	}

	qLower := strings.ToLower(strings.TrimSpace(filter.Query))
	filtered := make([]domain.SMSConversation, 0, len(convs))

	for _, c := range convs {
		tMsgs := msgsByThread[c.ThreadID]
		if filter.SubID != nil {
			wantSub := *filter.SubID
			if len(tMsgs) > 0 {
				var subMsgs []domain.SMSMessage
				for _, m := range tMsgs {
					if m.SubID == wantSub {
						subMsgs = append(subMsgs, m)
					}
				}
				if len(subMsgs) == 0 {
					continue
				}
				tMsgs = subMsgs
				latest := subMsgs[0]
				unread := 0
				for _, m := range subMsgs {
					if !m.Read {
						unread++
					}
				}
				c.Date = latest.Date
				c.Snippet = truncateRunes(latest.Body, 120)
				if c.Address == "" {
					c.Address = latest.Address
				}
				c.MessageCount = len(subMsgs)
				c.UnreadCount = unread
				c.SubID = wantSub
			} else if c.SubID != wantSub {
				continue
			}
		}

		if qLower != "" {
			matched := strings.Contains(strings.ToLower(c.Address), qLower) ||
				strings.Contains(strings.ToLower(c.ContactName), qLower) ||
				strings.Contains(strings.ToLower(c.Snippet), qLower)
			if !matched {
				for _, m := range tMsgs {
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

		filtered = append(filtered, c)
	}

	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].Date != filtered[j].Date {
			return filtered[i].Date > filtered[j].Date
		}
		return filtered[i].ThreadID > filtered[j].ThreadID
	})

	total := len(filtered)
	items := make([]domain.SMSConversation, 0)
	if offset < total {
		end := offset + limit
		if end > total {
			end = total
		}
		items = append(items, filtered[offset:end]...)
	}

	return &domain.ConversationPage{
		Items:  items,
		Total:  total,
		Limit:  limit,
		Offset: offset,
	}, nil
}

func (s *Service) loadConversationsAndMessages(ctx context.Context) ([]domain.SMSConversation, map[int64][]domain.SMSMessage, error) {
	allMsgs, msgErr := s.fetchAllSMSMessages(ctx, "")
	msgsByThread := make(map[int64][]domain.SMSMessage)
	if msgErr == nil {
		// Sort newest first per thread so msgsByThread[tid][0] is always the latest message.
		sort.Slice(allMsgs, func(i, j int) bool {
			if allMsgs[i].Date != allMsgs[j].Date {
				return allMsgs[i].Date > allMsgs[j].Date
			}
			return allMsgs[i].ID > allMsgs[j].ID
		})
		for _, m := range allMsgs {
			if m.ThreadID > 0 {
				msgsByThread[m.ThreadID] = append(msgsByThread[m.ThreadID], m)
			}
		}
	}

	sqlThreads := `SELECT t._id AS _id, t.date AS date, t.message_count AS message_count,
t.recipient_ids AS recipient_ids, t.snippet AS snippet, t.read AS read,
COALESCE((SELECT ca.address FROM canonical_addresses ca WHERE ca._id = CAST(t.recipient_ids AS INTEGER)), '') AS address
FROM threads t ORDER BY t.date DESC, t._id DESC;`

	var (
		convRows []map[string]string
		convErr  error
		addrMap  map[string]string
	)
	if s.isContentSMSBroken() {
		convRows, convErr = s.queryEmbeddedSMSDB(ctx, sqlThreads)
		if convErr == nil {
			for _, r := range convRows {
				if r["address"] == "" && r["recipient_ids"] != "" {
					addrMap = s.loadCanonicalAddressesSQLite(ctx)
					break
				}
			}
		} else {
			s.resetContentSMSBreaker()
			s.invalidateSMSDBPathCache()
		}
	}

	if convRows == nil {
		convRows, convErr = s.queryContentProvider(ctx, uriConversations, "", KnownConversationColumns)
		if convErr == nil {
			// Check if any conversation row needs canonical_addresses resolution.
			needCanonical := false
			for _, r := range convRows {
				if r["address"] == "" && r["recipient_ids"] != "" {
					tid := parseInt64Default(firstNonEmpty(r, "_id", "thread_id"), 0)
					if len(msgsByThread[tid]) == 0 {
						needCanonical = true
						break
					}
				}
			}
			if needCanonical {
				addrMap = s.loadCanonicalAddressesContent(ctx)
			}
		} else {
			// Fallback to SQLite threads + canonical_addresses when content provider fails.
			contentConvErr := convErr
			var usedEmbedded bool
			convRows, usedEmbedded, convErr = s.querySMSDBFallback(ctx, sqlThreads)
			if convErr == nil {
				if usedEmbedded && isProviderAppOpsErr(contentConvErr) {
					s.tripContentSMSBreaker()
				}
				for _, r := range convRows {
					if r["address"] == "" && r["recipient_ids"] != "" {
						addrMap = s.loadCanonicalAddressesSQLite(ctx)
						break
					}
				}
			}
		}
	}

	if convErr != nil && msgErr != nil {
		return nil, nil, msgErr
	}

	convByID := make(map[int64]domain.SMSConversation)
	for _, r := range convRows {
		tid := parseInt64Default(firstNonEmpty(r, "_id", "thread_id"), 0)
		if tid <= 0 {
			continue
		}
		addr := r["address"]
		if addr == "" && r["recipient_ids"] != "" && len(addrMap) > 0 {
			fields := strings.Fields(r["recipient_ids"])
			resolved := make([]string, 0, len(fields))
			for _, fid := range fields {
				if a := addrMap[fid]; a != "" {
					resolved = append(resolved, a)
				}
			}
			addr = strings.Join(resolved, ", ")
		}

		c := domain.SMSConversation{
			ThreadID:     tid,
			Address:      addr,
			ContactName:  r["contact_name"],
			Snippet:      r["snippet"],
			Date:         parseInt64Default(r["date"], 0),
			MessageCount: parseIntDefault(r["message_count"], 0),
			UnreadCount:  parseIntDefault(r["unread_count"], 0),
			SubID:        parseIntDefault(r["sub_id"], 0),
		}
		if r["unread_count"] == "" && r["read"] == "0" && c.UnreadCount == 0 {
			c.UnreadCount = 1
		}

		if tMsgs := msgsByThread[tid]; len(tMsgs) > 0 {
			latest := tMsgs[0]
			if c.Address == "" {
				c.Address = latest.Address
			}
			if c.Snippet == "" {
				c.Snippet = truncateRunes(latest.Body, 120)
			}
			if latest.Date > c.Date {
				c.Date = latest.Date
				c.Snippet = truncateRunes(latest.Body, 120)
			}
			if c.MessageCount == 0 {
				c.MessageCount = len(tMsgs)
			}
			if c.SubID == 0 {
				c.SubID = latest.SubID
			}
			unread := 0
			for _, m := range tMsgs {
				if !m.Read {
					unread++
				}
			}
			c.UnreadCount = unread
		}

		if c.MessageCount > 0 || len(msgsByThread[tid]) > 0 || c.Snippet != "" || c.Address != "" {
			convByID[tid] = c
		}
	}

	// Synthesize any threads present in sms rows that weren't returned by conversations?simple=true.
	for tid, tMsgs := range msgsByThread {
		if _, exists := convByID[tid]; exists || len(tMsgs) == 0 {
			continue
		}
		latest := tMsgs[0]
		unread := 0
		for _, m := range tMsgs {
			if !m.Read {
				unread++
			}
		}
		convByID[tid] = domain.SMSConversation{
			ThreadID:     tid,
			Address:      latest.Address,
			Snippet:      truncateRunes(latest.Body, 120),
			Date:         latest.Date,
			MessageCount: len(tMsgs),
			UnreadCount:  unread,
			SubID:        latest.SubID,
		}
	}

	convs := make([]domain.SMSConversation, 0, len(convByID))
	for _, c := range convByID {
		convs = append(convs, c)
	}
	return convs, msgsByThread, nil
}

func (s *Service) loadCanonicalAddressesContent(ctx context.Context) map[string]string {
	rows, err := s.queryContentProvider(ctx, uriCanonicalAddresses, "", KnownCanonicalAddressColumns)
	if err != nil {
		return nil
	}
	out := make(map[string]string, len(rows))
	for _, r := range rows {
		if id := r["_id"]; id != "" && r["address"] != "" {
			out[id] = r["address"]
		}
	}
	return out
}

func (s *Service) loadCanonicalAddressesSQLite(ctx context.Context) map[string]string {
	rows, _, err := s.querySMSDBFallback(ctx, "SELECT _id, address FROM canonical_addresses;")
	if err != nil {
		return nil
	}
	out := make(map[string]string, len(rows))
	for _, r := range rows {
		if id := r["_id"]; id != "" && r["address"] != "" {
			out[id] = r["address"]
		}
	}
	return out
}

// ListMessages lists SMS messages matching filter, ordered newest-first (date DESC, id DESC).
func (s *Service) ListMessages(ctx context.Context, filter domain.MessageFilter) (*domain.MessagePage, error) {
	limit, offset := normalizePagination(filter.Limit, filter.Offset)

	var wantType *int
	if filter.Box != "" && filter.Box != domain.SMSBoxAll {
		t, ok := domain.SMSTypeFromBox(filter.Box)
		if !ok {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, fmt.Sprintf("invalid sms box %q", filter.Box))
		}
		wantType = &t
	}

	var whereParts []string
	if filter.ThreadID != nil {
		whereParts = append(whereParts, fmt.Sprintf("thread_id=%d", *filter.ThreadID))
	}
	if wantType != nil {
		whereParts = append(whereParts, fmt.Sprintf("type=%d", *wantType))
	}
	whereClause := strings.Join(whereParts, " AND ")

	allMsgs, err := s.fetchAllSMSMessages(ctx, whereClause)
	if err != nil {
		return nil, err
	}

	qLower := strings.ToLower(strings.TrimSpace(filter.Query))
	addrNorm := ""
	addrRaw := strings.TrimSpace(filter.Address)
	if addrRaw != "" {
		addrNorm = NormalizeAddress(addrRaw)
	}

	matched := make([]domain.SMSMessage, 0, len(allMsgs))
	for _, m := range allMsgs {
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
			mNorm := NormalizeAddress(m.Address)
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

// GetThreadMessages returns messages in threadID ordered chronologically (date ASC, id ASC),
// returning domain.ErrNotFound if the thread does not exist.
func (s *Service) GetThreadMessages(ctx context.Context, threadID int64, limit, offset int) (*domain.MessagePage, error) {
	if threadID <= 0 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "threadId must be positive")
	}
	limit, offset = normalizePagination(limit, offset)

	where := fmt.Sprintf("thread_id=%d", threadID)
	msgs, err := s.fetchAllSMSMessages(ctx, where)
	if err != nil {
		return nil, err
	}

	filtered := make([]domain.SMSMessage, 0, len(msgs))
	for _, m := range msgs {
		if m.ThreadID == threadID {
			filtered = append(filtered, m)
		}
	}

	if len(filtered) == 0 {
		exists, existsErr := s.threadExists(ctx, threadID)
		if existsErr != nil {
			return nil, existsErr
		}
		if !exists {
			return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("sms thread %d not found", threadID))
		}
	}

	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].Date != filtered[j].Date {
			return filtered[i].Date < filtered[j].Date
		}
		return filtered[i].ID < filtered[j].ID
	})

	total := len(filtered)
	items := make([]domain.SMSMessage, 0)
	if offset < total {
		end := offset + limit
		if end > total {
			end = total
		}
		items = append(items, filtered[offset:end]...)
	}

	return &domain.MessagePage{
		Items:  items,
		Total:  total,
		Limit:  limit,
		Offset: offset,
	}, nil
}

// MarkRead updates the read flag (and marks seen=1) on a single SMS message.
func (s *Service) MarkRead(ctx context.Context, messageID int64, read bool) error {
	if messageID <= 0 {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "messageId must be positive")
	}
	msg, err := s.getMessageByID(ctx, messageID)
	if err != nil {
		return err
	}

	readVal := 0
	if read {
		readVal = 1
	}

	if !s.isContentSMSBroken() {
		uri := fmt.Sprintf("%s/%d", uriSMS, messageID)
		res, cmdErr := s.execer.Run(
			ctx,
			"content", "update",
			"--uri", uri,
			"--bind", fmt.Sprintf("read:i:%d", readVal),
			"--bind", "seen:i:1",
		)
		if cmdErr == nil && detectContentProviderError(res.Stdout+"\n"+res.Stderr) == nil {
			return nil
		}
		contentErr := contentCmdFailureErr(cmdErr, res)
		if bestPath := s.pickSMSDBPath(); bestPath != "" {
			if err := s.markReadEmbeddedSQLite(ctx, bestPath, messageID, msg.ThreadID, readVal); err == nil {
				if isProviderAppOpsErr(contentErr) {
					s.tripContentSMSBreaker()
				}
				return nil
			}
			s.invalidateSMSDBPathCache()
		}
	} else {
		if bestPath := s.pickSMSDBPath(); bestPath != "" {
			if err := s.markReadEmbeddedSQLite(ctx, bestPath, messageID, msg.ThreadID, readVal); err == nil {
				return nil
			}
			s.invalidateSMSDBPathCache()
		}
		s.resetContentSMSBreaker()
		uri := fmt.Sprintf("%s/%d", uriSMS, messageID)
		res, cmdErr := s.execer.Run(
			ctx,
			"content", "update",
			"--uri", uri,
			"--bind", fmt.Sprintf("read:i:%d", readVal),
			"--bind", "seen:i:1",
		)
		if cmdErr == nil && detectContentProviderError(res.Stdout+"\n"+res.Stderr) == nil {
			return nil
		}
	}

	sqlStmt := fmt.Sprintf(
		"UPDATE sms SET read=%d, seen=1 WHERE _id=%d; "+
			"UPDATE threads SET read=CASE WHEN EXISTS(SELECT 1 FROM sms WHERE thread_id=%d AND read=0) THEN 0 ELSE 1 END WHERE _id=%d;",
		readVal, messageID, msg.ThreadID, msg.ThreadID,
	)
	if err := s.execSQLiteWrite(ctx, s.cfg.SMSDBPaths, sqlStmt); err != nil {
		return domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "failed to update sms read state", err)
	}
	return nil
}

// MarkThreadRead updates read and seen=1 for all messages belonging to threadID.
func (s *Service) MarkThreadRead(ctx context.Context, threadID int64, read bool) error {
	if threadID <= 0 {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "threadId must be positive")
	}
	exists, err := s.threadExists(ctx, threadID)
	if err != nil {
		return err
	}
	if !exists {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("sms thread %d not found", threadID))
	}

	readVal := 0
	if read {
		readVal = 1
	}

	if !s.isContentSMSBroken() {
		res, cmdErr := s.execer.Run(
			ctx,
			"content", "update",
			"--uri", uriSMS,
			"--bind", fmt.Sprintf("read:i:%d", readVal),
			"--bind", "seen:i:1",
			"--where", fmt.Sprintf("thread_id=%d", threadID),
		)
		if cmdErr == nil && detectContentProviderError(res.Stdout+"\n"+res.Stderr) == nil {
			return nil
		}
		contentErr := contentCmdFailureErr(cmdErr, res)
		if bestPath := s.pickSMSDBPath(); bestPath != "" {
			if err := s.markThreadReadEmbeddedSQLite(ctx, bestPath, threadID, readVal); err == nil {
				if isProviderAppOpsErr(contentErr) {
					s.tripContentSMSBreaker()
				}
				return nil
			}
			s.invalidateSMSDBPathCache()
		}
	} else {
		if bestPath := s.pickSMSDBPath(); bestPath != "" {
			if err := s.markThreadReadEmbeddedSQLite(ctx, bestPath, threadID, readVal); err == nil {
				return nil
			}
			s.invalidateSMSDBPathCache()
		}
		s.resetContentSMSBreaker()
		res, cmdErr := s.execer.Run(
			ctx,
			"content", "update",
			"--uri", uriSMS,
			"--bind", fmt.Sprintf("read:i:%d", readVal),
			"--bind", "seen:i:1",
			"--where", fmt.Sprintf("thread_id=%d", threadID),
		)
		if cmdErr == nil && detectContentProviderError(res.Stdout+"\n"+res.Stderr) == nil {
			return nil
		}
	}

	sqlStmt := fmt.Sprintf(
		"UPDATE sms SET read=%d, seen=1 WHERE thread_id=%d; UPDATE threads SET read=%d WHERE _id=%d;",
		readVal, threadID, readVal, threadID,
	)
	if err := s.execSQLiteWrite(ctx, s.cfg.SMSDBPaths, sqlStmt); err != nil {
		return domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "failed to update sms thread read state", err)
	}
	return nil
}

// DeleteMessage deletes a single SMS message by _id.
func (s *Service) DeleteMessage(ctx context.Context, messageID int64) error {
	if messageID <= 0 {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "messageId must be positive")
	}
	msg, err := s.getMessageByID(ctx, messageID)
	if err != nil {
		return err
	}

	if !s.isContentSMSBroken() {
		uri := fmt.Sprintf("%s/%d", uriSMS, messageID)
		res, cmdErr := s.execer.Run(ctx, "content", "delete", "--uri", uri)
		if cmdErr == nil && detectContentProviderError(res.Stdout+"\n"+res.Stderr) == nil {
			return nil
		}
		contentErr := contentCmdFailureErr(cmdErr, res)
		if bestPath := s.pickSMSDBPath(); bestPath != "" {
			if err := s.deleteMessageEmbeddedSQLite(ctx, bestPath, messageID, msg.ThreadID); err == nil {
				if isProviderAppOpsErr(contentErr) {
					s.tripContentSMSBreaker()
				}
				return nil
			}
			s.invalidateSMSDBPathCache()
		}
	} else {
		if bestPath := s.pickSMSDBPath(); bestPath != "" {
			if err := s.deleteMessageEmbeddedSQLite(ctx, bestPath, messageID, msg.ThreadID); err == nil {
				return nil
			}
			s.invalidateSMSDBPathCache()
		}
		s.resetContentSMSBreaker()
		uri := fmt.Sprintf("%s/%d", uriSMS, messageID)
		res, cmdErr := s.execer.Run(ctx, "content", "delete", "--uri", uri)
		if cmdErr == nil && detectContentProviderError(res.Stdout+"\n"+res.Stderr) == nil {
			return nil
		}
	}

	sqlStmt := fmt.Sprintf(
		"DELETE FROM sms WHERE _id=%d; "+
			"DELETE FROM threads WHERE _id=%d AND NOT EXISTS(SELECT 1 FROM sms WHERE thread_id=%d); "+
			"UPDATE threads SET message_count=(SELECT COUNT(*) FROM sms WHERE thread_id=%d), "+
			"date=COALESCE((SELECT date FROM sms WHERE thread_id=%d ORDER BY date DESC, _id DESC LIMIT 1), date), "+
			"snippet=COALESCE((SELECT body FROM sms WHERE thread_id=%d ORDER BY date DESC, _id DESC LIMIT 1), '') "+
			"WHERE _id=%d;",
		messageID, msg.ThreadID, msg.ThreadID, msg.ThreadID, msg.ThreadID, msg.ThreadID, msg.ThreadID,
	)
	if err := s.execSQLiteWrite(ctx, s.cfg.SMSDBPaths, sqlStmt); err != nil {
		return domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "failed to delete sms message", err)
	}
	return nil
}

// DeleteThread deletes an entire conversation thread and returns the count of deleted messages.
func (s *Service) DeleteThread(ctx context.Context, threadID int64) (int64, error) {
	if threadID <= 0 {
		return 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "threadId must be positive")
	}

	msgs, err := s.fetchAllSMSMessages(ctx, fmt.Sprintf("thread_id=%d", threadID))
	if err != nil {
		return 0, err
	}
	count := int64(0)
	for _, m := range msgs {
		if m.ThreadID == threadID {
			count++
		}
	}
	if count == 0 {
		exists, existsErr := s.threadExists(ctx, threadID)
		if existsErr != nil {
			return 0, existsErr
		}
		if !exists {
			return 0, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("sms thread %d not found", threadID))
		}
	}

	if s.isContentSMSBroken() {
		if bestPath := s.pickSMSDBPath(); bestPath != "" {
			if err := s.deleteThreadEmbeddedSQLite(ctx, bestPath, threadID); err == nil {
				if count == 0 {
					return 1, nil
				}
				return count, nil
			}
			s.invalidateSMSDBPathCache()
		}
		s.resetContentSMSBreaker()
	}

	// Attempt content delete on conversations/<threadID> and sms where thread_id=<threadID>.
	convURI := fmt.Sprintf("%s/%d", uriConversationsBase, threadID)
	resConv, errConv := s.execer.Run(ctx, "content", "delete", "--uri", convURI)
	convOK := errConv == nil && detectContentProviderError(resConv.Stdout+"\n"+resConv.Stderr) == nil

	resSMS, errSMS := s.execer.Run(ctx, "content", "delete", "--uri", uriSMS, "--where", fmt.Sprintf("thread_id=%d", threadID))
	smsOK := errSMS == nil && detectContentProviderError(resSMS.Stdout+"\n"+resSMS.Stderr) == nil

	if !convOK && !smsOK {
		contentErr := contentCmdFailureErr(errSMS, resSMS)
		if contentErr == nil {
			contentErr = contentCmdFailureErr(errConv, resConv)
		}
		if bestPath := s.pickSMSDBPath(); bestPath != "" {
			if err := s.deleteThreadEmbeddedSQLite(ctx, bestPath, threadID); err == nil {
				if isProviderAppOpsErr(contentErr) {
					s.tripContentSMSBreaker()
				}
				if count == 0 {
					return 1, nil
				}
				return count, nil
			}
			s.invalidateSMSDBPathCache()
		}

		sqlStmt := fmt.Sprintf("DELETE FROM sms WHERE thread_id=%d; DELETE FROM threads WHERE _id=%d;", threadID, threadID)
		if err := s.execSQLiteWrite(ctx, s.cfg.SMSDBPaths, sqlStmt); err != nil {
			return 0, domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "failed to delete sms thread", err)
		}
	}

	if count == 0 {
		return 1, nil
	}
	return count, nil
}

func (s *Service) getMessageByID(ctx context.Context, messageID int64) (*domain.SMSMessage, error) {
	msgs, err := s.fetchAllSMSMessages(ctx, fmt.Sprintf("_id=%d", messageID))
	if err != nil {
		return nil, err
	}
	for _, m := range msgs {
		if m.ID == messageID {
			cp := m
			return &cp, nil
		}
	}
	return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("sms message %d not found", messageID))
}

func (s *Service) threadExists(ctx context.Context, threadID int64) (bool, error) {
	msgs, msgErr := s.fetchAllSMSMessages(ctx, fmt.Sprintf("thread_id=%d", threadID))
	if msgErr == nil {
		for _, m := range msgs {
			if m.ThreadID == threadID {
				return true, nil
			}
		}
	}

	convs, _, convErr := s.loadConversationsAndMessages(ctx)
	if convErr != nil && msgErr != nil {
		return false, msgErr
	}
	for _, c := range convs {
		if c.ThreadID == threadID {
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) isContentSMSBroken() bool {
	s.mu.Lock()
	broken := !s.contentSMSBrokenUntil.IsZero() && s.now().Before(s.contentSMSBrokenUntil)
	s.mu.Unlock()
	return broken
}

func (s *Service) tripContentSMSBreaker() {
	s.mu.Lock()
	s.contentSMSBrokenUntil = s.now().Add(contentSMSBreakerTTL)
	s.mu.Unlock()
}

func (s *Service) resetContentSMSBreaker() {
	s.mu.Lock()
	s.contentSMSBrokenUntil = time.Time{}
	s.mu.Unlock()
}

func (s *Service) pickSMSDBPath() string {
	now := s.now()
	s.mu.Lock()
	if s.cachedSMSDBPath != "" && now.Before(s.cachedSMSDBExpiry) {
		p := s.cachedSMSDBPath
		s.mu.Unlock()
		return p
	}
	s.mu.Unlock()

	best := android.PickBestSQLitePath(s.cfg.SMSDBPaths...)
	if best != "" {
		s.mu.Lock()
		s.cachedSMSDBPath = best
		s.cachedSMSDBExpiry = now.Add(sqlitePathCacheTTL)
		s.mu.Unlock()
	}
	return best
}

func (s *Service) invalidateSMSDBPathCache() {
	s.mu.Lock()
	s.cachedSMSDBPath = ""
	s.cachedSMSDBExpiry = time.Time{}
	s.mu.Unlock()
}

func (s *Service) pickSIMInfoDBPath() string {
	now := s.now()
	s.mu.Lock()
	if s.cachedSIMDBPath != "" && now.Before(s.cachedSIMDBExpiry) {
		p := s.cachedSIMDBPath
		s.mu.Unlock()
		return p
	}
	s.mu.Unlock()

	best := android.PickBestSQLitePath(s.cfg.SIMInfoDBPaths...)
	if best != "" {
		s.mu.Lock()
		s.cachedSIMDBPath = best
		s.cachedSIMDBExpiry = now.Add(sqlitePathCacheTTL)
		s.mu.Unlock()
	}
	return best
}

func (s *Service) invalidateSIMInfoDBPathCache() {
	s.mu.Lock()
	s.cachedSIMDBPath = ""
	s.cachedSIMDBExpiry = time.Time{}
	s.mu.Unlock()
}

func isProviderAppOpsErr(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "content provider error") ||
		strings.Contains(lower, "nullpointerexception") ||
		strings.Contains(lower, "securityexception") ||
		strings.Contains(lower, "error while accessing provider") ||
		strings.Contains(lower, "could not acquire provider") ||
		strings.Contains(lower, "failed to find provider") ||
		strings.Contains(lower, "illegalstateexception") ||
		strings.Contains(lower, "remoteexception")
}

func contentCmdFailureErr(cmdErr error, res android.CmdResult) error {
	if provErr := detectContentProviderError(res.Stdout + "\n" + res.Stderr); provErr != nil {
		return provErr
	}
	return cmdErr
}

func (s *Service) queryEmbeddedSMSDB(ctx context.Context, sqlQuery string) ([]map[string]string, error) {
	bestPath := s.pickSMSDBPath()
	if bestPath == "" {
		return nil, fmt.Errorf("no readable sms sqlite db found")
	}
	rows, err := s.queryEmbeddedSQLite(ctx, bestPath, sqlQuery)
	if err == nil {
		return rows, nil
	}
	// Cached path may have gone stale or rotated; invalidate and re-probe once.
	s.invalidateSMSDBPathCache()
	var lastErr error = err
	for _, p := range s.cfg.SMSDBPaths {
		p = strings.TrimSpace(p)
		if p == "" || p == bestPath {
			continue
		}
		if android.PickBestSQLitePath(p) == "" {
			continue
		}
		rows, err := s.queryEmbeddedSQLite(ctx, p, sqlQuery)
		if err == nil {
			s.mu.Lock()
			s.cachedSMSDBPath = p
			s.cachedSMSDBExpiry = s.now().Add(sqlitePathCacheTTL)
			s.mu.Unlock()
			return rows, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (s *Service) querySMSDBFallback(ctx context.Context, sqlQuery string) ([]map[string]string, bool, error) {
	if rows, err := s.queryEmbeddedSMSDB(ctx, sqlQuery); err == nil {
		return rows, true, nil
	}
	rows, err := s.querySQLiteCLI(ctx, s.cfg.SMSDBPaths, sqlQuery)
	if err == nil {
		return rows, false, nil
	}
	return nil, false, err
}

func (s *Service) fetchAllSMSMessages(ctx context.Context, where string) ([]domain.SMSMessage, error) {
	sqlWhere := ""
	if strings.TrimSpace(where) != "" {
		sqlWhere = " WHERE " + where
	}
	// Use SELECT * so OEM schemas with renamed/missing optional columns (e.g. phone_id vs sub_id)
	// never fail with "no such column" when falling back to direct SQLite access.
	sqlQuery := "SELECT * FROM sms" + sqlWhere + " ORDER BY date DESC, _id DESC;"

	var (
		rows []map[string]string
		err  error
	)
	if s.isContentSMSBroken() {
		rows, err = s.queryEmbeddedSMSDB(ctx, sqlQuery)
		if err != nil {
			s.resetContentSMSBreaker()
			s.invalidateSMSDBPathCache()
			rows, err = s.querySMSContentOrSQLite(ctx, where, sqlQuery)
		}
	} else {
		rows, err = s.querySMSContentOrSQLite(ctx, where, sqlQuery)
	}
	if err != nil {
		return nil, err
	}
	msgs := make([]domain.SMSMessage, 0, len(rows))
	for _, r := range rows {
		if m, ok := mapSMSRow(r); ok {
			msgs = append(msgs, m)
		}
	}
	return msgs, nil
}

func (s *Service) querySMSContentOrSQLite(ctx context.Context, where, fallbackSQL string) ([]map[string]string, error) {
	rows, contentErr := s.queryContentProvider(ctx, uriSMS, where, KnownSMSColumns)
	if contentErr == nil {
		return rows, nil
	}

	sqlRows, usedEmbedded, sqlErr := s.querySMSDBFallback(ctx, fallbackSQL)
	if sqlErr == nil {
		if usedEmbedded && isProviderAppOpsErr(contentErr) {
			s.tripContentSMSBreaker()
		}
		return sqlRows, nil
	}

	return nil, domain.WrapError(
		domain.ErrUnavailable,
		domain.CodeUnavailable,
		fmt.Sprintf("sms provider %s and sqlite fallback unavailable", uriSMS),
		fmt.Errorf("content: %v; sqlite: %w", contentErr, sqlErr),
	)
}

func (s *Service) queryContentProvider(ctx context.Context, uri, where string, knownCols []string) ([]map[string]string, error) {
	return s.queryContentProviderWithProjection(ctx, uri, where, "", knownCols)
}

func (s *Service) queryContentProviderWithProjection(ctx context.Context, uri, where, projection string, knownCols []string) ([]map[string]string, error) {
	args := []string{"query", "--uri", uri}
	if strings.TrimSpace(projection) != "" {
		args = append(args, "--projection", projection)
	}
	if strings.TrimSpace(where) != "" {
		args = append(args, "--where", where)
	}
	res, err := s.execer.Run(ctx, "content", args...)
	if err != nil {
		return nil, err
	}
	if stderrErr := detectContentProviderError(res.Stderr); stderrErr != nil {
		return nil, stderrErr
	}
	return ParseContentQuery(res.Stdout, knownCols)
}

func (s *Service) querySQLiteAny(ctx context.Context, dbPaths []string, sqlQuery string) ([]map[string]string, error) {
	if len(dbPaths) == 0 {
		return nil, fmt.Errorf("no sqlite db paths configured")
	}

	// Primary SQLite fallback: pure-Go in-process modernc.org/sqlite via internal/android,
	// selecting the freshest existing readable DB (DE vs CE) so real Android devices without
	// /system/bin/sqlite3 work out of the box.
	var lastErr error
	if bestPath := android.PickBestSQLitePath(dbPaths...); bestPath != "" {
		rows, err := s.queryEmbeddedSQLite(ctx, bestPath, sqlQuery)
		if err == nil {
			return rows, nil
		}
		lastErr = err
		for _, p := range dbPaths {
			p = strings.TrimSpace(p)
			if p == "" || p == bestPath {
				continue
			}
			if android.PickBestSQLitePath(p) == "" {
				continue
			}
			rows, err := s.queryEmbeddedSQLite(ctx, p, sqlQuery)
			if err == nil {
				return rows, nil
			}
			lastErr = err
		}
	}

	if rows, err := s.querySQLiteCLI(ctx, dbPaths, sqlQuery); err == nil {
		return rows, nil
	} else if err != nil {
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no valid sqlite db path")
	}
	return nil, lastErr
}

func (s *Service) querySQLiteCLI(ctx context.Context, dbPaths []string, sqlQuery string) ([]map[string]string, error) {
	var lastErr error
	for _, dbPath := range dbPaths {
		if strings.TrimSpace(dbPath) == "" {
			continue
		}
		rows, err := s.querySQLiteSingle(ctx, dbPath, sqlQuery)
		if err == nil {
			return rows, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no valid sqlite db path")
	}
	return nil, lastErr
}

func (s *Service) queryEmbeddedSQLite(ctx context.Context, dbPath, sqlQuery string) ([]map[string]string, error) {
	db, err := android.OpenSQLite(ctx, dbPath, true)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	sqlRows, err := db.QueryContext(ctx, sqlQuery)
	if err != nil {
		return nil, fmt.Errorf("embedded sqlite query %s: %w", dbPath, err)
	}
	defer sqlRows.Close()

	cols, err := sqlRows.Columns()
	if err != nil {
		return nil, fmt.Errorf("embedded sqlite columns %s: %w", dbPath, err)
	}

	out := make([]map[string]string, 0)
	rawVals := make([]any, len(cols))
	valPtrs := make([]any, len(cols))
	for i := range rawVals {
		valPtrs[i] = &rawVals[i]
	}

	for sqlRows.Next() {
		for i := range rawVals {
			rawVals[i] = nil
		}
		if err := sqlRows.Scan(valPtrs...); err != nil {
			return nil, fmt.Errorf("embedded sqlite scan %s: %w", dbPath, err)
		}
		row := make(map[string]string, len(cols))
		for i, col := range cols {
			row[col] = stringifySQLValue(rawVals[i])
		}
		out = append(out, row)
	}
	if err := sqlRows.Err(); err != nil {
		return nil, fmt.Errorf("embedded sqlite rows %s: %w", dbPath, err)
	}
	return out, nil
}

func stringifySQLValue(v any) string {
	if v == nil {
		return ""
	}
	switch tv := v.(type) {
	case string:
		return tv
	case []byte:
		return string(tv)
	case int64:
		return strconv.FormatInt(tv, 10)
	case int32:
		return strconv.FormatInt(int64(tv), 10)
	case int:
		return strconv.Itoa(tv)
	case float64:
		if tv == float64(int64(tv)) {
			return strconv.FormatInt(int64(tv), 10)
		}
		return strconv.FormatFloat(tv, 'f', -1, 64)
	case bool:
		if tv {
			return "1"
		}
		return "0"
	case time.Time:
		return strconv.FormatInt(tv.UnixMilli(), 10)
	default:
		return fmt.Sprintf("%v", tv)
	}
}

type sqliteTriggerDef struct {
	name string
	sql  string
}

func quoteSQLiteIdent(ident string) string {
	return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
}

func isSQLIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func triggerReferencesAnyTable(trigSQL string, tables []string) bool {
	lower := strings.ToLower(trigSQL)
	for _, tbl := range tables {
		if tbl == "" {
			continue
		}
		start := 0
		for {
			idx := strings.Index(lower[start:], tbl)
			if idx < 0 {
				break
			}
			pos := start + idx
			end := pos + len(tbl)
			leftOK := pos == 0 || !isSQLIdentChar(lower[pos-1])
			rightOK := end == len(lower) || !isSQLIdentChar(lower[end])
			if leftOK && rightOK {
				return true
			}
			start = pos + 1
		}
	}
	return false
}

func findFTS34TriggersTx(ctx context.Context, tx *sql.Tx) ([]sqliteTriggerDef, error) {
	tblRows, err := tx.QueryContext(ctx, "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND sql IS NOT NULL")
	if err != nil {
		return nil, fmt.Errorf("inspect sqlite_master tables: %w", err)
	}
	var ftsTables []string
	for tblRows.Next() {
		var name, ddl string
		if err := tblRows.Scan(&name, &ddl); err != nil {
			_ = tblRows.Close()
			return nil, fmt.Errorf("scan sqlite_master table: %w", err)
		}
		lowerDDL := strings.ToLower(ddl)
		if strings.Contains(lowerDDL, "virtual table") &&
			(strings.Contains(lowerDDL, "fts3") || strings.Contains(lowerDDL, "fts4") || strings.EqualFold(name, "words")) {
			ftsTables = append(ftsTables, strings.ToLower(strings.TrimSpace(name)))
		}
	}
	if err := tblRows.Err(); err != nil {
		_ = tblRows.Close()
		return nil, err
	}
	if err := tblRows.Close(); err != nil {
		return nil, err
	}
	if len(ftsTables) == 0 {
		return nil, nil
	}

	trigRows, err := tx.QueryContext(ctx, "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND sql IS NOT NULL")
	if err != nil {
		return nil, fmt.Errorf("inspect sqlite_master triggers: %w", err)
	}
	var matched []sqliteTriggerDef
	for trigRows.Next() {
		var name, ddl string
		if err := trigRows.Scan(&name, &ddl); err != nil {
			_ = trigRows.Close()
			return nil, fmt.Errorf("scan sqlite_master trigger: %w", err)
		}
		if triggerReferencesAnyTable(ddl, ftsTables) {
			matched = append(matched, sqliteTriggerDef{name: name, sql: ddl})
		}
	}
	if err := trigRows.Err(); err != nil {
		_ = trigRows.Close()
		return nil, err
	}
	if err := trigRows.Close(); err != nil {
		return nil, err
	}
	return matched, nil
}

func txTableColumns(ctx context.Context, tx *sql.Tx, table string) (map[string]bool, error) {
	tbl := strings.TrimSpace(table)
	if tbl == "" {
		return nil, fmt.Errorf("empty table name")
	}
	for i := 0; i < len(tbl); i++ {
		if !isSQLIdentChar(tbl[i]) {
			return nil, fmt.Errorf("invalid sqlite table name %q", table)
		}
	}

	rows, err := tx.QueryContext(ctx, "PRAGMA table_info("+tbl+")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid       int
			name      string
			colType   string
			notNull   int
			dfltValue sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); err != nil {
			return nil, err
		}
		cols[strings.ToLower(strings.TrimSpace(name))] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return cols, nil
}

// runEmbeddedSQLiteWriteTx opens dbPath read-write, begins an atomic transaction,
// temporarily drops any triggers referencing FTS3/FTS4 virtual tables (such as Android
// mmssms.db's `words USING FTS3` triggers, which modernc.org/sqlite lacks FTS3 for),
// executes fn(tx), and immediately restores every dropped trigger's exact original DDL
// before committing. On any error, the transaction rolls back atomically with all triggers intact.
func (s *Service) runEmbeddedSQLiteWriteTx(ctx context.Context, dbPath string, fn func(tx *sql.Tx) error) error {
	db, err := android.OpenSQLite(ctx, dbPath, false)
	if err != nil {
		return err
	}
	defer db.Close()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	triggers, err := findFTS34TriggersTx(ctx, tx)
	if err != nil {
		return err
	}

	for _, trig := range triggers {
		dropSQL := "DROP TRIGGER IF EXISTS " + quoteSQLiteIdent(trig.name)
		if _, err := tx.ExecContext(ctx, dropSQL); err != nil {
			return fmt.Errorf("drop fts trigger %q: %w", trig.name, err)
		}
	}

	if err := fn(tx); err != nil {
		return err
	}

	for _, trig := range triggers {
		if _, err := tx.ExecContext(ctx, trig.sql); err != nil {
			return fmt.Errorf("restore fts trigger %q: %w", trig.name, err)
		}
	}

	return tx.Commit()
}

func (s *Service) markReadEmbeddedSQLite(ctx context.Context, dbPath string, messageID, threadID int64, readVal int) error {
	return s.runEmbeddedSQLiteWriteTx(ctx, dbPath, func(tx *sql.Tx) error {
		smsCols, _ := txTableColumns(ctx, tx, "sms")
		threadCols, _ := txTableColumns(ctx, tx, "threads")

		if smsCols["seen"] {
			if _, err := tx.ExecContext(ctx, "UPDATE sms SET read = ?, seen = 1 WHERE _id = ?", readVal, messageID); err != nil {
				return err
			}
		} else {
			if _, err := tx.ExecContext(ctx, "UPDATE sms SET read = ? WHERE _id = ?", readVal, messageID); err != nil {
				return err
			}
		}

		if threadID > 0 && threadCols["read"] {
			_, _ = tx.ExecContext(
				ctx,
				"UPDATE threads SET read = CASE WHEN EXISTS(SELECT 1 FROM sms WHERE thread_id = ? AND read = 0) THEN 0 ELSE 1 END WHERE _id = ?",
				threadID, threadID,
			)
		}
		return nil
	})
}

func (s *Service) markThreadReadEmbeddedSQLite(ctx context.Context, dbPath string, threadID int64, readVal int) error {
	return s.runEmbeddedSQLiteWriteTx(ctx, dbPath, func(tx *sql.Tx) error {
		smsCols, _ := txTableColumns(ctx, tx, "sms")
		threadCols, _ := txTableColumns(ctx, tx, "threads")

		if smsCols["seen"] {
			if _, err := tx.ExecContext(ctx, "UPDATE sms SET read = ?, seen = 1 WHERE thread_id = ?", readVal, threadID); err != nil {
				return err
			}
		} else {
			if _, err := tx.ExecContext(ctx, "UPDATE sms SET read = ? WHERE thread_id = ?", readVal, threadID); err != nil {
				return err
			}
		}

		if threadCols["read"] {
			_, _ = tx.ExecContext(ctx, "UPDATE threads SET read = ? WHERE _id = ?", readVal, threadID)
		}
		return nil
	})
}

func (s *Service) deleteMessageEmbeddedSQLite(ctx context.Context, dbPath string, messageID, threadID int64) error {
	return s.runEmbeddedSQLiteWriteTx(ctx, dbPath, func(tx *sql.Tx) error {
		threadCols, _ := txTableColumns(ctx, tx, "threads")
		pduCols, _ := txTableColumns(ctx, tx, "pdu")

		if _, err := tx.ExecContext(ctx, "DELETE FROM sms WHERE _id = ?", messageID); err != nil {
			return err
		}

		if threadID > 0 && len(threadCols) > 0 {
			if pduCols["thread_id"] {
				_, _ = tx.ExecContext(
					ctx,
					"DELETE FROM threads WHERE _id = ? AND NOT EXISTS(SELECT 1 FROM sms WHERE thread_id = ?) AND NOT EXISTS(SELECT 1 FROM pdu WHERE thread_id = ?)",
					threadID, threadID, threadID,
				)
			} else {
				_, _ = tx.ExecContext(ctx, "DELETE FROM threads WHERE _id = ? AND NOT EXISTS(SELECT 1 FROM sms WHERE thread_id = ?)", threadID, threadID)
			}
			var sets []string
			var args []any
			if threadCols["message_count"] {
				sets = append(sets, "message_count = (SELECT COUNT(*) FROM sms WHERE thread_id = ?)")
				args = append(args, threadID)
			}
			if threadCols["date"] {
				sets = append(sets, "date = COALESCE((SELECT date FROM sms WHERE thread_id = ? ORDER BY date DESC, _id DESC LIMIT 1), date)")
				args = append(args, threadID)
			}
			if threadCols["snippet"] {
				sets = append(sets, "snippet = COALESCE((SELECT body FROM sms WHERE thread_id = ? ORDER BY date DESC, _id DESC LIMIT 1), '')")
				args = append(args, threadID)
			}
			if threadCols["read"] {
				sets = append(sets, "read = CASE WHEN EXISTS(SELECT 1 FROM sms WHERE thread_id = ? AND read = 0) THEN 0 ELSE 1 END")
				args = append(args, threadID)
			}
			if len(sets) > 0 {
				args = append(args, threadID)
				_, _ = tx.ExecContext(ctx, "UPDATE threads SET "+strings.Join(sets, ", ")+" WHERE _id = ?", args...)
			}
		}
		return nil
	})
}

func (s *Service) deleteThreadEmbeddedSQLite(ctx context.Context, dbPath string, threadID int64) error {
	return s.runEmbeddedSQLiteWriteTx(ctx, dbPath, func(tx *sql.Tx) error {
		threadCols, _ := txTableColumns(ctx, tx, "threads")
		pduCols, _ := txTableColumns(ctx, tx, "pdu")

		if _, err := tx.ExecContext(ctx, "DELETE FROM sms WHERE thread_id = ?", threadID); err != nil {
			return err
		}
		if pduCols["thread_id"] {
			if _, err := tx.ExecContext(ctx, "DELETE FROM pdu WHERE thread_id = ?", threadID); err != nil {
				return err
			}
		}
		if len(threadCols) > 0 {
			if _, err := tx.ExecContext(ctx, "DELETE FROM threads WHERE _id = ?", threadID); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) execEmbeddedSQLiteInsert(
	ctx context.Context,
	dbPath string,
	address, body string,
	subID, smsType, status, errCode int,
	nowMs int64,
) (int64, int64, error) {
	var msgID, threadID int64
	err := s.runEmbeddedSQLiteWriteTx(ctx, dbPath, func(tx *sql.Tx) error {
		smsCols, err := txTableColumns(ctx, tx, "sms")
		if err != nil || len(smsCols) == 0 {
			return fmt.Errorf("inspect sms table: %w", err)
		}
		threadCols, _ := txTableColumns(ctx, tx, "threads")
		caCols, _ := txTableColumns(ctx, tx, "canonical_addresses")

		// Resolve existing thread_id or create canonical_addresses + threads entry.
		_ = tx.QueryRowContext(ctx, "SELECT thread_id FROM sms WHERE address = ? ORDER BY _id DESC LIMIT 1", address).Scan(&threadID)
		if threadID <= 0 && len(caCols) > 0 && len(threadCols) > 0 {
			var caID int64
			if err := tx.QueryRowContext(ctx, "SELECT _id FROM canonical_addresses WHERE address = ? LIMIT 1", address).Scan(&caID); err != nil {
				res, insErr := tx.ExecContext(ctx, "INSERT INTO canonical_addresses(address) VALUES (?)", address)
				if insErr == nil {
					caID, _ = res.LastInsertId()
				}
			}
			if caID > 0 {
				recipStr := strconv.FormatInt(caID, 10)
				_ = tx.QueryRowContext(ctx, "SELECT _id FROM threads WHERE recipient_ids = ? LIMIT 1", recipStr).Scan(&threadID)
				if threadID <= 0 {
					var tCols []string
					var tPlaceholders []string
					var tArgs []any
					addT := func(col string, val any) {
						if threadCols[col] {
							tCols = append(tCols, col)
							tPlaceholders = append(tPlaceholders, "?")
							tArgs = append(tArgs, val)
						}
					}
					addT("date", nowMs)
					addT("message_count", 0)
					addT("recipient_ids", recipStr)
					addT("snippet", truncateRunes(body, 120))
					addT("read", 1)
					addT("type", 0)
					if len(tCols) > 0 {
						res, insErr := tx.ExecContext(
							ctx,
							"INSERT INTO threads("+strings.Join(tCols, ", ")+") VALUES ("+strings.Join(tPlaceholders, ", ")+")",
							tArgs...,
						)
						if insErr == nil {
							threadID, _ = res.LastInsertId()
						}
					}
				}
			}
		}
		if threadID <= 0 {
			threadID = 1
		}

		var iCols []string
		var iPlaceholders []string
		var iArgs []any
		addS := func(col string, val any) {
			if smsCols[col] {
				iCols = append(iCols, col)
				iPlaceholders = append(iPlaceholders, "?")
				iArgs = append(iArgs, val)
			}
		}
		addS("thread_id", threadID)
		addS("address", address)
		addS("date", nowMs)
		addS("date_sent", nowMs)
		addS("read", 1)
		addS("seen", 1)
		addS("status", status)
		addS("type", smsType)
		addS("body", body)
		if smsCols["sub_id"] {
			addS("sub_id", subID)
		} else if smsCols["sim_id"] {
			addS("sim_id", subID)
		} else if smsCols["phone_id"] {
			addS("phone_id", subID)
		}
		addS("error_code", errCode)

		res, err := tx.ExecContext(
			ctx,
			"INSERT INTO sms("+strings.Join(iCols, ", ")+") VALUES ("+strings.Join(iPlaceholders, ", ")+")",
			iArgs...,
		)
		if err != nil {
			return err
		}
		msgID, _ = res.LastInsertId()

		if len(threadCols) > 0 {
			var sets []string
			var uArgs []any
			if threadCols["date"] {
				sets = append(sets, "date = ?")
				uArgs = append(uArgs, nowMs)
			}
			if threadCols["snippet"] {
				sets = append(sets, "snippet = ?")
				uArgs = append(uArgs, truncateRunes(body, 120))
			}
			if threadCols["message_count"] {
				sets = append(sets, "message_count = (SELECT COUNT(*) FROM sms WHERE thread_id = ?)")
				uArgs = append(uArgs, threadID)
			}
			if len(sets) > 0 {
				uArgs = append(uArgs, threadID)
				_, _ = tx.ExecContext(ctx, "UPDATE threads SET "+strings.Join(sets, ", ")+" WHERE _id = ?", uArgs...)
			}
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	return msgID, threadID, nil
}

func (s *Service) querySQLiteSingle(ctx context.Context, dbPath, sql string) ([]map[string]string, error) {
	// Primary SQLite fallback: `sqlite3 -json <dbPath> <sql>`
	resJSON, errJSON := s.execer.Run(ctx, "sqlite3", "-json", dbPath, sql)
	if errJSON == nil {
		rows, parseErr := ParseSQLiteJSON(resJSON.Stdout)
		if parseErr == nil {
			return rows, nil
		}
		errJSON = parseErr
	}

	// Secondary SQLite fallback (for older Android toybox/sqlite3 builds without -json):
	// `sqlite3 -header -csv <dbPath> <sql>`
	resCSV, errCSV := s.execer.Run(ctx, "sqlite3", "-header", "-csv", dbPath, sql)
	if errCSV == nil {
		rows, parseErr := ParseSQLiteCSV(resCSV.Stdout)
		if parseErr == nil {
			return rows, nil
		}
		errCSV = parseErr
	}

	return nil, fmt.Errorf("sqlite3 %s failed (json: %v, csv: %v)", dbPath, errJSON, errCSV)
}

func (s *Service) execSQLiteWrite(ctx context.Context, dbPaths []string, sql string) error {
	var lastErr error
	for _, dbPath := range dbPaths {
		if strings.TrimSpace(dbPath) == "" {
			continue
		}
		_, err := s.execer.Run(ctx, "sqlite3", dbPath, sql)
		if err == nil {
			return nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no sqlite db paths configured")
	}
	return lastErr
}

func (s *Service) androidAPILevel(ctx context.Context) int {
	s.mu.Lock()
	cached := s.cachedAPI
	s.mu.Unlock()
	if cached > 0 {
		return cached
	}
	api := android.GetAndroidAPILevel(ctx, s.execer)
	if api > 0 {
		s.mu.Lock()
		s.cachedAPI = api
		s.mu.Unlock()
	}
	return api
}

func (s *Service) resolveSubID(ctx context.Context, reqSubID *int) (int, error) {
	if reqSubID != nil {
		if *reqSubID <= 0 {
			return 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, fmt.Sprintf("invalid subId %d", *reqSubID))
		}
		sims, err := s.ListSIMs(ctx)
		if err == nil && len(sims) > 0 {
			for _, sim := range sims {
				if sim.SubID == *reqSubID {
					if !sim.IsActive {
						return 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, fmt.Sprintf("SIM subscription %d is inactive", *reqSubID))
					}
					return *reqSubID, nil
				}
			}
			return 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, fmt.Sprintf("unknown subId %d", *reqSubID))
		}
		return *reqSubID, nil
	}

	// Dynamic default SMS subId resolution on multi-SIM/eSIM devices:
	// 1. Check `settings get global multi_sim_sms`
	var settingSubID int
	if res, err := s.execer.Run(ctx, "settings", "get", "global", "multi_sim_sms"); err == nil {
		if n, convErr := strconv.Atoi(strings.TrimSpace(res.Stdout)); convErr == nil && n > 0 {
			settingSubID = n
		}
	}

	sims, err := s.ListSIMs(ctx)
	if err == nil {
		if settingSubID > 0 {
			for _, sim := range sims {
				if sim.SubID == settingSubID && sim.IsActive {
					return settingSubID, nil
				}
			}
		}
		for _, sim := range sims {
			if sim.IsActive {
				return sim.SubID, nil
			}
		}
		return 0, domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "no active SIM/eSIM subscription available for SMS")
	}

	if settingSubID > 0 {
		return settingSubID, nil
	}
	return 1, nil
}
