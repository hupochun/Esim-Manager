package call

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"esim-manager/internal/android"
	"esim-manager/internal/domain"
)

const (
	defaultPollInterval      = 1 * time.Second
	contentCircuitBreakerTTL = 10 * time.Minute
	bestSQLitePathCacheTTL   = 60 * time.Second
)

var errCmdTelecomUnsupported = errors.New("cmd telecom has no shell command implementation")

var defaultCallLogDBPaths = []string{
	"/data/data/com.android.providers.contacts/databases/calllog.db",
	"/data/user_de/0/com.android.providers.contacts/databases/calllog_shadow.db",
	"/data/user_de/0/com.android.providers.contacts/databases/calllog.db",
	"/data/data/com.android.providers.telephony/databases/calllog.db",
}

// ServiceConfig configures the production Android CallService.
type ServiceConfig struct {
	Exec           android.CmdExec
	Events         domain.EventBus
	Audio          domain.AudioBridge
	PollInterval   time.Duration
	CallLogDBPaths []string
	ATDevice       string
}

// Service implements domain.CallService on Android using Telecom, TelephonyRegistry,
// CallLog ContentProvider (with sqlite3 fallback), and AudioBridge.
type Service struct {
	exec           android.CmdExec
	bus            domain.EventBus
	audio          domain.AudioBridge
	pollInterval   time.Duration
	callLogDBPaths []string
	atDevice       string

	sm *StateMachine

	streamsMu sync.Mutex
	streams   map[string][]domain.AudioStream

	watchMu        sync.Mutex
	watchCancel    context.CancelFunc
	watchDone      chan struct{}
	historySeeded  bool
	lastHistoryTop int64
	lastHistoryCnt int

	cacheMu                   sync.Mutex
	contentCallLogBrokenUntil time.Time
	cachedSQLitePath          string
	cachedSQLitePathUntil     time.Time
	cmdTelecomUnsupported     bool
	nowFn                     func() time.Time
}

var _ domain.CallService = (*Service)(nil)

// NewService constructs a production Android CallService with sensible defaults.
func NewService(execer android.CmdExec, bus domain.EventBus, audio domain.AudioBridge) *Service {
	return NewServiceWithConfig(ServiceConfig{
		Exec:   execer,
		Events: bus,
		Audio:  audio,
	})
}

// NewServiceWithConfig constructs a production Android CallService from ServiceConfig.
func NewServiceWithConfig(cfg ServiceConfig) *Service {
	if cfg.Exec == nil {
		cfg.Exec = android.NewShellRunner()
	}
	if cfg.Audio == nil {
		cfg.Audio = NewTinyALSAAudioBridge(TinyALSAConfig{Exec: cfg.Exec})
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultPollInterval
	}
	dbPaths := append([]string(nil), cfg.CallLogDBPaths...)
	if len(dbPaths) == 0 {
		dbPaths = append([]string(nil), defaultCallLogDBPaths...)
	}
	return &Service{
		exec:           cfg.Exec,
		bus:            cfg.Events,
		audio:          cfg.Audio,
		pollInterval:   cfg.PollInterval,
		callLogDBPaths: dbPaths,
		atDevice:       strings.TrimSpace(cfg.ATDevice),
		sm:             NewStateMachine(),
		streams:        make(map[string][]domain.AudioStream),
		nowFn:          time.Now,
	}
}

func (s *Service) now() time.Time {
	s.cacheMu.Lock()
	fn := s.nowFn
	s.cacheMu.Unlock()
	if fn != nil {
		return fn()
	}
	return time.Now()
}

func (s *Service) isContentCallLogBroken() bool {
	now := s.now()
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	return !s.contentCallLogBrokenUntil.IsZero() && now.Before(s.contentCallLogBrokenUntil)
}

func (s *Service) markContentCallLogBroken() {
	until := s.now().Add(contentCircuitBreakerTTL)
	s.cacheMu.Lock()
	s.contentCallLogBrokenUntil = until
	s.cacheMu.Unlock()
}

func (s *Service) resetContentCallLogBroken() {
	s.cacheMu.Lock()
	s.contentCallLogBrokenUntil = time.Time{}
	s.cacheMu.Unlock()
}

func (s *Service) pickCachedSQLitePath() string {
	now := s.now()
	s.cacheMu.Lock()
	if s.cachedSQLitePath != "" && now.Before(s.cachedSQLitePathUntil) {
		p := s.cachedSQLitePath
		s.cacheMu.Unlock()
		return p
	}
	s.cacheMu.Unlock()

	best := android.PickBestSQLitePath(s.callLogDBPaths...)
	if best != "" {
		s.cacheMu.Lock()
		s.cachedSQLitePath = best
		s.cachedSQLitePathUntil = now.Add(bestSQLitePathCacheTTL)
		s.cacheMu.Unlock()
	}
	return best
}

func (s *Service) cacheWorkingSQLitePath(path string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	until := s.now().Add(bestSQLitePathCacheTTL)
	s.cacheMu.Lock()
	s.cachedSQLitePath = path
	s.cachedSQLitePathUntil = until
	s.cacheMu.Unlock()
}

func (s *Service) invalidateCachedSQLitePath() {
	s.cacheMu.Lock()
	s.cachedSQLitePath = ""
	s.cachedSQLitePathUntil = time.Time{}
	s.cacheMu.Unlock()
}

func (s *Service) isCmdTelecomUnsupported() bool {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	return s.cmdTelecomUnsupported
}

func (s *Service) markCmdTelecomUnsupported() {
	s.cacheMu.Lock()
	s.cmdTelecomUnsupported = true
	s.cacheMu.Unlock()
}

func (s *Service) runCmdTelecom(ctx context.Context, subArgs ...string) (android.CmdResult, error) {
	if s.isCmdTelecomUnsupported() {
		return android.CmdResult{}, errCmdTelecomUnsupported
	}
	args := make([]string, 0, 1+len(subArgs))
	args = append(args, "telecom")
	args = append(args, subArgs...)
	res, err := s.exec.Run(ctx, "cmd", args...)
	if hasNoShellCommand(res.Stdout, res.Stderr, err) {
		s.markCmdTelecomUnsupported()
		if err == nil {
			err = errCmdTelecomUnsupported
		}
	}
	return res, err
}

func (s *Service) publishEvents(evts []domain.Event) {
	if s.bus == nil {
		return
	}
	for _, evt := range evts {
		s.bus.Publish(evt)
	}
}

func (s *Service) registerStream(callID string, st domain.AudioStream) {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	s.streams[callID] = append(s.streams[callID], st)
}

func (s *Service) closeStreamsForCall(callID string) {
	s.streamsMu.Lock()
	list := s.streams[callID]
	delete(s.streams, callID)
	s.streamsMu.Unlock()

	for _, st := range list {
		_ = st.Close()
	}
}

// StartWatcher launches the background call state and call-log watcher tied to ctx.
// Calling StartWatcher multiple times while already running is a safe no-op.
func (s *Service) StartWatcher(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}

	s.watchMu.Lock()
	if s.watchDone != nil {
		select {
		case <-s.watchDone:
		default:
			s.watchMu.Unlock()
			return
		}
	}
	watchCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.watchCancel = cancel
	s.watchDone = done
	s.watchMu.Unlock()

	go func() {
		defer close(done)
		// Perform an initial baseline sync immediately.
		_ = s.PollOnce(watchCtx)

		ticker := time.NewTicker(s.pollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-watchCtx.Done():
				return
			case <-ticker.C:
				_ = s.PollOnce(watchCtx)
			}
		}
	}()
}

// StopWatcher stops the background watcher if running and waits for it to exit.
func (s *Service) StopWatcher() {
	s.watchMu.Lock()
	cancel := s.watchCancel
	done := s.watchDone
	s.watchMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// PollOnce performs one synchronous telecom/registry state sync and call-log high-water check.
func (s *Service) PollOnce(ctx context.Context) error {
	syncErr := s.syncState(ctx)

	if entries, err := s.queryAllCallHistory(ctx); err == nil {
		var topID int64
		if len(entries) > 0 {
			topID = entries[0].ID
		}
		cnt := len(entries)

		s.watchMu.Lock()
		seeded := s.historySeeded
		prevTop := s.lastHistoryTop
		prevCnt := s.lastHistoryCnt
		s.historySeeded = true
		s.lastHistoryTop = topID
		s.lastHistoryCnt = cnt
		s.watchMu.Unlock()

		if seeded && (topID != prevTop || cnt != prevCnt) {
			s.publishEvents([]domain.Event{
				{
					Topic:     domain.TopicCallHistoryChanged,
					Timestamp: time.Now().UTC(),
					Data: map[string]any{
						"action": "synced",
						"total":  cnt,
					},
				},
			})
		}
	}

	return syncErr
}

func (s *Service) syncState(ctx context.Context) error {
	var snap TelecomSnapshot
	var telecomOK bool

	if res, err := s.exec.Run(ctx, "dumpsys", "telecom"); err == nil && !hasAndroidServiceDumpFailure(res.Stdout) {
		snap = ParseDumpsysTelecom(res.Stdout)
		telecomOK = true
	}

	var regCalls []RegistrySlotCall
	var regOK bool
	if !telecomOK || len(snap.Calls) == 0 {
		if res, err := s.exec.Run(ctx, "dumpsys", "telephony.registry"); err == nil && !hasAndroidServiceDumpFailure(res.Stdout) {
			regCalls = ParseDumpsysTelephonyRegistry(res.Stdout)
			regOK = true
		}
	}

	if !telecomOK && !regOK {
		return domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "dumpsys telecom and telephony.registry unavailable")
	}

	evts, disconnectedIDs := s.sm.Reconcile(snap, regCalls)
	for _, id := range disconnectedIDs {
		s.closeStreamsForCall(id)
	}
	s.publishEvents(evts)
	return nil
}

// GetActiveCalls returns all active/ringing/dialing/holding calls on the Android device.
func (s *Service) GetActiveCalls(ctx context.Context) ([]domain.CallInfo, error) {
	if err := s.syncState(ctx); err != nil {
		// If local calls were already registered and dumpsys failed transiently, return known active calls;
		// otherwise propagate unavailability.
		active := s.sm.ActiveCalls()
		if len(active) > 0 {
			return active, nil
		}
		return nil, err
	}
	return s.sm.ActiveCalls(), nil
}

// GetHistory queries Android CallLog (content://call_log/calls with sqlite3 fallback),
// applying type, subId, search query, and pagination filters.
func (s *Service) GetHistory(ctx context.Context, filter domain.CallHistoryFilter) (*domain.CallHistoryPage, error) {
	if filter.Offset < 0 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "offset must be non-negative")
	}
	if filter.Limit < 0 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "limit must be non-negative")
	}

	entries, err := s.queryAllCallHistory(ctx)
	if err != nil {
		return nil, err
	}
	return FilterAndPaginateHistory(entries, filter)
}

func (s *Service) queryAllCallHistory(ctx context.Context) ([]domain.CallHistoryEntry, error) {
	var lastErr error
	contentBroken := s.isContentCallLogBroken()
	contentProviderFailed := false

	if !contentBroken {
		if res, err := s.exec.Run(ctx, "content", "query", "--uri", "content://call_log/calls"); err == nil && !hasAndroidCmdFailure(res.Stdout, res.Stderr) {
			entries, parseErr := ParseContentCallLog(res.Stdout)
			if parseErr == nil {
				return entries, nil
			}
			lastErr = parseErr
			contentProviderFailed = isProviderAppOpsException(res.Stdout, res.Stderr, parseErr)
		} else if err != nil {
			lastErr = err
			contentProviderFailed = isProviderAppOpsException(res.Stdout, res.Stderr, err)
		} else {
			lastErr = fmt.Errorf("content query call_log failed: %s", strings.TrimSpace(res.Stdout+" "+res.Stderr))
			contentProviderFailed = isProviderAppOpsException(res.Stdout, res.Stderr, nil)
		}
	}

	// Primary root fallback: in-process pure-Go SQLite (handles Android 13 AppOps NPE when sqlite3 CLI is absent).
	if entries, sqlErr := s.queryCallHistoryInProcessSQLite(ctx); sqlErr == nil {
		if contentProviderFailed {
			s.markContentCallLogBroken()
		}
		return entries, nil
	} else {
		lastErr = sqlErr
		if contentBroken {
			// Embedded SQLite failed while content:// was circuit-broken: reset circuit breaker and retry content:// once.
			s.resetContentCallLogBroken()
			if res, err := s.exec.Run(ctx, "content", "query", "--uri", "content://call_log/calls"); err == nil && !hasAndroidCmdFailure(res.Stdout, res.Stderr) {
				if entries, parseErr := ParseContentCallLog(res.Stdout); parseErr == nil {
					return entries, nil
				}
			}
		}
	}

	const sqlSelect = "SELECT _id, COALESCE(number,'') AS number, COALESCE(name,'') AS name, COALESCE(type,0) AS type, COALESCE(date,0) AS date, COALESCE(duration,0) AS duration, COALESCE(new,0) AS new, COALESCE(subscription_id,'') AS subscription_id, COALESCE(geocoded_location,'') AS geocoded_location FROM calls ORDER BY date DESC, _id DESC;"

	for _, dbPath := range s.callLogDBPaths {
		if strings.TrimSpace(dbPath) == "" {
			continue
		}
		if res, err := s.exec.Run(ctx, "sqlite3", "-json", dbPath, sqlSelect); err == nil {
			if entries, parseErr := ParseSQLiteCallLogJSON(res.Stdout); parseErr == nil {
				return entries, nil
			} else {
				lastErr = parseErr
			}
		} else {
			lastErr = err
		}

		if res, err := s.exec.Run(ctx, "sqlite3", "-separator", "|", dbPath, sqlSelect); err == nil {
			if entries, parseErr := ParseSQLiteCallLogPipe(res.Stdout); parseErr == nil {
				return entries, nil
			} else {
				lastErr = parseErr
			}
		} else {
			lastErr = err
		}
	}

	return nil, domain.WrapError(
		domain.ErrUnavailable,
		domain.CodeUnavailable,
		"failed to query Android call_log via content provider and sqlite fallbacks",
		lastErr,
	)
}

func (s *Service) orderedSQLiteCandidates() []string {
	best := android.PickBestSQLitePath(s.callLogDBPaths...)
	if best == "" {
		return nil
	}
	candidates := []string{best}
	seen := map[string]struct{}{best: {}}
	for _, p := range s.callLogDBPaths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		if android.PickBestSQLitePath(p) != "" {
			seen[p] = struct{}{}
			candidates = append(candidates, p)
		}
	}
	return candidates
}

func (s *Service) queryCallHistoryInProcessSQLite(ctx context.Context) ([]domain.CallHistoryEntry, error) {
	if best := s.pickCachedSQLitePath(); best != "" {
		entries, err := queryCallLogSQLiteFile(ctx, best)
		if err == nil {
			return entries, nil
		}
		s.invalidateCachedSQLitePath()
	}

	candidates := s.orderedSQLiteCandidates()
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no readable local calllog SQLite database found")
	}

	var lastErr error
	for _, dbPath := range candidates {
		entries, err := queryCallLogSQLiteFile(ctx, dbPath)
		if err == nil {
			s.cacheWorkingSQLitePath(dbPath)
			return entries, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func queryCallLogSQLiteFile(ctx context.Context, dbPath string) ([]domain.CallHistoryEntry, error) {
	db, err := android.OpenSQLite(ctx, dbPath, true)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	cols, err := android.SQLiteTableColumns(ctx, db, "calls")
	if err != nil {
		return nil, err
	}
	if !cols["_id"] {
		return nil, fmt.Errorf("sqlite %s: table calls missing _id column", dbPath)
	}

	textExpr := func(col string) string {
		if cols[col] {
			return fmt.Sprintf("COALESCE(CAST(%s AS TEXT), '')", col)
		}
		return "''"
	}
	intExpr := func(col string) string {
		if cols[col] {
			return fmt.Sprintf("COALESCE(CAST(%s AS INTEGER), 0)", col)
		}
		return "0"
	}

	nameExpr := "''"
	switch {
	case cols["name"] && cols["cached_name"]:
		nameExpr = "COALESCE(NULLIF(CAST(name AS TEXT), ''), CAST(cached_name AS TEXT), '')"
	case cols["name"]:
		nameExpr = "COALESCE(CAST(name AS TEXT), '')"
	case cols["cached_name"]:
		nameExpr = "COALESCE(CAST(cached_name AS TEXT), '')"
	}

	orderBy := "ORDER BY _id DESC"
	if cols["date"] {
		orderBy = "ORDER BY COALESCE(CAST(date AS INTEGER), 0) DESC, _id DESC"
	}

	query := fmt.Sprintf(
		"SELECT _id, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s FROM calls %s",
		textExpr("number"),
		nameExpr,
		intExpr("type"),
		intExpr("date"),
		intExpr("duration"),
		intExpr("new"),
		textExpr("subscription_id"),
		textExpr("sub_id"),
		textExpr("phone_account_id"),
		textExpr("geocoded_location"),
		orderBy,
	)

	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("query sqlite %s calls: %w", dbPath, err)
	}
	defer rows.Close()

	entries := make([]domain.CallHistoryEntry, 0)
	for rows.Next() {
		var (
			id              int64
			number          string
			name            string
			typ             int
			dateMs          int64
			durationSec     int64
			isNew           int
			subscriptionID  string
			subIDRaw        string
			phoneAccountID  string
			geocodedLoc     string
		)
		if err := rows.Scan(
			&id,
			&number,
			&name,
			&typ,
			&dateMs,
			&durationSec,
			&isNew,
			&subscriptionID,
			&subIDRaw,
			&phoneAccountID,
			&geocodedLoc,
		); err != nil {
			return nil, fmt.Errorf("scan sqlite %s calls row: %w", dbPath, err)
		}
		fields := map[string]string{
			"_id":               strconv.FormatInt(id, 10),
			"number":            number,
			"name":              name,
			"type":              strconv.Itoa(typ),
			"date":              strconv.FormatInt(dateMs, 10),
			"duration":          strconv.FormatInt(durationSec, 10),
			"new":               strconv.Itoa(isNew),
			"subscription_id":   subscriptionID,
			"sub_id":            subIDRaw,
			"phone_account_id":  phoneAccountID,
			"geocoded_location": geocodedLoc,
		}
		if entry, ok := mapCallLogRecord(fields); ok {
			entries = append(entries, entry)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sqlite %s calls: %w", dbPath, err)
	}
	sortCallHistoryDesc(entries)
	return entries, nil
}

func deleteCallLogSQLiteFile(ctx context.Context, dbPath string, id int64) (bool, error) {
	db, err := android.OpenSQLite(ctx, dbPath, false)
	if err != nil {
		return false, err
	}
	defer db.Close()

	cols, colErr := android.SQLiteTableColumns(ctx, db, "calls")
	if colErr != nil {
		return false, colErr
	}
	if !cols["_id"] {
		return false, fmt.Errorf("sqlite %s: table calls missing _id column", dbPath)
	}
	res, delErr := db.ExecContext(ctx, "DELETE FROM calls WHERE _id = ?", id)
	if delErr != nil {
		return false, delErr
	}
	affected, _ := res.RowsAffected()
	return affected > 0, nil
}

func (s *Service) deleteCallHistoryInProcessSQLite(ctx context.Context, id int64) (bool, error) {
	if best := s.pickCachedSQLitePath(); best != "" {
		deleted, err := deleteCallLogSQLiteFile(ctx, best, id)
		if err == nil {
			return deleted, nil
		}
		s.invalidateCachedSQLitePath()
	}

	candidates := s.orderedSQLiteCandidates()
	if len(candidates) == 0 {
		return false, fmt.Errorf("no readable local calllog SQLite database found")
	}

	var lastErr error
	var anyOpened bool
	for _, dbPath := range candidates {
		deleted, err := deleteCallLogSQLiteFile(ctx, dbPath, id)
		if err != nil {
			lastErr = err
			continue
		}
		anyOpened = true
		s.cacheWorkingSQLitePath(dbPath)
		if deleted {
			return true, nil
		}
	}
	if anyOpened && lastErr == nil {
		return false, nil
	}
	return false, lastErr
}

// DeleteHistory deletes a single call log entry by _id.
func (s *Service) DeleteHistory(ctx context.Context, id int64) error {
	if id <= 0 {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "call history id must be positive")
	}

	entries, err := s.queryAllCallHistory(ctx)
	if err == nil {
		found := false
		for _, e := range entries {
			if e.ID == id {
				found = true
				break
			}
		}
		if !found {
			return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call history entry %d not found", id))
		}
	}

	whereClause := fmt.Sprintf("_id=%d", id)
	contentBroken := s.isContentCallLogBroken()
	contentProviderFailed := false
	if !contentBroken {
		if res, delErr := s.exec.Run(ctx, "content", "delete", "--uri", "content://call_log/calls", "--where", whereClause); delErr == nil && !hasAndroidCmdFailure(res.Stdout, res.Stderr) {
			s.publishEvents([]domain.Event{
				{
					Topic:     domain.TopicCallHistoryChanged,
					Timestamp: time.Now().UTC(),
					Data: map[string]any{
						"action": "deleted",
						"id":     id,
					},
				},
			})
			return nil
		} else {
			contentProviderFailed = isProviderAppOpsException(res.Stdout, res.Stderr, delErr)
		}
	}

	// Primary root fallback: in-process pure-Go SQLite delete.
	if deleted, sqlErr := s.deleteCallHistoryInProcessSQLite(ctx, id); sqlErr == nil {
		if contentProviderFailed {
			s.markContentCallLogBroken()
		}
		if !deleted {
			return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call history entry %d not found", id))
		}
		s.publishEvents([]domain.Event{
			{
				Topic:     domain.TopicCallHistoryChanged,
				Timestamp: time.Now().UTC(),
				Data: map[string]any{
					"action": "deleted",
					"id":     id,
				},
			},
		})
		return nil
	} else if contentBroken {
		// Embedded SQLite failed while content:// was circuit-broken: reset and retry content delete once.
		s.resetContentCallLogBroken()
		if res, delErr := s.exec.Run(ctx, "content", "delete", "--uri", "content://call_log/calls", "--where", whereClause); delErr == nil && !hasAndroidCmdFailure(res.Stdout, res.Stderr) {
			s.publishEvents([]domain.Event{
				{
					Topic:     domain.TopicCallHistoryChanged,
					Timestamp: time.Now().UTC(),
					Data: map[string]any{
						"action": "deleted",
						"id":     id,
					},
				},
			})
			return nil
		}
	}

	// Secondary fallback: sqlite3 CLI DELETE across candidate calllog.db paths.
	sqlDelete := fmt.Sprintf("DELETE FROM calls WHERE _id=%d; SELECT changes();", id)
	var lastErr error
	for _, dbPath := range s.callLogDBPaths {
		if strings.TrimSpace(dbPath) == "" {
			continue
		}
		res, sqErr := s.exec.Run(ctx, "sqlite3", dbPath, sqlDelete)
		if sqErr != nil {
			lastErr = sqErr
			continue
		}
		changes, _ := strconv.Atoi(strings.TrimSpace(res.Stdout))
		if changes == 0 && err != nil {
			return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call history entry %d not found", id))
		}
		s.publishEvents([]domain.Event{
			{
				Topic:     domain.TopicCallHistoryChanged,
				Timestamp: time.Now().UTC(),
				Data: map[string]any{
					"action": "deleted",
					"id":     id,
				},
			},
		})
		return nil
	}

	return domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "failed to delete call history entry", lastErr)
}

// Dial validates req.Number and places an outgoing call on the specified (or default) SIM subscription.
func (s *Service) Dial(ctx context.Context, req domain.DialRequest) (*domain.CallInfo, error) {
	normalized, err := ValidateDialNumber(req.Number)
	if err != nil {
		return nil, err
	}

	subID := 0
	if req.SubID != nil {
		if *req.SubID <= 0 {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "subId must be positive")
		}
		subID = *req.SubID
	}

	telURI := FormatTelURI(normalized)
	if err := s.placeAndroidCall(ctx, telURI, subID); err != nil {
		return nil, err
	}

	info, evts := s.sm.RegisterOutgoing(normalized, subID)
	s.publishEvents(evts)

	// Opportunistically sync telecom so TC@N is bound immediately if already visible.
	_ = s.syncState(ctx)
	if updated, active, ok := s.sm.Lookup(info.CallID); ok && active {
		return &updated, nil
	}
	return &info, nil
}

func (s *Service) placeAndroidCall(ctx context.Context, telURI string, subID int) error {
	amArgs := []string{
		"start",
		"-a", "android.intent.action.CALL",
		"-d", telURI,
		"--ei", "android.telecom.extra.START_CALL_WITH_VIDEO_STATE", "0",
	}
	if subID > 0 {
		subStr := strconv.Itoa(subID)
		amArgs = append(amArgs,
			"--ei", "subscription", subStr,
			"--ei", "android.telephony.extra.SUBSCRIPTION_INDEX", subStr,
			"--es", "android.telecom.extra.PHONE_ACCOUNT_HANDLE", subStr,
		)
	}

	var lastErr error
	if res, err := s.exec.Run(ctx, "am", amArgs...); err == nil && !hasAndroidCmdFailure(res.Stdout, res.Stderr) {
		return nil
	} else if err != nil {
		lastErr = err
	} else {
		lastErr = fmt.Errorf("am start failed: %s", strings.TrimSpace(res.Stdout+" "+res.Stderr))
	}

	// Fallback 1: cmd telecom place-call
	if res, err := s.runCmdTelecom(ctx, "place-call", telURI); err == nil && !hasAndroidCmdFailure(res.Stdout, res.Stderr) {
		return nil
	} else if err != nil {
		lastErr = err
	}

	// Fallback 2: service call telecom
	if res, err := s.exec.Run(ctx, "service", "call", "telecom", "29", "s16", "com.android.shell", "s16", telURI); err == nil && !hasAndroidCmdFailure(res.Stdout, res.Stderr) {
		return nil
	} else if err != nil {
		lastErr = err
	}

	return domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "failed to place outgoing call via Android Telecom", lastErr)
}

// Answer accepts an incoming ringing call via `cmd telecom accept-ringing-call` with `input keyevent 5` fallback.
func (s *Service) Answer(ctx context.Context, callID string) error {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "callId is required")
	}

	_ = s.syncState(ctx)
	info, isActive, isKnown := s.sm.Lookup(callID)
	if !isKnown {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call %q not found", callID))
	}
	if !isActive || info.State != domain.CallStateRingingIncoming {
		return domain.NewError(
			domain.ErrConflict,
			domain.CodeConflict,
			fmt.Sprintf("cannot answer call %q in state %s", callID, info.State),
		)
	}

	var lastErr error
	if res, err := s.runCmdTelecom(ctx, "accept-ringing-call"); err == nil && !hasAndroidCmdFailure(res.Stdout, res.Stderr) {
		_, evts, mErr := s.sm.MarkAnswered(callID)
		if mErr != nil {
			return mErr
		}
		s.publishEvents(evts)
		return nil
	} else if err != nil {
		lastErr = err
	} else {
		lastErr = fmt.Errorf("accept-ringing-call: %s", strings.TrimSpace(res.Stdout+" "+res.Stderr))
	}

	// Fallback: KEYCODE_CALL (5)
	if res, err := s.exec.Run(ctx, "input", "keyevent", "5"); err == nil && !hasAndroidCmdFailure(res.Stdout, res.Stderr) {
		_, evts, mErr := s.sm.MarkAnswered(callID)
		if mErr != nil {
			return mErr
		}
		s.publishEvents(evts)
		return nil
	} else if err != nil {
		lastErr = err
	}

	return domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "failed to answer incoming call", lastErr)
}

// Hangup rejects a ringing call or disconnects an active call idempotently.
func (s *Service) Hangup(ctx context.Context, callID string) error {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "callId is required")
	}

	_ = s.syncState(ctx)
	info, isActive, isKnown := s.sm.Lookup(callID)
	if !isKnown {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call %q not found", callID))
	}
	if !isActive {
		// Already disconnected: Hangup is idempotent per SPEC_03 §5 Edge Case #5.
		s.closeStreamsForCall(info.CallID)
		return nil
	}

	cause := "LOCAL_HANGUP"
	if info.State == domain.CallStateRingingIncoming {
		cause = "REJECTED"
	}

	endedOK := false
	var lastErr error
	if res, err := s.runCmdTelecom(ctx, "end-call"); err == nil && !hasAndroidCmdFailure(res.Stdout, res.Stderr) {
		endedOK = true
	} else if err != nil {
		lastErr = err
	} else {
		lastErr = fmt.Errorf("end-call: %s", strings.TrimSpace(res.Stdout+" "+res.Stderr))
	}

	if !endedOK {
		// Fallback: KEYCODE_ENDCALL (6)
		if res, err := s.exec.Run(ctx, "input", "keyevent", "6"); err == nil && !hasAndroidCmdFailure(res.Stdout, res.Stderr) {
			endedOK = true
		} else if err != nil {
			lastErr = err
		}
	}

	if !endedOK {
		// Re-check state in case the remote party disconnected simultaneously.
		_ = s.syncState(ctx)
		if _, stillActive, _ := s.sm.Lookup(callID); !stillActive {
			s.closeStreamsForCall(info.CallID)
			return nil
		}
		return domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "failed to end call", lastErr)
	}

	discInfo, evts, _, err := s.sm.MarkDisconnected(callID, cause)
	if err != nil {
		return err
	}
	s.closeStreamsForCall(discInfo.CallID)
	s.publishEvents(evts)
	return nil
}

// SendDTMF validates a single DTMF character (0-9, *, #, A-D) and dispatches it on an ACTIVE call.
func (s *Service) SendDTMF(ctx context.Context, callID, digit string) error {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "callId is required")
	}
	normDigit, err := ValidateDTMF(digit)
	if err != nil {
		return err
	}

	_ = s.syncState(ctx)
	info, isActive, isKnown := s.sm.Lookup(callID)
	if !isKnown {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call %q not found", callID))
	}
	if !isActive || info.State != domain.CallStateActive {
		return domain.NewError(
			domain.ErrConflict,
			domain.CodeConflict,
			fmt.Sprintf("cannot send DTMF on call %q in state %s", callID, info.State),
		)
	}

	var lastErr error
	// Option 1: Direct AT+VTS on configured modem AT channel.
	if s.atDevice != "" {
		script := fmt.Sprintf("printf 'AT+VTS=\"%s\"\\r' > %s", normDigit, shellSingleQuote(s.atDevice))
		if _, atErr := s.exec.RunShell(ctx, script); atErr == nil {
			return nil
		} else {
			lastErr = atErr
		}
	}

	// Option 2: Telecom DTMF command.
	tcID := s.sm.TelecomIDFor(callID)
	if res, tErr := s.runCmdTelecom(ctx, "play-dtmf-tone", tcID, normDigit); tErr == nil && !hasAndroidCmdFailure(res.Stdout, res.Stderr) {
		_, _ = s.runCmdTelecom(ctx, "stop-dtmf-tone", tcID)
		return nil
	} else if tErr != nil {
		lastErr = tErr
	}

	// Option 3: KeyEvent fallback.
	if code, ok := DTMFKeyEventCode(normDigit); ok {
		if res, kErr := s.exec.Run(ctx, "input", "keyevent", strconv.Itoa(code)); kErr == nil && !hasAndroidCmdFailure(res.Stdout, res.Stderr) {
			return nil
		} else if kErr != nil {
			lastErr = kErr
		}
	}

	return domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "failed to dispatch DTMF tone", lastErr)
}

// Control toggles microphone mute, speakerphone routing, or call hold/unhold.
func (s *Service) Control(ctx context.Context, callID string, req domain.CallControlRequest) (*domain.CallInfo, error) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "callId is required")
	}

	_ = s.syncState(ctx)
	info, isActive, isKnown := s.sm.Lookup(callID)
	if !isKnown {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call %q not found", callID))
	}
	if !isActive {
		return nil, domain.NewError(
			domain.ErrConflict,
			domain.CodeConflict,
			fmt.Sprintf("cannot control call %q in state %s", callID, info.State),
		)
	}
	if req.OnHold != nil && info.State != domain.CallStateActive && info.State != domain.CallStateHolding {
		return nil, domain.NewError(
			domain.ErrConflict,
			domain.CodeConflict,
			fmt.Sprintf("cannot change hold state while call %q is in state %s", callID, info.State),
		)
	}

	tcID := s.sm.TelecomIDFor(callID)

	if req.Muted != nil {
		muteVal := strconv.FormatBool(*req.Muted)
		if res, err := s.exec.Run(ctx, "cmd", "audio", "set-mute", muteVal); err != nil || hasAndroidCmdFailure(res.Stdout, res.Stderr) {
			if res2, err2 := s.runCmdTelecom(ctx, "set-mute", muteVal); err2 != nil || hasAndroidCmdFailure(res2.Stdout, res2.Stderr) {
				if info.Muted != *req.Muted {
					if _, err3 := s.exec.Run(ctx, "input", "keyevent", "91"); err3 != nil {
						return nil, domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "failed to set microphone mute", err3)
					}
				}
			}
		}
	}

	if req.SpeakerOn != nil {
		spkVal := strconv.FormatBool(*req.SpeakerOn)
		route := "EARPIECE"
		if *req.SpeakerOn {
			route = "SPEAKER"
		}
		if res, err := s.exec.Run(ctx, "cmd", "audio", "set-speakerphone-on", spkVal); err != nil || hasAndroidCmdFailure(res.Stdout, res.Stderr) {
			if res2, err2 := s.runCmdTelecom(ctx, "set-audio-route", route); err2 != nil || hasAndroidCmdFailure(res2.Stdout, res2.Stderr) {
				cause := err2
				if cause == nil {
					cause = fmt.Errorf("cmd telecom set-audio-route failed: %s", strings.TrimSpace(res2.Stdout+" "+res2.Stderr))
				}
				return nil, domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "failed to set speakerphone state", cause)
			}
		}
	}

	if req.OnHold != nil {
		subCmd := "unhold-call"
		if *req.OnHold {
			subCmd = "hold-call"
		}
		if res, err := s.runCmdTelecom(ctx, subCmd, tcID); err != nil || hasAndroidCmdFailure(res.Stdout, res.Stderr) {
			// Fallback to media pause/play keyevent for InCallService.
			keyCode := "126"
			if *req.OnHold {
				keyCode = "127"
			}
			if res2, err2 := s.exec.Run(ctx, "input", "keyevent", keyCode); err2 != nil || hasAndroidCmdFailure(res2.Stdout, res2.Stderr) {
				cause := err2
				if cause == nil {
					cause = fmt.Errorf("input keyevent %s failed: %s", keyCode, strings.TrimSpace(res2.Stdout+" "+res2.Stderr))
				}
				return nil, domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "failed to toggle call hold", cause)
			}
		}
	}

	updated, evts, err := s.sm.ApplyControl(callID, req)
	if err != nil {
		return nil, err
	}
	s.publishEvents(evts)
	return &updated, nil
}

// GetAudioCapabilities returns the probed voice HAL capabilities from the configured AudioBridge.
func (s *Service) GetAudioCapabilities(ctx context.Context) (*domain.AudioCapabilities, error) {
	return s.audio.Capabilities(ctx)
}

// OpenAudioSession validates that the voice HAL is available and callID is ACTIVE, then opens a PCM AudioStream.
func (s *Service) OpenAudioSession(ctx context.Context, callID string) (domain.AudioStream, error) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "callId is required")
	}

	caps, err := s.audio.Capabilities(ctx)
	if err != nil {
		return nil, err
	}
	if caps == nil || !caps.Supported {
		return nil, domain.NewError(
			domain.ErrUnsupportedHAL,
			domain.CodeHALVoicePathIsolated,
			"voice DSP audio path is hardware-isolated; control-only mode active",
		)
	}

	_ = s.syncState(ctx)
	info, isActive, isKnown := s.sm.Lookup(callID)
	if !isKnown {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, fmt.Sprintf("call %q not found", callID))
	}
	if !isActive || info.State != domain.CallStateActive {
		return nil, domain.NewError(
			domain.ErrConflict,
			domain.CodeConflict,
			fmt.Sprintf("cannot open audio session for call %q in state %s (must be ACTIVE)", callID, info.State),
		)
	}

	st, err := s.audio.OpenSession(ctx, info.CallID)
	if err != nil {
		return nil, err
	}
	s.registerStream(info.CallID, st)
	return st, nil
}

func hasAndroidCmdFailure(stdout, stderr string) bool {
	combined := strings.ToLower(stdout + "\n" + stderr)
	return strings.Contains(combined, "error:") ||
		strings.Contains(combined, "error while accessing provider") ||
		strings.Contains(combined, "exception occurred") ||
		strings.Contains(combined, "securityexception") ||
		strings.Contains(combined, "illegalargumentexception") ||
		strings.Contains(combined, "nullpointerexception") ||
		strings.Contains(combined, "runtimeexception") ||
		strings.Contains(combined, "remoteexception") ||
		strings.Contains(combined, "java.lang.") ||
		strings.Contains(combined, "no shell command") ||
		strings.Contains(combined, "unknown command") ||
		strings.Contains(combined, "can't find service")
}

func isProviderAppOpsException(stdout, stderr string, err error) bool {
	var b strings.Builder
	b.WriteString(stdout)
	b.WriteByte('\n')
	b.WriteString(stderr)
	if err != nil {
		b.WriteByte('\n')
		b.WriteString(err.Error())
	}
	combined := strings.ToLower(b.String())
	return strings.Contains(combined, "nullpointerexception") ||
		strings.Contains(combined, "securityexception") ||
		strings.Contains(combined, "error while accessing provider") ||
		strings.Contains(combined, "exception occurred") ||
		strings.Contains(combined, "runtimeexception") ||
		strings.Contains(combined, "remoteexception") ||
		strings.Contains(combined, "java.lang.")
}

func hasNoShellCommand(stdout, stderr string, err error) bool {
	var b strings.Builder
	b.WriteString(stdout)
	b.WriteByte('\n')
	b.WriteString(stderr)
	if err != nil {
		b.WriteByte('\n')
		b.WriteString(err.Error())
	}
	return strings.Contains(strings.ToLower(b.String()), "no shell command")
}

func hasAndroidServiceDumpFailure(stdout string) bool {
	lower := strings.ToLower(stdout)
	return strings.Contains(lower, "can't find service:") || strings.Contains(lower, "permission denial:")
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}
