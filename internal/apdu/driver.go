package apdu

import (
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"esim-manager/internal/domain"
)

// LogicalChannel represents an active ISO 7816-4 logical channel selected to an eUICC applet (ISD-R).
type LogicalChannel interface {
	ChannelNumber() int
	SelectedAID() string
	SelectResponse() []byte
	Transmit(ctx context.Context, command []byte) (data []byte, sw1 byte, sw2 byte, err error)
	Close(ctx context.Context) error
}

// SlotDiscoverer discovers candidate eUICC slots/channels across one or more hardware transports.
type SlotDiscoverer interface {
	DiscoverChannels(ctx context.Context) ([]domain.EuiccChannel, error)
	CompatibilityCheck(ctx context.Context) ([]domain.CompatibilityReport, error)
}

// APDUDriver defines a pluggable smartcard/modem APDU transport backend (USB CCID, QMI UIM, AT, OMAPI, Mock).
type APDUDriver interface {
	Name() string
	DiscoverSlots(ctx context.Context) ([]domain.EuiccChannel, error)
	CompatibilityCheck(ctx context.Context, isdrAIDs []string) ([]domain.CompatibilityReport, error)
	OpenChannel(ctx context.Context, channelID string, aid []byte) (LogicalChannel, error)
	RefreshSlot(ctx context.Context, channelID string) error
}

// ParseValidateAID parses and normalizes a hex-encoded ISO 7816-4 AID (5..16 bytes / 10..32 hex chars).
func ParseValidateAID(aidHex string) (string, []byte, error) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(aidHex), " ", ""))
	if len(norm) < 10 || len(norm) > 32 || len(norm)%2 != 0 {
		return "", nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid AID %q: must be 10..32 even hex digits (5..16 bytes)", aidHex))
	}
	raw, err := hex.DecodeString(norm)
	if err != nil {
		return "", nil, domain.WrapError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid hex AID %q", aidHex), err)
	}
	return norm, raw, nil
}

// Manager coordinates multiple APDUDrivers, custom ISD-R AID fallback selection, per-chip locking, and APDU tracing.
type Manager struct {
	mu          sync.RWMutex
	drivers     []APDUDriver
	customISDRs []string
	trace       *TraceLogger
	onISDRSaved func([]string)

	chipLocksMu sync.Mutex
	chipLocks   map[string]*sync.Mutex
}

// ManagerOptions configures a new APDU Manager.
type ManagerOptions struct {
	Drivers       []APDUDriver
	CustomISDRs   []string
	TraceCapacity int
	OnISDRChanged func([]string)
}

// NewManager creates an APDU Manager over the given drivers with a ring-buffer APDU trace logger.
func NewManager(opts ManagerOptions) *Manager {
	m := &Manager{
		drivers:     append([]APDUDriver(nil), opts.Drivers...),
		trace:       NewTraceLogger(opts.TraceCapacity),
		onISDRSaved: opts.OnISDRChanged,
		chipLocks:   make(map[string]*sync.Mutex),
	}
	if err := m.SetCustomISDRs(opts.CustomISDRs); err != nil {
		m.customISDRs = []string{domain.StandardISDRAID}
	}
	return m
}

// TraceLogger returns the shared APDU ring-buffer trace logger.
func (m *Manager) TraceLogger() *TraceLogger {
	return m.trace
}

// GetTraceLog returns recent APDU trace entries filtered by channelID.
func (m *Manager) GetTraceLog(channelID string, limit int) []domain.APDUTraceEntry {
	return m.trace.List(channelID, limit)
}

// ActiveDriverNames returns the registered APDU driver names.
func (m *Manager) ActiveDriverNames() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, 0, len(m.drivers))
	for _, d := range m.drivers {
		out = append(out, d.Name())
	}
	return out
}

// GetCustomISDRs returns the ordered ISD-R AID candidate list (always containing StandardISDRAID as fallback).
func (m *Manager) GetCustomISDRs() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, len(m.customISDRs))
	copy(out, m.customISDRs)
	return out
}

// SetCustomISDRs validates and updates the ordered ISD-R AID fallback list.
// If aids is empty, it resets to [domain.StandardISDRAID]. StandardISDRAID is always retained as final fallback.
func (m *Manager) SetCustomISDRs(aids []string) error {
	seen := make(map[string]struct{})
	normalized := make([]string, 0, len(aids)+1)

	for _, raw := range aids {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		norm, _, err := ParseValidateAID(raw)
		if err != nil {
			return err
		}
		if _, ok := seen[norm]; !ok {
			seen[norm] = struct{}{}
			normalized = append(normalized, norm)
		}
	}
	if _, ok := seen[domain.StandardISDRAID]; !ok {
		normalized = append(normalized, domain.StandardISDRAID)
	}

	m.mu.Lock()
	m.customISDRs = normalized
	cb := m.onISDRSaved
	m.mu.Unlock()

	if cb != nil {
		cb(append([]string(nil), normalized...))
	}
	return nil
}

// DiscoverChannels enumerates slots across all registered APDUDrivers independently so a failure on one
// slot or driver never aborts discovery of other slots (SPEC_01 Edge Case #10).
func (m *Manager) DiscoverChannels(ctx context.Context) ([]domain.EuiccChannel, error) {
	m.mu.RLock()
	drivers := append([]APDUDriver(nil), m.drivers...)
	m.mu.RUnlock()

	var all []domain.EuiccChannel
	seen := make(map[string]struct{})

	for _, drv := range drivers {
		if err := ctx.Err(); err != nil {
			return all, err
		}
		slots, err := drv.DiscoverSlots(ctx)
		if err != nil {
			continue
		}
		for _, ch := range slots {
			if _, exists := seen[ch.ChannelID]; exists {
				continue
			}
			seen[ch.ChannelID] = struct{}{}
			all = append(all, ch)
		}
	}
	if all == nil {
		all = []domain.EuiccChannel{}
	}
	sort.SliceStable(all, func(i, j int) bool {
		return all[i].Available && !all[j].Available
	})
	return all, nil
}

// CompatibilityCheck probes every registered APDUDriver and aggregates structured compatibility reports.
func (m *Manager) CompatibilityCheck(ctx context.Context) ([]domain.CompatibilityReport, error) {
	aids := m.GetCustomISDRs()
	m.mu.RLock()
	drivers := append([]APDUDriver(nil), m.drivers...)
	m.mu.RUnlock()

	var reports []domain.CompatibilityReport
	for _, drv := range drivers {
		if err := ctx.Err(); err != nil {
			return reports, err
		}
		reps, err := drv.CompatibilityCheck(ctx, aids)
		if err != nil {
			reports = append(reports, domain.CompatibilityReport{
				Driver:    drv.Name(),
				Target:    drv.Name(),
				Available: false,
				Supported: false,
				Reason:    err.Error(),
			})
			continue
		}
		reports = append(reports, reps...)
	}
	if reports == nil {
		reports = []domain.CompatibilityReport{}
	}
	return reports, nil
}

func (m *Manager) lockForChip(lockKey string) func() {
	m.chipLocksMu.Lock()
	mu, ok := m.chipLocks[lockKey]
	if !ok {
		mu = &sync.Mutex{}
		m.chipLocks[lockKey] = mu
	}
	m.chipLocksMu.Unlock()

	mu.Lock()
	return mu.Unlock
}

// FindChannel locates a discovered EuiccChannel and its owning APDUDriver by channelID.
func (m *Manager) FindChannel(ctx context.Context, channelID string) (domain.EuiccChannel, APDUDriver, error) {
	channelID = strings.TrimSpace(channelID)
	if channelID == "" {
		return domain.EuiccChannel{}, nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "channelId is required")
	}

	m.mu.RLock()
	drivers := append([]APDUDriver(nil), m.drivers...)
	m.mu.RUnlock()

	for _, drv := range drivers {
		slots, err := drv.DiscoverSlots(ctx)
		if err != nil {
			continue
		}
		for _, ch := range slots {
			if ch.ChannelID == channelID {
				return ch, drv, nil
			}
		}
	}
	return domain.EuiccChannel{}, nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound,
		fmt.Sprintf("eUICC channel %q not found", channelID))
}

// OpenISDR acquires a per-chip lock, iterates the configured ISD-R AID fallback list until an ISD-R
// applet selects cleanly, records the SELECT trace, and returns a traced LogicalChannel.
func (m *Manager) OpenISDR(ctx context.Context, channelID string) (LogicalChannel, domain.EuiccChannel, error) {
	chMeta, drv, err := m.FindChannel(ctx, channelID)
	if err != nil {
		return nil, domain.EuiccChannel{}, err
	}
	if !chMeta.Available {
		msg := chMeta.StatusMessage
		if msg == "" {
			msg = fmt.Sprintf("eUICC channel %q is unavailable", channelID)
		}
		return nil, chMeta, domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, msg)
	}

	// Lock by physical slot + driver (or EID if known) so MEP ports sharing one physical chip serialize APDUs safely.
	lockKey := fmt.Sprintf("%s:slot-%d:port-%d", drv.Name(), chMeta.SlotID, chMeta.PortID)
	if chMeta.EID != "" {
		lockKey = "eid:" + chMeta.EID
	}
	unlock := m.lockForChip(lockKey)

	aids := m.GetCustomISDRs()
	// If channel already discovered a working ISDRAID, try it first while keeping fallback order.
	if chMeta.ISDRAID != "" {
		ordered := []string{chMeta.ISDRAID}
		for _, a := range aids {
			if !strings.EqualFold(a, chMeta.ISDRAID) {
				ordered = append(ordered, a)
			}
		}
		aids = ordered
	}

	var lastErr error
	for _, aidHex := range aids {
		_, aidBytes, parseErr := ParseValidateAID(aidHex)
		if parseErr != nil {
			lastErr = parseErr
			continue
		}
		start := time.Now()
		selPreview := append([]byte{0x00, insSelect, 0x04, 0x00, byte(len(aidBytes))}, aidBytes...)
		lch, openErr := drv.OpenChannel(ctx, channelID, aidBytes)
		dur := time.Since(start)
		if openErr != nil {
			sw1, sw2 := byte(0), byte(0)
			if appErr, ok := openErr.(*domain.AppError); ok {
				sw1, sw2 = appErr.SW1, appErr.SW2
			}
			m.trace.RecordExchange(channelID, "OPEN ISD-R "+aidHex, selPreview, nil, sw1, sw2, dur, openErr)
			lastErr = openErr
			continue
		}
		m.trace.RecordExchange(channelID, "OPEN ISD-R "+aidHex, selPreview, lch.SelectResponse(), 0x90, 0x00, dur, nil)
		chMeta.ISDRAID = aidHex
		return wrapTracedChannel(lch, channelID, m.trace, unlock), chMeta, nil
	}

	unlock()
	if lastErr == nil {
		lastErr = domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "no ISD-R AID could be selected")
	}
	return nil, chMeta, lastErr
}

// RefreshSlot triggers a modem/UICC refresh on the target channel when supported by its driver.
func (m *Manager) RefreshSlot(ctx context.Context, channelID string) error {
	_, drv, err := m.FindChannel(ctx, channelID)
	if err != nil {
		return err
	}
	return drv.RefreshSlot(ctx, channelID)
}
