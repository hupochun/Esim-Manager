package apdu

import (
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"esim-manager/internal/domain"
)

const DefaultTraceBufferCapacity = 1024

// TraceLogger is a thread-safe bounded ring buffer capturing ISO 7816-4 APDU exchanges.
type TraceLogger struct {
	mu       sync.RWMutex
	capacity int
	entries  []domain.APDUTraceEntry
	head     int
	count    int
}

// NewTraceLogger constructs a ring-buffer APDU trace logger with the given capacity.
func NewTraceLogger(capacity int) *TraceLogger {
	if capacity <= 0 {
		capacity = DefaultTraceBufferCapacity
	}
	return &TraceLogger{
		capacity: capacity,
		entries:  make([]domain.APDUTraceEntry, capacity),
	}
}

// Record appends an APDU exchange entry into the ring buffer, overwriting the oldest entry when full.
func (l *TraceLogger) Record(entry domain.APDUTraceEntry) {
	if l == nil {
		return
	}
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	entry.CommandHex = strings.ToUpper(strings.TrimSpace(entry.CommandHex))
	entry.ResponseHex = strings.ToUpper(strings.TrimSpace(entry.ResponseHex))
	if entry.SW == "" && (entry.SW1 != 0 || entry.SW2 != 0 || entry.Error == "") {
		entry.SW = fmt.Sprintf("%02X%02X", entry.SW1, entry.SW2)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	idx := (l.head + l.count) % l.capacity
	if l.count < l.capacity {
		l.entries[idx] = entry
		l.count++
	} else {
		l.entries[l.head] = entry
		l.head = (l.head + 1) % l.capacity
	}
}

// RecordExchange formats raw command/response bytes and timing into an APDUTraceEntry.
func (l *TraceLogger) RecordExchange(
	channelID, label string,
	cmd, resp []byte,
	sw1, sw2 byte,
	dur time.Duration,
	err error,
) {
	if l == nil {
		return
	}
	var errStr string
	if err != nil {
		errStr = err.Error()
	}
	var swStr string
	if sw1 != 0 || sw2 != 0 || err == nil {
		swStr = fmt.Sprintf("%02X%02X", sw1, sw2)
	}
	l.Record(domain.APDUTraceEntry{
		Timestamp:   time.Now().UTC(),
		ChannelID:   channelID,
		Label:       label,
		CommandHex:  strings.ToUpper(hex.EncodeToString(cmd)),
		ResponseHex: strings.ToUpper(hex.EncodeToString(resp)),
		SW1:         sw1,
		SW2:         sw2,
		SW:          swStr,
		DurationMs:  dur.Milliseconds(),
		Error:       errStr,
	})
}

// List returns up to limit recent APDUTraceEntry records in chronological order.
// When channelID is non-empty, only entries for that channelID are returned.
func (l *TraceLogger) List(channelID string, limit int) []domain.APDUTraceEntry {
	if l == nil {
		return nil
	}
	if limit <= 0 {
		limit = 200
	}
	filterCh := strings.TrimSpace(channelID)

	l.mu.RLock()
	defer l.mu.RUnlock()

	if l.count == 0 {
		return []domain.APDUTraceEntry{}
	}

	matched := make([]domain.APDUTraceEntry, 0, min(l.count, limit))
	// Walk backwards from newest to collect up to limit matching items, then reverse to chronological order.
	for i := l.count - 1; i >= 0 && len(matched) < limit; i-- {
		idx := (l.head + i) % l.capacity
		e := l.entries[idx]
		if filterCh != "" && e.ChannelID != filterCh {
			continue
		}
		matched = append(matched, e)
	}

	for i, j := 0, len(matched)-1; i < j; i, j = i+1, j-1 {
		matched[i], matched[j] = matched[j], matched[i]
	}
	return matched
}

// Clear empties all recorded APDU trace entries.
func (l *TraceLogger) Clear() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	clear(l.entries)
	l.head = 0
	l.count = 0
}
