package domain

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

const (
	TopicEuiccDownloadProgress     = "euicc.download.progress"
	TopicEuiccProfilesChanged      = "euicc.profiles.changed"
	TopicEuiccNotificationsChanged = "euicc.notifications.changed"
	TopicSmsReceived               = "sms.received"
	TopicSmsStatus                 = "sms.status"
	TopicCallState                 = "call.state"
	TopicCallIncoming              = "call.incoming"
	TopicCallHistoryChanged        = "call.history.changed"
	TopicSystemStatus              = "system.status"
)

// Event is the canonical envelope emitted over WebSocket / SSE.
type Event struct {
	ID        string    `json:"id"`
	Topic     string    `json:"topic"`
	Timestamp time.Time `json:"timestamp"`
	Data      any       `json:"data"`
}

// DownloadProgressEvent reports SGP.22 download/install stages.
type DownloadProgressEvent struct {
	SessionID string `json:"sessionId"`
	ChannelID string `json:"channelId"`
	Stage     string `json:"stage"`
	Progress  int    `json:"progress"`
	Message   string `json:"message,omitempty"`
	ICCID     string `json:"iccid,omitempty"`
	Error     string `json:"error,omitempty"`
}

// ProfilesChangedEvent reports eUICC profile state mutations.
type ProfilesChangedEvent struct {
	ChannelID string `json:"channelId"`
	Action    string `json:"action"`
	ICCID     string `json:"iccid,omitempty"`
}

// NotificationsChangedEvent reports eUICC notification queue changes.
type NotificationsChangedEvent struct {
	ChannelID string `json:"channelId"`
	Action    string `json:"action"`
	SeqNumber uint64 `json:"seqNumber,omitempty"`
}

// SMSStatusEvent reports outbound SMS dispatch or delivery status changes.
type SMSStatusEvent struct {
	MessageID int64  `json:"messageId"`
	ThreadID  int64  `json:"threadId"`
	SubID     int    `json:"subId"`
	Status    string `json:"status"`
	ErrorCode int    `json:"errorCode,omitempty"`
	Message   string `json:"message,omitempty"`
}

// CallStateEvent reports call state transitions.
type CallStateEvent struct {
	Call          CallInfo  `json:"call"`
	PreviousState CallState `json:"previousState,omitempty"`
}

// EventBus distributes domain events to live subscribers.
type EventBus interface {
	Publish(evt Event)
	Subscribe() (<-chan Event, func())
}

type subscriber struct {
	id uint64
	ch chan Event
}

// InMemoryEventBus is a thread-safe, non-blocking bounded fan-out EventBus.
type InMemoryEventBus struct {
	mu         sync.RWMutex
	bufferSize int
	nextID     atomic.Uint64
	eventSeq   atomic.Uint64
	dropped    atomic.Uint64
	subs       map[uint64]*subscriber
}

// NewInMemoryEventBus creates a bounded fan-out EventBus (defaults to 64 slots per subscriber).
func NewInMemoryEventBus(bufferSize int) *InMemoryEventBus {
	if bufferSize <= 0 {
		bufferSize = 64
	}
	return &InMemoryEventBus{
		bufferSize: bufferSize,
		subs:       make(map[uint64]*subscriber),
	}
}

// Publish dispatches evt to all subscribers without blocking on slow consumers.
func (b *InMemoryEventBus) Publish(evt Event) {
	if b == nil {
		return
	}
	if evt.ID == "" {
		seq := b.eventSeq.Add(1)
		evt.ID = fmt.Sprintf("evt-%d", seq)
	}
	if evt.Timestamp.IsZero() {
		evt.Timestamp = time.Now().UTC()
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	for _, sub := range b.subs {
		select {
		case sub.ch <- evt:
		default:
			b.dropped.Add(1)
		}
	}
}

// Subscribe registers a buffered event channel and returns an idempotent unsubscribe function.
func (b *InMemoryEventBus) Subscribe() (<-chan Event, func()) {
	id := b.nextID.Add(1)
	sub := &subscriber{
		id: id,
		ch: make(chan Event, b.bufferSize),
	}

	b.mu.Lock()
	b.subs[id] = sub
	b.mu.Unlock()

	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			b.mu.Lock()
			if existing, ok := b.subs[id]; ok {
				delete(b.subs, id)
				close(existing.ch)
			}
			b.mu.Unlock()
		})
	}
	return sub.ch, unsubscribe
}

// SubscriberCount returns the number of active subscribers.
func (b *InMemoryEventBus) SubscriberCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.subs)
}

// DroppedCount returns the total number of events dropped due to full subscriber buffers.
func (b *InMemoryEventBus) DroppedCount() uint64 {
	return b.dropped.Load()
}
