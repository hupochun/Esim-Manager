package domain

import "context"

type SMSBox string

const (
	SMSBoxAll    SMSBox = "all"
	SMSBoxInbox  SMSBox = "inbox"
	SMSBoxSent   SMSBox = "sent"
	SMSBoxDraft  SMSBox = "draft"
	SMSBoxOutbox SMSBox = "outbox"
	SMSBoxFailed SMSBox = "failed"
	SMSBoxQueued SMSBox = "queued"
)

// Android Telephony.TextBasedSmsColumns type integer values.
const (
	SMSTypeInbox  = 1
	SMSTypeSent   = 2
	SMSTypeDraft  = 3
	SMSTypeOutbox = 4
	SMSTypeFailed = 5
	SMSTypeQueued = 6
)

// Android Telephony.TextBasedSmsColumns status integer values.
const (
	SMSStatusNone      = -1
	SMSStatusComplete  = 0
	SMSStatusPending   = 32
	SMSStatusPending64 = 64
	SMSStatusFailed    = 128
)

// SMSBoxFromType maps Android SMS type integers to SMSBox constants.
func SMSBoxFromType(t int) SMSBox {
	switch t {
	case SMSTypeInbox:
		return SMSBoxInbox
	case SMSTypeSent:
		return SMSBoxSent
	case SMSTypeDraft:
		return SMSBoxDraft
	case SMSTypeOutbox:
		return SMSBoxOutbox
	case SMSTypeFailed:
		return SMSBoxFailed
	case SMSTypeQueued:
		return SMSBoxQueued
	default:
		return SMSBoxAll
	}
}

// SMSTypeFromBox maps an SMSBox to Android's SMS type integer.
func SMSTypeFromBox(box SMSBox) (int, bool) {
	switch box {
	case SMSBoxInbox:
		return SMSTypeInbox, true
	case SMSBoxSent:
		return SMSTypeSent, true
	case SMSBoxDraft:
		return SMSTypeDraft, true
	case SMSBoxOutbox:
		return SMSTypeOutbox, true
	case SMSBoxFailed:
		return SMSTypeFailed, true
	case SMSBoxQueued:
		return SMSTypeQueued, true
	default:
		return 0, false
	}
}

type SIMSubscription struct {
	SubID       int    `json:"subId"`
	SlotIndex   int    `json:"slotIndex"`
	DisplayName string `json:"displayName"`
	CarrierName string `json:"carrierName"`
	Number      string `json:"number,omitempty"`
	ICCID       string `json:"iccid,omitempty"`
	MCCMNC      string `json:"mccMnc,omitempty"`
	IsEmbedded  bool   `json:"isEmbedded"`
	IsActive    bool   `json:"isActive"`
}

type SMSConversation struct {
	ThreadID     int64  `json:"threadId"`
	Address      string `json:"address"`
	ContactName  string `json:"contactName,omitempty"`
	Snippet      string `json:"snippet"`
	Date         int64  `json:"date"`
	MessageCount int    `json:"messageCount"`
	UnreadCount  int    `json:"unreadCount"`
	SubID        int    `json:"subId"`
}

type SMSMessage struct {
	ID            int64  `json:"id"`
	ThreadID      int64  `json:"threadId"`
	Address       string `json:"address"`
	Date          int64  `json:"date"`
	DateSent      int64  `json:"dateSent"`
	Read          bool   `json:"read"`
	Seen          bool   `json:"seen"`
	Type          int    `json:"type"`
	Box           SMSBox `json:"box"`
	Status        int    `json:"status"`
	Body          string `json:"body"`
	Subject       string `json:"subject,omitempty"`
	ServiceCenter string `json:"serviceCenter,omitempty"`
	SubID         int    `json:"subId"`
	Locked        bool   `json:"locked"`
	ErrorCode     int    `json:"errorCode,omitempty"`
}

type ConversationFilter struct {
	Query  string `json:"q,omitempty"`
	SubID  *int   `json:"subId,omitempty"`
	Limit  int    `json:"limit"`
	Offset int    `json:"offset"`
}

type MessageFilter struct {
	Box      SMSBox `json:"box,omitempty"`
	ThreadID *int64 `json:"threadId,omitempty"`
	SubID    *int   `json:"subId,omitempty"`
	Read     *bool  `json:"read,omitempty"`
	Address  string `json:"address,omitempty"`
	Query    string `json:"q,omitempty"`
	DateFrom *int64 `json:"dateFrom,omitempty"`
	DateTo   *int64 `json:"dateTo,omitempty"`
	Limit    int    `json:"limit"`
	Offset   int    `json:"offset"`
}

type ConversationPage struct {
	Items  []SMSConversation `json:"items"`
	Total  int               `json:"total"`
	Limit  int               `json:"limit"`
	Offset int               `json:"offset"`
}

type MessagePage struct {
	Items  []SMSMessage `json:"items"`
	Total  int          `json:"total"`
	Limit  int          `json:"limit"`
	Offset int          `json:"offset"`
}

type SMSSegmentInfo struct {
	Encoding        string `json:"encoding"` // "GSM7" or "UCS2"
	CharCount       int    `json:"charCount"`
	SegmentCount    int    `json:"segmentCount"`
	PerSegmentLimit int    `json:"perSegmentLimit"`
	SingleLimit     int    `json:"singleLimit"`
	Remaining       int    `json:"remaining"`
}

type SendSMSRequest struct {
	To                    string `json:"to"`
	Body                  string `json:"body"`
	SubID                 *int   `json:"subId,omitempty"`
	RequestDeliveryReport bool   `json:"requestDeliveryReport,omitempty"`
}

// SmsService manages Android SMS subscriptions, conversations, messages, and sending.
type SmsService interface {
	ListSIMs(ctx context.Context) ([]SIMSubscription, error)
	ListConversations(ctx context.Context, filter ConversationFilter) (*ConversationPage, error)
	ListMessages(ctx context.Context, filter MessageFilter) (*MessagePage, error)
	GetThreadMessages(ctx context.Context, threadID int64, limit, offset int) (*MessagePage, error)
	ComputeSegments(body string) SMSSegmentInfo
	SendSMS(ctx context.Context, req SendSMSRequest) (*SMSMessage, error)
	MarkRead(ctx context.Context, messageID int64, read bool) error
	MarkThreadRead(ctx context.Context, threadID int64, read bool) error
	DeleteMessage(ctx context.Context, messageID int64) error
	DeleteThread(ctx context.Context, threadID int64) (int64, error)
}
