package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"esim-manager/internal/domain"
)

// fakeEuiccService implements domain.EuiccService for server tests.
type fakeEuiccService struct {
	mu                     sync.Mutex
	defaultDP              string
	customISDRs            []string
	autoSendNotif          bool
	autoDeleteNotifAfter   bool
	autoNotifPolicyUpdated bool
	nicknames              map[string]string
	sessions               map[string]*domain.DownloadSession
	bus                    domain.EventBus
}

func (f *fakeEuiccService) SetAutoNotificationPolicy(autoSend, autoDeleteAfterSend bool) {
	f.mu.Lock()
	f.autoSendNotif = autoSend
	f.autoDeleteNotifAfter = autoDeleteAfterSend
	f.autoNotifPolicyUpdated = true
	f.mu.Unlock()
}

func newFakeEuiccService(bus domain.EventBus) *fakeEuiccService {
	return &fakeEuiccService{
		defaultDP:   "smdp.gsma.example.com",
		customISDRs: []string{domain.StandardISDRAID},
		nicknames:   make(map[string]string),
		sessions:    make(map[string]*domain.DownloadSession),
		bus:         bus,
	}
}

func (f *fakeEuiccService) ListChannels(_ context.Context) ([]domain.EuiccChannel, error) {
	return []domain.EuiccChannel{
		{
			ChannelID:    "slot-0",
			Label:        "Internal eUICC",
			Driver:       "qmi-uim-mock",
			SlotID:       0,
			PortID:       0,
			IsInternal:   true,
			MEPSupported: true,
			EID:          "89049032001001234500012345678901",
			Available:    true,
		},
	}, nil
}

func (f *fakeEuiccService) CompatibilityCheck(_ context.Context) ([]domain.CompatibilityReport, error) {
	return []domain.CompatibilityReport{
		{
			Driver:    "qmi-uim-mock",
			Target:    "slot-0",
			Available: true,
			Supported: true,
			ChannelID: "slot-0",
			EID:       "89049032001001234500012345678901",
			Checks: []domain.CompatibilityCheckItem{
				{Name: "ISDR_SELECT", Passed: true},
			},
		},
	}, nil
}

func (f *fakeEuiccService) GetChipInfo(_ context.Context, channelID string) (*domain.ChipInfo, error) {
	if channelID != "slot-0" {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "channel not found")
	}
	f.mu.Lock()
	dp := f.defaultDP
	f.mu.Unlock()
	return &domain.ChipInfo{
		ChannelID:        "slot-0",
		EID:              "89049032001001234500012345678901",
		DefaultDPAddress: dp,
		RootDSAddress:    "smds.gsma.example.com",
		EUICCInfo1:       &domain.EUICCInfo1{SVN: "2.2.2"},
		EUICCInfo2:       &domain.EUICCInfo2{ProfileVersion: "2.2.2", SVN: "2.2.2", FirmwareVersion: "4.0.0"},
		Ports:            []domain.EuiccPortInfo{{PortID: 0, Active: true, SlotIndex: 0}},
	}, nil
}

func (f *fakeEuiccService) SetDefaultDPAddress(_ context.Context, channelID, smdp string) error {
	if channelID != "slot-0" {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "channel not found")
	}
	f.mu.Lock()
	f.defaultDP = smdp
	f.mu.Unlock()
	return nil
}

func (f *fakeEuiccService) ListProfiles(_ context.Context, channelID string, includeUnfiltered bool) ([]domain.ProfileInfo, error) {
	if channelID != "slot-0" {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "channel not found")
	}
	f.mu.Lock()
	nick := f.nicknames["8901260000000000001"]
	f.mu.Unlock()

	out := []domain.ProfileInfo{
		{
			ICCID:               "8901260000000000001",
			ISDPAID:             "A0000005591010FFFFFFFF8900001001",
			ProfileState:        domain.ProfileStateEnabled,
			ProfileNickname:     nick,
			ServiceProviderName: "Carrier Alpha",
			ProfileName:         "Primary",
			ProfileClass:        domain.ProfileClassOperational,
		},
	}
	if includeUnfiltered {
		out = append(out, domain.ProfileInfo{
			ICCID:               "8901260000000000099",
			ISDPAID:             "A0000005591010FFFFFFFF8900001099",
			ProfileState:        domain.ProfileStateDisabled,
			ServiceProviderName: "GSMA Test",
			ProfileName:         "Test Profile",
			ProfileClass:        domain.ProfileClassTest,
		})
	}
	return out, nil
}

func (f *fakeEuiccService) ParseActivationCode(raw string) (*domain.ActivationCode, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToUpper(s), "LPA:1$") {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid activation code")
	}
	parts := strings.Split(s[6:], "$")
	if len(parts) < 2 || parts[0] == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "malformed activation code")
	}
	cc := len(parts) >= 4 && parts[3] == "1"
	return &domain.ActivationCode{
		Raw:                      s,
		Format:                   "1",
		SMDPAddress:              parts[0],
		MatchingID:               parts[1],
		ConfirmationCodeRequired: cc,
	}, nil
}

func (f *fakeEuiccService) InitiateDownload(_ context.Context, channelID string, req domain.DownloadStartRequest) (*domain.DownloadSession, error) {
	if channelID != "slot-0" {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "channel not found")
	}
	if req.MatchingID == "SMDP-FAIL" {
		return nil, domain.NewSMDPError("8.2.6", "3.8", "refused by SM-DP+")
	}
	if req.MatchingID == "APDU-FAIL" {
		return nil, domain.NewAPDUError(0x6A, 0x82, "ISD-R file not found")
	}
	sess := &domain.DownloadSession{
		SessionID:     "sess-001",
		ChannelID:     channelID,
		TransactionID: "tx-001",
		SMDPAddress:   req.SMDPAddress,
		MatchingID:    req.MatchingID,
		CCRequired:    req.ConfirmationCodeRequired,
		State:         "awaiting_confirmation",
		CreatedAt:     time.Now().UTC(),
		ExpiresAt:     time.Now().Add(5 * time.Minute).UTC(),
	}
	f.mu.Lock()
	f.sessions[sess.SessionID] = sess
	f.mu.Unlock()
	if f.bus != nil {
		f.bus.Publish(domain.Event{
			Topic: domain.TopicEuiccDownloadProgress,
			Data: domain.DownloadProgressEvent{
				SessionID: sess.SessionID,
				ChannelID: channelID,
				Stage:     "authenticated",
				Progress:  40,
			},
		})
	}
	return sess, nil
}

func (f *fakeEuiccService) ConfirmDownload(_ context.Context, sessionID string, req domain.DownloadConfirmRequest) (*domain.DownloadResult, error) {
	f.mu.Lock()
	sess, ok := f.sessions[sessionID]
	if ok {
		delete(f.sessions, sessionID)
	}
	f.mu.Unlock()
	if !ok {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "session not found")
	}
	if !req.Confirm {
		return &domain.DownloadResult{SessionID: sessionID, ChannelID: sess.ChannelID, Status: "cancelled"}, nil
	}
	return &domain.DownloadResult{
		SessionID: sessionID,
		ChannelID: sess.ChannelID,
		ICCID:     "8901260000000000100",
		Status:    "installed",
	}, nil
}

func (f *fakeEuiccService) CancelDownload(_ context.Context, sessionID string, _ int) error {
	f.mu.Lock()
	_, ok := f.sessions[sessionID]
	delete(f.sessions, sessionID)
	f.mu.Unlock()
	if !ok {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "session not found")
	}
	return nil
}

func (f *fakeEuiccService) DiscoverSMDS(_ context.Context, channelID, _ string) ([]domain.SMDSEvent, error) {
	if channelID != "slot-0" {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "channel not found")
	}
	return []domain.SMDSEvent{
		{EventID: "EVT-1", RSPServerAddress: "smdp.example.com", MatchingID: "M-1"},
	}, nil
}

func (f *fakeEuiccService) EnableProfile(_ context.Context, channelID string, _ domain.ProfileTarget) error {
	if channelID != "slot-0" {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "channel not found")
	}
	return nil
}

func (f *fakeEuiccService) DisableProfile(_ context.Context, channelID string, req domain.ProfileTarget) error {
	if channelID != "slot-0" {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "channel not found")
	}
	if req.ICCID == "ppr1-locked" && !req.Force {
		return domain.NewError(domain.ErrPolicyViolation, domain.CodePPRDisallowed, "PPR1 disallows disable")
	}
	return nil
}

func (f *fakeEuiccService) DeleteProfile(_ context.Context, channelID, iccid string) error {
	if channelID != "slot-0" {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "channel not found")
	}
	if iccid == "enabled-profile" {
		return domain.NewError(domain.ErrConflict, domain.CodeConflict, "must disable profile before delete")
	}
	return nil
}

func (f *fakeEuiccService) SetNickname(_ context.Context, channelID, iccid, nickname string) error {
	if channelID != "slot-0" {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "channel not found")
	}
	f.mu.Lock()
	f.nicknames[iccid] = nickname
	f.mu.Unlock()
	return nil
}

func (f *fakeEuiccService) ListNotifications(_ context.Context, channelID, _ string) ([]domain.NotificationMeta, error) {
	if channelID != "slot-0" {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "channel not found")
	}
	return []domain.NotificationMeta{
		{SeqNumber: 1, ProfileManagementOperation: "install", NotificationAddress: "smdp.example.com"},
	}, nil
}

func (f *fakeEuiccService) ProcessNotification(_ context.Context, channelID string, seq uint64, _ bool) error {
	if channelID != "slot-0" || seq == 0 {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "notification not found")
	}
	return nil
}

func (f *fakeEuiccService) ProcessAllNotifications(_ context.Context, channelID string, removeAfter bool) (*domain.BatchNotificationResult, error) {
	if channelID != "slot-0" {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "channel not found")
	}
	removed := 0
	if removeAfter {
		removed = 1
	}
	return &domain.BatchNotificationResult{
		Total:     1,
		Succeeded: 1,
		Removed:   removed,
		Results:   []domain.NotificationProcessItem{{SeqNumber: 1, Success: true, Removed: removeAfter}},
	}, nil
}

func (f *fakeEuiccService) RemoveNotification(_ context.Context, channelID string, seq uint64) error {
	if channelID != "slot-0" || seq == 0 {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "notification not found")
	}
	return nil
}

func (f *fakeEuiccService) MemoryReset(_ context.Context, channelID string, req domain.MemoryResetRequest) error {
	if channelID != "slot-0" {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "channel not found")
	}
	if !strings.HasSuffix("89049032001001234500012345678901", req.ConfirmEIDSuffix) || len(req.ConfirmEIDSuffix) < 4 {
		return domain.NewError(domain.ErrForbidden, domain.CodeForbidden, "EID confirmation suffix mismatch")
	}
	return nil
}

func (f *fakeEuiccService) GetAPDULog(_ context.Context, channelID string, limit int) ([]domain.APDUTraceEntry, error) {
	if channelID != "slot-0" {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "channel not found")
	}
	if limit == 0 {
		return []domain.APDUTraceEntry{}, nil
	}
	return []domain.APDUTraceEntry{
		{Timestamp: time.Now().UTC(), ChannelID: channelID, CommandHex: "00A40400", ResponseHex: "9000", SW1: 0x90, SW2: 0x00, SW: "9000"},
	}, nil
}

func (f *fakeEuiccService) ExportDiagnostics(_ context.Context, channelID string) (*domain.DiagnosticBundle, error) {
	if channelID != "slot-0" {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "channel not found")
	}
	return &domain.DiagnosticBundle{GeneratedAt: time.Now().UTC()}, nil
}

func (f *fakeEuiccService) SetCustomISDRs(_ context.Context, aids []string) error {
	f.mu.Lock()
	f.customISDRs = append([]string(nil), aids...)
	f.mu.Unlock()
	return nil
}

func (f *fakeEuiccService) GetCustomISDRs(_ context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.customISDRs...), nil
}

// fakeSmsService implements domain.SmsService for server tests.
type fakeSmsService struct {
	mu     sync.Mutex
	nextID int64
	msgs   []domain.SMSMessage
	bus    domain.EventBus
}

func newFakeSmsService(bus domain.EventBus) *fakeSmsService {
	return &fakeSmsService{
		nextID: 2,
		msgs: []domain.SMSMessage{
			{ID: 1, ThreadID: 10, Address: "+15550101", Body: "Hello eSIM", Box: domain.SMSBoxInbox, Type: domain.SMSTypeInbox, SubID: 1},
		},
		bus: bus,
	}
}

func (f *fakeSmsService) ListSIMs(_ context.Context) ([]domain.SIMSubscription, error) {
	return []domain.SIMSubscription{
		{SubID: 1, SlotIndex: 0, DisplayName: "Carrier Alpha", CarrierName: "Alpha", IsEmbedded: true, IsActive: true},
	}, nil
}

func (f *fakeSmsService) ListConversations(_ context.Context, filter domain.ConversationFilter) (*domain.ConversationPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &domain.ConversationPage{
		Items:  []domain.SMSConversation{{ThreadID: 10, Address: "+15550101", Snippet: "Hello eSIM", MessageCount: len(f.msgs), SubID: 1}},
		Total:  1,
		Limit:  filter.Limit,
		Offset: filter.Offset,
	}, nil
}

func (f *fakeSmsService) ListMessages(_ context.Context, filter domain.MessageFilter) (*domain.MessagePage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var items []domain.SMSMessage
	for _, m := range f.msgs {
		if filter.Box != "" && filter.Box != domain.SMSBoxAll && m.Box != filter.Box {
			continue
		}
		items = append(items, m)
	}
	return &domain.MessagePage{Items: items, Total: len(items), Limit: filter.Limit, Offset: filter.Offset}, nil
}

func (f *fakeSmsService) GetThreadMessages(_ context.Context, threadID int64, limit, offset int) (*domain.MessagePage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var items []domain.SMSMessage
	for _, m := range f.msgs {
		if m.ThreadID == threadID {
			items = append(items, m)
		}
	}
	if len(items) == 0 {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "thread not found")
	}
	return &domain.MessagePage{Items: items, Total: len(items), Limit: limit, Offset: offset}, nil
}

func (f *fakeSmsService) ComputeSegments(body string) domain.SMSSegmentInfo {
	n := len([]rune(body))
	segs := 1
	if n == 0 {
		segs = 0
	} else if n > 160 {
		segs = (n + 152) / 153
	}
	return domain.SMSSegmentInfo{Encoding: "GSM7", CharCount: n, SegmentCount: segs, PerSegmentLimit: 160, SingleLimit: 160}
}

func (f *fakeSmsService) SendSMS(_ context.Context, req domain.SendSMSRequest) (*domain.SMSMessage, error) {
	f.mu.Lock()
	id := f.nextID
	f.nextID++
	sub := 1
	if req.SubID != nil {
		sub = *req.SubID
	}
	msg := domain.SMSMessage{
		ID:       id,
		ThreadID: 10,
		Address:  req.To,
		Body:     req.Body,
		Box:      domain.SMSBoxSent,
		Type:     domain.SMSTypeSent,
		Read:     true,
		Seen:     true,
		SubID:    sub,
	}
	f.msgs = append(f.msgs, msg)
	f.mu.Unlock()
	return &msg, nil
}

func (f *fakeSmsService) MarkRead(_ context.Context, id int64, read bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.msgs {
		if f.msgs[i].ID == id {
			f.msgs[i].Read = read
			return nil
		}
	}
	return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "message not found")
}

func (f *fakeSmsService) MarkThreadRead(_ context.Context, threadID int64, read bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	found := false
	for i := range f.msgs {
		if f.msgs[i].ThreadID == threadID {
			f.msgs[i].Read = read
			found = true
		}
	}
	if !found {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "thread not found")
	}
	return nil
}

func (f *fakeSmsService) DeleteMessage(_ context.Context, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.msgs {
		if f.msgs[i].ID == id {
			f.msgs = append(f.msgs[:i], f.msgs[i+1:]...)
			return nil
		}
	}
	return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "message not found")
}

func (f *fakeSmsService) DeleteThread(_ context.Context, threadID int64) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var kept []domain.SMSMessage
	var deleted int64
	for _, m := range f.msgs {
		if m.ThreadID == threadID {
			deleted++
		} else {
			kept = append(kept, m)
		}
	}
	if deleted == 0 {
		return 0, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "thread not found")
	}
	f.msgs = kept
	return deleted, nil
}

// fakeEchoAudioStream echoes uplink PCM frames back as downlink frames and emits an initial downlink greeting frame.
type fakeEchoAudioStream struct {
	callID   string
	ch       chan domain.AudioFrame
	closed   chan struct{}
	closeMux sync.Once
}

func newFakeEchoAudioStream(callID string) *fakeEchoAudioStream {
	s := &fakeEchoAudioStream{
		callID: callID,
		ch:     make(chan domain.AudioFrame, 16),
		closed: make(chan struct{}),
	}
	s.ch <- domain.AudioFrame{
		Type:      domain.AudioFrameTypeDownlink,
		Seq:       1,
		Timestamp: 160,
		Payload:   []byte{0x10, 0x00, 0x20, 0x00},
	}
	return s
}

func (s *fakeEchoAudioStream) CallID() string { return s.callID }
func (s *fakeEchoAudioStream) Format() domain.AudioCapabilities {
	return domain.AudioCapabilities{Supported: true, Driver: "mock-pcm16", SampleRateHz: 16000, Channels: 1, BitDepth: 16, FrameDurationMs: 20, Codec: "pcm_s16le"}
}

func (s *fakeEchoAudioStream) ReadFrame(ctx context.Context) (domain.AudioFrame, error) {
	select {
	case <-ctx.Done():
		return domain.AudioFrame{}, ctx.Err()
	case <-s.closed:
		return domain.AudioFrame{}, io.EOF
	case f := <-s.ch:
		return f, nil
	}
}

func (s *fakeEchoAudioStream) WriteFrame(ctx context.Context, frame domain.AudioFrame) error {
	echo := domain.AudioFrame{
		Type:      domain.AudioFrameTypeDownlink,
		Seq:       frame.Seq,
		Timestamp: frame.Timestamp,
		Payload:   append([]byte(nil), frame.Payload...),
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.closed:
		return io.EOF
	case s.ch <- echo:
		return nil
	}
}

func (s *fakeEchoAudioStream) Close() error {
	s.closeMux.Do(func() { close(s.closed) })
	return nil
}

// fakeCallService implements domain.CallService + mock simulation helpers.
type fakeCallService struct {
	mu          sync.Mutex
	isolatedHAL bool
	nextSeq     int
	calls       map[string]*domain.CallInfo
	history     []domain.CallHistoryEntry
	bus         domain.EventBus
}

func newFakeCallService(bus domain.EventBus) *fakeCallService {
	return &fakeCallService{
		nextSeq: 1,
		calls:   make(map[string]*domain.CallInfo),
		history: []domain.CallHistoryEntry{
			{ID: 1, Number: "+15551000", Type: domain.CallHistoryIncoming, TypeLabel: "incoming", Duration: 30, SubID: 1},
		},
		bus: bus,
	}
}

func (f *fakeCallService) setIsolatedHAL(v bool) {
	f.mu.Lock()
	f.isolatedHAL = v
	f.mu.Unlock()
}

func (f *fakeCallService) GetActiveCalls(_ context.Context) ([]domain.CallInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []domain.CallInfo
	for _, c := range f.calls {
		if c.State != domain.CallStateDisconnected {
			out = append(out, *c)
		}
	}
	return out, nil
}

func (f *fakeCallService) GetHistory(_ context.Context, filter domain.CallHistoryFilter) (*domain.CallHistoryPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var items []domain.CallHistoryEntry
	for _, h := range f.history {
		if filter.Type != nil && h.Type != *filter.Type {
			continue
		}
		items = append(items, h)
	}
	return &domain.CallHistoryPage{Items: items, Total: len(items), Limit: filter.Limit, Offset: filter.Offset}, nil
}

func (f *fakeCallService) DeleteHistory(_ context.Context, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.history {
		if f.history[i].ID == id {
			f.history = append(f.history[:i], f.history[i+1:]...)
			return nil
		}
	}
	return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "history entry not found")
}

func (f *fakeCallService) Dial(_ context.Context, req domain.DialRequest) (*domain.CallInfo, error) {
	f.mu.Lock()
	id := fmt.Sprintf("call-%d", f.nextSeq)
	f.nextSeq++
	sub := 1
	if req.SubID != nil {
		sub = *req.SubID
	}
	c := &domain.CallInfo{
		CallID:    id,
		Direction: domain.CallDirectionOutgoing,
		Number:    req.Number,
		State:     domain.CallStateDialingOutgoing,
		SubID:     sub,
		StartedAt: time.Now().UTC(),
	}
	f.calls[id] = c
	cp := *c
	f.mu.Unlock()
	if f.bus != nil {
		f.bus.Publish(domain.Event{Topic: domain.TopicCallState, Data: cp})
	}
	return &cp, nil
}

func (f *fakeCallService) Answer(_ context.Context, callID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.calls[callID]
	if !ok {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "call not found")
	}
	now := time.Now().UTC()
	c.State = domain.CallStateActive
	c.ConnectedAt = &now
	return nil
}

func (f *fakeCallService) Hangup(_ context.Context, callID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.calls[callID]
	if !ok {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "call not found")
	}
	c.State = domain.CallStateDisconnected
	return nil
}

func (f *fakeCallService) SendDTMF(_ context.Context, callID, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.calls[callID]; !ok {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "call not found")
	}
	return nil
}

func (f *fakeCallService) Control(_ context.Context, callID string, req domain.CallControlRequest) (*domain.CallInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.calls[callID]
	if !ok {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "call not found")
	}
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
	cp := *c
	return &cp, nil
}

func (f *fakeCallService) GetAudioCapabilities(_ context.Context) (*domain.AudioCapabilities, error) {
	f.mu.Lock()
	iso := f.isolatedHAL
	f.mu.Unlock()
	if iso {
		return &domain.AudioCapabilities{
			Supported:   false,
			Driver:      "none",
			Reason:      string(domain.CodeHALVoicePathIsolated),
			ControlOnly: true,
		}, nil
	}
	return &domain.AudioCapabilities{
		Supported:       true,
		Driver:          "mock-pcm16",
		SampleRateHz:    16000,
		Channels:        1,
		BitDepth:        16,
		FrameDurationMs: 20,
		Codec:           "pcm_s16le",
	}, nil
}

func (f *fakeCallService) OpenAudioSession(_ context.Context, callID string) (domain.AudioStream, error) {
	f.mu.Lock()
	iso := f.isolatedHAL
	c, ok := f.calls[callID]
	f.mu.Unlock()
	if iso {
		return nil, domain.NewError(domain.ErrUnsupportedHAL, domain.CodeHALVoicePathIsolated, "voice path isolated by vendor HAL")
	}
	if !ok {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "call not found")
	}
	if c.State == domain.CallStateDisconnected {
		return nil, domain.NewError(domain.ErrConflict, domain.CodeConflict, "call disconnected")
	}
	return newFakeEchoAudioStream(callID), nil
}

// fakeMockControl implements domain.MockControlService for server tests.
type fakeMockControl struct {
	sms   *fakeSmsService
	calls *fakeCallService
	bus   domain.EventBus
}

func (m *fakeMockControl) SimulateIncomingSMS(_ context.Context, req domain.SimulateSMSRequest) (*domain.SMSMessage, error) {
	m.sms.mu.Lock()
	id := m.sms.nextID
	m.sms.nextID++
	sub := 1
	if req.SubID != nil {
		sub = *req.SubID
	}
	msg := domain.SMSMessage{
		ID:       id,
		ThreadID: 10,
		Address:  req.From,
		Body:     req.Body,
		Box:      domain.SMSBoxInbox,
		Type:     domain.SMSTypeInbox,
		SubID:    sub,
	}
	m.sms.msgs = append(m.sms.msgs, msg)
	m.sms.mu.Unlock()
	if m.bus != nil {
		m.bus.Publish(domain.Event{Topic: domain.TopicSmsReceived, Data: msg})
	}
	return &msg, nil
}

func (m *fakeMockControl) SimulateIncomingCall(_ context.Context, req domain.SimulateCallRequest) (*domain.CallInfo, error) {
	m.calls.mu.Lock()
	id := fmt.Sprintf("call-%d", m.calls.nextSeq)
	m.calls.nextSeq++
	sub := 1
	if req.SubID != nil {
		sub = *req.SubID
	}
	c := &domain.CallInfo{
		CallID:    id,
		Direction: domain.CallDirectionIncoming,
		Number:    req.Number,
		State:     domain.CallStateRingingIncoming,
		SubID:     sub,
		StartedAt: time.Now().UTC(),
	}
	m.calls.calls[id] = c
	cp := *c
	m.calls.mu.Unlock()
	if m.bus != nil {
		m.bus.Publish(domain.Event{Topic: domain.TopicCallIncoming, Data: cp})
	}
	return &cp, nil
}

func (m *fakeMockControl) SimulateRemoteAnswer(_ context.Context, callID string) (*domain.CallInfo, error) {
	m.calls.mu.Lock()
	defer m.calls.mu.Unlock()
	c, ok := m.calls.calls[callID]
	if !ok {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "call not found")
	}
	now := time.Now().UTC()
	c.State = domain.CallStateActive
	c.ConnectedAt = &now
	cp := *c
	if m.bus != nil {
		m.bus.Publish(domain.Event{Topic: domain.TopicCallState, Data: cp})
	}
	return &cp, nil
}

func (m *fakeMockControl) SimulateRemoteHangup(_ context.Context, callID string) (*domain.CallInfo, error) {
	m.calls.mu.Lock()
	defer m.calls.mu.Unlock()
	c, ok := m.calls.calls[callID]
	if !ok {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "call not found")
	}
	c.State = domain.CallStateDisconnected
	cp := *c
	if m.bus != nil {
		m.bus.Publish(domain.Event{Topic: domain.TopicCallState, Data: cp})
	}
	return &cp, nil
}

// testWSClient is a minimal RFC 6455 client for testing ws.go and server WS endpoints over TCP/TLS.
type testWSClient struct {
	conn net.Conn
	br   *bufio.Reader
}

func dialTestWS(wsURL string, headers http.Header) (*testWSClient, int, http.Header, error) {
	u, err := url.Parse(wsURL)
	if err != nil {
		return nil, 0, nil, err
	}
	var conn net.Conn
	if u.Scheme == "wss" {
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", u.Host, &tls.Config{InsecureSkipVerify: true})
	} else {
		conn, err = net.DialTimeout("tcp", u.Host, 5*time.Second)
	}
	if err != nil {
		return nil, 0, nil, err
	}

	var keyRaw [16]byte
	_, _ = rand.Read(keyRaw[:])
	secKey := base64.StdEncoding.EncodeToString(keyRaw[:])

	reqURI := u.RequestURI()
	var sb strings.Builder
	fmt.Fprintf(&sb, "GET %s HTTP/1.1\r\n", reqURI)
	fmt.Fprintf(&sb, "Host: %s\r\n", u.Host)
	sb.WriteString("Upgrade: websocket\r\n")
	sb.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&sb, "Sec-WebSocket-Key: %s\r\n", secKey)
	sb.WriteString("Sec-WebSocket-Version: 13\r\n")
	for k, vals := range headers {
		for _, v := range vals {
			fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
		}
	}
	sb.WriteString("\r\n")

	if _, err := conn.Write([]byte(sb.String())); err != nil {
		_ = conn.Close()
		return nil, 0, nil, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, 0, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, resp.StatusCode, resp.Header, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != ComputeWebSocketAccept(secKey) {
		_ = conn.Close()
		return nil, resp.StatusCode, resp.Header, fmt.Errorf("bad Sec-WebSocket-Accept %q", got)
	}
	return &testWSClient{conn: conn, br: br}, resp.StatusCode, resp.Header, nil
}

func (c *testWSClient) writeMaskedFrame(fin bool, opcode byte, payload []byte) error {
	var hdr []byte
	b0 := opcode & 0x0F
	if fin {
		b0 |= 0x80
	}
	hdr = append(hdr, b0)

	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n <= 65535:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 0x80|127)
		hdr = append(hdr, ext[:]...)
	}

	var mask [4]byte
	_, _ = rand.Read(mask[:])
	hdr = append(hdr, mask[:]...)

	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ mask[i&3]
	}

	buf := append(hdr, masked...)
	_, err := c.conn.Write(buf)
	return err
}

func (c *testWSClient) readServerFrame(timeout time.Duration) (byte, []byte, error) {
	if timeout > 0 {
		_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = c.conn.SetReadDeadline(time.Time{}) }()
	}
	var hdr [2]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return 0, nil, err
	}
	opcode := hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0
	if masked {
		return 0, nil, fmt.Errorf("server sent masked frame")
	}
	length := int64(hdr[1] & 0x7F)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return 0, nil, err
		}
		length = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return 0, nil, err
		}
		length = int64(binary.BigEndian.Uint64(ext[:]))
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return 0, nil, err
		}
	}
	return opcode, payload, nil
}

func (c *testWSClient) readJSON(timeout time.Duration, dst any) error {
	for {
		op, payload, err := c.readServerFrame(timeout)
		if err != nil {
			return err
		}
		if op == WSOpcodePing {
			_ = c.writeMaskedFrame(true, WSOpcodePong, payload)
			continue
		}
		if op == WSOpcodeClose {
			code := uint16(1005)
			if len(payload) >= 2 {
				code = binary.BigEndian.Uint16(payload[:2])
			}
			return &WSCloseError{Code: code, Reason: string(payload[min(2, len(payload)):])}
		}
		if op != WSOpcodeText {
			return fmt.Errorf("expected text frame, got 0x%x", op)
		}
		return json.Unmarshal(payload, dst)
	}
}

func (c *testWSClient) close() {
	_ = c.writeMaskedFrame(true, WSOpcodeClose, FormatClosePayload(WSCloseNormalClosure, "bye"))
	_ = c.conn.Close()
}
