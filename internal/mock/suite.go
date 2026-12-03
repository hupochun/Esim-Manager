package mock

import (
	"context"

	"esim-manager/internal/domain"
	mockcall "esim-manager/internal/mock/call"
	mockeuicc "esim-manager/internal/mock/euicc"
	mocksms "esim-manager/internal/mock/sms"
)

// SuiteOptions configures a unified deterministic in-memory Mock environment for --mock mode and tests.
type SuiteOptions struct {
	EventBus                         domain.EventBus
	AutoSendNotifications            bool
	AutoDeleteNotificationsAfterSend bool
	CustomISDRs                      []string
	OnISDRChanged                    func([]string)
	ForceIsolatedAudioHAL            bool
}

// Suite composes the deterministic Mock eUICC (backed by real internal/sgp22 BER-TLV APDU round-trips),
// Mock SMS service, Mock Call & PCM AudioBridge service, and shared EventBus.
// It directly implements domain.EuiccService, domain.SmsService, domain.CallService,
// and domain.MockControlService.
type Suite struct {
	Events domain.EventBus
	Euicc  *mockeuicc.Environment
	SMS    *mocksms.Service
	Calls  *mockcall.Service
	Audio  *mockcall.MockAudioBridge
}

var (
	_ domain.EuiccService       = (*Suite)(nil)
	_ domain.SmsService         = (*Suite)(nil)
	_ domain.CallService        = (*Suite)(nil)
	_ domain.MockControlService = (*Suite)(nil)
)

// NewSuite constructs a pre-seeded unified Mock environment sharing a single EventBus.
func NewSuite(opts SuiteOptions) *Suite {
	bus := opts.EventBus
	if bus == nil {
		bus = domain.NewInMemoryEventBus(128)
	}

	euiccEnv := mockeuicc.NewEnvironment(mockeuicc.Options{
		EventBus:                         bus,
		AutoSendNotifications:            opts.AutoSendNotifications,
		AutoDeleteNotificationsAfterSend: opts.AutoDeleteNotificationsAfterSend,
		CustomISDRs:                      opts.CustomISDRs,
		OnISDRChanged:                    opts.OnISDRChanged,
	})

	smsSvc := mocksms.NewService(bus)
	audioBridge := mockcall.NewMockAudioBridge()
	if opts.ForceIsolatedAudioHAL {
		audioBridge.SetForceIsolatedHAL(true)
	}
	callSvc := mockcall.NewServiceWithAudio(bus, audioBridge)

	return &Suite{
		Events: bus,
		Euicc:  euiccEnv,
		SMS:    smsSvc,
		Calls:  callSvc,
		Audio:  audioBridge,
	}
}

// Close is a no-op hook retained for symmetric lifecycle cleanup in callers and tests.
func (s *Suite) Close() {}

// ActiveDriverNames reports the active simulated drivers for /api/v1/system/status.
func (s *Suite) ActiveDriverNames() []string {
	drivers := s.Euicc.ActiveDriverNames()
	drivers = append(drivers, "mock:sms", "mock:call", "mock:pcm16")
	return drivers
}

// SetAutoNotificationPolicy updates the underlying sgp22 auto-notification policy live.
func (s *Suite) SetAutoNotificationPolicy(autoSend, autoDeleteAfterSend bool) {
	s.Euicc.SetAutoNotificationPolicy(autoSend, autoDeleteAfterSend)
}

// --- domain.EuiccService ---

func (s *Suite) ListChannels(ctx context.Context) ([]domain.EuiccChannel, error) {
	return s.Euicc.ListChannels(ctx)
}

func (s *Suite) CompatibilityCheck(ctx context.Context) ([]domain.CompatibilityReport, error) {
	return s.Euicc.CompatibilityCheck(ctx)
}

func (s *Suite) GetChipInfo(ctx context.Context, channelID string) (*domain.ChipInfo, error) {
	return s.Euicc.GetChipInfo(ctx, channelID)
}

func (s *Suite) SetDefaultDPAddress(ctx context.Context, channelID, smdp string) error {
	return s.Euicc.SetDefaultDPAddress(ctx, channelID, smdp)
}

func (s *Suite) ListProfiles(ctx context.Context, channelID string, includeUnfiltered bool) ([]domain.ProfileInfo, error) {
	return s.Euicc.ListProfiles(ctx, channelID, includeUnfiltered)
}

func (s *Suite) ParseActivationCode(raw string) (*domain.ActivationCode, error) {
	return s.Euicc.ParseActivationCode(raw)
}

func (s *Suite) InitiateDownload(ctx context.Context, channelID string, req domain.DownloadStartRequest) (*domain.DownloadSession, error) {
	return s.Euicc.InitiateDownload(ctx, channelID, req)
}

func (s *Suite) ConfirmDownload(ctx context.Context, sessionID string, req domain.DownloadConfirmRequest) (*domain.DownloadResult, error) {
	return s.Euicc.ConfirmDownload(ctx, sessionID, req)
}

func (s *Suite) CancelDownload(ctx context.Context, sessionID string, reason int) error {
	return s.Euicc.CancelDownload(ctx, sessionID, reason)
}

func (s *Suite) DiscoverSMDS(ctx context.Context, channelID, smdsAddress string) ([]domain.SMDSEvent, error) {
	return s.Euicc.DiscoverSMDS(ctx, channelID, smdsAddress)
}

func (s *Suite) EnableProfile(ctx context.Context, channelID string, req domain.ProfileTarget) error {
	return s.Euicc.EnableProfile(ctx, channelID, req)
}

func (s *Suite) DisableProfile(ctx context.Context, channelID string, req domain.ProfileTarget) error {
	return s.Euicc.DisableProfile(ctx, channelID, req)
}

func (s *Suite) DeleteProfile(ctx context.Context, channelID, iccid string) error {
	return s.Euicc.DeleteProfile(ctx, channelID, iccid)
}

func (s *Suite) SetNickname(ctx context.Context, channelID, iccid, nickname string) error {
	return s.Euicc.SetNickname(ctx, channelID, iccid, nickname)
}

func (s *Suite) ListNotifications(ctx context.Context, channelID string, opFilter string) ([]domain.NotificationMeta, error) {
	return s.Euicc.ListNotifications(ctx, channelID, opFilter)
}

func (s *Suite) ProcessNotification(ctx context.Context, channelID string, seqNumber uint64, removeAfter bool) error {
	return s.Euicc.ProcessNotification(ctx, channelID, seqNumber, removeAfter)
}

func (s *Suite) ProcessAllNotifications(ctx context.Context, channelID string, removeAfter bool) (*domain.BatchNotificationResult, error) {
	return s.Euicc.ProcessAllNotifications(ctx, channelID, removeAfter)
}

func (s *Suite) RemoveNotification(ctx context.Context, channelID string, seqNumber uint64) error {
	return s.Euicc.RemoveNotification(ctx, channelID, seqNumber)
}

func (s *Suite) MemoryReset(ctx context.Context, channelID string, req domain.MemoryResetRequest) error {
	return s.Euicc.MemoryReset(ctx, channelID, req)
}

func (s *Suite) GetAPDULog(ctx context.Context, channelID string, limit int) ([]domain.APDUTraceEntry, error) {
	return s.Euicc.GetAPDULog(ctx, channelID, limit)
}

func (s *Suite) ExportDiagnostics(ctx context.Context, channelID string) (*domain.DiagnosticBundle, error) {
	return s.Euicc.ExportDiagnostics(ctx, channelID)
}

func (s *Suite) SetCustomISDRs(ctx context.Context, aids []string) error {
	return s.Euicc.SetCustomISDRs(ctx, aids)
}

func (s *Suite) GetCustomISDRs(ctx context.Context) ([]string, error) {
	return s.Euicc.GetCustomISDRs(ctx)
}

// --- domain.SmsService ---

func (s *Suite) ListSIMs(ctx context.Context) ([]domain.SIMSubscription, error) {
	return s.SMS.ListSIMs(ctx)
}

func (s *Suite) ListConversations(ctx context.Context, filter domain.ConversationFilter) (*domain.ConversationPage, error) {
	return s.SMS.ListConversations(ctx, filter)
}

func (s *Suite) ListMessages(ctx context.Context, filter domain.MessageFilter) (*domain.MessagePage, error) {
	return s.SMS.ListMessages(ctx, filter)
}

func (s *Suite) GetThreadMessages(ctx context.Context, threadID int64, limit, offset int) (*domain.MessagePage, error) {
	return s.SMS.GetThreadMessages(ctx, threadID, limit, offset)
}

func (s *Suite) ComputeSegments(body string) domain.SMSSegmentInfo {
	return s.SMS.ComputeSegments(body)
}

func (s *Suite) SendSMS(ctx context.Context, req domain.SendSMSRequest) (*domain.SMSMessage, error) {
	return s.SMS.SendSMS(ctx, req)
}

func (s *Suite) MarkRead(ctx context.Context, messageID int64, read bool) error {
	return s.SMS.MarkRead(ctx, messageID, read)
}

func (s *Suite) MarkThreadRead(ctx context.Context, threadID int64, read bool) error {
	return s.SMS.MarkThreadRead(ctx, threadID, read)
}

func (s *Suite) DeleteMessage(ctx context.Context, messageID int64) error {
	return s.SMS.DeleteMessage(ctx, messageID)
}

func (s *Suite) DeleteThread(ctx context.Context, threadID int64) (int64, error) {
	return s.SMS.DeleteThread(ctx, threadID)
}

// --- domain.CallService ---

func (s *Suite) GetActiveCalls(ctx context.Context) ([]domain.CallInfo, error) {
	return s.Calls.GetActiveCalls(ctx)
}

func (s *Suite) GetHistory(ctx context.Context, filter domain.CallHistoryFilter) (*domain.CallHistoryPage, error) {
	return s.Calls.GetHistory(ctx, filter)
}

func (s *Suite) DeleteHistory(ctx context.Context, id int64) error {
	return s.Calls.DeleteHistory(ctx, id)
}

func (s *Suite) Dial(ctx context.Context, req domain.DialRequest) (*domain.CallInfo, error) {
	return s.Calls.Dial(ctx, req)
}

func (s *Suite) Answer(ctx context.Context, callID string) error {
	return s.Calls.Answer(ctx, callID)
}

func (s *Suite) Hangup(ctx context.Context, callID string) error {
	return s.Calls.Hangup(ctx, callID)
}

func (s *Suite) SendDTMF(ctx context.Context, callID, digit string) error {
	return s.Calls.SendDTMF(ctx, callID, digit)
}

func (s *Suite) Control(ctx context.Context, callID string, req domain.CallControlRequest) (*domain.CallInfo, error) {
	return s.Calls.Control(ctx, callID, req)
}

func (s *Suite) GetAudioCapabilities(ctx context.Context) (*domain.AudioCapabilities, error) {
	return s.Calls.GetAudioCapabilities(ctx)
}

func (s *Suite) OpenAudioSession(ctx context.Context, callID string) (domain.AudioStream, error) {
	return s.Calls.OpenAudioSession(ctx, callID)
}

// --- domain.MockControlService ---

func (s *Suite) SimulateIncomingSMS(ctx context.Context, req domain.SimulateSMSRequest) (*domain.SMSMessage, error) {
	return s.SMS.SimulateIncomingSMS(ctx, req)
}

func (s *Suite) SimulateIncomingCall(ctx context.Context, req domain.SimulateCallRequest) (*domain.CallInfo, error) {
	return s.Calls.SimulateIncomingCall(ctx, req)
}

func (s *Suite) SimulateRemoteAnswer(ctx context.Context, callID string) (*domain.CallInfo, error) {
	return s.Calls.SimulateRemoteAnswer(ctx, callID)
}

func (s *Suite) SimulateRemoteHangup(ctx context.Context, callID string) (*domain.CallInfo, error) {
	return s.Calls.SimulateRemoteHangup(ctx, callID)
}
