package sgp22

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"esim-manager/internal/android"
	"esim-manager/internal/apdu"
	"esim-manager/internal/domain"
)

const (
	DefaultRootSMDSAddress = "lpa.ds.gsma.com"
	downloadSessionTTL     = 15 * time.Minute
)

type activeDownloadSession struct {
	info            domain.DownloadSession
	smdpSigned2     []byte
	smdpSignature2  []byte
	smdpCertificate []byte
	wrongCCAttempts int
}

// ServiceOptions configures the pure-Go SGP.22 LPA Service.
type ServiceOptions struct {
	APDUManager                      *apdu.Manager
	ES9Client                        *ES9Client
	EventBus                         domain.EventBus
	CmdExec                          android.CmdExec
	AutoSendNotifications            bool
	AutoDeleteNotificationsAfterSend bool
	CustomISDRs                      []string
	OnISDRChanged                    func([]string)
}

// Service implements domain.EuiccService with full OpenEUICC & GSMA SGP.22 parity.
type Service struct {
	apduMgr *apdu.Manager
	es9     *ES9Client
	bus     domain.EventBus

	policyMu          sync.RWMutex
	autoSendNotif     bool
	autoDeleteNotif   bool

	sessMu   sync.Mutex
	sessions map[string]*activeDownloadSession
	sessSeq  atomic.Uint64
}

var _ domain.EuiccService = (*Service)(nil)

// NewService constructs a production SGP.22 LPA Service.
func NewService(opts ServiceOptions) (*Service, error) {
	apduMgr := opts.APDUManager
	if apduMgr == nil {
		apduMgr = apdu.NewDefaultHardwareManager(opts.CmdExec, opts.CustomISDRs, opts.OnISDRChanged)
	}
	es9 := opts.ES9Client
	if es9 == nil {
		var err error
		es9, err = NewDefaultES9Client(opts.CmdExec, nil)
		if err != nil {
			return nil, err
		}
	}
	return &Service{
		apduMgr:         apduMgr,
		es9:             es9,
		bus:             opts.EventBus,
		autoSendNotif:   opts.AutoSendNotifications,
		autoDeleteNotif: opts.AutoDeleteNotificationsAfterSend,
		sessions:        make(map[string]*activeDownloadSession),
	}, nil
}

// APDUManager returns the underlying APDU driver manager.
func (s *Service) APDUManager() *apdu.Manager {
	return s.apduMgr
}

// SetAutoNotificationPolicy updates runtime auto-notification delivery preferences dynamically.
func (s *Service) SetAutoNotificationPolicy(autoSend, autoDeleteAfterSend bool) {
	s.policyMu.Lock()
	s.autoSendNotif = autoSend
	s.autoDeleteNotif = autoDeleteAfterSend
	s.policyMu.Unlock()
}

func (s *Service) getAutoNotificationPolicy() (bool, bool) {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()
	return s.autoSendNotif, s.autoDeleteNotif
}

func (s *Service) emitEvent(topic string, data any) {
	if s.bus == nil {
		return
	}
	s.bus.Publish(domain.Event{
		Topic:     topic,
		Timestamp: time.Now().UTC(),
		Data:      data,
	})
}

func (s *Service) emitDownloadProgress(ev domain.DownloadProgressEvent) {
	s.emitEvent(domain.TopicEuiccDownloadProgress, ev)
}

func (s *Service) execES10InChannel(ctx context.Context, ch apdu.LogicalChannel, reqDER []byte) ([]byte, error) {
	return apdu.TransmitES10(ctx, ch, reqDER, apdu.DefaultStoreDataChunkSize)
}

func (s *Service) newSessionID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "dl-" + hex.EncodeToString(b[:])
	}
	n := s.sessSeq.Add(1)
	return fmt.Sprintf("dl-%d-%d", time.Now().UnixNano(), n)
}

// ListChannels enumerates all internal, removable, and external USB CCID eUICC slots/ports.
func (s *Service) ListChannels(ctx context.Context) ([]domain.EuiccChannel, error) {
	channels, err := s.apduMgr.DiscoverChannels(ctx)
	if err != nil {
		return nil, err
	}
	for i := range channels {
		if !channels[i].Available {
			continue
		}
		if channels[i].EID == "" || channels[i].ISDRAID == "" {
			lch, meta, oErr := s.apduMgr.OpenISDR(ctx, channels[i].ChannelID)
			if oErr != nil {
				channels[i].Available = false
				channels[i].StatusMessage = oErr.Error()
				continue
			}
			channels[i].ISDRAID = meta.ISDRAID
			if channels[i].EID == "" {
				if resp, eErr := s.execES10InChannel(ctx, lch, BuildGetEuiccDataEIDRequest()); eErr == nil {
					if eid, pErr := ParseGetEuiccDataEIDResponse(resp); pErr == nil {
						channels[i].EID = eid
					}
				}
			}
			_ = lch.Close(ctx)
		}
	}
	sort.SliceStable(channels, func(i, j int) bool {
		return channels[i].Available && !channels[j].Available
	})
	return channels, nil
}

// CompatibilityCheck runs hardware & ISD-R probe diagnostics across all registered APDU drivers.
func (s *Service) CompatibilityCheck(ctx context.Context) ([]domain.CompatibilityReport, error) {
	reports, err := s.apduMgr.CompatibilityCheck(ctx)
	if err != nil {
		return nil, err
	}
	for i := range reports {
		if reports[i].Supported && reports[i].EID == "" && reports[i].ChannelID != "" {
			if lch, _, oErr := s.apduMgr.OpenISDR(ctx, reports[i].ChannelID); oErr == nil {
				if resp, eErr := s.execES10InChannel(ctx, lch, BuildGetEuiccDataEIDRequest()); eErr == nil {
					if eid, pErr := ParseGetEuiccDataEIDResponse(resp); pErr == nil {
						reports[i].EID = eid
					}
				}
				_ = lch.Close(ctx)
			}
		}
	}
	return reports, nil
}

// GetChipInfo queries EID (BF3E), ConfiguredAddresses (BF3C), EUICCInfo1 (BF20), EUICCInfo2 (BF22), and MEP port state.
func (s *Service) GetChipInfo(ctx context.Context, channelID string) (*domain.ChipInfo, error) {
	lch, chMeta, err := s.apduMgr.OpenISDR(ctx, channelID)
	if err != nil {
		return nil, err
	}
	defer lch.Close(ctx)

	eidRaw, err := s.execES10InChannel(ctx, lch, BuildGetEuiccDataEIDRequest())
	if err != nil {
		return nil, err
	}
	eid, err := ParseGetEuiccDataEIDResponse(eidRaw)
	if err != nil {
		return nil, err
	}

	var defaultDP, rootDS string
	if addrRaw, aErr := s.execES10InChannel(ctx, lch, BuildGetConfiguredAddressesRequest()); aErr == nil {
		defaultDP, rootDS, _ = ParseGetConfiguredAddressesResponse(addrRaw)
	}

	var info1 *domain.EUICCInfo1
	if i1Raw, i1Err := s.execES10InChannel(ctx, lch, BuildGetEUICCInfo1Request()); i1Err == nil {
		info1, _, _ = ParseEUICCInfo1Response(i1Raw)
	}

	var info2 *domain.EUICCInfo2
	if i2Raw, i2Err := s.execES10InChannel(ctx, lch, BuildGetEUICCInfo2Request()); i2Err == nil {
		info2, _ = ParseEUICCInfo2Response(i2Raw)
	}

	portCount := 1
	if info2 != nil && info2.AvailablePortCount > portCount {
		portCount = info2.AvailablePortCount
	}
	if chMeta.MEPSupported && portCount < 2 {
		portCount = 2
	}

	enabledByPort := make(map[int]string)
	if profRaw, pErr := s.execES10InChannel(ctx, lch, BuildGetProfilesInfoRequest()); pErr == nil {
		if profs, pErr2 := ParseGetProfilesInfoResponse(profRaw); pErr2 == nil {
			for _, pr := range profs {
				if pr.ProfileState == domain.ProfileStateEnabled {
					pID := max(0, pr.PortID)
					enabledByPort[pID] = pr.ICCID
					if pID+1 > portCount {
						portCount = pID + 1
					}
				}
			}
		}
	}

	ports := make([]domain.EuiccPortInfo, 0, portCount)
	for p := 0; p < portCount; p++ {
		iccid := enabledByPort[p]
		ports = append(ports, domain.EuiccPortInfo{
			PortID:       p,
			Active:       iccid != "" || p == chMeta.PortID,
			EnabledICCID: iccid,
			SlotIndex:    chMeta.SlotID,
		})
	}

	return &domain.ChipInfo{
		ChannelID:        channelID,
		EID:              eid,
		ATR:              chMeta.ATR,
		DefaultDPAddress: defaultDP,
		RootDSAddress:    rootDS,
		EUICCInfo1:       info1,
		EUICCInfo2:       info2,
		Ports:            ports,
	}, nil
}

// SetDefaultDPAddress writes the default SM-DP+ FQDN via ES10a SetDefaultDpAddress (BF3F).
func (s *Service) SetDefaultDPAddress(ctx context.Context, channelID, smdp string) error {
	trimmed := strings.TrimSpace(smdp)
	if trimmed == "" {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "smdpAddress cannot be empty")
	}
	reqDER, err := BuildSetDefaultDpAddressRequest(trimmed)
	if err != nil {
		return err
	}
	lch, _, err := s.apduMgr.OpenISDR(ctx, channelID)
	if err != nil {
		return err
	}
	defer lch.Close(ctx)

	resp, err := s.execES10InChannel(ctx, lch, reqDER)
	if err != nil {
		return err
	}
	return ParseSetDefaultDpAddressResponse(resp)
}

// ListProfiles queries installed profiles via ES10c ProfileInfoList (BF2D).
// When includeUnfiltered is false, only operational profiles are returned; when true, test & provisioning profiles are included.
func (s *Service) ListProfiles(ctx context.Context, channelID string, includeUnfiltered bool) ([]domain.ProfileInfo, error) {
	lch, _, err := s.apduMgr.OpenISDR(ctx, channelID)
	if err != nil {
		return nil, err
	}
	defer lch.Close(ctx)

	resp, err := s.execES10InChannel(ctx, lch, BuildGetProfilesInfoRequest())
	if err != nil {
		return nil, err
	}
	all, err := ParseGetProfilesInfoResponse(resp)
	if err != nil {
		return nil, err
	}
	if includeUnfiltered {
		return all, nil
	}
	filtered := make([]domain.ProfileInfo, 0, len(all))
	for _, p := range all {
		if p.ProfileClass == domain.ProfileClassOperational || p.ProfileClass == "" {
			filtered = append(filtered, p)
		}
	}
	return filtered, nil
}

// ParseActivationCode parses an LPA:1$... Activation Code string.
func (s *Service) ParseActivationCode(raw string) (*domain.ActivationCode, error) {
	return ParseActivationCode(raw)
}

// InitiateDownload executes Step 1 of SGP.22 profile download (mutual auth between eUICC and SM-DP+),
// returning profile metadata, PPR warnings, and confirmation-code requirements before BPP installation.
func (s *Service) InitiateDownload(ctx context.Context, channelID string, req domain.DownloadStartRequest) (*domain.DownloadSession, error) {
	smdpAddr := strings.TrimSpace(req.SMDPAddress)
	matchingID := strings.TrimSpace(req.MatchingID)
	oid := strings.TrimSpace(req.OID)
	ccRequired := req.ConfirmationCodeRequired

	if strings.TrimSpace(req.ActivationCode) != "" {
		ac, err := ParseActivationCode(req.ActivationCode)
		if err != nil {
			return nil, err
		}
		if smdpAddr == "" {
			smdpAddr = ac.SMDPAddress
		}
		if matchingID == "" {
			matchingID = ac.MatchingID
		}
		if oid == "" {
			oid = ac.OID
		}
		if ac.ConfirmationCodeRequired {
			ccRequired = true
		}
	}

	sessionID := s.newSessionID()
	s.emitDownloadProgress(domain.DownloadProgressEvent{
		SessionID: sessionID,
		ChannelID: channelID,
		Stage:     "initiating",
		Progress:  10,
		Message:   "Opening ISD-R channel and generating eUICC challenge",
	})

	lch, _, err := s.apduMgr.OpenISDR(ctx, channelID)
	if err != nil {
		s.emitDownloadProgress(domain.DownloadProgressEvent{
			SessionID: sessionID, ChannelID: channelID, Stage: "failed", Progress: 10, Error: err.Error(),
		})
		return nil, err
	}
	var lchClosed bool
	closeLch := func() {
		if !lchClosed {
			lchClosed = true
			_ = lch.Close(ctx)
		}
	}
	defer closeLch()

	// If SM-DP+ address was omitted, fall back to chip's configured DefaultDPAddress per SGP.22.
	if smdpAddr == "" {
		if addrRaw, aErr := s.execES10InChannel(ctx, lch, BuildGetConfiguredAddressesRequest()); aErr == nil {
			smdpAddr, _, _ = ParseGetConfiguredAddressesResponse(addrRaw)
		}
		if smdpAddr == "" {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
				"smdpAddress or activationCode is required (no default SM-DP+ configured on eUICC)")
		}
	}
	if vErr := validateRSPHostname(stripURLScheme(smdpAddr)); vErr != nil {
		return nil, vErr
	}

	chRaw, err := s.execES10InChannel(ctx, lch, BuildGetEuiccChallengeRequest())
	if err != nil {
		return nil, err
	}
	challenge, err := ParseGetEuiccChallengeResponse(chRaw)
	if err != nil {
		return nil, err
	}

	i1Raw, err := s.execES10InChannel(ctx, lch, BuildGetEUICCInfo1Request())
	if err != nil {
		return nil, err
	}
	_, info1DER, err := ParseEUICCInfo1Response(i1Raw)
	if err != nil {
		return nil, err
	}

	s.emitDownloadProgress(domain.DownloadProgressEvent{
		SessionID: sessionID,
		ChannelID: channelID,
		Stage:     "authenticating_server",
		Progress:  25,
		Message:   "Initiating ES9+ authentication with " + smdpAddr,
	})

	// Per SGP.22 §5.7.1, keep the ISD-R logical channel continuously open across
	// GetEuiccChallenge (BF2E) -> ES9+ InitiateAuthentication -> AuthenticateServer (BF38)
	// so the eUICC retains volatile session state (euiccChallenge).
	initRes, err := s.es9.InitiateAuthentication(ctx, smdpAddr, challenge, info1DER)
	if err != nil {
		s.emitDownloadProgress(domain.DownloadProgressEvent{
			SessionID: sessionID, ChannelID: channelID, Stage: "failed", Progress: 25, Error: err.Error(),
		})
		return nil, err
	}

	// Verify server on eUICC via AuthenticateServer (BF38) on the same open logical channel
	authSrvReq := BuildAuthenticateServerRequest(AuthenticateServerParams{
		ServerSigned1:       initRes.ServerSigned1,
		ServerSignature1:    initRes.ServerSignature1,
		EuiccCiPKIdToBeUsed: initRes.EuiccCiPKIdToBeUsed,
		ServerCertificate:   initRes.ServerCertificate,
		MatchingID:          matchingID,
		IMEI:                req.IMEI,
	})
	authSrvRaw, err := s.execES10InChannel(ctx, lch, authSrvReq)
	closeLch()
	if err != nil {
		s.emitDownloadProgress(domain.DownloadProgressEvent{
			SessionID: sessionID, ChannelID: channelID, Stage: "failed", Progress: 35, Error: err.Error(),
		})
		return nil, err
	}
	authSrvDER, err := ParseAuthenticateServerResponse(authSrvRaw)
	if err != nil {
		s.emitDownloadProgress(domain.DownloadProgressEvent{
			SessionID: sessionID, ChannelID: channelID, Stage: "failed", Progress: 35, Error: err.Error(),
		})
		return nil, err
	}

	s.emitDownloadProgress(domain.DownloadProgressEvent{
		SessionID: sessionID,
		ChannelID: channelID,
		Stage:     "authenticating_client",
		Progress:  45,
		Message:   "Exchanging eUICC signature and fetching profile metadata",
	})

	authCliRes, err := s.es9.AuthenticateClient(ctx, smdpAddr, initRes.TransactionID, authSrvDER)
	if err != nil {
		s.emitDownloadProgress(domain.DownloadProgressEvent{
			SessionID: sessionID, ChannelID: channelID, Stage: "failed", Progress: 45, Error: err.Error(),
		})
		return nil, err
	}

	if authCliRes.CCRequired {
		ccRequired = true
	}
	var pprWarnings []string
	var iccid string
	if authCliRes.ProfileMetadata != nil {
		pprWarnings = BuildPPRWarnings(authCliRes.ProfileMetadata.PolicyRules)
		iccid = authCliRes.ProfileMetadata.ICCID
	}

	now := time.Now().UTC()
	sessInfo := domain.DownloadSession{
		SessionID:       sessionID,
		ChannelID:       channelID,
		TransactionID:   authCliRes.TransactionID,
		SMDPAddress:     smdpAddr,
		MatchingID:      matchingID,
		ProfileMetadata: authCliRes.ProfileMetadata,
		PPRWarning:      pprWarnings,
		CCRequired:      ccRequired,
		State:           "awaiting_confirmation",
		CreatedAt:       now,
		ExpiresAt:       now.Add(downloadSessionTTL),
	}

	s.sessMu.Lock()
	s.pruneExpiredSessionsLocked(now)
	s.sessions[sessionID] = &activeDownloadSession{
		info:            sessInfo,
		smdpSigned2:     authCliRes.SmdpSigned2,
		smdpSignature2:  authCliRes.SmdpSignature2,
		smdpCertificate: authCliRes.SmdpCertificate,
	}
	s.sessMu.Unlock()

	s.emitDownloadProgress(domain.DownloadProgressEvent{
		SessionID: sessionID,
		ChannelID: channelID,
		Stage:     "awaiting_confirmation",
		Progress:  50,
		ICCID:     iccid,
		Message:   "Mutual authentication complete; awaiting download confirmation",
	})

	outCopy := sessInfo
	return &outCopy, nil
}

func (s *Service) pruneExpiredSessionsLocked(now time.Time) {
	for id, sess := range s.sessions {
		if now.After(sess.info.ExpiresAt) {
			delete(s.sessions, id)
		}
	}
}

// ConfirmDownload executes Step 2 of SGP.22 profile download: PrepareDownload (BF21 with optional hashCc),
// GetBoundProfilePackage (ES9+), segmented LoadBoundProfilePackage (BF36 / STORE DATA), and ProfileInstallationResult (BF37).
func (s *Service) ConfirmDownload(ctx context.Context, sessionID string, req domain.DownloadConfirmRequest) (*domain.DownloadResult, error) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "sessionId is required")
	}

	if !req.Confirm {
		if err := s.CancelDownload(ctx, sessionID, domain.CancelReasonEndUserRejection); err != nil {
			return nil, err
		}
		return &domain.DownloadResult{
			SessionID: sessionID,
			Status:    "cancelled",
		}, nil
	}

	s.sessMu.Lock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		s.sessMu.Unlock()
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound,
			fmt.Sprintf("download session %q not found", sessionID))
	}
	if time.Now().UTC().After(sess.info.ExpiresAt) {
		delete(s.sessions, sessionID)
		s.sessMu.Unlock()
		return nil, domain.NewSMDPError("8.9", "4.2", "download session expired")
	}
	sessCopy := *sess
	s.sessMu.Unlock()

	cc := strings.TrimSpace(req.ConfirmationCode)
	if sessCopy.info.CCRequired && cc == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeConfirmationRequired,
			"confirmation code is required for this profile")
	}

	var hashCC []byte
	if cc != "" {
		var err error
		hashCC, err = ComputeConfirmationCodeHash(cc, sessCopy.info.TransactionID)
		if err != nil {
			return nil, err
		}
	}

	s.emitDownloadProgress(domain.DownloadProgressEvent{
		SessionID: sessionID,
		ChannelID: sessCopy.info.ChannelID,
		Stage:     "preparing_download",
		Progress:  60,
		Message:   "Executing ES10b PrepareDownload on eUICC",
	})

	// Per SGP.22 §5.7.1, keep one ISD-R logical channel continuously open across
	// PrepareDownload (BF21) -> ES9+ GetBoundProfilePackage -> LoadBoundProfilePackage (BF36)
	// so the eUICC retains its ephemeral otSK.EUICC.ECKA keypair in volatile RAM.
	lch, _, err := s.apduMgr.OpenISDR(ctx, sessCopy.info.ChannelID)
	if err != nil {
		return nil, err
	}
	var lchClosed bool
	closeLch := func() {
		if !lchClosed {
			lchClosed = true
			_ = lch.Close(ctx)
		}
	}
	defer closeLch()

	prepReq := BuildPrepareDownloadRequest(PrepareDownloadParams{
		SmdpSigned2:     sessCopy.smdpSigned2,
		SmdpSignature2:  sessCopy.smdpSignature2,
		HashCC:          hashCC,
		SmdpCertificate: sessCopy.smdpCertificate,
	})
	prepRaw, err := s.execES10InChannel(ctx, lch, prepReq)
	if err != nil {
		s.emitDownloadProgress(domain.DownloadProgressEvent{
			SessionID: sessionID, ChannelID: sessCopy.info.ChannelID, Stage: "failed", Progress: 60, Error: err.Error(),
		})
		return nil, err
	}
	prepDER, err := ParsePrepareDownloadResponse(prepRaw)
	if err != nil {
		return nil, err
	}

	s.emitDownloadProgress(domain.DownloadProgressEvent{
		SessionID: sessionID,
		ChannelID: sessCopy.info.ChannelID,
		Stage:     "downloading_bpp",
		Progress:  70,
		Message:   "Downloading BoundProfilePackage from SM-DP+",
	})

	bppDER, err := s.es9.GetBoundProfilePackage(ctx, sessCopy.info.SMDPAddress, sessCopy.info.TransactionID, prepDER)
	if err != nil {
		s.emitDownloadProgress(domain.DownloadProgressEvent{
			SessionID: sessionID, ChannelID: sessCopy.info.ChannelID, Stage: "failed", Progress: 70, Error: err.Error(),
		})
		return nil, err
	}

	segments, err := SegmentBoundProfilePackage(bppDER)
	if err != nil {
		return nil, err
	}

	var finalResp []byte
	totalSegs := max(1, len(segments))
	for i, seg := range segments {
		pct := 75 + ((i+1)*20)/totalSegs
		s.emitDownloadProgress(domain.DownloadProgressEvent{
			SessionID: sessionID,
			ChannelID: sessCopy.info.ChannelID,
			Stage:     seg.Stage,
			Progress:  pct,
			Message:   fmt.Sprintf("Loading BPP segment %d/%d (%s)", i+1, totalSegs, seg.Stage),
		})
		resp, sErr := s.execES10InChannel(ctx, lch, seg.Payload)
		if sErr != nil {
			closeLch()
			s.emitDownloadProgress(domain.DownloadProgressEvent{
				SessionID: sessionID, ChannelID: sessCopy.info.ChannelID, Stage: "failed", Progress: pct, Error: sErr.Error(),
			})
			return nil, sErr
		}
		if len(resp) > 0 {
			finalResp = resp
			if i < len(segments)-1 {
				// Per SGP.22 §5.7.2, an early non-empty response during intermediate BPP loading
				// carries a BF37 ProfileInstallationResult (typically an error); parse and stop immediately.
				if _, earlyErr := ParseProfileInstallationResult(resp); earlyErr != nil {
					closeLch()
					s.emitDownloadProgress(domain.DownloadProgressEvent{
						SessionID: sessionID, ChannelID: sessCopy.info.ChannelID, Stage: "failed", Progress: pct, Error: earlyErr.Error(),
					})
					return nil, earlyErr
				}
				break
			}
		}
	}
	closeLch()

	pir, err := ParseProfileInstallationResult(finalResp)
	if err != nil {
		s.emitDownloadProgress(domain.DownloadProgressEvent{
			SessionID: sessionID, ChannelID: sessCopy.info.ChannelID, Stage: "failed", Progress: 96, Error: err.Error(),
		})
		return nil, err
	}

	// Mark session complete and remove from active sessions
	s.sessMu.Lock()
	delete(s.sessions, sessionID)
	s.sessMu.Unlock()

	var iccid string
	if sessCopy.info.ProfileMetadata != nil {
		iccid = sessCopy.info.ProfileMetadata.ICCID
	}
	var notifSeq *uint64
	if pir.Notification != nil {
		seq := pir.Notification.SeqNumber
		notifSeq = &seq
		if iccid == "" && pir.Notification.ICCID != "" {
			iccid = pir.Notification.ICCID
		}
		s.emitEvent(domain.TopicEuiccNotificationsChanged, domain.NotificationsChangedEvent{
			ChannelID: sessCopy.info.ChannelID,
			Action:    "created",
			SeqNumber: seq,
		})
	}

	notifSent := false
	autoSend, autoDelete := s.getAutoNotificationPolicy()
	if autoSend && notifSeq != nil {
		if pErr := s.ProcessNotification(ctx, sessCopy.info.ChannelID, *notifSeq, autoDelete); pErr == nil {
			notifSent = true
		}
	}

	var installedProfile *domain.ProfileInfo
	if allProfs, lErr := s.ListProfiles(ctx, sessCopy.info.ChannelID, true); lErr == nil {
		for i := range allProfs {
			if allProfs[i].ICCID == iccid {
				cp := allProfs[i]
				installedProfile = &cp
				break
			}
		}
	}

	s.emitDownloadProgress(domain.DownloadProgressEvent{
		SessionID: sessionID,
		ChannelID: sessCopy.info.ChannelID,
		Stage:     "completed",
		Progress:  100,
		ICCID:     iccid,
		Message:   "Profile installed successfully",
	})
	s.emitEvent(domain.TopicEuiccProfilesChanged, domain.ProfilesChangedEvent{
		ChannelID: sessCopy.info.ChannelID,
		Action:    "installed",
		ICCID:     iccid,
	})

	return &domain.DownloadResult{
		SessionID:        sessionID,
		ChannelID:        sessCopy.info.ChannelID,
		ICCID:            iccid,
		Profile:          installedProfile,
		NotificationSeq:  notifSeq,
		NotificationSent: notifSent,
		Status:           "installed",
	}, nil
}

// CancelDownload aborts an active download session via ES10b CancelSession (BF41) + ES9+ cancelSession.
func (s *Service) CancelDownload(ctx context.Context, sessionID string, reason int) error {
	sessionID = strings.TrimSpace(sessionID)
	s.sessMu.Lock()
	sess, ok := s.sessions[sessionID]
	if ok {
		delete(s.sessions, sessionID)
	}
	s.sessMu.Unlock()

	if !ok {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound,
			fmt.Sprintf("download session %q not found", sessionID))
	}

	cancelReq, err := BuildCancelSessionRequest(sess.info.TransactionID, reason)
	if err == nil {
		if lch, _, oErr := s.apduMgr.OpenISDR(ctx, sess.info.ChannelID); oErr == nil {
			resp, txErr := s.execES10InChannel(ctx, lch, cancelReq)
			_ = lch.Close(ctx)
			if txErr == nil {
				if cancelDER, pErr := ParseCancelSessionResponse(resp); pErr == nil {
					// Best-effort server notification per SPEC_01 #17
					_ = s.es9.CancelSession(ctx, sess.info.SMDPAddress, sess.info.TransactionID, cancelDER)
				}
			}
		}
	}

	s.emitDownloadProgress(domain.DownloadProgressEvent{
		SessionID: sessionID,
		ChannelID: sess.info.ChannelID,
		Stage:     "cancelled",
		Progress:  100,
		Message:   "Download session cancelled",
	})
	return nil
}

// DiscoverSMDS polls an SM-DS server (ES11) for pending profile download events matching the chip's EID.
func (s *Service) DiscoverSMDS(ctx context.Context, channelID, smdsAddress string) ([]domain.SMDSEvent, error) {
	lch, _, err := s.apduMgr.OpenISDR(ctx, channelID)
	if err != nil {
		return nil, err
	}
	var lchClosed bool
	closeLch := func() {
		if !lchClosed {
			lchClosed = true
			_ = lch.Close(ctx)
		}
	}
	defer closeLch()

	targetSMDS := strings.TrimSpace(smdsAddress)
	if targetSMDS == "" {
		if addrRaw, aErr := s.execES10InChannel(ctx, lch, BuildGetConfiguredAddressesRequest()); aErr == nil {
			_, rootDS, _ := ParseGetConfiguredAddressesResponse(addrRaw)
			targetSMDS = strings.TrimSpace(rootDS)
		}
		if targetSMDS == "" {
			targetSMDS = DefaultRootSMDSAddress
		}
	}

	chRaw, err := s.execES10InChannel(ctx, lch, BuildGetEuiccChallengeRequest())
	if err != nil {
		return nil, err
	}
	challenge, err := ParseGetEuiccChallengeResponse(chRaw)
	if err != nil {
		return nil, err
	}

	i1Raw, err := s.execES10InChannel(ctx, lch, BuildGetEUICCInfo1Request())
	if err != nil {
		return nil, err
	}
	_, info1DER, err := ParseEUICCInfo1Response(i1Raw)
	if err != nil {
		return nil, err
	}

	// Keep the ISD-R logical channel continuously open across BF2E -> InitiateAuthentication -> BF38.
	initRes, err := s.es9.InitiateAuthentication(ctx, targetSMDS, challenge, info1DER)
	if err != nil {
		return nil, err
	}

	authSrvReq := BuildAuthenticateServerRequest(AuthenticateServerParams{
		ServerSigned1:       initRes.ServerSigned1,
		ServerSignature1:    initRes.ServerSignature1,
		EuiccCiPKIdToBeUsed: initRes.EuiccCiPKIdToBeUsed,
		ServerCertificate:   initRes.ServerCertificate,
	})
	authSrvRaw, err := s.execES10InChannel(ctx, lch, authSrvReq)
	closeLch()
	if err != nil {
		return nil, err
	}
	authSrvDER, err := ParseAuthenticateServerResponse(authSrvRaw)
	if err != nil {
		return nil, err
	}

	authCliRes, err := s.es9.AuthenticateClient(ctx, targetSMDS, initRes.TransactionID, authSrvDER)
	if err != nil {
		return nil, err
	}

	events := make([]domain.SMDSEvent, 0, len(authCliRes.SMDSEvents))
	for _, ev := range authCliRes.SMDSEvents {
		if ev.MatchingID == "" {
			ev.MatchingID = ev.EventID
		}
		if ev.ActivationCode == "" && ev.RSPServerAddress != "" {
			ev.ActivationCode = fmt.Sprintf("LPA:1$%s$%s", ev.RSPServerAddress, ev.MatchingID)
		}
		events = append(events, ev)
	}
	return events, nil
}

func findTargetProfile(profiles []domain.ProfileInfo, iccid, isdpAID string) (*domain.ProfileInfo, bool) {
	wantICCID := strings.TrimSpace(iccid)
	wantAID := strings.ToUpper(strings.TrimSpace(isdpAID))
	for i := range profiles {
		if wantICCID != "" && profiles[i].ICCID == wantICCID {
			return &profiles[i], true
		}
		if wantAID != "" && strings.EqualFold(profiles[i].ISDPAID, wantAID) {
			return &profiles[i], true
		}
	}
	return nil, false
}

// EnableProfile enables a profile on the specified MEP port (auto-disabling any previous active profile on that port).
func (s *Service) EnableProfile(ctx context.Context, channelID string, req domain.ProfileTarget) error {
	lch, chMeta, err := s.apduMgr.OpenISDR(ctx, channelID)
	if err != nil {
		return err
	}

	profRaw, err := s.execES10InChannel(ctx, lch, BuildGetProfilesInfoRequest())
	if err != nil {
		_ = lch.Close(ctx)
		return err
	}
	profiles, err := ParseGetProfilesInfoResponse(profRaw)
	if err != nil {
		_ = lch.Close(ctx)
		return err
	}

	target, found := findTargetProfile(profiles, req.ICCID, req.ISDPAID)
	if !found {
		_ = lch.Close(ctx)
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "target profile not found on eUICC")
	}

	targetPort := chMeta.PortID
	if req.PortID != nil {
		targetPort = *req.PortID
	}

	// If target is already enabled on the requested port, return Conflict per SGP.22 profileNotInDisabledState.
	if target.ProfileState == domain.ProfileStateEnabled && max(0, target.PortID) == targetPort {
		_ = lch.Close(ctx)
		return domain.NewError(domain.ErrConflict, domain.CodeConflict, "profile is already enabled on this port")
	}

	// Enforce PPR1 on any currently active profile occupying targetPort that would be auto-disabled!
	for _, p := range profiles {
		if p.ProfileState == domain.ProfileStateEnabled && max(0, p.PortID) == targetPort && p.ICCID != target.ICCID {
			if p.PolicyRules.PPR1DisableDisallowed && !req.Force {
				_ = lch.Close(ctx)
				return domain.NewError(domain.ErrPolicyViolation, domain.CodePPRDisallowed,
					fmt.Sprintf("currently active profile %s on port %d has PPR1 (disable disallowed); pass force=true to override", p.ICCID, targetPort))
			}
		}
	}

	// Only encode SGP.22 v3 tag 0x82 (port) on MEP-capable chips or when an explicit non-zero port is requested;
	// SGP.22 v2 chips (5ber/9eSIM/eSTK/non-MEP phones) reject unknown tag 0x82.
	cmdReq := req
	if chMeta.MEPSupported {
		p := targetPort
		cmdReq.PortID = &p
	} else if req.PortID != nil && *req.PortID > 0 {
		p := *req.PortID
		cmdReq.PortID = &p
	} else {
		cmdReq.PortID = nil
	}

	cmdDER, err := BuildEnableProfileRequest(cmdReq)
	if err != nil {
		_ = lch.Close(ctx)
		return err
	}
	resp, err := s.execES10InChannel(ctx, lch, cmdDER)
	_ = lch.Close(ctx)
	if err != nil {
		return err
	}
	if err := ParseProfileLifecycleResult(resp, TagEnableProfile, "EnableProfile"); err != nil {
		return err
	}

	if req.RefreshFlag {
		_ = s.apduMgr.RefreshSlot(ctx, channelID)
	}
	s.autoSyncPendingNotifications(ctx, channelID)
	s.emitEvent(domain.TopicEuiccProfilesChanged, domain.ProfilesChangedEvent{
		ChannelID: channelID,
		Action:    "enabled",
		ICCID:     target.ICCID,
	})
	return nil
}

// DisableProfile disables an enabled profile, enforcing PPR1 unless req.Force is true.
func (s *Service) DisableProfile(ctx context.Context, channelID string, req domain.ProfileTarget) error {
	lch, _, err := s.apduMgr.OpenISDR(ctx, channelID)
	if err != nil {
		return err
	}

	profRaw, err := s.execES10InChannel(ctx, lch, BuildGetProfilesInfoRequest())
	if err != nil {
		_ = lch.Close(ctx)
		return err
	}
	profiles, err := ParseGetProfilesInfoResponse(profRaw)
	if err != nil {
		_ = lch.Close(ctx)
		return err
	}

	target, found := findTargetProfile(profiles, req.ICCID, req.ISDPAID)
	if !found {
		_ = lch.Close(ctx)
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "target profile not found on eUICC")
	}
	if target.ProfileState != domain.ProfileStateEnabled {
		_ = lch.Close(ctx)
		return domain.NewError(domain.ErrConflict, domain.CodeConflict, "profile is already disabled")
	}
	if target.PolicyRules.PPR1DisableDisallowed && !req.Force {
		_ = lch.Close(ctx)
		return domain.NewError(domain.ErrPolicyViolation, domain.CodePPRDisallowed,
			"profile policy rule PPR1 disallows disabling this profile (pass force=true to override)")
	}

	cmdDER, err := BuildDisableProfileRequest(req)
	if err != nil {
		_ = lch.Close(ctx)
		return err
	}
	resp, err := s.execES10InChannel(ctx, lch, cmdDER)
	_ = lch.Close(ctx)
	if err != nil {
		return err
	}
	if err := ParseProfileLifecycleResult(resp, TagDisableProfile, "DisableProfile"); err != nil {
		return err
	}

	if req.RefreshFlag {
		_ = s.apduMgr.RefreshSlot(ctx, channelID)
	}
	s.autoSyncPendingNotifications(ctx, channelID)
	s.emitEvent(domain.TopicEuiccProfilesChanged, domain.ProfilesChangedEvent{
		ChannelID: channelID,
		Action:    "disabled",
		ICCID:     target.ICCID,
	})
	return nil
}

// DeleteProfile permanently deletes a disabled profile, rejecting enabled profiles (409) and PPR2-protected profiles (422).
func (s *Service) DeleteProfile(ctx context.Context, channelID, iccid string) error {
	iccid = strings.TrimSpace(iccid)
	if iccid == "" {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "iccid is required")
	}

	lch, _, err := s.apduMgr.OpenISDR(ctx, channelID)
	if err != nil {
		return err
	}

	profRaw, err := s.execES10InChannel(ctx, lch, BuildGetProfilesInfoRequest())
	if err != nil {
		_ = lch.Close(ctx)
		return err
	}
	profiles, err := ParseGetProfilesInfoResponse(profRaw)
	if err != nil {
		_ = lch.Close(ctx)
		return err
	}

	target, found := findTargetProfile(profiles, iccid, "")
	if !found {
		_ = lch.Close(ctx)
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound,
			fmt.Sprintf("profile %q not found on eUICC", iccid))
	}
	if target.ProfileState == domain.ProfileStateEnabled {
		_ = lch.Close(ctx)
		return domain.NewError(domain.ErrConflict, domain.CodeConflict,
			"cannot delete an enabled profile; disable the profile first")
	}
	if target.PolicyRules.PPR2DeleteDisallowed {
		_ = lch.Close(ctx)
		return domain.NewError(domain.ErrPolicyViolation, domain.CodePPRDisallowed,
			"profile policy rule PPR2 disallows deleting this profile")
	}

	cmdDER, err := BuildDeleteProfileRequest(iccid, "")
	if err != nil {
		_ = lch.Close(ctx)
		return err
	}
	resp, err := s.execES10InChannel(ctx, lch, cmdDER)
	_ = lch.Close(ctx)
	if err != nil {
		return err
	}
	if err := ParseProfileLifecycleResult(resp, TagDeleteProfile, "DeleteProfile"); err != nil {
		return err
	}

	s.autoSyncPendingNotifications(ctx, channelID)
	s.emitEvent(domain.TopicEuiccProfilesChanged, domain.ProfilesChangedEvent{
		ChannelID: channelID,
		Action:    "deleted",
		ICCID:     iccid,
	})
	return nil
}

// SetNickname updates a profile's UTF-8 local nickname (max 64 bytes; empty string clears nickname).
func (s *Service) SetNickname(ctx context.Context, channelID, iccid, nickname string) error {
	cmdDER, err := BuildSetNicknameRequest(iccid, nickname)
	if err != nil {
		return err
	}
	lch, _, err := s.apduMgr.OpenISDR(ctx, channelID)
	if err != nil {
		return err
	}
	resp, err := s.execES10InChannel(ctx, lch, cmdDER)
	_ = lch.Close(ctx)
	if err != nil {
		return err
	}
	if err := ParseSetNicknameResponse(resp); err != nil {
		return err
	}
	s.emitEvent(domain.TopicEuiccProfilesChanged, domain.ProfilesChangedEvent{
		ChannelID: channelID,
		Action:    "nickname_updated",
		ICCID:     strings.TrimSpace(iccid),
	})
	return nil
}

// ListNotifications returns pending eUICC notifications via ES10b ListNotification (BF28).
func (s *Service) ListNotifications(ctx context.Context, channelID string, opFilter string) ([]domain.NotificationMeta, error) {
	cmdDER, err := BuildListNotificationRequest(opFilter)
	if err != nil {
		return nil, err
	}
	lch, _, err := s.apduMgr.OpenISDR(ctx, channelID)
	if err != nil {
		return nil, err
	}
	resp, err := s.execES10InChannel(ctx, lch, cmdDER)
	_ = lch.Close(ctx)
	if err != nil {
		return nil, err
	}
	list, err := ParseListNotificationResponse(resp)
	if err != nil {
		return nil, err
	}
	wantOp := strings.ToLower(strings.TrimSpace(opFilter))
	if wantOp == "" || wantOp == "all" {
		return list, nil
	}
	filtered := make([]domain.NotificationMeta, 0, len(list))
	for _, item := range list {
		if strings.EqualFold(item.ProfileManagementOperation, wantOp) {
			filtered = append(filtered, item)
		}
	}
	return filtered, nil
}

// ProcessNotification retrieves a signed PendingNotification (BF2B), delivers it via ES9+ HandleNotification,
// and optionally deletes it from the eUICC (BF30) on successful delivery.
func (s *Service) ProcessNotification(ctx context.Context, channelID string, seqNumber uint64, removeAfter bool) error {
	lch, _, err := s.apduMgr.OpenISDR(ctx, channelID)
	if err != nil {
		return err
	}
	retRaw, err := s.execES10InChannel(ctx, lch, BuildRetrieveNotificationRequest(seqNumber))
	var fallbackAddr string
	if err == nil {
		// Also query metadata list if notificationAddress was omitted inside inner PendingNotification
		if listRaw, lErr := s.execES10InChannel(ctx, lch, EncodeTLV(TagListNotification, nil)); lErr == nil {
			if metas, pErr := ParseListNotificationResponse(listRaw); pErr == nil {
				for _, m := range metas {
					if m.SeqNumber == seqNumber {
						fallbackAddr = m.NotificationAddress
						break
					}
				}
			}
		}
	}
	_ = lch.Close(ctx)
	if err != nil {
		return err
	}

	items, err := ParseRetrieveNotificationResponse(retRaw)
	if err != nil {
		return err
	}
	item := items[0]
	targetAddr := strings.TrimSpace(item.Meta.NotificationAddress)
	if targetAddr == "" {
		targetAddr = strings.TrimSpace(fallbackAddr)
	}
	if targetAddr == "" {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("notification #%d has no notificationAddress", seqNumber))
	}

	// Deliver to SM-DP+; if offline/failed, keep notification on eUICC (SPEC_01 #24 & Edge Case #12).
	if err := s.es9.HandleNotification(ctx, targetAddr, item.PendingDER); err != nil {
		return err
	}

	if removeAfter {
		if err := s.RemoveNotification(ctx, channelID, seqNumber); err != nil {
			return err
		}
		return nil
	}

	s.emitEvent(domain.TopicEuiccNotificationsChanged, domain.NotificationsChangedEvent{
		ChannelID: channelID,
		Action:    "processed",
		SeqNumber: seqNumber,
	})
	return nil
}

// ProcessAllNotifications delivers all pending notifications on channelID in sequence.
func (s *Service) ProcessAllNotifications(ctx context.Context, channelID string, removeAfter bool) (*domain.BatchNotificationResult, error) {
	metas, err := s.ListNotifications(ctx, channelID, "")
	if err != nil {
		return nil, err
	}
	res := &domain.BatchNotificationResult{
		Total:   len(metas),
		Results: make([]domain.NotificationProcessItem, 0, len(metas)),
	}
	for _, m := range metas {
		item := domain.NotificationProcessItem{SeqNumber: m.SeqNumber}
		pErr := s.ProcessNotification(ctx, channelID, m.SeqNumber, removeAfter)
		if pErr != nil {
			item.Success = false
			item.Error = pErr.Error()
			res.Failed++
		} else {
			item.Success = true
			res.Succeeded++
			if removeAfter {
				item.Removed = true
				res.Removed++
			}
		}
		res.Results = append(res.Results, item)
	}
	return res, nil
}

// RemoveNotification deletes a notification from eUICC memory via ES10b NotificationSent (BF30).
func (s *Service) RemoveNotification(ctx context.Context, channelID string, seqNumber uint64) error {
	lch, _, err := s.apduMgr.OpenISDR(ctx, channelID)
	if err != nil {
		return err
	}
	resp, err := s.execES10InChannel(ctx, lch, BuildNotificationSentRequest(seqNumber))
	_ = lch.Close(ctx)
	if err != nil {
		return err
	}
	if err := ParseNotificationSentResponse(resp); err != nil {
		return err
	}
	s.emitEvent(domain.TopicEuiccNotificationsChanged, domain.NotificationsChangedEvent{
		ChannelID: channelID,
		Action:    "removed",
		SeqNumber: seqNumber,
	})
	return nil
}

func (s *Service) autoSyncPendingNotifications(ctx context.Context, channelID string) {
	autoSend, autoDelete := s.getAutoNotificationPolicy()
	if !autoSend {
		s.emitEvent(domain.TopicEuiccNotificationsChanged, domain.NotificationsChangedEvent{
			ChannelID: channelID,
			Action:    "queued",
		})
		return
	}
	// Non-fatal best-effort delivery per SPEC_01 Edge Case #12
	_, _ = s.ProcessAllNotifications(ctx, channelID, autoDelete)
}

// MemoryReset executes a guarded ES10c EuiccMemoryReset (BF34), verifying ConfirmEIDSuffix matches the last 4..32 hex chars of chip EID.
func (s *Service) MemoryReset(ctx context.Context, channelID string, req domain.MemoryResetRequest) error {
	suffix := strings.ToUpper(strings.TrimSpace(req.ConfirmEIDSuffix))
	if len(suffix) < 4 || len(suffix) > 32 {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeConfirmationRequired,
			"confirmEidSuffix must be 4 to 32 hex characters matching the end of the chip EID")
	}
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
			return domain.NewError(domain.ErrInvalidArgument, domain.CodeConfirmationRequired,
				"confirmEidSuffix must contain only hexadecimal characters")
		}
	}

	cmdDER, err := BuildMemoryResetRequest(req.ResetOptions)
	if err != nil {
		return err
	}

	lch, _, err := s.apduMgr.OpenISDR(ctx, channelID)
	if err != nil {
		return err
	}
	defer lch.Close(ctx)

	eidRaw, err := s.execES10InChannel(ctx, lch, BuildGetEuiccDataEIDRequest())
	if err != nil {
		return err
	}
	chipEID, err := ParseGetEuiccDataEIDResponse(eidRaw)
	if err != nil {
		return err
	}
	if !strings.HasSuffix(strings.ToUpper(chipEID), suffix) {
		return domain.NewError(domain.ErrForbidden, domain.CodeConfirmationRequired,
			"confirmEidSuffix does not match the target eUICC EID suffix")
	}

	resp, err := s.execES10InChannel(ctx, lch, cmdDER)
	if err != nil {
		return err
	}
	if err := ParseMemoryResetResponse(resp); err != nil {
		return err
	}

	s.emitEvent(domain.TopicEuiccProfilesChanged, domain.ProfilesChangedEvent{
		ChannelID: channelID,
		Action:    "memory_reset",
	})
	return nil
}

// GetAPDULog returns up to limit recent ISO 7816-4 APDU trace entries for channelID (or all channels if empty).
func (s *Service) GetAPDULog(_ context.Context, channelID string, limit int) ([]domain.APDUTraceEntry, error) {
	if limit <= 0 {
		limit = 200
	}
	return s.apduMgr.GetTraceLog(channelID, limit), nil
}

// ExportDiagnostics collects a full OpenEUICC diagnostic bundle (channel, chipInfo, unfiltered profiles, notifications, APDU log, compatibility).
func (s *Service) ExportDiagnostics(ctx context.Context, channelID string) (*domain.DiagnosticBundle, error) {
	bundle := &domain.DiagnosticBundle{
		GeneratedAt: time.Now().UTC(),
	}
	if ch, _, err := s.apduMgr.FindChannel(ctx, channelID); err == nil {
		bundle.Channel = &ch
	} else {
		return nil, err
	}
	if ci, err := s.GetChipInfo(ctx, channelID); err == nil {
		bundle.ChipInfo = ci
	}
	if profs, err := s.ListProfiles(ctx, channelID, true); err == nil {
		bundle.Profiles = profs
	}
	if notifs, err := s.ListNotifications(ctx, channelID, ""); err == nil {
		bundle.Notifications = notifs
	}
	bundle.APDULog = s.apduMgr.GetTraceLog(channelID, 500)
	if compat, err := s.CompatibilityCheck(ctx); err == nil {
		bundle.Compatibility = compat
	}
	return bundle, nil
}

// SetCustomISDRs updates the custom ISD-R AID fallback list.
func (s *Service) SetCustomISDRs(_ context.Context, aids []string) error {
	return s.apduMgr.SetCustomISDRs(aids)
}

// GetCustomISDRs returns the active ISD-R AID fallback list.
func (s *Service) GetCustomISDRs(_ context.Context) ([]string, error) {
	return s.apduMgr.GetCustomISDRs(), nil
}
