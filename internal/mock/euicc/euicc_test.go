package euicc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"esim-manager/internal/domain"
)

func TestMockEuiccFullBERAPDUParityRoundTrip(t *testing.T) {
	bus := domain.NewInMemoryEventBus(128)
	evCh, unsub := bus.Subscribe()
	defer unsub()

	env := NewService(bus)
	ctx := context.Background()

	// 1. Multi-slot enumeration (internal MEP 2 ports + removable 5ber + external USB CCID)
	channels, err := env.ListChannels(ctx)
	if err != nil {
		t.Fatalf("ListChannels failed: %v", err)
	}
	if len(channels) != 4 {
		t.Fatalf("expected 4 channels, got %d: %+v", len(channels), channels)
	}
	if !channels[0].MEPSupported || !channels[0].IsInternal || channels[0].EID != MockInternalEID {
		t.Fatalf("unexpected internal port 0 channel: %+v", channels[0])
	}
	if !channels[2].IsRemovable || channels[2].EID != MockRemovableEID {
		t.Fatalf("unexpected removable 5ber channel: %+v", channels[2])
	}
	if channels[3].Driver != "usbfs-ccid" || channels[3].EID != MockUSBCCIDEID {
		t.Fatalf("unexpected USB CCID channel: %+v", channels[3])
	}

	// 2. Compatibility check
	compat, err := env.CompatibilityCheck(ctx)
	if err != nil || len(compat) < 4 {
		t.Fatalf("CompatibilityCheck failed: compat=%+v err=%v", compat, err)
	}
	for _, c := range compat {
		if !c.Supported || !c.Available {
			t.Fatalf("expected mock slot supported=true, got %+v", c)
		}
	}

	// 3. ChipInfo (EID, EUICCInfo1, EUICCInfo2, MEP Ports, ConfiguredAddresses) + SetDefaultDPAddress
	chip, err := env.GetChipInfo(ctx, MockChannelInternalPort0)
	if err != nil {
		t.Fatalf("GetChipInfo failed: %v", err)
	}
	if chip.EID != MockInternalEID || chip.EUICCInfo1 == nil || chip.EUICCInfo2 == nil || len(chip.Ports) != 2 {
		t.Fatalf("unexpected ChipInfo: %+v", chip)
	}
	if err := env.SetDefaultDPAddress(ctx, MockChannelInternalPort0, "smdp-plus.newcarrier.io"); err != nil {
		t.Fatalf("SetDefaultDPAddress failed: %v", err)
	}
	chipAfter, err := env.GetChipInfo(ctx, MockChannelInternalPort0)
	if err != nil || chipAfter.DefaultDPAddress != "smdp-plus.newcarrier.io" {
		t.Fatalf("expected updated DefaultDPAddress, got %+v err=%v", chipAfter, err)
	}
	// Restore default SM-DP+
	_ = env.SetDefaultDPAddress(ctx, MockChannelInternalPort0, DefaultMockSMDPAddress)

	// 4. ListProfiles filtered vs unfiltered (GET RESPONSE 61 XX chaining exercised automatically because 6 profiles > 240 bytes!)
	filtered, err := env.ListProfiles(ctx, MockChannelInternalPort0, false)
	if err != nil {
		t.Fatalf("ListProfiles(filtered) failed: %v", err)
	}
	unfiltered, err := env.ListProfiles(ctx, MockChannelInternalPort0, true)
	if err != nil {
		t.Fatalf("ListProfiles(unfiltered) failed: %v", err)
	}
	if len(filtered) != 4 || len(unfiltered) != 6 {
		t.Fatalf("expected 4 operational vs 6 unfiltered profiles, got %d vs %d", len(filtered), len(unfiltered))
	}

	// 5. SM-DS Discovery (ES11)
	smdsEvents, err := env.DiscoverSMDS(ctx, MockChannelInternalPort0, "")
	if err != nil || len(smdsEvents) != 3 {
		t.Fatalf("DiscoverSMDS expected 3 events, got %+v err=%v", smdsEvents, err)
	}

	// 6. Normal 2-step Download & Segmented BPP Install
	sess1, err := env.InitiateDownload(ctx, MockChannelInternalPort0, domain.DownloadStartRequest{
		ActivationCode: MockACNormal,
	})
	if err != nil {
		t.Fatalf("InitiateDownload(normal) failed: %v", err)
	}
	if sess1.CCRequired || sess1.ProfileMetadata == nil || sess1.ProfileMetadata.ICCID != "89659000112233445501" {
		t.Fatalf("unexpected InitiateDownload(normal) session: %+v", sess1)
	}
	dlRes1, err := env.ConfirmDownload(ctx, sess1.SessionID, domain.DownloadConfirmRequest{Confirm: true})
	if err != nil {
		t.Fatalf("ConfirmDownload(normal) failed: %v", err)
	}
	if dlRes1.Status != "installed" || dlRes1.ICCID != "89659000112233445501" || dlRes1.Profile == nil {
		t.Fatalf("unexpected DownloadResult: %+v", dlRes1)
	}

	// 7. Confirmation-Code Protected Download (missing CC -> 400; wrong CC -> SMDP 8.2.5/3.8; right CC "1234" -> installed!)
	sessCC, err := env.InitiateDownload(ctx, MockChannelInternalPort0, domain.DownloadStartRequest{
		ActivationCode: MockACWithCC,
	})
	if err != nil || !sessCC.CCRequired {
		t.Fatalf("InitiateDownload(CC) expected CCRequired=true, got %+v err=%v", sessCC, err)
	}
	if _, err := env.ConfirmDownload(ctx, sessCC.SessionID, domain.DownloadConfirmRequest{Confirm: true}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument when CC omitted, got %v", err)
	}
	_, wrongCCErr := env.ConfirmDownload(ctx, sessCC.SessionID, domain.DownloadConfirmRequest{
		Confirm:          true,
		ConfirmationCode: "9999",
	})
	var appErr *domain.AppError
	if !errors.As(wrongCCErr, &appErr) || appErr.SubjectCode != "8.2.5" || appErr.ReasonCode != "3.8" {
		t.Fatalf("expected SMDP 8.2.5/3.8 on wrong CC, got %v", wrongCCErr)
	}
	dlResCC, err := env.ConfirmDownload(ctx, sessCC.SessionID, domain.DownloadConfirmRequest{
		Confirm:          true,
		ConfirmationCode: MockConfirmationCode,
	})
	if err != nil || dlResCC.ICCID != "89441000223344556602" {
		t.Fatalf("ConfirmDownload(valid CC) failed: res=%+v err=%v", dlResCC, err)
	}

	// 8. PPR Warning detection + CancelDownload (BF41 + ES9+)
	sessPPR, err := env.InitiateDownload(ctx, MockChannelInternalPort0, domain.DownloadStartRequest{
		ActivationCode: MockACPPR,
	})
	if err != nil || len(sessPPR.PPRWarning) < 2 {
		t.Fatalf("expected PPR warnings on MockACPPR, got %+v err=%v", sessPPR, err)
	}
	if err := env.CancelDownload(ctx, sessPPR.SessionID, domain.CancelReasonPPRNotAllowed); err != nil {
		t.Fatalf("CancelDownload failed: %v", err)
	}
	if len(env.RSPServer.CancelledSessions) == 0 {
		t.Fatalf("expected ES9+ cancelSession recorded on MockRSPServer")
	}

	// 9. Enable / Disable / PPR1 enforcement / SetNickname / Delete & PPR2 enforcement
	port0 := 0
	if err := env.EnableProfile(ctx, MockChannelInternalPort0, domain.ProfileTarget{
		ICCID:       MockICCIDDisabledTravel,
		RefreshFlag: true,
		PortID:      &port0,
	}); err != nil {
		t.Fatalf("EnableProfile failed: %v", err)
	}

	// Deleting an enabled profile must fail with ErrConflict (409)
	if err := env.DeleteProfile(ctx, MockChannelInternalPort0, MockICCIDDisabledTravel); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict deleting enabled profile, got %v", err)
	}

	// Disabling PPR1 profile without force must fail with ErrPolicyViolation / PPR_DISALLOWED (422)
	if err := env.DisableProfile(ctx, MockChannelInternalPort1, domain.ProfileTarget{
		ICCID: MockICCIDEnabledPPR1PPR2,
		Force: false,
	}); !errors.Is(err, domain.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation disabling PPR1 profile without force, got %v", err)
	}
	// Disabling PPR1 profile WITH force=true succeeds!
	if err := env.DisableProfile(ctx, MockChannelInternalPort1, domain.ProfileTarget{
		ICCID: MockICCIDEnabledPPR1PPR2,
		Force: true,
	}); err != nil {
		t.Fatalf("DisableProfile(force=true) failed: %v", err)
	}

	// Deleting disabled PPR2 profile must fail with ErrPolicyViolation (422)
	if err := env.DeleteProfile(ctx, MockChannelInternalPort0, MockICCIDDisabledPPR2); !errors.Is(err, domain.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation deleting PPR2 profile, got %v", err)
	}

	// SetNickname + Delete normal disabled profile ("89659000112233445501")
	if err := env.SetNickname(ctx, MockChannelInternalPort0, "89659000112233445501", "新加坡旅行卡"); err != nil {
		t.Fatalf("SetNickname failed: %v", err)
	}
	if err := env.DeleteProfile(ctx, MockChannelInternalPort0, "89659000112233445501"); err != nil {
		t.Fatalf("DeleteProfile(disabled normal) failed: %v", err)
	}

	// 10. Notifications list, single process, batch process-all, and remove
	notifs, err := env.ListNotifications(ctx, MockChannelInternalPort0, "")
	if err != nil || len(notifs) < 2 {
		t.Fatalf("ListNotifications failed: %+v err=%v", notifs, err)
	}
	if err := env.ProcessNotification(ctx, MockChannelInternalPort0, notifs[0].SeqNumber, false); err != nil {
		t.Fatalf("ProcessNotification(removeAfter=false) failed: %v", err)
	}
	if err := env.RemoveNotification(ctx, MockChannelInternalPort0, notifs[0].SeqNumber); err != nil {
		t.Fatalf("RemoveNotification failed: %v", err)
	}
	batchRes, err := env.ProcessAllNotifications(ctx, MockChannelInternalPort0, true)
	if err != nil || batchRes.Failed != 0 || batchRes.Succeeded == 0 {
		t.Fatalf("ProcessAllNotifications failed: %+v err=%v", batchRes, err)
	}
	remNotifs, err := env.ListNotifications(ctx, MockChannelInternalPort0, "")
	if err != nil || len(remNotifs) != 0 {
		t.Fatalf("expected 0 remaining notifications after ProcessAll(removeAfter=true), got %+v", remNotifs)
	}

	// 11. Custom ISD-R AIDs & Diagnostics Export & APDU Trace Log
	if err := env.SetCustomISDRs(ctx, []string{"A0000005591010FFFFFFFF8900050500"}); err != nil {
		t.Fatalf("SetCustomISDRs failed: %v", err)
	}
	aids, err := env.GetCustomISDRs(ctx)
	if err != nil || len(aids) != 2 {
		t.Fatalf("expected custom AID + fallback StandardISDRAID, got %+v err=%v", aids, err)
	}
	diag, err := env.ExportDiagnostics(ctx, MockChannelRemovable5ber)
	if err != nil || diag.ChipInfo == nil || len(diag.APDULog) == 0 {
		t.Fatalf("ExportDiagnostics failed: %+v err=%v", diag, err)
	}

	// 12. Guarded MemoryReset: wrong EID suffix rejected (403), short suffix rejected (400), matching suffix succeeds!
	if err := env.MemoryReset(ctx, MockChannelUSBCCID, domain.MemoryResetRequest{
		ResetOptions:     domain.MemoryResetOptions{DeleteOperationalProfiles: true},
		ConfirmEIDSuffix: "12", // < 4 chars
	}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument on 2-char suffix, got %v", err)
	}
	if err := env.MemoryReset(ctx, MockChannelUSBCCID, domain.MemoryResetRequest{
		ResetOptions:     domain.MemoryResetOptions{DeleteOperationalProfiles: true},
		ConfirmEIDSuffix: "FFFF", // wrong suffix
	}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on mismatched EID suffix, got %v", err)
	}
	if err := env.MemoryReset(ctx, MockChannelUSBCCID, domain.MemoryResetRequest{
		ResetOptions:     domain.MemoryResetOptions{DeleteOperationalProfiles: true, ResetDefaultSMDPAddress: true},
		ConfirmEIDSuffix: MockUSBCCIDEID[len(MockUSBCCIDEID)-6:],
	}); err != nil {
		t.Fatalf("MemoryReset with valid EID suffix failed: %v", err)
	}
	usbProfs, err := env.ListProfiles(ctx, MockChannelUSBCCID, true)
	if err != nil || len(usbProfs) != 0 {
		t.Fatalf("expected 0 profiles on USB CCID after MemoryReset, got %+v err=%v", usbProfs, err)
	}

	// 13. Verify EventBus received progress, profile, and notification events!
	seenTopics := make(map[string]int)
	deadline := time.After(100 * time.Millisecond)
drain:
	for {
		select {
		case ev := <-evCh:
			seenTopics[ev.Topic]++
		case <-deadline:
			break drain
		}
	}
	for _, wantTopic := range []string{
		domain.TopicEuiccDownloadProgress,
		domain.TopicEuiccProfilesChanged,
		domain.TopicEuiccNotificationsChanged,
	} {
		if seenTopics[wantTopic] == 0 {
			t.Fatalf("expected events emitted on %q, got map=%v", wantTopic, seenTopics)
		}
	}

	// Verify APDU trace log captured genuine ISO 7816-4 STORE DATA & GET RESPONSE commands
	logEntries, err := env.GetAPDULog(ctx, MockChannelInternalPort0, 500)
	if err != nil || len(logEntries) < 10 {
		t.Fatalf("expected rich APDU trace log, got %d entries (err=%v)", len(logEntries), err)
	}
	foundGetResp := false
	for _, e := range logEntries {
		if strings.HasPrefix(e.CommandHex, "01C00000") || strings.HasPrefix(e.CommandHex, "00C00000") {
			foundGetResp = true
			break
		}
	}
	if !foundGetResp {
		t.Fatalf("expected GET RESPONSE (00/01 C0 00 00) chaining in APDU trace log")
	}
}

func TestStrictSGP22ChannelContinuityEarlyBPPErrorAndNonMEPEnable(t *testing.T) {
	bus := domain.NewInMemoryEventBus(64)
	env := NewService(bus)
	ctx := context.Background()

	// 1. Strict SGP.22 §5.7.1 single-channel volatile state continuity:
	//    BF2E -> BF38 must share one logical channel; BF21 -> BF36 must share one logical channel.
	env.InternalChip.StrictSGP22Session = true

	if _, err := env.DiscoverSMDS(ctx, MockChannelInternalPort0, ""); err != nil {
		t.Fatalf("strict DiscoverSMDS failed (channel closed mid-session?): %v", err)
	}
	sess, err := env.InitiateDownload(ctx, MockChannelInternalPort0, domain.DownloadStartRequest{
		ActivationCode: MockACNormal,
		IMEI:           "352906111234567",
	})
	if err != nil {
		t.Fatalf("strict InitiateDownload failed (channel closed mid-session?): %v", err)
	}
	if _, err := env.ConfirmDownload(ctx, sess.SessionID, domain.DownloadConfirmRequest{Confirm: true}); err != nil {
		t.Fatalf("strict ConfirmDownload failed (channel closed between BF21 and BF36?): %v", err)
	}

	// 2. Intermediate BPP segment returning early BF37 error must abort immediately without sending remaining segments.
	env.InternalChip.BPPSegmentsReceived = 0
	env.InternalChip.InjectBPPErrorAtSeg = 2
	sess2, err := env.InitiateDownload(ctx, MockChannelInternalPort0, domain.DownloadStartRequest{
		ActivationCode: "LPA:1$" + DefaultMockSMDPAddress + "$MATCH-EARLY-ABORT-01",
	})
	if err != nil {
		t.Fatalf("InitiateDownload(early err) failed: %v", err)
	}
	if _, err := env.ConfirmDownload(ctx, sess2.SessionID, domain.DownloadConfirmRequest{Confirm: true}); !errors.Is(err, domain.ErrAPDU) {
		t.Fatalf("expected ErrAPDU on intermediate BPP BF37 error, got %v", err)
	}
	if env.InternalChip.BPPSegmentsReceived != 2 {
		t.Fatalf("expected ConfirmDownload to abort immediately after segment 2, got %d segments sent", env.InternalChip.BPPSegmentsReceived)
	}
	env.InternalChip.InjectBPPErrorAtSeg = 0

	// 3. SGP.22 v2 non-MEP chip (removable-slot1) rejects tag 0x82 with 6A 80; EnableProfile with PortID=0 or nil must omit 0x82 and succeed!
	zeroPort := 0
	if err := env.EnableProfile(ctx, MockChannelRemovable5ber, domain.ProfileTarget{
		ICCID:       "89811000998877665540",
		RefreshFlag: true,
		PortID:      &zeroPort,
	}); err != nil {
		t.Fatalf("EnableProfile on non-MEP removable slot with portId=0 failed (tag 0x82 leaked?): %v", err)
	}
}
