package call

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"esim-manager/internal/android"
	"esim-manager/internal/domain"
)

type fakeCmdHandler func(name string, args []string) (android.CmdResult, error)

type fakeCmdExec struct {
	mu       sync.Mutex
	calls    []string
	handler  fakeCmdHandler
	shHandle func(script string) (android.CmdResult, error)
}

func (f *fakeCmdExec) Run(_ context.Context, name string, args ...string) (android.CmdResult, error) {
	f.mu.Lock()
	cmdLine := strings.TrimSpace(name + " " + strings.Join(args, " "))
	f.calls = append(f.calls, cmdLine)
	h := f.handler
	f.mu.Unlock()

	if h != nil {
		return h(name, args)
	}
	return android.CmdResult{}, nil
}

func (f *fakeCmdExec) RunShell(_ context.Context, script string) (android.CmdResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, "sh -c "+script)
	sh := f.shHandle
	f.mu.Unlock()

	if sh != nil {
		return sh(script)
	}
	return android.CmdResult{}, nil
}

func (f *fakeCmdExec) recordedCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func TestValidateDialNumberAndDTMF(t *testing.T) {
	validNumbers := []struct {
		raw     string
		want    string
		wantURI string
	}{
		{"+1 (415) 555-0101", "+14155550101", "tel:+14155550101"},
		{"tel:+86 138-0013-8000", "+8613800138000", "tel:+8613800138000"},
		{"*#06#", "*#06#", "tel:*%2306%23"},
		{"*100*1#", "*100*1#", "tel:*100*1%23"},
		{"+15550100,123;9", "+15550100,123;9", "tel:+15550100,123;9"},
	}
	for _, tc := range validNumbers {
		got, err := ValidateDialNumber(tc.raw)
		if err != nil {
			t.Fatalf("ValidateDialNumber(%q) unexpected error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("ValidateDialNumber(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		if uri := FormatTelURI(got); uri != tc.wantURI {
			t.Fatalf("FormatTelURI(%q) = %q, want %q", got, uri, tc.wantURI)
		}
	}

	invalidNumbers := []string{
		"",
		"   ",
		"+",
		"***###",
		"---",
		"+123; rm -rf /",
		"123$456",
		"123\n456",
		"alice@example.com",
		strings.Repeat("1", 65),
	}
	for _, bad := range invalidNumbers {
		if _, err := ValidateDialNumber(bad); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("ValidateDialNumber(%q) error = %v, want ErrInvalidArgument", bad, err)
		}
	}

	for _, d := range []string{"0", "5", "9", "*", "#", "A", "B", "C", "D"} {
		norm, err := ValidateDTMF(d)
		if err != nil || norm != d {
			t.Fatalf("ValidateDTMF(%q) = (%q, %v), want (%q, nil)", d, norm, err, d)
		}
		if _, ok := DTMFKeyEventCode(norm); !ok {
			t.Fatalf("expected keyevent code for %q", norm)
		}
	}
	if norm, err := ValidateDTMF("c"); err != nil || norm != "C" {
		t.Fatalf("ValidateDTMF(\"c\") = (%q, %v), want (\"C\", nil)", norm, err)
	}
	for _, bad := range []string{"", "12", "E", " ", "?", " 1"} {
		if _, err := ValidateDTMF(bad); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("ValidateDTMF(%q) = %v, want ErrInvalidArgument", bad, err)
		}
	}
}

func TestParseDumpsysTelecomAndRegistry(t *testing.T) {
	compactRaw := `
CallsManager:
  mCalls:
    [TC@1, ACTIVE, com.android.phone/com.android.services.telephony.TelephonyConnectionService, tel:+14155550199, O, childs(0), subId=1]
  CallAudioManager:
    CallAudioState[isMuted: true, route: SPEAKER, supportedRouteMask: EARPIECE|SPEAKER]
`
	snap := ParseDumpsysTelecom(compactRaw)
	if !snap.HasAudioState || !snap.Muted || !snap.SpeakerOn {
		t.Fatalf("unexpected audio state: %+v", snap)
	}
	if len(snap.Calls) != 1 {
		t.Fatalf("len(Calls) = %d, want 1", len(snap.Calls))
	}
	c := snap.Calls[0]
	if c.CallID != "TC@1" || c.State != domain.CallStateActive || c.Direction != domain.CallDirectionOutgoing || c.Number != "+14155550199" || c.SubID != 1 {
		t.Fatalf("unexpected compact call parse: %+v", c)
	}

	multilineRaw := `
CallsManager:
  Calls:
    Call TC@2 [2026-12-03 15:10:00.000](MT - incoming)
      State: RINGING
      Handle: tel:+8613800138000
      CallerDisplayName: Alice Wang
      TargetPhoneAccount: ComponentInfo{com.android.phone/.TelephonyConnectionService}, [2], UserHandle{0}
    Call TC@3 [2026-12-03 15:09:00.000](MO - outgoing)
      State: ON_HOLD
      Handle: tel:*100%23
  HistoricalCalls:
    Call TC@2 [2026-12-03 15:10:00.000](MT - incoming)
      State: DISCONNECTED
`
	snap2 := ParseDumpsysTelecom(multilineRaw)
	if len(snap2.Calls) != 2 {
		t.Fatalf("len(snap2.Calls) = %d, want 2: %+v", len(snap2.Calls), snap2.Calls)
	}
	if snap2.Calls[0].CallID != "TC@2" || snap2.Calls[0].State != domain.CallStateRingingIncoming ||
		snap2.Calls[0].ContactName != "Alice Wang" || snap2.Calls[0].SubID != 2 {
		t.Fatalf("unexpected multiline incoming call: %+v", snap2.Calls[0])
	}
	if snap2.Calls[1].CallID != "TC@3" || snap2.Calls[1].State != domain.CallStateHolding || !snap2.Calls[1].OnHold || snap2.Calls[1].Number != "*100#" {
		t.Fatalf("unexpected multiline holding call: %+v", snap2.Calls[1])
	}

	regRaw := `
Phone Id=0
  mCallState=0
  mSubId=1
Phone Id=1
  mCallState=2
  mCallIncomingNumber=+442079460958
  mSubId=2
  mPreciseCallState=Ringing: 0, Foreground: 3, Background: 0, Disconnect cause: -1
`
	regCalls := ParseDumpsysTelephonyRegistry(regRaw)
	if len(regCalls) != 1 {
		t.Fatalf("len(regCalls) = %d, want 1: %+v", len(regCalls), regCalls)
	}
	if regCalls[0].SlotIndex != 1 || regCalls[0].SubID != 2 || regCalls[0].State != domain.CallStateDialingOutgoing {
		t.Fatalf("unexpected registry slot call: %+v", regCalls[0])
	}
}

func TestCallHistoryContentAndSQLiteFallbacks(t *testing.T) {
	contentRaw := `Row: 0 _id=10, number=+14155550101, name=Doe, John, type=1, date=1700000010000, duration=65, new=0, subscription_id=1, geocoded_location=San Francisco, CA
Row: 1 _id=11, number=+8613800138000, name=NULL, type=3, date=1700000020000, duration=0, new=1, subscription_id=2, geocoded_location=Beijing`

	entries, err := ParseContentCallLog(contentRaw)
	if err != nil {
		t.Fatalf("ParseContentCallLog error: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("len(entries) = %d, want 2", len(entries))
	}
	// Sorted DESC by date: _id=11 first, _id=10 second.
	if entries[0].ID != 11 || entries[0].TypeLabel != "missed" || !entries[0].New || entries[0].SubID != 2 {
		t.Fatalf("entries[0] = %+v", entries[0])
	}
	if entries[1].ID != 10 || entries[1].Name != "Doe, John" || entries[1].GeocodedLocation != "San Francisco, CA" {
		t.Fatalf("entries[1] comma preservation failed: %+v", entries[1])
	}

	// Verify sqlite3 -json and pipe fallbacks via Service.GetHistory & DeleteHistory.
	mode := "sqlite_json"
	bus := domain.NewInMemoryEventBus(16)
	subCh, unsub := bus.Subscribe()
	defer unsub()

	execer := &fakeCmdExec{
		handler: func(name string, args []string) (android.CmdResult, error) {
			switch name {
			case "content":
				return android.CmdResult{Stdout: "Error while accessing provider:call_log"}, fmt.Errorf("provider down")
			case "sqlite3":
				if len(args) > 0 && args[0] == "-json" {
					if mode == "sqlite_json" {
						return android.CmdResult{
							Stdout: `[{"_id":21,"number":"+15550001","name":"Bob","type":2,"date":1700000050000,"duration":30,"new":0,"subscription_id":"1","geocoded_location":"NY"},{"_id":20,"number":"+15550002","name":"","type":3,"date":1700000040000,"duration":0,"new":1,"subscription_id":"2","geocoded_location":""}]`,
						}, nil
					}
					return android.CmdResult{Stderr: "unknown option: -json"}, fmt.Errorf("no -json")
				}
				if len(args) > 0 && args[0] == "-separator" {
					return android.CmdResult{
						Stdout: "30|+819012345678|Tokyo Office|1|1700000090000|120|0|2|Tokyo\n",
					}, nil
				}
				// DELETE query
				if len(args) == 2 && strings.Contains(args[1], "DELETE FROM calls") {
					return android.CmdResult{Stdout: "1\n"}, nil
				}
			}
			return android.CmdResult{}, nil
		},
	}

	svc := NewServiceWithConfig(ServiceConfig{
		Exec:           execer,
		Events:         bus,
		CallLogDBPaths: []string{"/tmp/fake_calllog.db"},
	})

	ctx := context.Background()
	sub1 := 1
	page, err := svc.GetHistory(ctx, domain.CallHistoryFilter{SubID: &sub1, Limit: 10, Offset: 0})
	if err != nil {
		t.Fatalf("GetHistory (sqlite -json) error: %v", err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != 21 {
		t.Fatalf("unexpected page: %+v", page)
	}

	// Switch to pipe fallback
	mode = "sqlite_pipe"
	page2, err := svc.GetHistory(ctx, domain.CallHistoryFilter{Query: "tokyo"})
	if err != nil {
		t.Fatalf("GetHistory (sqlite pipe) error: %v", err)
	}
	if page2.Total != 1 || page2.Items[0].ID != 30 {
		t.Fatalf("unexpected pipe fallback page: %+v", page2)
	}

	// Delete nonexistent ID -> 404 NotFound
	if err := svc.DeleteHistory(ctx, 999); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("DeleteHistory(999) = %v, want ErrNotFound", err)
	}

	// Delete existing ID -> sqlite fallback succeeds and emits TopicCallHistoryChanged
	if err := svc.DeleteHistory(ctx, 30); err != nil {
		t.Fatalf("DeleteHistory(30) error: %v", err)
	}
	select {
	case evt := <-subCh:
		if evt.Topic != domain.TopicCallHistoryChanged {
			t.Fatalf("evt.Topic = %s, want %s", evt.Topic, domain.TopicCallHistoryChanged)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for TopicCallHistoryChanged")
	}
}

func TestAndroidServiceCallControlAndWatcher(t *testing.T) {
	var mu sync.Mutex
	telecomDump := "CallsManager:\n  mCalls:\n"
	failAmStart := true
	failAcceptCmd := true
	failEndCmd := false

	execer := &fakeCmdExec{
		handler: func(name string, args []string) (android.CmdResult, error) {
			mu.Lock()
			defer mu.Unlock()

			switch name {
			case "dumpsys":
				if len(args) > 0 && args[0] == "telecom" {
					return android.CmdResult{Stdout: telecomDump}, nil
				}
				return android.CmdResult{Stdout: ""}, nil
			case "content":
				return android.CmdResult{Stdout: "No result found.\n"}, nil
			case "am":
				if failAmStart {
					return android.CmdResult{Stdout: "Error: Activity not started"}, nil
				}
				return android.CmdResult{}, nil
			case "cmd":
				if len(args) >= 2 && args[0] == "telecom" && args[1] == "place-call" {
					telecomDump = "CallsManager:\n  mCalls:\n    [TC@1, DIALING, com.android.phone/..., tel:+14155550100, O, subId=1]\n"
					return android.CmdResult{}, nil
				}
				if len(args) >= 2 && args[0] == "telecom" && args[1] == "accept-ringing-call" && failAcceptCmd {
					return android.CmdResult{}, fmt.Errorf("cmd telecom accept unsupported")
				}
				if len(args) >= 2 && args[0] == "telecom" && args[1] == "end-call" {
					if failEndCmd {
						return android.CmdResult{}, fmt.Errorf("end-call failed")
					}
					telecomDump = "CallsManager:\n  mCalls:\n"
					return android.CmdResult{}, nil
				}
				return android.CmdResult{}, nil
			case "input":
				return android.CmdResult{}, nil
			}
			return android.CmdResult{}, nil
		},
	}

	bus := domain.NewInMemoryEventBus(64)
	subCh, unsub := bus.Subscribe()
	defer unsub()

	svc := NewServiceWithConfig(ServiceConfig{
		Exec:         execer,
		Events:       bus,
		PollInterval: 25 * time.Millisecond,
		ATDevice:     "/dev/smd7",
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Outgoing Dial (falls back from failed `am start` to `cmd telecom place-call`, binds call-1 <-> TC@1).
	sub1 := 1
	dialed, err := svc.Dial(ctx, domain.DialRequest{Number: "+1 415 555 0100", SubID: &sub1})
	if err != nil {
		t.Fatalf("Dial error: %v", err)
	}
	if dialed.CallID != "call-1" || dialed.State != domain.CallStateDialingOutgoing {
		t.Fatalf("unexpected dialed call: %+v", dialed)
	}

	// Remote answers -> dumpsys transitions TC@1 to ACTIVE -> canonical call-1 becomes ACTIVE.
	mu.Lock()
	telecomDump = "CallsManager:\n  mCalls:\n    [TC@1, ACTIVE, com.android.phone/..., tel:+14155550100, O, subId=1]\n"
	mu.Unlock()

	active, err := svc.GetActiveCalls(ctx)
	if err != nil || len(active) != 1 || active[0].CallID != "call-1" || active[0].State != domain.CallStateActive {
		t.Fatalf("GetActiveCalls = (%+v, %v), want [call-1 ACTIVE]", active, err)
	}

	// SendDTMF via AT+VTS shell path
	if err := svc.SendDTMF(ctx, "call-1", "9"); err != nil {
		t.Fatalf("SendDTMF error: %v", err)
	}

	// Control Mute + Speaker + Hold
	tr := true
	fl := false
	held, err := svc.Control(ctx, "call-1", domain.CallControlRequest{Muted: &tr, SpeakerOn: &tr, OnHold: &tr})
	if err != nil {
		t.Fatalf("Control hold error: %v", err)
	}
	if held.State != domain.CallStateHolding || !held.OnHold || !held.Muted || !held.SpeakerOn {
		t.Fatalf("unexpected held state: %+v", held)
	}
	resumed, err := svc.Control(ctx, "call-1", domain.CallControlRequest{OnHold: &fl})
	if err != nil || resumed.State != domain.CallStateActive || resumed.OnHold {
		t.Fatalf("Control unhold = (%+v, %v)", resumed, err)
	}

	// Hangup is idempotent on repeated calls; unknown callId returns ErrNotFound.
	if err := svc.Hangup(ctx, "call-1"); err != nil {
		t.Fatalf("first Hangup error: %v", err)
	}
	if err := svc.Hangup(ctx, "call-1"); err != nil {
		t.Fatalf("second idempotent Hangup error: %v", err)
	}
	if err := svc.Hangup(ctx, "unknown-call-id"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Hangup(unknown) = %v, want ErrNotFound", err)
	}

	// Drain buffered events before testing incoming watcher.
	for len(subCh) > 0 {
		<-subCh
	}

	// 2. Start background watcher and inject an incoming call in dumpsys telecom.
	svc.StartWatcher(ctx)
	defer svc.StopWatcher()

	mu.Lock()
	telecomDump = "CallsManager:\n  mCalls:\n    [TC@9, RINGING, com.android.phone/..., tel:+8613800138000, I, subId=2]\n"
	mu.Unlock()

	var gotIncoming bool
	deadline := time.After(2 * time.Second)
	for !gotIncoming {
		select {
		case evt := <-subCh:
			if evt.Topic == domain.TopicCallIncoming {
				rawJSON, err := json.Marshal(evt.Data)
				if err != nil {
					t.Fatalf("marshal incoming payload: %v", err)
				}
				var m map[string]any
				if err := json.Unmarshal(rawJSON, &m); err != nil {
					t.Fatalf("unmarshal incoming payload: %v", err)
				}
				if m["callId"] != "TC@9" {
					t.Fatalf("top-level callId = %v, want TC@9", m["callId"])
				}
				nested, _ := m["call"].(map[string]any)
				if nested["callId"] != "TC@9" {
					t.Fatalf("nested call.callId = %v, want TC@9", nested["callId"])
				}
				gotIncoming = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for TopicCallIncoming from watcher")
		}
	}

	// Answer falls back from failed `cmd telecom accept-ringing-call` to `input keyevent 5`.
	if err := svc.Answer(ctx, "TC@9"); err != nil {
		t.Fatalf("Answer(TC@9) error: %v", err)
	}
	// Answering again while ACTIVE must return 409 Conflict.
	if err := svc.Answer(ctx, "TC@9"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("Answer(ACTIVE) = %v, want ErrConflict", err)
	}
}

func TestStateMachineSlotIDReuseAndBoundedRecent(t *testing.T) {
	sm := NewStateMachine()

	// 1. Outgoing call-1 binds to telephony.registry slot-0, then disconnects.
	outInfo, _ := sm.RegisterOutgoing("+14155550100", 1)
	if outInfo.CallID != "call-1" {
		t.Fatalf("expected call-1, got %s", outInfo.CallID)
	}

	sm.Reconcile(TelecomSnapshot{}, []RegistrySlotCall{
		{SlotIndex: 0, SubID: 1, State: domain.CallStateActive, Direction: domain.CallDirectionOutgoing, Number: "+14155550100"},
	})
	if got := sm.TelecomIDFor("call-1"); got != "slot-0" {
		t.Fatalf("TelecomIDFor(call-1) = %q, want slot-0", got)
	}

	// Disconnect via empty snapshot.
	_, discIDs := sm.Reconcile(TelecomSnapshot{}, nil)
	if len(discIDs) != 1 || discIDs[0] != "call-1" {
		t.Fatalf("expected call-1 disconnected, got %v", discIDs)
	}
	// Idempotent recent lookup still works for both call-1 and slot-0.
	if _, active, known := sm.Lookup("call-1"); active || !known {
		t.Fatalf("expected call-1 to be known inactive recent call")
	}

	// 2. Subsequent incoming call on reused slot-0 must NOT hijack call-1!
	evts, _ := sm.Reconcile(TelecomSnapshot{}, []RegistrySlotCall{
		{SlotIndex: 0, SubID: 1, State: domain.CallStateRingingIncoming, Direction: domain.CallDirectionIncoming, Number: "+8613800138000"},
	})
	active := sm.ActiveCalls()
	if len(active) != 1 {
		t.Fatalf("expected 1 active call, got %+v", active)
	}
	if active[0].CallID != "slot-0" || active[0].Direction != domain.CallDirectionIncoming || active[0].Number != "+8613800138000" || active[0].State != domain.CallStateRingingIncoming {
		t.Fatalf("incoming call on reused slot-0 hijacked old ID or wrong metadata: %+v", active[0])
	}
	sawIncoming := false
	for _, e := range evts {
		if e.Topic == domain.TopicCallIncoming {
			sawIncoming = true
		}
	}
	if !sawIncoming {
		t.Fatal("expected TopicCallIncoming for new incoming call on reused slot-0")
	}

	// 3. Verify sm.recent stays strictly bounded by maxRecentCalls even when telecomID != canonical.
	for i := 0; i < maxRecentCalls+50; i++ {
		c, _ := sm.RegisterOutgoing(fmt.Sprintf("+1555%07d", i), 1)
		sm.Reconcile(TelecomSnapshot{
			Calls: []ParsedCall{
				{CallID: fmt.Sprintf("TC@%d", 1000+i), Direction: domain.CallDirectionOutgoing, Number: c.Number, State: domain.CallStateActive},
			},
		}, nil)
		_, _, _, err := sm.MarkDisconnected(c.CallID, "LOCAL_HANGUP")
		if err != nil {
			t.Fatalf("MarkDisconnected(%s) error: %v", c.CallID, err)
		}
	}
	sm.mu.Lock()
	recentLen := len(sm.recent)
	orderLen := len(sm.recentOrder)
	sm.mu.Unlock()
	if recentLen > maxRecentCalls || orderLen > maxRecentCalls {
		t.Fatalf("recent cache unbounded: len(recent)=%d len(recentOrder)=%d max=%d", recentLen, orderLen, maxRecentCalls)
	}
}

func TestControlErrorWrapCauseNonNilOnCommandFailure(t *testing.T) {
	execer := &fakeCmdExec{
		handler: func(name string, args []string) (android.CmdResult, error) {
			switch name {
			case "dumpsys":
				if len(args) > 0 && args[0] == "telecom" {
					return android.CmdResult{Stdout: "[TC@1, ACTIVE, com.android.phone/..., tel:+15550100, O]\n"}, nil
				}
			case "cmd":
				// Exit 0 with Android error text (err == nil, hasAndroidCmdFailure == true)
				return android.CmdResult{Stdout: "Error: unsupported telecom command"}, nil
			case "input":
				return android.CmdResult{Stderr: "permission denied"}, fmt.Errorf("exit status 1")
			}
			return android.CmdResult{}, nil
		},
	}

	svc := NewServiceWithConfig(ServiceConfig{Exec: execer})
	ctx := context.Background()
	tr := true

	_, err := svc.Control(ctx, "TC@1", domain.CallControlRequest{SpeakerOn: &tr})
	var appErr *domain.AppError
	if !errors.As(err, &appErr) || appErr.Cause == nil {
		t.Fatalf("SpeakerOn failure should wrap non-nil Cause, got %#v", err)
	}

	_, err = svc.Control(ctx, "TC@1", domain.CallControlRequest{OnHold: &tr})
	appErr = nil
	if !errors.As(err, &appErr) || appErr.Cause == nil {
		t.Fatalf("OnHold failure should wrap non-nil Cause, got %#v", err)
	}
}

func TestCallHistoryInProcessSQLiteFallbackAndMissingOptionalColumns(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// Create a stale shadow DB (older mtime) and a fresher full calllog.db.
	shadowPath := filepath.Join(tmp, "calllog_shadow.db")
	fullPath := filepath.Join(tmp, "calllog.db")

	shadowDB, err := android.OpenSQLite(ctx, shadowPath, false)
	if err != nil {
		t.Fatalf("open shadow db: %v", err)
	}
	// Minimal schema: omits name, subscription_id, phone_account_id, geocoded_location.
	if _, err := shadowDB.ExecContext(ctx, `
		CREATE TABLE calls (
			_id INTEGER PRIMARY KEY,
			number TEXT,
			type INTEGER,
			date INTEGER,
			duration INTEGER,
			new INTEGER
		);
		INSERT INTO calls (_id, number, type, date, duration, new)
		VALUES (1, '+447700900123', 3, 1700000001000, 0, 1);
	`); err != nil {
		t.Fatalf("seed shadow db: %v", err)
	}
	_ = shadowDB.Close()

	// Backdate shadow DB so fullPath is picked first by PickBestSQLitePath.
	oldTime := time.Now().Add(-1 * time.Hour)
	_ = os.Chtimes(shadowPath, oldTime, oldTime)

	fullDB, err := android.OpenSQLite(ctx, fullPath, false)
	if err != nil {
		t.Fatalf("open full db: %v", err)
	}
	if _, err := fullDB.ExecContext(ctx, `
		CREATE TABLE calls (
			_id INTEGER PRIMARY KEY,
			number TEXT,
			name TEXT,
			type INTEGER,
			date INTEGER,
			duration INTEGER,
			new INTEGER,
			subscription_id TEXT,
			phone_account_id TEXT,
			geocoded_location TEXT
		);
		INSERT INTO calls (_id, number, name, type, date, duration, new, subscription_id, phone_account_id, geocoded_location) VALUES
			(101, '+8613800138000', 'Alice', 1, 1700000100000, 42, 0, '1', '1', 'Beijing'),
			(102, '+447700900123', NULL, 3, 1700000200000, 0, 1, '8986012345678901234', '', 'United Kingdom');
	`); err != nil {
		t.Fatalf("seed full db: %v", err)
	}
	_ = fullDB.Close()

	// Simulate real Android 13 Meizu 18 Pro:
	// - `content` prints Java NullPointerException (even with exit 0)
	// - `sqlite3` CLI does not exist on device
	execer := &fakeCmdExec{
		handler: func(name string, args []string) (android.CmdResult, error) {
			switch name {
			case "content":
				return android.CmdResult{
					Stdout: "",
					Stderr: "Error while accessing provider:call_log\njava.lang.NullPointerException: Attempt to invoke interface method on a null object reference in IAppOpsService.reportRuntimeAppOpAccessMessageAndGetConfig",
				}, nil
			case "sqlite3":
				return android.CmdResult{Stderr: "sqlite3: not found"}, fmt.Errorf("exec sqlite3: executable file not found")
			}
			return android.CmdResult{}, nil
		},
	}

	bus := domain.NewInMemoryEventBus(16)
	subCh, unsub := bus.Subscribe()
	defer unsub()

	svc := NewServiceWithConfig(ServiceConfig{
		Exec:           execer,
		Events:         bus,
		CallLogDBPaths: []string{fullPath, shadowPath},
	})

	// 1. GetHistory must seamlessly read fullPath via in-process pure-Go SQLite.
	page, err := svc.GetHistory(ctx, domain.CallHistoryFilter{Limit: 10})
	if err != nil {
		t.Fatalf("GetHistory via in-process SQLite error: %v", err)
	}
	if page.Total != 2 || len(page.Items) != 2 {
		t.Fatalf("unexpected page: %+v", page)
	}
	// Sorted by date DESC: 102 first, 101 second.
	if page.Items[0].ID != 102 || page.Items[0].SubID != 0 || page.Items[0].PhoneAccountID != "8986012345678901234" || !page.Items[0].New {
		t.Fatalf("unexpected item[0] (ICCID subscription_id handling): %+v", page.Items[0])
	}
	if page.Items[1].ID != 101 || page.Items[1].Name != "Alice" || page.Items[1].SubID != 1 || page.Items[1].GeocodedLocation != "Beijing" {
		t.Fatalf("unexpected item[1]: %+v", page.Items[1])
	}

	// 2. DeleteHistory must delete row 101 directly in SQLite and emit TopicCallHistoryChanged.
	if err := svc.DeleteHistory(ctx, 101); err != nil {
		t.Fatalf("DeleteHistory(101) via in-process SQLite error: %v", err)
	}
	select {
	case evt := <-subCh:
		if evt.Topic != domain.TopicCallHistoryChanged {
			t.Fatalf("evt.Topic = %s, want %s", evt.Topic, domain.TopicCallHistoryChanged)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for TopicCallHistoryChanged")
	}

	// Verify row 101 is actually gone and repeating delete returns ErrNotFound.
	pageAfter, err := svc.GetHistory(ctx, domain.CallHistoryFilter{})
	if err != nil || pageAfter.Total != 1 || pageAfter.Items[0].ID != 102 {
		t.Fatalf("after delete expected only row 102, got %+v (err=%v)", pageAfter, err)
	}
	if err := svc.DeleteHistory(ctx, 101); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("repeat DeleteHistory(101) = %v, want ErrNotFound", err)
	}

	// 3. Minimal schema DB (missing optional columns) must also query and delete cleanly via PRAGMA table_info.
	minSvc := NewServiceWithConfig(ServiceConfig{
		Exec:           execer,
		CallLogDBPaths: []string{shadowPath},
	})
	minPage, err := minSvc.GetHistory(ctx, domain.CallHistoryFilter{})
	if err != nil {
		t.Fatalf("GetHistory minimal schema error: %v", err)
	}
	if minPage.Total != 1 || minPage.Items[0].ID != 1 || minPage.Items[0].Number != "+447700900123" || minPage.Items[0].TypeLabel != "missed" {
		t.Fatalf("unexpected minimal schema page: %+v", minPage)
	}
	if err := minSvc.DeleteHistory(ctx, 1); err != nil {
		t.Fatalf("DeleteHistory minimal schema error: %v", err)
	}
	emptyPage, err := minSvc.GetHistory(ctx, domain.CallHistoryFilter{})
	if err != nil || emptyPage.Total != 0 {
		t.Fatalf("expected empty page after delete, got %+v (err=%v)", emptyPage, err)
	}
}

func TestContentCallLogCircuitBreakerAndSQLitePathCache(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "calllog.db")

	db, err := android.OpenSQLite(ctx, dbPath, false)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		CREATE TABLE calls (
			_id INTEGER PRIMARY KEY,
			number TEXT,
			name TEXT,
			type INTEGER,
			date INTEGER,
			duration INTEGER,
			new INTEGER
		);
		INSERT INTO calls (_id, number, name, type, date, duration, new) VALUES
			(1, '+14155550101', 'Alice', 1, 1700000100000, 30, 0),
			(2, '+14155550102', 'Bob', 2, 1700000200000, 15, 0);
	`); err != nil {
		t.Fatalf("seed db: %v", err)
	}
	_ = db.Close()

	var (
		mu              sync.Mutex
		contentCalls    int
		contentRecovers bool
	)
	execer := &fakeCmdExec{
		handler: func(name string, args []string) (android.CmdResult, error) {
			mu.Lock()
			defer mu.Unlock()
			switch name {
			case "content":
				contentCalls++
				if contentRecovers {
					return android.CmdResult{
						Stdout: "Row: 0 _id=99, number=+14155550999, name=Recovered, type=1, date=1700000900000, duration=5, new=0\n",
					}, nil
				}
				return android.CmdResult{
					Stderr: "java.lang.NullPointerException: AppOpsManager failure",
				}, nil
			case "dumpsys":
				return android.CmdResult{Stdout: "CallsManager:\n  mCalls:\n"}, nil
			}
			return android.CmdResult{}, nil
		},
	}

	var nowMu sync.Mutex
	curTime := time.Date(2026, 12, 4, 2, 0, 0, 0, time.UTC)

	svc := NewServiceWithConfig(ServiceConfig{
		Exec:           execer,
		CallLogDBPaths: []string{dbPath},
	})
	svc.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curTime
	}

	// 1. First GetHistory triggers content:// once, trips 10m circuit breaker, and caches SQLite path.
	page, err := svc.GetHistory(ctx, domain.CallHistoryFilter{})
	if err != nil || page.Total != 2 {
		t.Fatalf("first GetHistory = (%+v, %v), want total=2", page, err)
	}
	mu.Lock()
	c1 := contentCalls
	mu.Unlock()
	if c1 != 1 {
		t.Fatalf("expected exactly 1 content call, got %d", c1)
	}

	// 2. Subsequent GetHistory, PollOnce, and DeleteHistory must bypass content CLI completely.
	for i := 0; i < 3; i++ {
		if _, err := svc.GetHistory(ctx, domain.CallHistoryFilter{}); err != nil {
			t.Fatalf("cached GetHistory %d error: %v", i, err)
		}
		if err := svc.PollOnce(ctx); err != nil {
			t.Fatalf("PollOnce %d error: %v", i, err)
		}
	}
	if err := svc.DeleteHistory(ctx, 1); err != nil {
		t.Fatalf("DeleteHistory(1) via circuit-broken SQLite error: %v", err)
	}

	mu.Lock()
	c2 := contentCalls
	mu.Unlock()
	if c2 != 1 {
		t.Fatalf("circuit breaker failed to skip content CLI: contentCalls=%d, want 1", c2)
	}

	// 3. After 11 minutes (> 10m TTL), content:// is probed again and succeeds if recovered.
	nowMu.Lock()
	curTime = curTime.Add(11 * time.Minute)
	nowMu.Unlock()
	mu.Lock()
	contentRecovers = true
	mu.Unlock()

	recoveredPage, err := svc.GetHistory(ctx, domain.CallHistoryFilter{})
	if err != nil || recoveredPage.Total != 1 || recoveredPage.Items[0].ID != 99 {
		t.Fatalf("expected content:// recovery after TTL, got %+v (err=%v)", recoveredPage, err)
	}

	// 4. Re-trip circuit breaker, then remove SQLite DB -> must reset breaker and fall back to content://.
	mu.Lock()
	contentRecovers = false
	mu.Unlock()
	if _, err := svc.GetHistory(ctx, domain.CallHistoryFilter{}); err != nil {
		t.Fatalf("re-trip GetHistory error: %v", err)
	}
	if !svc.isContentCallLogBroken() {
		t.Fatal("expected contentCallLogBroken to be re-tripped")
	}
	_ = os.Remove(dbPath)
	mu.Lock()
	contentRecovers = true
	mu.Unlock()

	fallbackPage, err := svc.GetHistory(ctx, domain.CallHistoryFilter{})
	if err != nil || fallbackPage.Total != 1 || fallbackPage.Items[0].ID != 99 {
		t.Fatalf("expected reset & content:// retry when SQLite disappears, got %+v (err=%v)", fallbackPage, err)
	}
	if svc.isContentCallLogBroken() {
		t.Fatal("expected circuit breaker to reset after SQLite failure")
	}
}

func TestCmdTelecomNoShellCommandCircuitBreaker(t *testing.T) {
	var (
		mu              sync.Mutex
		telecomDump     = "CallsManager:\n  mCalls:\n    [TC@5, RINGING, com.android.phone/..., tel:+14155550155, I, subId=1]\n"
		cmdTelecomCalls int
	)

	execer := &fakeCmdExec{
		handler: func(name string, args []string) (android.CmdResult, error) {
			mu.Lock()
			defer mu.Unlock()
			switch name {
			case "dumpsys":
				if len(args) > 0 && args[0] == "telecom" {
					return android.CmdResult{Stdout: telecomDump}, nil
				}
				return android.CmdResult{}, nil
			case "cmd":
				if len(args) > 0 && args[0] == "telecom" {
					cmdTelecomCalls++
					return android.CmdResult{Stdout: "No shell command implementation.\n"}, nil
				}
				return android.CmdResult{}, nil
			case "input":
				if len(args) == 2 && args[0] == "keyevent" && args[1] == "5" {
					telecomDump = "CallsManager:\n  mCalls:\n    [TC@5, ACTIVE, com.android.phone/..., tel:+14155550155, I, subId=1]\n"
				}
				if len(args) == 2 && args[0] == "keyevent" && args[1] == "6" {
					telecomDump = "CallsManager:\n  mCalls:\n"
				}
				return android.CmdResult{}, nil
			}
			return android.CmdResult{}, nil
		},
	}

	svc := NewServiceWithConfig(ServiceConfig{Exec: execer})
	ctx := context.Background()

	// 1. Answer runs `cmd telecom accept-ringing-call` once -> sees "No shell command implementation." -> caches unsupported -> falls back to keyevent 5.
	if err := svc.Answer(ctx, "TC@5"); err != nil {
		t.Fatalf("Answer error: %v", err)
	}
	if !svc.isCmdTelecomUnsupported() {
		t.Fatal("expected cmdTelecomUnsupported to be cached true")
	}

	// 2. Subsequent SendDTMF, Control(OnHold), and Hangup must skip `cmd telecom` completely.
	if err := svc.SendDTMF(ctx, "TC@5", "5"); err != nil {
		t.Fatalf("SendDTMF error: %v", err)
	}
	tr, fl := true, false
	if _, err := svc.Control(ctx, "TC@5", domain.CallControlRequest{OnHold: &tr}); err != nil {
		t.Fatalf("Control hold error: %v", err)
	}
	if _, err := svc.Control(ctx, "TC@5", domain.CallControlRequest{OnHold: &fl}); err != nil {
		t.Fatalf("Control unhold error: %v", err)
	}
	if err := svc.Hangup(ctx, "TC@5"); err != nil {
		t.Fatalf("Hangup error: %v", err)
	}

	mu.Lock()
	gotTelecomCalls := cmdTelecomCalls
	mu.Unlock()
	if gotTelecomCalls != 1 {
		t.Fatalf("expected cmd telecom to be invoked only once before circuit-break, got %d", gotTelecomCalls)
	}
}
