package sms

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"esim-manager/internal/android"
	"esim-manager/internal/domain"
)

type fakeCmdCall struct {
	Name string
	Args []string
}

type fakeCmdExec struct {
	mu      sync.Mutex
	calls   []fakeCmdCall
	runFn   func(ctx context.Context, name string, args ...string) (android.CmdResult, error)
	shellFn func(ctx context.Context, script string) (android.CmdResult, error)
}

func (f *fakeCmdExec) Run(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeCmdCall{Name: name, Args: append([]string(nil), args...)})
	fn := f.runFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, name, args...)
	}
	return android.CmdResult{ExitCode: 1, Stderr: "unhandled command"}, fmt.Errorf("unhandled command: %s %v", name, args)
}

func (f *fakeCmdExec) RunShell(ctx context.Context, script string) (android.CmdResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeCmdCall{Name: "sh", Args: []string{"-c", script}})
	fn := f.shellFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, script)
	}
	return android.CmdResult{ExitCode: 1, Stderr: "unhandled shell"}, fmt.Errorf("unhandled shell")
}

func TestComputeSegmentsAndSplitMultipart(t *testing.T) {
	cases := []struct {
		name      string
		body      string
		encoding  string
		charCount int
		segments  int
		perSeg    int
		single    int
		remaining int
	}{
		{
			name:      "empty",
			body:      "",
			encoding:  EncodingGSM7,
			charCount: 0,
			segments:  0,
			perSeg:    160,
			single:    160,
			remaining: 160,
		},
		{
			name:      "gsm7_short",
			body:      "Hello GSM-7 @£$¥ΔΩ!",
			encoding:  EncodingGSM7,
			charCount: 19,
			segments:  1,
			perSeg:    160,
			single:    160,
			remaining: 141,
		},
		{
			name:      "gsm7_exact_160",
			body:      strings.Repeat("A", 160),
			encoding:  EncodingGSM7,
			charCount: 160,
			segments:  1,
			perSeg:    160,
			single:    160,
			remaining: 0,
		},
		{
			name:      "gsm7_161_boundary",
			body:      strings.Repeat("A", 161),
			encoding:  EncodingGSM7,
			charCount: 161,
			segments:  2,
			perSeg:    153,
			single:    160,
			remaining: 145,
		},
		{
			name:      "gsm7_306_exact_2_segments",
			body:      strings.Repeat("B", 306),
			encoding:  EncodingGSM7,
			charCount: 306,
			segments:  2,
			perSeg:    153,
			single:    160,
			remaining: 0,
		},
		{
			name:      "gsm7_extension_all_chars",
			body:      `^{}\[~]|€`,
			encoding:  EncodingGSM7,
			charCount: 18, // 9 extension chars * 2 septets each
			segments:  1,
			perSeg:    160,
			single:    160,
			remaining: 142,
		},
		{
			name:      "gsm7_extension_80_euros_single",
			body:      strings.Repeat("€", 80),
			encoding:  EncodingGSM7,
			charCount: 160,
			segments:  1,
			perSeg:    160,
			single:    160,
			remaining: 0,
		},
		{
			name:      "gsm7_extension_81_euros_no_split_escape",
			body:      strings.Repeat("€", 81),
			encoding:  EncodingGSM7,
			charCount: 162,
			segments:  2,
			perSeg:    153,
			single:    160,
			remaining: 143, // seg 1 holds 76*2=152 septets, seg 2 holds 5*2=10 septets -> 153-10=143
		},
		{
			name:      "gsm7_extension_straddling_153_boundary",
			body:      strings.Repeat("A", 152) + "€" + strings.Repeat("B", 151),
			encoding:  EncodingGSM7,
			charCount: 305, // seg 1: 152, seg 2: 2 + 151 = 153
			segments:  2,
			perSeg:    153,
			single:    160,
			remaining: 0,
		},
		{
			name:      "backtick_triggers_ucs2",
			body:      "hello `world`",
			encoding:  EncodingUCS2,
			charCount: 13,
			segments:  1,
			perSeg:    70,
			single:    70,
			remaining: 57,
		},
		{
			name:      "ucs2_exact_70_cjk",
			body:      strings.Repeat("中", 70),
			encoding:  EncodingUCS2,
			charCount: 70,
			segments:  1,
			perSeg:    70,
			single:    70,
			remaining: 0,
		},
		{
			name:      "ucs2_71_cjk_boundary",
			body:      strings.Repeat("中", 71),
			encoding:  EncodingUCS2,
			charCount: 71,
			segments:  2,
			perSeg:    67,
			single:    70,
			remaining: 63,
		},
		{
			name:      "ucs2_surrogate_35_emojis_single",
			body:      strings.Repeat("😀", 35),
			encoding:  EncodingUCS2,
			charCount: 70, // 35 * 2 UTF-16 code units
			segments:  1,
			perSeg:    70,
			single:    70,
			remaining: 0,
		},
		{
			name:      "ucs2_surrogate_36_emojis_no_broken_pair",
			body:      strings.Repeat("😀", 36),
			encoding:  EncodingUCS2,
			charCount: 72,
			segments:  2,
			perSeg:    67,
			single:    70,
			remaining: 61, // seg 1 holds 33*2=66 units, seg 2 holds 3*2=6 units -> 67-6=61
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ComputeSegments(tc.body)
			if got.Encoding != tc.encoding ||
				got.CharCount != tc.charCount ||
				got.SegmentCount != tc.segments ||
				got.PerSegmentLimit != tc.perSeg ||
				got.SingleLimit != tc.single ||
				got.Remaining != tc.remaining {
				t.Fatalf("ComputeSegments() = %+v, want enc=%s count=%d seg=%d per=%d single=%d rem=%d",
					got, tc.encoding, tc.charCount, tc.segments, tc.perSeg, tc.single, tc.remaining)
			}

			parts := SplitMultipart(tc.body)
			if len(parts) != tc.segments {
				t.Fatalf("len(SplitMultipart) = %d, want %d", len(parts), tc.segments)
			}
			if strings.Join(parts, "") != tc.body {
				t.Fatalf("SplitMultipart joined text mismatch")
			}
			for idx, part := range parts {
				pInfo := ComputeSegments(part)
				if pInfo.CharCount > tc.perSeg {
					t.Fatalf("part %d CharCount = %d exceeds perSegmentLimit %d", idx, pInfo.CharCount, tc.perSeg)
				}
			}
		})
	}
}

func TestEncodeSubmitPDUs(t *testing.T) {
	// Single GSM-7 PDU with delivery report
	pdus, err := EncodeSubmitPDUs("+15550101", "Hello €!", true)
	if err != nil {
		t.Fatalf("EncodeSubmitPDUs single GSM7: %v", err)
	}
	if len(pdus) != 1 || pdus[0].TPDULen <= 0 || !strings.HasPrefix(pdus[0].Hex, "0021") {
		t.Fatalf("unexpected single GSM7 PDU: %+v", pdus)
	}

	// Multipart UCS-2 PDUs with UDH
	longUCS2 := strings.Repeat("测试", 40) // 80 UTF-16 code units -> 2 segments
	pdusUCS2, err := EncodeSubmitPDUs("10086", longUCS2, false)
	if err != nil {
		t.Fatalf("EncodeSubmitPDUs multipart UCS2: %v", err)
	}
	if len(pdusUCS2) != 2 {
		t.Fatalf("len(pdusUCS2) = %d, want 2", len(pdusUCS2))
	}
	if !strings.HasPrefix(pdusUCS2[0].Hex, "0041") {
		t.Fatalf("expected TP-UDHI bit (0x41) in first octet, got %s", pdusUCS2[0].Hex[:6])
	}
}

func TestParseContentQueryEdgeCases(t *testing.T) {
	if rows, err := ParseContentQuery("No result found.\n", KnownSMSColumns); err != nil || len(rows) != 0 {
		t.Fatalf("expected empty rows for 'No result found.', got %v, err=%v", rows, err)
	}

	if _, err := ParseContentQuery("Error while accessing provider:sms\njava.lang.IllegalStateException: provider not ready", KnownSMSColumns); err == nil {
		t.Fatalf("expected error for provider failure output")
	}

	raw := strings.Join([]string{
		`Row: 0 _id=10, thread_id=5, address=+15550199, date=1700000100000, date_sent=1700000099000, read=0, seen=0, type=1, status=-1, body=Hello, Alice!`,
		`Line 2 with Row: fake header without column`,
		`Line 3: code=999999, thanks!, subject=NULL, service_center=+15550000, sub_id=1, locked=0, error_code=0`,
		`Row: 1 _id=11, thread_id=5, address=+15550199, date=1700000200000, date_sent=0, read=1, seen=1, type=3, status=-1, body=Escaped\, read=0\\literal, subject=NULL, sub_id=2`,
		`Row: 2 _id=12, thread_id=6, address=+15550200, date=1700000300000, read=1, type=2, body="Quoted, read=0\nSecond line"`,
		`Row: 3 _id=13, thread_id=6, address=+15550200, date=1700000400000, body="Unclosed leading quote!, read=0, type=1`,
	}, "\n")

	rows, err := ParseContentQuery(raw, KnownSMSColumns)
	if err != nil {
		t.Fatalf("ParseContentQuery error: %v", err)
	}
	if len(rows) != 4 {
		t.Fatalf("len(rows) = %d, want 4", len(rows))
	}

	wantBody0 := "Hello, Alice!\nLine 2 with Row: fake header without column\nLine 3: code=999999, thanks!"
	if rows[0]["body"] != wantBody0 {
		t.Fatalf("rows[0].body = %q, want %q", rows[0]["body"], wantBody0)
	}
	if rows[0]["subject"] != "" {
		t.Fatalf("rows[0].subject = %q, want empty for NULL", rows[0]["subject"])
	}
	if rows[0]["sub_id"] != "1" {
		t.Fatalf("rows[0].sub_id = %q, want 1", rows[0]["sub_id"])
	}

	if rows[1]["body"] != `Escaped, read=0\literal` || rows[1]["read"] != "1" || rows[1]["sub_id"] != "2" {
		t.Fatalf("rows[1] escaped parse mismatch: %+v", rows[1])
	}

	if rows[2]["body"] != "Quoted, read=0\nSecond line" || rows[2]["read"] != "1" {
		t.Fatalf("rows[2] quoted parse mismatch: %+v", rows[2])
	}

	if rows[3]["body"] != `"Unclosed leading quote!` || rows[3]["read"] != "0" || rows[3]["type"] != "1" {
		t.Fatalf("rows[3] unclosed quote parse mismatch: %+v", rows[3])
	}
}

func TestProviderContentFilteringAndSQLiteFallbacks(t *testing.T) {
	ctx := context.Background()

	t.Run("content_provider_full_filtering", func(t *testing.T) {
		execer := &fakeCmdExec{
			runFn: func(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
				if name != "content" || len(args) < 3 || args[0] != "query" {
					return android.CmdResult{}, fmt.Errorf("unexpected cmd %s %v", name, args)
				}
				uri := args[2]
				switch uri {
				case uriSimInfo:
					out := strings.Join([]string{
						"Row: 0 _id=2, sim_id=1, display_name=Carrier B, carrier_name=BetaTel, number=+15550200, icc_id=8901002, mcc_string=310, mnc_string=410, is_embedded=0",
						"Row: 1 _id=1, sim_id=0, display_name=Carrier A eSIM, carrier_name=AlphaTel, number=+15550100, icc_id=8901001, mcc=310, mnc=2, is_embedded=1",
						"Row: 2 _id=9, sim_id=-1, display_name=Old Travel SIM, carrier_name=OldTel, number=NULL, icc_id=8901999, is_embedded=0",
					}, "\n")
					return android.CmdResult{Stdout: out}, nil
				case uriConversations:
					out := strings.Join([]string{
						"Row: 0 _id=10, date=1700000200000, message_count=2, recipient_ids=1, snippet=Reply from Alpha\nLine 2, snippet_cs=0, read=0",
						"Row: 1 _id=20, date=1700000300000, message_count=1, recipient_ids=2, snippet=Draft hello, snippet_cs=0, read=1",
					}, "\n")
					return android.CmdResult{Stdout: out}, nil
				case uriCanonicalAddresses:
					out := "Row: 0 _id=1, address=+15551111\nRow: 1 _id=2, address=+15552222\n"
					return android.CmdResult{Stdout: out}, nil
				case uriSMS:
					out := strings.Join([]string{
						"Row: 0 _id=101, thread_id=10, address=+15551111, date=1700000100000, date_sent=1700000100000, read=1, seen=1, type=2, status=0, body=Outgoing ping, sub_id=1",
						"Row: 1 _id=102, thread_id=10, address=+15551111, date=1700000200000, date_sent=1700000199000, read=0, seen=0, type=1, status=-1, body=Reply from Alpha\nLine 2 OTP 7788, sub_id=1",
						"Row: 2 _id=103, thread_id=20, address=+15552222, date=1700000300000, date_sent=0, read=1, seen=1, type=3, status=-1, body=Draft hello, sub_id=2",
					}, "\n")
					return android.CmdResult{Stdout: out}, nil
				default:
					return android.CmdResult{}, fmt.Errorf("unknown uri %s", uri)
				}
			},
		}

		svc := NewService(execer, domain.NewInMemoryEventBus(16))

		sims, err := svc.ListSIMs(ctx)
		if err != nil {
			t.Fatalf("ListSIMs: %v", err)
		}
		if len(sims) != 3 || sims[0].SubID != 1 || !sims[0].IsActive || !sims[0].IsEmbedded || sims[0].MCCMNC != "31002" {
			t.Fatalf("unexpected sorted SIMs: %+v", sims)
		}
		if sims[1].SubID != 2 || !sims[1].IsActive || sims[2].SubID != 9 || sims[2].IsActive {
			t.Fatalf("unexpected SIM active flags: %+v", sims)
		}

		convs, err := svc.ListConversations(ctx, domain.ConversationFilter{Query: "otp 7788"})
		if err != nil {
			t.Fatalf("ListConversations: %v", err)
		}
		if convs.Total != 1 || convs.Items[0].ThreadID != 10 || convs.Items[0].UnreadCount != 1 || convs.Items[0].SubID != 1 {
			t.Fatalf("unexpected ListConversations result: %+v", convs)
		}

		sub2 := 2
		convsSub2, err := svc.ListConversations(ctx, domain.ConversationFilter{SubID: &sub2})
		if err != nil || convsSub2.Total != 1 || convsSub2.Items[0].ThreadID != 20 {
			t.Fatalf("ListConversations subId=2 mismatch: %+v, err=%v", convsSub2, err)
		}

		unread := false
		inboxUnread, err := svc.ListMessages(ctx, domain.MessageFilter{
			Box:  domain.SMSBoxInbox,
			Read: &unread,
		})
		if err != nil || inboxUnread.Total != 1 || inboxUnread.Items[0].ID != 102 {
			t.Fatalf("ListMessages inbox unread mismatch: %+v, err=%v", inboxUnread, err)
		}

		if _, err := svc.ListMessages(ctx, domain.MessageFilter{Box: "invalid_box"}); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument for invalid box, got %v", err)
		}

		threadPage, err := svc.GetThreadMessages(ctx, 10, 10, 0)
		if err != nil || threadPage.Total != 2 || threadPage.Items[0].ID != 101 || threadPage.Items[1].ID != 102 {
			t.Fatalf("GetThreadMessages chronological order mismatch: %+v, err=%v", threadPage, err)
		}

		if _, err := svc.GetThreadMessages(ctx, 9999, 10, 0); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for missing thread, got %v", err)
		}
	})

	t.Run("sqlite_json_and_csv_fallback_when_provider_unavailable", func(t *testing.T) {
		useCSVOnly := false
		execer := &fakeCmdExec{
			runFn: func(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
				if name == "content" {
					return android.CmdResult{Stdout: "Error while accessing provider:sms\n"}, nil
				}
				if name == "sqlite3" {
					if args[0] == "-json" {
						if useCSVOnly {
							return android.CmdResult{ExitCode: 1, Stderr: "unknown option: -json"}, fmt.Errorf("no -json")
						}
						dbPath := args[1]
						sql := args[2]
						if strings.Contains(dbPath, "telephony.db") {
							return android.CmdResult{Stdout: `[{"_id":1,"sim_id":0,"display_name":"Fallback eSIM","carrier_name":"Alpha","mcc_string":"460","mnc_string":"00","is_embedded":1}]`}, nil
						}
						if strings.Contains(sql, "FROM threads") {
							return android.CmdResult{Stdout: `[{"_id":7,"date":1700000500000,"message_count":1,"recipient_ids":"1","snippet":"Boot SMS","read":0,"address":"+8613800138000"}]`}, nil
						}
						return android.CmdResult{Stdout: `[{"_id":55,"thread_id":7,"address":"+8613800138000","date":1700000500000,"date_sent":1700000500000,"read":0,"seen":0,"type":1,"status":-1,"body":"Boot SMS\nMultiline","sub_id":1}]`}, nil
					}
					if args[0] == "-header" && args[1] == "-csv" {
						sql := args[3]
						if strings.Contains(sql, "FROM threads") {
							return android.CmdResult{Stdout: "_id,date,message_count,recipient_ids,snippet,read,address\n7,1700000500000,1,1,\"CSV Boot SMS\",0,+8613800138000\n"}, nil
						}
						return android.CmdResult{Stdout: "_id,thread_id,address,date,date_sent,read,seen,type,status,body,subject,service_center,sub_id,locked,error_code\n56,7,+8613800138000,1700000600000,1700000600000,0,0,1,-1,\"CSV Boot SMS\nLine 2\",NULL,,1,0,0\n"}, nil
					}
				}
				return android.CmdResult{}, fmt.Errorf("unexpected %s %v", name, args)
			},
		}

		svc := NewService(execer, nil)

		// 1. Test sqlite3 -json fallback
		sims, err := svc.ListSIMs(ctx)
		if err != nil || len(sims) != 1 || sims[0].DisplayName != "Fallback eSIM" || sims[0].MCCMNC != "46000" {
			t.Fatalf("sqlite3 -json ListSIMs failed: %+v, err=%v", sims, err)
		}
		msgs, err := svc.ListMessages(ctx, domain.MessageFilter{Box: domain.SMSBoxInbox})
		if err != nil || msgs.Total != 1 || msgs.Items[0].ID != 55 || msgs.Items[0].Body != "Boot SMS\nMultiline" {
			t.Fatalf("sqlite3 -json ListMessages failed: %+v, err=%v", msgs, err)
		}

		// 2. Test sqlite3 -header -csv fallback when -json is unsupported
		useCSVOnly = true
		msgsCSV, err := svc.ListMessages(ctx, domain.MessageFilter{Box: domain.SMSBoxInbox})
		if err != nil || msgsCSV.Total != 1 || msgsCSV.Items[0].ID != 56 || msgsCSV.Items[0].Body != "CSV Boot SMS\nLine 2" {
			t.Fatalf("sqlite3 -csv ListMessages failed: %+v, err=%v", msgsCSV, err)
		}
	})
}

func TestSendSMSDispatchTiersAndStatusEvents(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)

	t.Run("validation_errors", func(t *testing.T) {
		svc := NewService(&fakeCmdExec{}, nil)
		if _, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "", Body: "hi"}); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument for empty to, got %v", err)
		}
		if _, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "invalid@@@", Body: "hi"}); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument for bad to, got %v", err)
		}
		if _, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "+15550101", Body: ""}); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument for empty body, got %v", err)
		}
	})

	t.Run("tier1_cmd_isms_multipart", func(t *testing.T) {
		bus := domain.NewInMemoryEventBus(16)
		ch, unsub := bus.Subscribe()
		defer unsub()

		var sentParts []string
		autoPersisted := false
		execer := &fakeCmdExec{
			runFn: func(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
				switch name {
				case "settings":
					return android.CmdResult{Stdout: "2\n"}, nil
				case "content":
					if args[0] == "query" && args[2] == uriSimInfo {
						return android.CmdResult{Stdout: "Row: 0 _id=1, sim_id=0, display_name=SIM1, is_embedded=1\nRow: 1 _id=2, sim_id=1, display_name=SIM2, is_embedded=0\n"}, nil
					}
					if args[0] == "query" && args[2] == uriSMS {
						if autoPersisted {
							return android.CmdResult{Stdout: fmt.Sprintf("Row: 0 _id=201, thread_id=42, address=+15550101, date=%d, date_sent=%d, read=1, seen=1, type=2, status=-1, body=%s, sub_id=2\n", fixedNow.UnixMilli(), fixedNow.UnixMilli(), strings.Repeat("X", 165))}, nil
						}
						return android.CmdResult{Stdout: "No result found.\n"}, nil
					}
				case "cmd":
					if len(args) >= 6 && args[0] == "isms" && args[1] == "send-text" {
						if args[3] != "2" {
							t.Fatalf("expected resolved default subId=2, got %s", args[3])
						}
						sentParts = append(sentParts, args[5])
						autoPersisted = true
						return android.CmdResult{Stdout: "OK\n"}, nil
					}
				}
				return android.CmdResult{}, fmt.Errorf("unexpected %s %v", name, args)
			},
		}

		svc := NewService(execer, bus, WithClock(func() time.Time { return fixedNow }))
		longBody := strings.Repeat("X", 165) // 2 GSM-7 segments (153 + 12)
		msg, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "+15550101", Body: longBody})
		if err != nil {
			t.Fatalf("SendSMS tier1 failed: %v", err)
		}
		if len(sentParts) != 2 || len(sentParts[0]) != 153 || len(sentParts[1]) != 12 {
			t.Fatalf("expected 2 multipart segments [153, 12], got %d", len(sentParts))
		}
		if msg.ID != 201 || msg.ThreadID != 42 || msg.SubID != 2 || msg.Box != domain.SMSBoxSent {
			t.Fatalf("unexpected auto-persisted msg: %+v", msg)
		}

		evt1 := <-ch
		evt2 := <-ch
		s1, ok1 := evt1.Data.(domain.SMSStatusEvent)
		s2, ok2 := evt2.Data.(domain.SMSStatusEvent)
		if !ok1 || !ok2 || s1.Status != "sending" || s2.Status != "sent" || s2.MessageID != 201 {
			t.Fatalf("unexpected status events: %+v, %+v", evt1, evt2)
		}
	})

	t.Run("tier2_service_call_isms_and_tier3_at_cmgs_fallback", func(t *testing.T) {
		useATFallback := false
		var atShellScripts []string

		execer := &fakeCmdExec{
			runFn: func(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
				switch name {
				case "getprop":
					return android.CmdResult{Stdout: "34\n"}, nil
				case "content":
					if args[0] == "query" && args[2] == uriSimInfo {
						return android.CmdResult{Stdout: "Row: 0 _id=1, sim_id=0, display_name=SIM1, is_embedded=1\n"}, nil
					}
					if args[0] == "query" && args[2] == uriSMS {
						return android.CmdResult{Stdout: "No result found.\n"}, nil
					}
					if args[0] == "insert" {
						return android.CmdResult{}, nil
					}
				case "cmd":
					return android.CmdResult{Stdout: "Unknown command: send-text\n"}, nil
				case "service":
					if useATFallback {
						return android.CmdResult{Stdout: "Result: Parcel(ffffffff '....')\n"}, nil
					}
					return android.CmdResult{Stdout: "Result: Parcel(00000000    '....')\n"}, nil
				}
				return android.CmdResult{}, fmt.Errorf("unexpected %s %v", name, args)
			},
			shellFn: func(ctx context.Context, script string) (android.CmdResult, error) {
				atShellScripts = append(atShellScripts, script)
				return android.CmdResult{Stdout: "\r\n+CMGS: 42\r\nOK\r\n"}, nil
			},
		}

		sub1 := 1
		svc := NewService(execer, nil, WithATDevicePaths("/dev/smd7"))

		// Test Tier 2 (`service call isms` async -> honest queued status when Android hasn't persisted yet)
		msg1, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "+15550999", Body: "Via Binder", SubID: &sub1})
		if err != nil || msg1.Box != domain.SMSBoxQueued || msg1.ID != 0 {
			t.Fatalf("Tier 2 service call isms failed: %+v, err=%v", msg1, err)
		}

		// Test Tier 3 (synchronous `AT+CMGS` PDU fallback with UCS-2 payload -> persisted as sent)
		useATFallback = true
		msg2, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "+15550999", Body: "你好 AT PDU!", SubID: &sub1})
		if err != nil || msg2.Box != domain.SMSBoxSent || msg2.Body != "你好 AT PDU!" {
			t.Fatalf("Tier 3 AT+CMGS fallback failed: %+v, err=%v", msg2, err)
		}
		if len(atShellScripts) != 1 || !strings.Contains(atShellScripts[0], "AT+CMGF=0") {
			t.Fatalf("expected AT+CMGF=0 PDU script, got %v", atShellScripts)
		}
	})
}

func TestMarkReadAndDeleteWithSQLiteFallback(t *testing.T) {
	ctx := context.Background()
	var sqlWrites []string

	execer := &fakeCmdExec{
		runFn: func(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
			if name == "content" {
				if args[0] == "query" && args[2] == uriSMS {
					return android.CmdResult{Stdout: "Row: 0 _id=77, thread_id=8, address=+15550077, date=1700000000000, read=0, seen=0, type=1, body=Unread msg, sub_id=1\n"}, nil
				}
				// Force content update/delete to fail so sqlite3 write fallback is exercised.
				return android.CmdResult{ExitCode: 1, Stderr: "SecurityException"}, fmt.Errorf("denied")
			}
			if name == "sqlite3" {
				sqlWrites = append(sqlWrites, args[len(args)-1])
				return android.CmdResult{}, nil
			}
			return android.CmdResult{}, fmt.Errorf("unexpected %s %v", name, args)
		},
	}

	svc := NewService(execer, nil, WithSMSDBPaths("/tmp/fake_mmssms.db"))

	if err := svc.MarkRead(ctx, 77, true); err != nil {
		t.Fatalf("MarkRead fallback failed: %v", err)
	}
	if err := svc.MarkThreadRead(ctx, 8, true); err != nil {
		t.Fatalf("MarkThreadRead fallback failed: %v", err)
	}
	if err := svc.DeleteMessage(ctx, 77); err != nil {
		t.Fatalf("DeleteMessage fallback failed: %v", err)
	}
	deleted, err := svc.DeleteThread(ctx, 8)
	if err != nil || deleted != 1 {
		t.Fatalf("DeleteThread fallback = (%d, %v), want (1, nil)", deleted, err)
	}
	if len(sqlWrites) != 4 {
		t.Fatalf("expected 4 sqlite fallback writes, got %d", len(sqlWrites))
	}

	if err := svc.MarkRead(ctx, 9999, true); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing message, got %v", err)
	}
}

func TestInboxWatcherHighWaterNoDuplicates(t *testing.T) {
	var mu sync.Mutex
	inboxRows := []string{
		"Row: 0 _id=10, thread_id=1, address=+15550001, date=1700000001000, read=0, seen=0, type=1, body=Existing Before Boot, sub_id=1",
	}

	execer := &fakeCmdExec{
		runFn: func(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
			mu.Lock()
			out := strings.Join(inboxRows, "\n") + "\n"
			mu.Unlock()
			return android.CmdResult{Stdout: out}, nil
		},
	}

	bus := domain.NewInMemoryEventBus(32)
	ch, unsub := bus.Subscribe()
	defer unsub()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	svc := NewService(execer, bus, WithPollInterval(15*time.Millisecond))
	if err := svc.StartWatcher(ctx); err != nil {
		t.Fatalf("StartWatcher: %v", err)
	}
	defer svc.StopWatcher()

	// Pre-existing message _id=10 must NOT be emitted.
	select {
	case evt := <-ch:
		t.Fatalf("unexpected emission for historical inbox message: %+v", evt)
	case <-time.After(35 * time.Millisecond):
	}

	// Inject two new incoming inbox messages (_id=11 and _id=12) + one sent message (_id=13, type=2).
	mu.Lock()
	inboxRows = append(inboxRows,
		"Row: 1 _id=12, thread_id=1, address=+15550001, date=1700000003000, read=0, seen=0, type=1, body=Second Incoming, sub_id=1",
		"Row: 2 _id=11, thread_id=1, address=+15550001, date=1700000002000, read=0, seen=0, type=1, body=First Incoming, sub_id=1",
		"Row: 3 _id=13, thread_id=1, address=+15550001, date=1700000004000, read=1, seen=1, type=2, body=Outgoing Sent Status, sub_id=1",
	)
	mu.Unlock()

	var gotRx []domain.SMSMessage
	var gotStatus []domain.SMSStatusEvent
	deadline := time.After(500 * time.Millisecond)
	for len(gotRx) < 2 || len(gotStatus) < 1 {
		select {
		case evt := <-ch:
			switch evt.Topic {
			case domain.TopicSmsReceived:
				m, ok := evt.Data.(domain.SMSMessage)
				if !ok {
					t.Fatalf("unexpected received payload %T", evt.Data)
				}
				gotRx = append(gotRx, m)
			case domain.TopicSmsStatus:
				st, ok := evt.Data.(domain.SMSStatusEvent)
				if !ok {
					t.Fatalf("unexpected status payload %T", evt.Data)
				}
				gotStatus = append(gotStatus, st)
			default:
				t.Fatalf("unexpected topic %s", evt.Topic)
			}
		case <-deadline:
			t.Fatalf("timed out waiting for 2 incoming + 1 outbound status event, got rx=%d status=%d", len(gotRx), len(gotStatus))
		}
	}

	// Verify ascending _id order (11 then 12) for inbox, sent status for _id=13, and zero duplicates.
	if gotRx[0].ID != 11 || gotRx[1].ID != 12 {
		t.Fatalf("expected ascending inbox IDs [11, 12], got [%d, %d]", gotRx[0].ID, gotRx[1].ID)
	}
	if gotStatus[0].MessageID != 13 || gotStatus[0].Status != "sent" {
		t.Fatalf("expected outbound status event for _id=13 sent, got %+v", gotStatus[0])
	}

	select {
	case dup := <-ch:
		t.Fatalf("unexpected duplicate event emitted: %+v", dup)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestSendSMSAutoPersistATTextAndFailureEvent(t *testing.T) {
	ctx := context.Background()

	t.Run("isms_auto_persisted_no_duplicate_insert", func(t *testing.T) {
		sentDispatched := false
		insertCalled := false
		execer := &fakeCmdExec{
			runFn: func(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
				switch name {
				case "getprop":
					return android.CmdResult{Stdout: "29\n"}, nil
				case "content":
					if args[0] == "query" && args[2] == uriSimInfo {
						return android.CmdResult{Stdout: "Row: 0 _id=1, sim_id=0, display_name=SIM1, is_embedded=1\n"}, nil
					}
					if args[0] == "query" && args[2] == uriSMS {
						if sentDispatched {
							return android.CmdResult{Stdout: "Row: 0 _id=88, thread_id=12, address=+15550101, date=1700000900000, date_sent=1700000900000, read=1, seen=1, type=2, status=32, body=AutoPersisted, sub_id=1\n"}, nil
						}
						return android.CmdResult{Stdout: "Row: 0 _id=50, thread_id=12, address=+15550101, date=1700000100000, read=1, seen=1, type=1, body=Prev, sub_id=1\n"}, nil
					}
					if args[0] == "insert" {
						insertCalled = true
						return android.CmdResult{}, nil
					}
				case "cmd":
					return android.CmdResult{ExitCode: 1, Stderr: "no cmd"}, fmt.Errorf("no cmd")
				case "service":
					sentDispatched = true
					return android.CmdResult{Stdout: "Result: Parcel(00000000 '....')\n"}, nil
				}
				return android.CmdResult{}, fmt.Errorf("unexpected %s %v", name, args)
			},
		}

		sub1 := 1
		svc := NewService(execer, nil)
		msg, err := svc.SendSMS(ctx, domain.SendSMSRequest{
			To:                    "+1 (555) 010-1",
			Body:                  "AutoPersisted",
			SubID:                 &sub1,
			RequestDeliveryReport: true,
		})
		if err != nil {
			t.Fatalf("SendSMS auto-persisted failed: %v", err)
		}
		if insertCalled {
			t.Fatalf("expected content insert NOT to be called when ISms already persisted row")
		}
		if msg.ID != 88 || msg.ThreadID != 12 {
			t.Fatalf("expected auto-persisted ID=88 ThreadID=12, got %+v", msg)
		}
	})

	t.Run("at_text_mode_fallback_and_cms_error_failure", func(t *testing.T) {
		bus := domain.NewInMemoryEventBus(16)
		ch, unsub := bus.Subscribe()
		defer unsub()

		failAllAT := false
		execer := &fakeCmdExec{
			runFn: func(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
				switch name {
				case "getprop":
					return android.CmdResult{Stdout: "30\n"}, nil
				case "content":
					if args[0] == "query" && args[2] == uriSimInfo {
						return android.CmdResult{Stdout: "Row: 0 _id=1, sim_id=0, display_name=SIM1, is_embedded=1\n"}, nil
					}
					if args[0] == "query" && args[2] == uriSMS {
						return android.CmdResult{Stdout: "No result found.\n"}, nil
					}
					// Force content insert failure to exercise sqlite3 insert fallback too.
					return android.CmdResult{ExitCode: 1, Stderr: "provider down"}, fmt.Errorf("provider down")
				case "sqlite3":
					if args[0] == "-json" {
						return android.CmdResult{Stdout: "[]"}, nil
					}
					return android.CmdResult{}, nil
				default:
					return android.CmdResult{ExitCode: 1}, fmt.Errorf("failed %s", name)
				}
			},
			shellFn: func(ctx context.Context, script string) (android.CmdResult, error) {
				if failAllAT {
					return android.CmdResult{Stdout: "\r\n+CMS ERROR: 500\r\n"}, nil
				}
				if strings.Contains(script, "AT+CMGF=0") {
					return android.CmdResult{Stdout: "\r\nERROR\r\n"}, nil
				}
				if strings.Contains(script, "AT+CMGF=1") {
					return android.CmdResult{Stdout: "\r\n+CMGS: 7\r\nOK\r\n"}, nil
				}
				return android.CmdResult{ExitCode: 1}, fmt.Errorf("unexpected script")
			},
		}

		sub1 := 1
		svc := NewService(execer, bus, WithATDevicePaths("/dev/ttyUSB2"), WithSMSDBPaths("/tmp/mmssms.db"))

		// 1. PDU mode rejected -> AT+CMGF=1 text mode succeeds + sqlite3 insert fallback
		msg, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "+15550101", Body: "Text mode fallback", SubID: &sub1})
		if err != nil || msg.Box != domain.SMSBoxSent {
			t.Fatalf("AT text mode fallback failed: %+v, err=%v", msg, err)
		}
		<-ch // sending
		<-ch // sent

		// 2. Total radio failure (+CMS ERROR: 500) -> emits failed status with errorCode=500
		failAllAT = true
		_, err = svc.SendSMS(ctx, domain.SendSMSRequest{To: "+15550101", Body: "Will fail", SubID: &sub1})
		if !errors.Is(err, domain.ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable on total dispatch failure, got %v", err)
		}
		<-ch // sending
		failEvt := <-ch
		st, ok := failEvt.Data.(domain.SMSStatusEvent)
		if !ok || st.Status != "failed" || st.ErrorCode != 500 {
			t.Fatalf("expected failed status event with ErrorCode=500, got %+v", failEvt)
		}
	})
}

func TestWatcherEarlyBootRecoveryAndFilterBounds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	bootReady := false
	rows := []string{
		"Row: 0 _id=1, thread_id=1, address=+15550101, date=1700000100000, read=1, seen=1, type=1, body=Seed msg, sub_id=1",
	}

	execer := &fakeCmdExec{
		runFn: func(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
			mu.Lock()
			ready := bootReady
			cur := strings.Join(rows, "\n") + "\n"
			mu.Unlock()
			if !ready {
				return android.CmdResult{ExitCode: 1, Stderr: "early boot"}, fmt.Errorf("early boot")
			}
			return android.CmdResult{Stdout: cur}, nil
		},
	}

	bus := domain.NewInMemoryEventBus(16)
	ch, unsub := bus.Subscribe()
	defer unsub()

	svc := NewService(execer, bus, WithPollInterval(15*time.Millisecond))
	// Initial PollOnce fails during early boot (must remain uninitialized).
	if _, err := svc.PollOnce(ctx); err == nil {
		t.Fatalf("expected error during early boot")
	}

	mu.Lock()
	bootReady = true
	mu.Unlock()

	// Next PollOnce seeds high-water _id=1 without emitting historical message.
	emitted, err := svc.PollOnce(ctx)
	if err != nil || len(emitted) != 0 {
		t.Fatalf("seed PollOnce after boot: emitted=%v, err=%v", emitted, err)
	}

	// Add _id=2 and verify PollOnce emits it once.
	mu.Lock()
	rows = append(rows, "Row: 1 _id=2, thread_id=1, address=+15550101, date=1700000200000, read=0, seen=0, type=1, body=After unlock, sub_id=1")
	mu.Unlock()

	emitted2, err := svc.PollOnce(ctx)
	if err != nil || len(emitted2) != 1 || emitted2[0].ID != 2 {
		t.Fatalf("expected emitted ID=2, got %+v, err=%v", emitted2, err)
	}
	<-ch

	// Test DateFrom, DateTo, and formatted Address filter on ListMessages.
	from := int64(1700000150000)
	to := int64(1700000250000)
	filtered, err := svc.ListMessages(ctx, domain.MessageFilter{
		Address:  "+1 (555) 010-1",
		DateFrom: &from,
		DateTo:   &to,
	})
	if err != nil || filtered.Total != 1 || filtered.Items[0].ID != 2 {
		t.Fatalf("DateFrom/DateTo/Address filter mismatch: %+v, err=%v", filtered, err)
	}
}

func TestValidateDestinationLeadingDashAndNormalization(t *testing.T) {
	ctx := context.Background()

	for _, bad := range []string{"-15550101", "  -15550101", "--sub", "-"} {
		if got, err := ValidateDestination(bad); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("ValidateDestination(%q) = (%q, %v), want ErrInvalidArgument", bad, got, err)
		}
	}

	got, err := ValidateDestination(" +1 (555) 010-1 ")
	if err != nil || got != "+15550101" {
		t.Fatalf("ValidateDestination formatted = (%q, %v), want (%q, nil)", got, err, "+15550101")
	}

	// Verify SendSMS forwards the normalized destination to `cmd isms send-text` and rejects leading '-'.
	var gotCmdDest string
	execer := &fakeCmdExec{
		runFn: func(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
			switch name {
			case "content":
				if args[0] == "query" && args[2] == uriSimInfo {
					return android.CmdResult{Stdout: "Row: 0 _id=1, sim_id=0, display_name=SIM1, is_embedded=1\n"}, nil
				}
				if args[0] == "query" && args[2] == uriSMS {
					return android.CmdResult{Stdout: "No result found.\n"}, nil
				}
				if args[0] == "insert" {
					return android.CmdResult{}, nil
				}
			case "cmd":
				if len(args) >= 6 && args[0] == "isms" && args[1] == "send-text" {
					gotCmdDest = args[4]
					return android.CmdResult{Stdout: "OK\n"}, nil
				}
			}
			return android.CmdResult{}, fmt.Errorf("unexpected %s %v", name, args)
		},
	}

	sub1 := 1
	svc := NewService(execer, nil)
	if _, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "-15550101", Body: "hi", SubID: &sub1}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for leading-dash destination, got %v", err)
	}
	msg, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "+1 (555) 010-1", Body: "hi", SubID: &sub1})
	if err != nil {
		t.Fatalf("SendSMS formatted destination failed: %v", err)
	}
	if gotCmdDest != "+15550101" || msg.Address != "+15550101" {
		t.Fatalf("expected normalized '+15550101' passed to cmd isms & persisted, got cmd=%q msg=%q", gotCmdDest, msg.Address)
	}
}

func TestATCMGSReadScriptNoHangOnShortReply(t *testing.T) {
	pduScript := buildATPDUScript("/dev/smd7", SubmitPDU{Hex: "000100", TPDULen: 2})
	textScript := buildATTextScript("/dev/smd7", "+15550101", "hello")
	for name, sc := range map[string]string{"pdu": pduScript, "text": textScript} {
		if strings.Contains(sc, "|| cat") || strings.Contains(sc, "head -n 6") {
			t.Fatalf("%s script must not contain blocking cat/head fallback: %s", name, sc)
		}
	}

	// Verify real POSIX /bin/sh execution of atResponseReadCmd against an open pipe (no EOF)
	// terminates promptly on a 3-line modem reply and on +CMS ERROR without hanging.
	cases := []struct {
		name     string
		reply    string
		wantOK   bool
		wantCode int
	}{
		{
			name:     "short_3_line_reply",
			reply:    "\r\n+CMGS: 42\r\nOK\r\n",
			wantOK:   true,
			wantCode: 0,
		},
		{
			name:     "cmgf_ok_then_cmgs_ok",
			reply:    "\r\nOK\r\n\r\n+CMGS: 43\r\nOK\r\n",
			wantOK:   true,
			wantCode: 0,
		},
		{
			name:     "cms_error_500",
			reply:    "\r\n+CMS ERROR: 500\r\n",
			wantOK:   false,
			wantCode: 500,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pr, pw, err := os.Pipe()
			if err != nil {
				t.Fatalf("os.Pipe: %v", err)
			}
			defer pr.Close()
			defer pw.Close()

			// Write modem reply and intentionally keep pw OPEN (like a real tty character device).
			if _, err := pw.WriteString(tc.reply); err != nil {
				t.Fatalf("pipe write: %v", err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", atResponseReadCmd)
			cmd.ExtraFiles = []*os.File{pr} // becomes fd 3 in child process
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr

			start := time.Now()
			if err := cmd.Run(); err != nil {
				t.Fatalf("atResponseReadCmd failed after %v: %v (stdout=%q stderr=%q)", time.Since(start), err, stdout.String(), stderr.String())
			}
			if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
				t.Fatalf("atResponseReadCmd took %v (expected prompt break without hanging)", elapsed)
			}

			code, ok := checkATResponse(stdout.String())
			if ok != tc.wantOK || code != tc.wantCode {
				t.Fatalf("checkATResponse(%q) = (%d, %v), want (%d, %v)", stdout.String(), code, ok, tc.wantCode, tc.wantOK)
			}
		})
	}
}

func TestAndroid13RealSimInfoParsingAndProjectionFallback(t *testing.T) {
	ctx := context.Background()

	// Real Android 13 (Meizu 18 Pro) unprojected siminfo row with ehplmns/hplmns/phone_number_source_ims
	// plus an unknown OEM column right after mnc_string.
	realRow := "Row: 0 _id=2, icc_id=8944100012345678901, sim_id=1, display_name=Vodafone UK, carrier_name=Vodafone UK, number=NULL, mcc_string=234, mnc_string=15, ehplmns=, hplmns=23415, mz_custom_vendor_col=foo, carrier_id=1234, iso_country_code=gb, imsi=234150000000001, is_embedded=1, uicc_applications_enabled=-1, phone_number_source_ims=+447700900123, port_index=0\n"

	sawProjection := false
	sawUnprojected := false
	execer := &fakeCmdExec{
		runFn: func(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
			if name == "content" && len(args) >= 3 && args[0] == "query" && args[2] == uriSimInfo {
				hasProj := false
				for _, a := range args {
					if a == "--projection" {
						hasProj = true
					}
				}
				if hasProj {
					sawProjection = true
					// Simulate older ROM rejecting unknown projection column -> triggers unprojected fallback.
					return android.CmdResult{Stdout: "android.database.sqlite.SQLiteException: no such column: port_index"}, nil
				}
				sawUnprojected = true
				return android.CmdResult{Stdout: realRow}, nil
			}
			return android.CmdResult{}, fmt.Errorf("unexpected %s %v", name, args)
		},
	}

	svc := NewService(execer, nil, WithSIMInfoDBPaths())
	sims, err := svc.ListSIMs(ctx)
	if err != nil {
		t.Fatalf("ListSIMs failed: %v", err)
	}
	if !sawProjection || !sawUnprojected {
		t.Fatalf("expected projection attempt then unprojected fallback (proj=%v unproj=%v)", sawProjection, sawUnprojected)
	}
	if len(sims) != 1 {
		t.Fatalf("len(sims) = %d, want 1", len(sims))
	}
	sim := sims[0]
	if sim.SubID != 2 || sim.SlotIndex != 1 || !sim.IsActive || !sim.IsEmbedded {
		t.Fatalf("unexpected SIM active/slot flags: %+v", sim)
	}
	if sim.MCCMNC != "23415" {
		t.Fatalf("MCCMNC = %q, want %q (must not swallow ehplmns/hplmns)", sim.MCCMNC, "23415")
	}
	if sim.Number != "+447700900123" {
		t.Fatalf("Number = %q, want fallback phone_number_source_ims %q", sim.Number, "+447700900123")
	}
}

func TestEmbeddedPureGoSQLiteFullLifecycle(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	smsDBPath := filepath.Join(tmpDir, "mmssms.db")
	oldSMSDBPath := filepath.Join(tmpDir, "mmssms_old.db")
	telephonyDBPath := filepath.Join(tmpDir, "telephony.db")

	// Seed an older stale DB so PickBestSQLitePath must pick the fresher smsDBPath.
	oldDB, err := android.OpenSQLite(ctx, oldSMSDBPath, false)
	if err != nil {
		t.Fatalf("create old db: %v", err)
	}
	if _, err := oldDB.ExecContext(ctx, `CREATE TABLE sms (_id INTEGER PRIMARY KEY, thread_id INTEGER, address TEXT, date INTEGER, read INTEGER, type INTEGER, body TEXT); INSERT INTO sms VALUES (1, 1, '+1000', 100, 1, 1, 'stale');`); err != nil {
		t.Fatalf("seed old db: %v", err)
	}
	_ = oldDB.Close()
	staleTime := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(oldSMSDBPath, staleTime, staleTime)

	// Seed realistic Android 13 mmssms.db (DE/CE).
	smsDB, err := android.OpenSQLite(ctx, smsDBPath, false)
	if err != nil {
		t.Fatalf("create mmssms.db: %v", err)
	}
	schema := `
		CREATE TABLE canonical_addresses (_id INTEGER PRIMARY KEY AUTOINCREMENT, address TEXT);
		CREATE TABLE threads (_id INTEGER PRIMARY KEY AUTOINCREMENT, date INTEGER, message_count INTEGER DEFAULT 0, recipient_ids TEXT, snippet TEXT, read INTEGER DEFAULT 1, type INTEGER DEFAULT 0);
		CREATE TABLE sms (
			_id INTEGER PRIMARY KEY AUTOINCREMENT,
			thread_id INTEGER,
			address TEXT,
			date INTEGER,
			date_sent INTEGER DEFAULT 0,
			read INTEGER DEFAULT 0,
			seen INTEGER DEFAULT 0,
			status INTEGER DEFAULT -1,
			type INTEGER,
			body TEXT,
			subject TEXT,
			service_center TEXT,
			sub_id INTEGER DEFAULT 1,
			locked INTEGER DEFAULT 0,
			error_code INTEGER DEFAULT 0
		);
		INSERT INTO canonical_addresses (_id, address) VALUES (1, '+447700900123');
		INSERT INTO threads (_id, date, message_count, recipient_ids, snippet, read, type) VALUES (10, 1700000200000, 2, '1', 'Your OTP is 654321', 0, 0);
		INSERT INTO sms (_id, thread_id, address, date, date_sent, read, seen, status, type, body, sub_id)
		VALUES
			(1, 10, '+447700900123', 1700000100000, 1700000100000, 1, 1, 0, 2, 'Hello Vodafone', 2),
			(2, 10, '+447700900123', 1700000200000, 1700000199000, 0, 0, -1, 1, 'Your OTP is 654321', 2);
	`
	if _, err := smsDB.ExecContext(ctx, schema); err != nil {
		t.Fatalf("seed mmssms.db: %v", err)
	}
	_ = smsDB.Close()

	// Seed realistic Android 13 telephony.db (siminfo).
	telDB, err := android.OpenSQLite(ctx, telephonyDBPath, false)
	if err != nil {
		t.Fatalf("create telephony.db: %v", err)
	}
	telSchema := `
		CREATE TABLE siminfo (
			_id INTEGER PRIMARY KEY,
			sim_id INTEGER,
			display_name TEXT,
			carrier_name TEXT,
			icc_id TEXT,
			mcc_string TEXT,
			mnc_string TEXT,
			is_embedded INTEGER,
			number TEXT,
			phone_number_source_ims TEXT,
			uicc_applications_enabled INTEGER
		);
		INSERT INTO siminfo VALUES (2, 1, 'Vodafone UK', 'Vodafone UK', '8944100012345678901', '234', '15', 1, '', '+447700900123', 1);
	`
	if _, err := telDB.ExecContext(ctx, telSchema); err != nil {
		t.Fatalf("seed telephony.db: %v", err)
	}
	_ = telDB.Close()

	// Simulate Meizu Android 13: ALL content:// calls throw AppOps NullPointerException,
	// sqlite3 CLI is missing, `cmd isms` prints "No shell command implementation.",
	// and `service call isms` rejects com.android.shell but succeeds with com.android.phone!
	var sawPhonePkg bool
	execer := &fakeCmdExec{
		runFn: func(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
			switch name {
			case "content":
				return android.CmdResult{
					Stdout: "Error while accessing provider:sms\njava.lang.NullPointerException: IAppOpsService.reportRuntimeAppOpAccessMessageAndGetConfig",
				}, nil
			case "sqlite3":
				return android.CmdResult{ExitCode: 127, Stderr: "sqlite3: not found"}, fmt.Errorf("sqlite3 not found")
			case "getprop":
				return android.CmdResult{Stdout: "33\n"}, nil
			case "settings":
				return android.CmdResult{Stdout: "2\n"}, nil
			case "cmd":
				return android.CmdResult{Stdout: "No shell command implementation.\n"}, nil
			case "service":
				if len(args) >= 7 && args[0] == "call" && args[1] == "isms" {
					if args[6] == "com.android.shell" {
						return android.CmdResult{Stdout: "Result: Parcel(ffffffff SecurityException)\n"}, nil
					}
					if args[6] == "com.android.phone" {
						sawPhonePkg = true
						return android.CmdResult{Stdout: "Result: Parcel(00000000    '....')\n"}, nil
					}
				}
			}
			return android.CmdResult{}, fmt.Errorf("unexpected %s %v", name, args)
		},
	}

	bus := domain.NewInMemoryEventBus(32)
	ch, unsub := bus.Subscribe()
	defer unsub()

	svc := NewService(
		execer,
		bus,
		WithSMSDBPaths(oldSMSDBPath, smsDBPath),
		WithSIMInfoDBPaths(telephonyDBPath),
	)

	// 1. ListSIMs via embedded telephony.db
	sims, err := svc.ListSIMs(ctx)
	if err != nil || len(sims) != 1 || sims[0].SubID != 2 || sims[0].Number != "+447700900123" || !sims[0].IsActive {
		t.Fatalf("embedded ListSIMs failed: %+v, err=%v", sims, err)
	}

	// 2. ListConversations, ListMessages, GetThreadMessages via embedded mmssms.db
	convs, err := svc.ListConversations(ctx, domain.ConversationFilter{})
	if err != nil || convs.Total != 1 || convs.Items[0].ThreadID != 10 || convs.Items[0].UnreadCount != 1 || convs.Items[0].Address != "+447700900123" {
		t.Fatalf("embedded ListConversations failed: %+v, err=%v", convs, err)
	}
	msgs, err := svc.ListMessages(ctx, domain.MessageFilter{Box: domain.SMSBoxInbox})
	if err != nil || msgs.Total != 1 || msgs.Items[0].ID != 2 {
		t.Fatalf("embedded ListMessages failed: %+v, err=%v", msgs, err)
	}
	tMsgs, err := svc.GetThreadMessages(ctx, 10, 50, 0)
	if err != nil || tMsgs.Total != 2 || tMsgs.Items[0].ID != 1 || tMsgs.Items[1].ID != 2 {
		t.Fatalf("embedded GetThreadMessages failed: %+v, err=%v", tMsgs, err)
	}

	// 3. MarkRead & MarkThreadRead directly in embedded mmssms.db
	if err := svc.MarkRead(ctx, 2, true); err != nil {
		t.Fatalf("embedded MarkRead failed: %v", err)
	}
	convsAfterRead, _ := svc.ListConversations(ctx, domain.ConversationFilter{})
	if convsAfterRead.Items[0].UnreadCount != 0 {
		t.Fatalf("expected UnreadCount=0 after embedded MarkRead, got %d", convsAfterRead.Items[0].UnreadCount)
	}
	if err := svc.MarkThreadRead(ctx, 10, false); err != nil {
		t.Fatalf("embedded MarkThreadRead(false) failed: %v", err)
	}
	convsUnread, _ := svc.ListConversations(ctx, domain.ConversationFilter{})
	if convsUnread.Items[0].UnreadCount != 2 {
		t.Fatalf("expected UnreadCount=2 after embedded MarkThreadRead(false), got %d", convsUnread.Items[0].UnreadCount)
	}

	// 4. SendSMS -> cmd isms fails -> service call isms retries with com.android.phone -> honest queued status (no synthetic duplicate insert)
	sent, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "+447700900123", Body: "Sent via phone pkg"})
	if err != nil {
		t.Fatalf("embedded SendSMS failed: %v", err)
	}
	if !sawPhonePkg || sent.ThreadID != 10 || sent.ID != 0 || sent.Box != domain.SMSBoxQueued || sent.SubID != 2 {
		t.Fatalf("unexpected embedded SendSMS result (sawPhonePkg=%v): %+v", sawPhonePkg, sent)
	}
	// Drain sending + queued status events.
	<-ch
	qEvt := <-ch
	if st, ok := qEvt.Data.(domain.SMSStatusEvent); !ok || st.Status != "queued" {
		t.Fatalf("expected queued status event, got %+v", qEvt)
	}

	// 5. Watcher PollOnce against embedded mmssms.db (seed -> external INSERT -> TopicSmsReceived)
	if emitted, err := svc.PollOnce(ctx); err != nil || len(emitted) != 0 {
		t.Fatalf("watcher seed PollOnce failed: emitted=%v, err=%v", emitted, err)
	}
	extDB, err := android.OpenSQLite(ctx, smsDBPath, false)
	if err != nil {
		t.Fatalf("open extDB: %v", err)
	}
	if _, err := extDB.ExecContext(ctx, `INSERT INTO sms (thread_id, address, date, date_sent, read, seen, status, type, body, sub_id) VALUES (10, '+447700900123', 1700000900000, 1700000900000, 0, 0, -1, 1, 'Live incoming via SQLite', 2)`); err != nil {
		t.Fatalf("external insert: %v", err)
	}
	_ = extDB.Close()

	emitted, err := svc.PollOnce(ctx)
	if err != nil || len(emitted) != 1 || emitted[0].Body != "Live incoming via SQLite" {
		t.Fatalf("watcher PollOnce via embedded SQLite failed: emitted=%+v, err=%v", emitted, err)
	}
	rxEvt := <-ch
	if rxEvt.Topic != domain.TopicSmsReceived {
		t.Fatalf("expected TopicSmsReceived, got %s", rxEvt.Topic)
	}

	// 6. DeleteMessage & DeleteThread directly in embedded mmssms.db
	if err := svc.DeleteMessage(ctx, 1); err != nil {
		t.Fatalf("embedded DeleteMessage failed: %v", err)
	}
	deleted, err := svc.DeleteThread(ctx, 10)
	if err != nil || deleted != 2 {
		t.Fatalf("embedded DeleteThread = (%d, %v), want (2, nil)", deleted, err)
	}
	if _, err := svc.GetThreadMessages(ctx, 10, 50, 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after embedded DeleteThread, got %v", err)
	}
}

func TestContentSMSCircuitBreakerAndISmsCaching(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	smsDBPath := filepath.Join(tmpDir, "mmssms.db")

	db, err := android.OpenSQLite(ctx, smsDBPath, false)
	if err != nil {
		t.Fatalf("open mmssms.db: %v", err)
	}
	initSQL := `
		CREATE TABLE canonical_addresses (_id INTEGER PRIMARY KEY AUTOINCREMENT, address TEXT);
		CREATE TABLE threads (_id INTEGER PRIMARY KEY AUTOINCREMENT, date INTEGER, message_count INTEGER DEFAULT 0, recipient_ids TEXT, snippet TEXT, read INTEGER DEFAULT 1, type INTEGER DEFAULT 0);
		CREATE TABLE sms (
			_id INTEGER PRIMARY KEY AUTOINCREMENT,
			thread_id INTEGER,
			address TEXT,
			date INTEGER,
			date_sent INTEGER DEFAULT 0,
			read INTEGER DEFAULT 0,
			seen INTEGER DEFAULT 0,
			status INTEGER DEFAULT -1,
			type INTEGER,
			body TEXT,
			subject TEXT,
			service_center TEXT,
			sub_id INTEGER DEFAULT 8,
			locked INTEGER DEFAULT 0,
			error_code INTEGER DEFAULT 0
		);
		INSERT INTO canonical_addresses (_id, address) VALUES (1, '+447700900123');
		INSERT INTO threads (_id, date, message_count, recipient_ids, snippet, read, type) VALUES (10, 1700000200000, 1, '1', 'Hello Vodafone', 0, 0);
		INSERT INTO sms (_id, thread_id, address, date, date_sent, read, seen, status, type, body, sub_id)
		VALUES (1, 10, '+447700900123', 1700000200000, 1700000200000, 0, 0, -1, 1, 'Hello Vodafone', 8);
	`
	if _, err := db.ExecContext(ctx, initSQL); err != nil {
		t.Fatalf("seed db: %v", err)
	}
	_ = db.Close()

	var (
		mu             sync.Mutex
		now            = time.Date(2026, 12, 4, 2, 0, 0, 0, time.UTC)
		contentSMSHits int
		cmdISmsHits    int
		shellPkgHits   int
		phonePkgHits   int
		getpropHits    int
		contentHealthy bool
	)

	execer := &fakeCmdExec{
		runFn: func(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
			mu.Lock()
			healthy := contentHealthy
			mu.Unlock()

			switch name {
			case "content":
				if len(args) >= 3 && args[2] == uriSimInfo {
					return android.CmdResult{
						Stdout: "Row: 0 _id=8, sim_id=1, display_name=Vodafone UK, carrier_name=Vodafone UK, mcc_string=234, mnc_string=15, is_embedded=1, phone_number_source_ims=+447700900123, uicc_applications_enabled=1\n",
					}, nil
				}
				mu.Lock()
				contentSMSHits++
				mu.Unlock()
				if healthy {
					return android.CmdResult{
						Stdout: "Row: 0 _id=99, thread_id=10, address=+447700900123, date=1700000900000, read=1, seen=1, type=1, body=Recovered via content, sub_id=8\n",
					}, nil
				}
				return android.CmdResult{
					Stdout: "Error while accessing provider:sms\njava.lang.NullPointerException: IAppOpsService.reportRuntimeAppOpAccessMessageAndGetConfig",
				}, nil
			case "getprop":
				mu.Lock()
				getpropHits++
				mu.Unlock()
				return android.CmdResult{Stdout: "33\n"}, nil
			case "cmd":
				mu.Lock()
				cmdISmsHits++
				mu.Unlock()
				return android.CmdResult{Stdout: "No shell command implementation.\n"}, nil
			case "service":
				if len(args) >= 7 && args[0] == "call" && args[1] == "isms" {
					if args[6] == "com.android.shell" {
						mu.Lock()
						shellPkgHits++
						mu.Unlock()
						return android.CmdResult{Stdout: "Result: Parcel(ffffffff SecurityException)\n"}, nil
					}
					if args[6] == "com.android.phone" {
						mu.Lock()
						phonePkgHits++
						mu.Unlock()
						return android.CmdResult{Stdout: "Result: Parcel(00000000    '....')\n"}, nil
					}
				}
			}
			return android.CmdResult{}, fmt.Errorf("unexpected %s %v", name, args)
		},
	}

	svc := NewService(
		execer,
		nil,
		WithSMSDBPaths(smsDBPath),
		WithClock(func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}),
	)

	// 1. First ListMessages crashes content://sms ONCE and trips 10-minute circuit breaker.
	if page, err := svc.ListMessages(ctx, domain.MessageFilter{}); err != nil || page.Total != 1 {
		t.Fatalf("first ListMessages failed: %+v, err=%v", page, err)
	}
	if contentSMSHits != 1 {
		t.Fatalf("expected exactly 1 content://sms attempt before tripping breaker, got %d", contentSMSHits)
	}

	// 2. Subsequent conversations, messages, thread reads, mutations, watcher polls, and 2 SendSMS
	// calls must execute ZERO crashing content://sms CLI calls!
	if convs, err := svc.ListConversations(ctx, domain.ConversationFilter{}); err != nil || convs.Total != 1 {
		t.Fatalf("circuit-broken ListConversations failed: %+v, err=%v", convs, err)
	}
	if _, err := svc.GetThreadMessages(ctx, 10, 50, 0); err != nil {
		t.Fatalf("circuit-broken GetThreadMessages failed: %v", err)
	}
	if err := svc.MarkRead(ctx, 1, true); err != nil {
		t.Fatalf("circuit-broken MarkRead failed: %v", err)
	}
	if err := svc.MarkThreadRead(ctx, 10, false); err != nil {
		t.Fatalf("circuit-broken MarkThreadRead failed: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, err := svc.PollOnce(ctx); err != nil {
			t.Fatalf("circuit-broken PollOnce #%d failed: %v", i, err)
		}
	}

	sub8 := 8
	sent1, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "+447700900123", Body: "First send", SubID: &sub8})
	if err != nil || sent1.Box != domain.SMSBoxQueued || sent1.ThreadID != 10 {
		t.Fatalf("SendSMS #1 failed: %+v, err=%v", sent1, err)
	}
	sent2, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "+447700900123", Body: "Second send", SubID: &sub8})
	if err != nil || sent2.Box != domain.SMSBoxQueued || sent2.ThreadID != 10 {
		t.Fatalf("SendSMS #2 failed: %+v, err=%v", sent2, err)
	}
	if err := svc.DeleteMessage(ctx, 1); err != nil {
		t.Fatalf("circuit-broken DeleteMessage failed: %v", err)
	}

	if contentSMSHits != 1 {
		t.Fatalf("expected ZERO additional content://sms spawns while breaker active, got total=%d", contentSMSHits)
	}
	if cmdISmsHits != 1 {
		t.Fatalf("expected cmd isms called exactly once then cached unsupported, got %d", cmdISmsHits)
	}
	if shellPkgHits != 1 || phonePkgHits != 2 {
		t.Fatalf("expected preferredISmsPkg cached after 1st send (shell=%d want 1, phone=%d want 2)", shellPkgHits, phonePkgHits)
	}
	if getpropHits != 1 {
		t.Fatalf("expected androidAPILevel cached after 1 getprop call, got %d", getpropHits)
	}

	// 3. If embedded SQLite disappears while breaker is active, breaker resets and recovers via content://.
	_ = os.Remove(smsDBPath)
	mu.Lock()
	contentHealthy = true
	mu.Unlock()

	recovered, err := svc.ListMessages(ctx, domain.MessageFilter{})
	if err != nil || recovered.Total != 1 || recovered.Items[0].ID != 99 {
		t.Fatalf("expected breaker self-heal to content:// after DB removal, got %+v, err=%v", recovered, err)
	}
	if contentSMSHits != 2 {
		t.Fatalf("expected content://sms re-probed after embedded DB failure, got %d", contentSMSHits)
	}
}

func TestListSIMsPrefersEmbeddedTelephonyDBAndFallsBackOnEmpty(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	telDBPath := filepath.Join(tmpDir, "telephony.db")

	db, err := android.OpenSQLite(ctx, telDBPath, false)
	if err != nil {
		t.Fatalf("create telephony.db: %v", err)
	}
	schema := `
		CREATE TABLE siminfo (
			_id INTEGER PRIMARY KEY,
			sim_id INTEGER,
			display_name TEXT,
			carrier_name TEXT,
			icc_id TEXT,
			mcc_string TEXT,
			mnc_string TEXT,
			is_embedded INTEGER,
			number TEXT,
			phone_number_source_ims TEXT,
			uicc_applications_enabled INTEGER
		);
		INSERT INTO siminfo VALUES (8, 1, 'Vodafone UK', 'Vodafone UK', '894410001', '234', '15', 1, '', '+447700900123', 1);
		INSERT INTO siminfo VALUES (1, -1, 'Old SIM', 'Old Carrier', '890100001', '310', '260', 0, '', '', 1);
	`
	if _, err := db.ExecContext(ctx, schema); err != nil {
		t.Fatalf("seed telephony.db: %v", err)
	}
	_ = db.Close()

	contentHits := 0
	execer := &fakeCmdExec{
		runFn: func(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
			if name == "content" && len(args) >= 3 && args[2] == uriSimInfo {
				contentHits++
				return android.CmdResult{
					Stdout: "Row: 0 _id=9, sim_id=0, display_name=FromContent, carrier_name=FromContent, mcc_string=310, mnc_string=410, is_embedded=0, uicc_applications_enabled=1\n",
				}, nil
			}
			return android.CmdResult{}, fmt.Errorf("unexpected %s %v", name, args)
		},
	}

	svc := NewService(execer, nil, WithSIMInfoDBPaths(telDBPath))

	// 1. Live telephony.db on disk -> reads directly in-process with ZERO `content` CLI invocations.
	sims, err := svc.ListSIMs(ctx)
	if err != nil {
		t.Fatalf("ListSIMs direct telephony.db failed: %v", err)
	}
	if contentHits != 0 {
		t.Fatalf("expected 0 content CLI spawns when telephony.db has siminfo rows, got %d", contentHits)
	}
	if len(sims) != 2 || sims[0].SubID != 8 || !sims[0].IsActive || sims[0].Number != "+447700900123" || sims[1].SubID != 1 || sims[1].IsActive {
		t.Fatalf("unexpected SIMs from direct telephony.db: %+v", sims)
	}

	// 2. If telephony.db siminfo table is empty -> falls back automatically to content://telephony/siminfo.
	db2, err := android.OpenSQLite(ctx, telDBPath, false)
	if err != nil {
		t.Fatalf("reopen telephony.db: %v", err)
	}
	if _, err := db2.ExecContext(ctx, "DELETE FROM siminfo;"); err != nil {
		t.Fatalf("clear siminfo: %v", err)
	}
	_ = db2.Close()

	simsFallback, err := svc.ListSIMs(ctx)
	if err != nil {
		t.Fatalf("ListSIMs empty-db fallback failed: %v", err)
	}
	if contentHits != 1 || len(simsFallback) != 1 || simsFallback[0].SubID != 9 {
		t.Fatalf("expected content:// fallback on empty telephony.db (hits=%d): %+v", contentHits, simsFallback)
	}
}

func TestEmbeddedSQLiteWritesPreserveFTS3Triggers(t *testing.T) {
	sqliteBin := "/usr/bin/sqlite3"
	if _, err := os.Stat(sqliteBin); err != nil {
		p, lookErr := exec.LookPath("sqlite3")
		if lookErr != nil {
			t.Skip("sqlite3 CLI not available on test host to create FTS3 fixture")
		}
		sqliteBin = p
	}

	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "mmssms_fts3.db")

	// Create a realistic Android mmssms.db using system sqlite3 with real FTS3 virtual table `words`
	// and sms/mms triggers (`sms_words_insert`, `sms_words_update`, `sms_words_delete`, `mms_words_delete`, `part_cleanup`).
	fixtureSQL := `
		PRAGMA trusted_schema = ON;
		CREATE TABLE canonical_addresses (_id INTEGER PRIMARY KEY AUTOINCREMENT, address TEXT);
		CREATE TABLE threads (_id INTEGER PRIMARY KEY AUTOINCREMENT, date INTEGER, message_count INTEGER DEFAULT 0, recipient_ids TEXT, snippet TEXT, read INTEGER DEFAULT 1, type INTEGER DEFAULT 0);
		CREATE TABLE sms (
			_id INTEGER PRIMARY KEY AUTOINCREMENT,
			thread_id INTEGER,
			address TEXT,
			date INTEGER,
			date_sent INTEGER DEFAULT 0,
			read INTEGER DEFAULT 0,
			seen INTEGER DEFAULT 0,
			status INTEGER DEFAULT -1,
			type INTEGER,
			body TEXT,
			sub_id INTEGER DEFAULT 8,
			error_code INTEGER DEFAULT 0
		);
		CREATE TABLE pdu (_id INTEGER PRIMARY KEY AUTOINCREMENT, thread_id INTEGER, date INTEGER, sub TEXT);
		CREATE TABLE part (_id INTEGER PRIMARY KEY AUTOINCREMENT, mid INTEGER, text TEXT);
		CREATE VIRTUAL TABLE words USING FTS3 (_id INTEGER PRIMARY KEY, index_text TEXT, source_id INTEGER, table_to_use INTEGER);

		CREATE TRIGGER sms_words_insert AFTER INSERT ON sms BEGIN
			INSERT INTO words(index_text, source_id, table_to_use) VALUES (NEW.body, NEW._id, 1);
		END;
		CREATE TRIGGER sms_words_update AFTER UPDATE ON sms BEGIN
			UPDATE words SET index_text = NEW.body WHERE (source_id = NEW._id AND table_to_use = 1);
		END;
		CREATE TRIGGER sms_words_delete AFTER DELETE ON sms BEGIN
			DELETE FROM words WHERE source_id = OLD._id AND table_to_use = 1;
		END;
		CREATE TRIGGER part_cleanup DELETE ON pdu BEGIN
			DELETE FROM part WHERE mid = OLD._id;
		END;
		CREATE TRIGGER mms_words_delete AFTER DELETE ON part BEGIN
			DELETE FROM words WHERE source_id = OLD._id AND table_to_use = 2;
		END;

		INSERT INTO canonical_addresses (_id, address) VALUES (1, '+447700900123');
		INSERT INTO threads (_id, date, message_count, recipient_ids, snippet, read, type) VALUES (10, 1700000200000, 2, '1', 'Msg 2', 0, 0);
		INSERT INTO sms (_id, thread_id, address, date, date_sent, read, seen, status, type, body, sub_id)
		VALUES
			(1, 10, '+447700900123', 1700000100000, 1700000100000, 0, 0, -1, 1, 'Msg 1', 8),
			(2, 10, '+447700900123', 1700000200000, 1700000200000, 0, 0, -1, 1, 'Msg 2', 8);
		INSERT INTO pdu (_id, thread_id, date, sub) VALUES (50, 10, 1700000250000, 'MMS subject');
		INSERT INTO part (_id, mid, text) VALUES (60, 50, 'MMS body text');
	`
	cmd := exec.CommandContext(ctx, sqliteBin, dbPath)
	cmd.Stdin = strings.NewReader(fixtureSQL)
	if out, err := cmd.CombinedOutput(); err != nil {
		if strings.Contains(strings.ToLower(string(out)), "no such module") {
			t.Skipf("host sqlite3 does not support FTS3: %s", string(out))
		}
		t.Fatalf("create FTS3 fixture via %s failed: %v (%s)", sqliteBin, err, string(out))
	}

	// Verify baseline: a raw modernc.org/sqlite DELETE on sms fails with "no such module: FTS3",
	// proving this fixture faithfully reproduces the real Android mmssms.db failure mode.
	rawDB, err := android.OpenSQLite(ctx, dbPath, false)
	if err != nil {
		t.Fatalf("open rawDB: %v", err)
	}
	_, rawErr := rawDB.ExecContext(ctx, "DELETE FROM sms WHERE _id = 999")
	_ = rawDB.Close()
	if rawErr == nil || !strings.Contains(strings.ToLower(rawErr.Error()), "fts3") {
		t.Fatalf("expected raw DELETE to fail with FTS3 error, got: %v", rawErr)
	}

	readTriggers := func() map[string]string {
		db, err := android.OpenSQLite(ctx, dbPath, true)
		if err != nil {
			t.Fatalf("open for trigger check: %v", err)
		}
		defer db.Close()
		rows, err := db.QueryContext(ctx, "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' ORDER BY name")
		if err != nil {
			t.Fatalf("query triggers: %v", err)
		}
		defer rows.Close()
		got := make(map[string]string)
		for rows.Next() {
			var n, s string
			if err := rows.Scan(&n, &s); err != nil {
				t.Fatalf("scan trigger: %v", err)
			}
			got[n] = s
		}
		return got
	}
	origTriggers := readTriggers()
	if len(origTriggers) != 5 {
		t.Fatalf("expected 5 triggers in fixture, got %d: %v", len(origTriggers), origTriggers)
	}

	// Wire Service where content://sms crashes (Android 13 AppOps NPE), sqlite3 CLI is absent,
	// and AT+CMGS handles synchronous dispatch so SendSMS exercises execEmbeddedSQLiteInsert (firing sms_words_insert).
	execer := &fakeCmdExec{
		runFn: func(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
			switch name {
			case "content":
				if len(args) >= 3 && args[2] == uriSimInfo {
					return android.CmdResult{
						Stdout: "Row: 0 _id=8, sim_id=1, display_name=Vodafone UK, carrier_name=Vodafone UK, is_embedded=1, uicc_applications_enabled=1\n",
					}, nil
				}
				return android.CmdResult{
					Stdout: "Error while accessing provider:sms\njava.lang.NullPointerException: IAppOpsService",
				}, nil
			case "getprop":
				return android.CmdResult{Stdout: "33\n"}, nil
			case "cmd":
				return android.CmdResult{Stdout: "No shell command implementation.\n"}, nil
			case "service":
				return android.CmdResult{Stdout: "Result: Parcel(ffffffff '....')\n"}, nil
			default:
				return android.CmdResult{ExitCode: 127}, fmt.Errorf("no %s", name)
			}
		},
		shellFn: func(ctx context.Context, script string) (android.CmdResult, error) {
			return android.CmdResult{Stdout: "\r\n+CMGS: 99\r\nOK\r\n"}, nil
		},
	}

	svc := NewService(execer, nil, WithSMSDBPaths(dbPath), WithATDevicePaths("/dev/smd7"))

	// 1. MarkRead & MarkThreadRead (fires sms_words_update on FTS3 DB)
	if err := svc.MarkRead(ctx, 1, true); err != nil {
		t.Fatalf("MarkRead on FTS3 DB failed: %v", err)
	}
	if err := svc.MarkThreadRead(ctx, 10, true); err != nil {
		t.Fatalf("MarkThreadRead on FTS3 DB failed: %v", err)
	}

	// 2. SendSMS write (fires sms_words_insert on FTS3 DB)
	sub8 := 8
	sent, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "+447700900123", Body: "Sent on FTS3 DB", SubID: &sub8})
	if err != nil {
		t.Fatalf("SendSMS on FTS3 DB failed: %v", err)
	}

	// 3. Rollback safety check: if fn(tx) returns error, triggers & rows stay intact
	sentinel := errors.New("abort tx")
	if err := svc.runEmbeddedSQLiteWriteTx(ctx, dbPath, func(tx *sql.Tx) error {
		_, _ = tx.ExecContext(ctx, "DELETE FROM sms WHERE _id = ?", sent.ID)
		return sentinel
	}); !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error on rollback test, got %v", err)
	}
	if page, err := svc.GetThreadMessages(ctx, 10, 50, 0); err != nil || page.Total != 3 {
		t.Fatalf("expected 3 messages preserved after rolled-back tx, got %+v, err=%v", page, err)
	}

	// 4. DeleteMessage (fires sms_words_delete on FTS3 DB)
	if err := svc.DeleteMessage(ctx, sent.ID); err != nil {
		t.Fatalf("DeleteMessage on FTS3 DB failed: %v", err)
	}

	// 5. DeleteThread (deletes sms, pdu -> part_cleanup -> part, and threads; fires sms_words_delete + mms_words_delete)
	deleted, err := svc.DeleteThread(ctx, 10)
	if err != nil || deleted != 2 {
		t.Fatalf("DeleteThread on FTS3 DB = (%d, %v), want (2, nil)", deleted, err)
	}
	if _, err := svc.GetThreadMessages(ctx, 10, 50, 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteThread, got %v", err)
	}

	// Verify pdu, part, and threads rows for thread 10 are completely gone.
	checkDB, err := android.OpenSQLite(ctx, dbPath, true)
	if err != nil {
		t.Fatalf("open checkDB: %v", err)
	}
	var smsCnt, pduCnt, partCnt, threadCnt int
	_ = checkDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM sms").Scan(&smsCnt)
	_ = checkDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM pdu").Scan(&pduCnt)
	_ = checkDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM part").Scan(&partCnt)
	_ = checkDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM threads").Scan(&threadCnt)
	_ = checkDB.Close()
	if smsCnt != 0 || pduCnt != 0 || partCnt != 0 || threadCnt != 0 {
		t.Fatalf("expected all thread rows deleted, got sms=%d pdu=%d part=%d threads=%d", smsCnt, pduCnt, partCnt, threadCnt)
	}

	// Verify ALL 5 original triggers remain intact in sqlite_master with identical SQL DDL!
	afterTriggers := readTriggers()
	if len(afterTriggers) != len(origTriggers) {
		t.Fatalf("trigger count changed: got %d, want %d", len(afterTriggers), len(origTriggers))
	}
	for name, origSQL := range origTriggers {
		if afterTriggers[name] != origSQL {
			t.Fatalf("trigger %q SQL changed!\ngot:  %s\nwant: %s", name, afterTriggers[name], origSQL)
		}
	}
}

func TestAsyncISmsQueuedAndWatcherOutboundTransitions(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "mmssms_async.db")

	db, err := android.OpenSQLite(ctx, dbPath, false)
	if err != nil {
		t.Fatalf("create db: %v", err)
	}
	schema := `
		CREATE TABLE canonical_addresses (_id INTEGER PRIMARY KEY AUTOINCREMENT, address TEXT);
		CREATE TABLE threads (_id INTEGER PRIMARY KEY AUTOINCREMENT, date INTEGER, message_count INTEGER DEFAULT 0, recipient_ids TEXT, snippet TEXT, read INTEGER DEFAULT 1, type INTEGER DEFAULT 0);
		CREATE TABLE sms (
			_id INTEGER PRIMARY KEY AUTOINCREMENT,
			thread_id INTEGER,
			address TEXT,
			date INTEGER,
			date_sent INTEGER DEFAULT 0,
			read INTEGER DEFAULT 0,
			seen INTEGER DEFAULT 0,
			status INTEGER DEFAULT -1,
			type INTEGER,
			body TEXT,
			sub_id INTEGER DEFAULT 8,
			error_code INTEGER DEFAULT 0
		);
		INSERT INTO canonical_addresses (_id, address) VALUES (1, '+447700900123');
		INSERT INTO threads (_id, date, message_count, recipient_ids, snippet, read, type) VALUES (10, 1700000100000, 1, '1', 'Historical sent', 1, 0);
		INSERT INTO sms (_id, thread_id, address, date, date_sent, read, seen, status, type, body, sub_id)
		VALUES (5, 10, '+447700900123', 1700000100000, 1700000100000, 1, 1, 0, 2, 'Historical sent', 8);
	`
	if _, err := db.ExecContext(ctx, schema); err != nil {
		t.Fatalf("seed db: %v", err)
	}
	_ = db.Close()

	execer := &fakeCmdExec{
		runFn: func(ctx context.Context, name string, args ...string) (android.CmdResult, error) {
			switch name {
			case "content":
				if len(args) >= 3 && args[2] == uriSimInfo {
					return android.CmdResult{
						Stdout: "Row: 0 _id=8, sim_id=1, display_name=Vodafone UK, carrier_name=Vodafone UK, is_embedded=1, uicc_applications_enabled=1\n",
					}, nil
				}
				return android.CmdResult{
					Stdout: "Error while accessing provider:sms\njava.lang.NullPointerException: IAppOpsService",
				}, nil
			case "getprop":
				return android.CmdResult{Stdout: "33\n"}, nil
			case "cmd":
				return android.CmdResult{Stdout: "No shell command implementation.\n"}, nil
			case "service":
				return android.CmdResult{Stdout: "Result: Parcel(00000000    '....')\n"}, nil
			default:
				return android.CmdResult{ExitCode: 127}, fmt.Errorf("unexpected %s", name)
			}
		},
	}

	bus := domain.NewInMemoryEventBus(32)
	ch, unsub := bus.Subscribe()
	defer unsub()

	svc := NewService(execer, bus, WithSMSDBPaths(dbPath))

	// 1. Seed watcher baseline: historical sent row (_id=5) must NOT emit any event.
	if _, err := svc.PollOnce(ctx); err != nil {
		t.Fatalf("seed PollOnce: %v", err)
	}
	select {
	case evt := <-ch:
		t.Fatalf("unexpected historical event on seed: %+v", evt)
	default:
	}

	// 2. SendSMS via async service-isms (roaming carrier hasn't persisted row yet):
	//    Must return honest queued message (ID=0, ThreadID=10, Box="queued", Status=Pending),
	//    emit sending -> queued, and NOT insert a fake duplicate row into mmssms.db!
	sub8 := 8
	pending, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "+447700900123", Body: "Roaming hello", SubID: &sub8})
	if err != nil {
		t.Fatalf("SendSMS async service-isms failed: %v", err)
	}
	if pending.ID != 0 || pending.ThreadID != 10 || pending.Box != domain.SMSBoxQueued || pending.Type != domain.SMSTypeQueued || pending.Status != domain.SMSStatusPending {
		t.Fatalf("unexpected pending message: %+v", pending)
	}

	e1 := (<-ch).Data.(domain.SMSStatusEvent)
	e2 := (<-ch).Data.(domain.SMSStatusEvent)
	if e1.Status != "sending" || e2.Status != "queued" || e2.MessageID != 0 || e2.ThreadID != 10 {
		t.Fatalf("expected sending -> queued events, got %+v -> %+v", e1, e2)
	}

	// Verify mmssms.db still has ONLY the 1 historical row (no synthetic duplicate inserted).
	if page, err := svc.ListMessages(ctx, domain.MessageFilter{}); err != nil || page.Total != 1 {
		t.Fatalf("expected no synthetic duplicate row in mmssms.db (want total=1), got %+v, err=%v", page, err)
	}

	execSQL := func(q string) {
		wdb, err := android.OpenSQLite(ctx, dbPath, false)
		if err != nil {
			t.Fatalf("open wdb: %v", err)
		}
		defer wdb.Close()
		if _, err := wdb.ExecContext(ctx, q); err != nil {
			t.Fatalf("exec %q: %v", q, err)
		}
	}

	// 3. Android telephony inserts row _id=20 in outbox (type=4), then transitions it to sent (type=2).
	execSQL(`INSERT INTO sms (_id, thread_id, address, date, date_sent, read, seen, status, type, body, sub_id) VALUES (20, 10, '+447700900123', 1700000500000, 0, 1, 1, 32, 4, 'Roaming hello', 8);`)
	if _, err := svc.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce outbox: %v", err)
	}
	evOutbox := (<-ch).Data.(domain.SMSStatusEvent)
	if evOutbox.MessageID != 20 || evOutbox.Status != "queued" || evOutbox.ThreadID != 10 || evOutbox.SubID != 8 {
		t.Fatalf("expected queued event for outbox _id=20, got %+v", evOutbox)
	}

	// Repeat PollOnce while still in outbox -> must NOT duplicate event.
	_, _ = svc.PollOnce(ctx)
	select {
	case dup := <-ch:
		t.Fatalf("unexpected duplicate outbox event: %+v", dup)
	default:
	}

	// Transition _id=20 from outbox(4) -> sent(2) -> must emit TopicSmsStatus status="sent"!
	execSQL(`UPDATE sms SET type = 2, status = 0, date_sent = 1700000508000 WHERE _id = 20;`)
	if _, err := svc.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce sent transition: %v", err)
	}
	evSent := (<-ch).Data.(domain.SMSStatusEvent)
	if evSent.MessageID != 20 || evSent.Status != "sent" || evSent.ThreadID != 10 {
		t.Fatalf("expected sent transition event for _id=20, got %+v", evSent)
	}

	// 4. Android inserts row _id=21 directly as failed (type=5, error_code=38) -> emits "failed".
	execSQL(`INSERT INTO sms (_id, thread_id, address, date, date_sent, read, seen, status, type, body, sub_id, error_code) VALUES (21, 10, '+447700900123', 1700000600000, 0, 1, 1, 128, 5, 'Failed roaming', 8, 38);`)
	if _, err := svc.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce direct failed: %v", err)
	}
	evFail := (<-ch).Data.(domain.SMSStatusEvent)
	if evFail.MessageID != 21 || evFail.Status != "failed" || evFail.ErrorCode != 38 {
		t.Fatalf("expected failed event for _id=21 with errorCode=38, got %+v", evFail)
	}

	// 5. Android inserts row _id=22 as queued(6), then transitions to failed(5, error_code=500).
	execSQL(`INSERT INTO sms (_id, thread_id, address, date, date_sent, read, seen, status, type, body, sub_id) VALUES (22, 10, '+447700900123', 1700000700000, 0, 1, 1, 64, 6, 'Queued then failed', 8);`)
	_, _ = svc.PollOnce(ctx)
	evQ2 := (<-ch).Data.(domain.SMSStatusEvent)
	if evQ2.MessageID != 22 || evQ2.Status != "queued" {
		t.Fatalf("expected queued event for _id=22, got %+v", evQ2)
	}
	execSQL(`UPDATE sms SET type = 5, status = 128, error_code = 500 WHERE _id = 22;`)
	_, _ = svc.PollOnce(ctx)
	evFail2 := (<-ch).Data.(domain.SMSStatusEvent)
	if evFail2.MessageID != 22 || evFail2.Status != "failed" || evFail2.ErrorCode != 500 {
		t.Fatalf("expected failed transition event for _id=22 errorCode=500, got %+v", evFail2)
	}

	// Final poll must emit zero duplicates.
	_, _ = svc.PollOnce(ctx)
	select {
	case dup := <-ch:
		t.Fatalf("unexpected duplicate event at end: %+v", dup)
	default:
	}
}
