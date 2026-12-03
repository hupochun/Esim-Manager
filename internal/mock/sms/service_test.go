package sms

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"esim-manager/internal/domain"
)

func TestMockSMSPreSeededFiltersMutationsAndSimulation(t *testing.T) {
	ctx := context.Background()
	bus := domain.NewInMemoryEventBus(64)
	ch, unsub := bus.Subscribe()
	defer unsub()

	svc := NewService(bus)

	// 1. Pre-seeded SIMs (subId=1 Carrier A eSIM, subId=2 Carrier B SIM)
	sims, err := svc.ListSIMs(ctx)
	if err != nil {
		t.Fatalf("ListSIMs: %v", err)
	}
	if len(sims) != 2 {
		t.Fatalf("len(sims) = %d, want 2", len(sims))
	}
	if sims[0].SubID != 1 || !sims[0].IsEmbedded || !sims[0].IsActive || !strings.Contains(sims[0].DisplayName, "Carrier A") {
		t.Fatalf("unexpected SIM 1: %+v", sims[0])
	}
	if sims[1].SubID != 2 || sims[1].IsEmbedded || !sims[1].IsActive || !strings.Contains(sims[1].DisplayName, "Carrier B") {
		t.Fatalf("unexpected SIM 2: %+v", sims[1])
	}

	// 2. Pre-seeded conversations & system boxes (inbox, sent, draft, failed)
	convs, err := svc.ListConversations(ctx, domain.ConversationFilter{})
	if err != nil || convs.Total != 3 {
		t.Fatalf("expected 3 pre-seeded conversations, got %+v, err=%v", convs, err)
	}

	for _, box := range []domain.SMSBox{domain.SMSBoxInbox, domain.SMSBoxSent, domain.SMSBoxDraft, domain.SMSBoxFailed} {
		page, err := svc.ListMessages(ctx, domain.MessageFilter{Box: box})
		if err != nil || page.Total == 0 {
			t.Fatalf("expected pre-seeded messages in box %q, got %+v, err=%v", box, page, err)
		}
	}

	// 3. Pagination & search query
	allPage1, err := svc.ListMessages(ctx, domain.MessageFilter{Limit: 3, Offset: 0})
	if err != nil || len(allPage1.Items) != 3 || allPage1.Total != 7 {
		t.Fatalf("pagination page 1 mismatch: %+v, err=%v", allPage1, err)
	}
	searchPage, err := svc.ListMessages(ctx, domain.MessageFilter{Query: "482910"})
	if err != nil || searchPage.Total != 1 || searchPage.Items[0].ThreadID != 101 {
		t.Fatalf("search query mismatch: %+v, err=%v", searchPage, err)
	}

	// 4. ComputeSegments delegation
	seg := svc.ComputeSegments("Hello €!")
	if seg.Encoding != "GSM7" || seg.CharCount != 9 || seg.SegmentCount != 1 {
		t.Fatalf("ComputeSegments mismatch: %+v", seg)
	}

	// 5. SendSMS (creates new thread, persists to sent, emits TopicSmsStatus sending->sent->delivered)
	sub2 := 2
	sentMsg, err := svc.SendSMS(ctx, domain.SendSMSRequest{
		To:                    "+15559999",
		Body:                  "Hello from Mock SIM 2",
		SubID:                 &sub2,
		RequestDeliveryReport: true,
	})
	if err != nil {
		t.Fatalf("SendSMS: %v", err)
	}
	if sentMsg.Box != domain.SMSBoxSent || sentMsg.SubID != 2 || !sentMsg.Read {
		t.Fatalf("unexpected sentMsg: %+v", sentMsg)
	}

	var statuses []string
	for i := 0; i < 3; i++ {
		evt := <-ch
		if evt.Topic != domain.TopicSmsStatus {
			t.Fatalf("expected TopicSmsStatus, got %s", evt.Topic)
		}
		st := evt.Data.(domain.SMSStatusEvent)
		statuses = append(statuses, st.Status)
	}
	if strings.Join(statuses, ",") != "sending,sent,delivered" {
		t.Fatalf("statuses = %v, want [sending sent delivered]", statuses)
	}

	// 6. SimulateIncomingSMS (inserts unread inbox message, updates thread snippet & unreadCount, emits TopicSmsReceived)
	incMsg, err := svc.SimulateIncomingSMS(ctx, domain.SimulateSMSRequest{
		From: "+15559999",
		Body: "Reply to your message!",
	})
	if err != nil {
		t.Fatalf("SimulateIncomingSMS: %v", err)
	}
	if incMsg.ThreadID != sentMsg.ThreadID || incMsg.Read || incMsg.Box != domain.SMSBoxInbox {
		t.Fatalf("unexpected simulated incoming msg: %+v", incMsg)
	}

	rxEvt := <-ch
	if rxEvt.Topic != domain.TopicSmsReceived {
		t.Fatalf("expected TopicSmsReceived, got %s", rxEvt.Topic)
	}
	if rxData := rxEvt.Data.(domain.SMSMessage); rxData.ID != incMsg.ID || rxData.Body != "Reply to your message!" {
		t.Fatalf("unexpected rxEvt payload: %+v", rxData)
	}

	// Verify conversation thread updated with snippet and unreadCount == 1
	convCheck, err := svc.ListConversations(ctx, domain.ConversationFilter{Query: "+15559999"})
	if err != nil || convCheck.Total != 1 || convCheck.Items[0].UnreadCount != 1 || convCheck.Items[0].Snippet != "Reply to your message!" {
		t.Fatalf("conversation update mismatch: %+v, err=%v", convCheck, err)
	}

	// 7. MarkRead / MarkThreadRead / DeleteMessage / DeleteThread
	if err := svc.MarkRead(ctx, incMsg.ID, true); err != nil {
		t.Fatalf("MarkRead: %v", err)
	}
	convRead, _ := svc.ListConversations(ctx, domain.ConversationFilter{Query: "+15559999"})
	if convRead.Items[0].UnreadCount != 0 {
		t.Fatalf("expected UnreadCount=0 after MarkRead, got %d", convRead.Items[0].UnreadCount)
	}

	if err := svc.MarkThreadRead(ctx, 101, true); err != nil {
		t.Fatalf("MarkThreadRead: %v", err)
	}
	if err := svc.DeleteMessage(ctx, sentMsg.ID); err != nil {
		t.Fatalf("DeleteMessage: %v", err)
	}
	if err := svc.DeleteMessage(ctx, sentMsg.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound deleting already-deleted message, got %v", err)
	}

	deletedCount, err := svc.DeleteThread(ctx, 101)
	if err != nil || deletedCount != 3 {
		t.Fatalf("DeleteThread(101) = (%d, %v), want (3, nil)", deletedCount, err)
	}
	if _, err := svc.GetThreadMessages(ctx, 101, 50, 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteThread, got %v", err)
	}

	// Validation error checks
	badSub := 99
	if _, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "+15550101", Body: "hi", SubID: &badSub}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for unknown subId, got %v", err)
	}
	if _, err := svc.SimulateIncomingSMS(ctx, domain.SimulateSMSRequest{From: "   ", Body: "hi"}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for blank From, got %v", err)
	}
	if _, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "-15550101", Body: "hi"}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for leading-dash destination, got %v", err)
	}
	normMsg, err := svc.SendSMS(ctx, domain.SendSMSRequest{To: "+1 (555) 010-1", Body: "normalized"})
	if err != nil || normMsg.Address != "+15550101" {
		t.Fatalf("expected normalized address '+15550101', got %+v, err=%v", normMsg, err)
	}

	// Alphanumeric sender ID incoming SMS + DateFrom/DateTo/Address filtering + Reset
	alphaMsg, err := svc.SimulateIncomingSMS(ctx, domain.SimulateSMSRequest{
		From: "CARRIER-A",
		Body: "Your monthly statement is ready",
	})
	if err != nil || alphaMsg.Address != "CARRIER-A" {
		t.Fatalf("alphanumeric SimulateIncomingSMS failed: %+v, err=%v", alphaMsg, err)
	}
	fromTs := alphaMsg.Date
	toTs := alphaMsg.Date
	byAddr, err := svc.ListMessages(ctx, domain.MessageFilter{
		Address:  "carrier-a",
		DateFrom: &fromTs,
		DateTo:   &toTs,
	})
	if err != nil || byAddr.Total != 1 || byAddr.Items[0].ID != alphaMsg.ID {
		t.Fatalf("ListMessages alphanumeric address/date filter mismatch: %+v, err=%v", byAddr, err)
	}

	svc.Reset()
	convsAfterReset, err := svc.ListConversations(ctx, domain.ConversationFilter{})
	if err != nil || convsAfterReset.Total != 3 {
		t.Fatalf("expected 3 threads after Reset(), got %+v, err=%v", convsAfterReset, err)
	}
}

func TestMockSMSConcurrentStress(t *testing.T) {
	ctx := context.Background()
	bus := domain.NewInMemoryEventBus(128)
	svc := NewService(bus)

	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				addr := fmt.Sprintf("+155588%02d", w)
				sent, err := svc.SendSMS(ctx, domain.SendSMSRequest{
					To:   addr,
					Body: fmt.Sprintf("msg-%d-%d", w, i),
				})
				if err != nil {
					t.Errorf("SendSMS: %v", err)
					return
				}
				inc, err := svc.SimulateIncomingSMS(ctx, domain.SimulateSMSRequest{
					From: addr,
					Body: fmt.Sprintf("inc-%d-%d", w, i),
				})
				if err != nil {
					t.Errorf("SimulateIncomingSMS: %v", err)
					return
				}
				_, _ = svc.ListConversations(ctx, domain.ConversationFilter{Limit: 10})
				_, _ = svc.ListMessages(ctx, domain.MessageFilter{Box: domain.SMSBoxAll, Limit: 20})
				_, _ = svc.GetThreadMessages(ctx, sent.ThreadID, 20, 0)
				_ = svc.MarkRead(ctx, inc.ID, true)
				if i%5 == 0 {
					_ = svc.DeleteMessage(ctx, sent.ID)
				}
			}
		}()
	}
	wg.Wait()
}
