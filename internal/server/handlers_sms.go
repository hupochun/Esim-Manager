package server

import (
	"net/http"
	"strings"

	"esim-manager/internal/domain"
)

func (s *Server) ensureSMS() error {
	if s.sms == nil {
		return domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "SMS service is unavailable")
	}
	return nil
}

func (s *Server) handleSMSListSIMs(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureSMS(); err != nil {
		writeError(w, err)
		return
	}
	sims, err := s.sms.ListSIMs(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	if sims == nil {
		sims = []domain.SIMSubscription{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sims":  sims,
		"items": sims,
	})
}

func (s *Server) handleSMSListConversations(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureSMS(); err != nil {
		writeError(w, err)
		return
	}
	subID, err := parseQueryOptionalInt(r, "subId")
	if err != nil {
		writeError(w, err)
		return
	}
	limit, err := parseQueryInt(r, "limit", 50, 0, 500)
	if err != nil {
		writeError(w, err)
		return
	}
	offset, err := parseQueryInt(r, "offset", 0, 0, 0)
	if err != nil {
		writeError(w, err)
		return
	}

	filter := domain.ConversationFilter{
		Query:  strings.TrimSpace(r.URL.Query().Get("q")),
		SubID:  subID,
		Limit:  limit,
		Offset: offset,
	}
	page, err := s.sms.ListConversations(r.Context(), filter)
	if err != nil {
		writeError(w, err)
		return
	}
	if page == nil {
		page = &domain.ConversationPage{Items: []domain.SMSConversation{}, Limit: limit, Offset: offset}
	} else if page.Items == nil {
		page.Items = []domain.SMSConversation{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"items":         page.Items,
		"conversations": page.Items,
		"total":         page.Total,
		"limit":         page.Limit,
		"offset":        page.Offset,
	})
}

func (s *Server) handleSMSGetThread(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureSMS(); err != nil {
		writeError(w, err)
		return
	}
	threadID, err := parsePathInt64(r, "threadId")
	if err != nil {
		writeError(w, err)
		return
	}
	limit, err := parseQueryInt(r, "limit", 50, 0, 500)
	if err != nil {
		writeError(w, err)
		return
	}
	offset, err := parseQueryInt(r, "offset", 0, 0, 0)
	if err != nil {
		writeError(w, err)
		return
	}

	page, err := s.sms.GetThreadMessages(r.Context(), threadID, limit, offset)
	if err != nil {
		writeError(w, err)
		return
	}
	if page == nil {
		page = &domain.MessagePage{Items: []domain.SMSMessage{}, Limit: limit, Offset: offset}
	} else if page.Items == nil {
		page.Items = []domain.SMSMessage{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"threadId": threadID,
		"items":    page.Items,
		"messages": page.Items,
		"total":    page.Total,
		"limit":    page.Limit,
		"offset":   page.Offset,
	})
}

func (s *Server) handleSMSListMessages(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureSMS(); err != nil {
		writeError(w, err)
		return
	}
	rawBox := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("box")))
	box := domain.SMSBoxAll
	if rawBox != "" && rawBox != string(domain.SMSBoxAll) {
		cand := domain.SMSBox(rawBox)
		if _, ok := domain.SMSTypeFromBox(cand); !ok {
			writeError(w, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
				"invalid box filter (expected all, inbox, sent, draft, outbox, failed, or queued)"))
			return
		}
		box = cand
	}

	threadID, err := parseQueryOptionalInt64(r, "threadId")
	if err != nil {
		writeError(w, err)
		return
	}
	subID, err := parseQueryOptionalInt(r, "subId")
	if err != nil {
		writeError(w, err)
		return
	}
	readFlag, err := parseQueryOptionalBool(r, "read")
	if err != nil {
		writeError(w, err)
		return
	}
	dateFrom, err := parseQueryOptionalInt64(r, "dateFrom")
	if err != nil {
		writeError(w, err)
		return
	}
	dateTo, err := parseQueryOptionalInt64(r, "dateTo")
	if err != nil {
		writeError(w, err)
		return
	}
	limit, err := parseQueryInt(r, "limit", 50, 0, 500)
	if err != nil {
		writeError(w, err)
		return
	}
	offset, err := parseQueryInt(r, "offset", 0, 0, 0)
	if err != nil {
		writeError(w, err)
		return
	}

	filter := domain.MessageFilter{
		Box:      box,
		ThreadID: threadID,
		SubID:    subID,
		Read:     readFlag,
		Address:  strings.TrimSpace(r.URL.Query().Get("address")),
		Query:    strings.TrimSpace(r.URL.Query().Get("q")),
		DateFrom: dateFrom,
		DateTo:   dateTo,
		Limit:    limit,
		Offset:   offset,
	}

	page, err := s.sms.ListMessages(r.Context(), filter)
	if err != nil {
		writeError(w, err)
		return
	}
	if page == nil {
		page = &domain.MessagePage{Items: []domain.SMSMessage{}, Limit: limit, Offset: offset}
	} else if page.Items == nil {
		page.Items = []domain.SMSMessage{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"items":    page.Items,
		"messages": page.Items,
		"total":    page.Total,
		"limit":    page.Limit,
		"offset":   page.Offset,
	})
}

func (s *Server) handleSMSPreviewSegments(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureSMS(); err != nil {
		writeError(w, err)
		return
	}
	var payload struct {
		Body *string `json:"body"`
	}
	if err := decodeJSONObject(r, &payload, false); err != nil {
		writeError(w, err)
		return
	}
	body := ""
	if payload.Body != nil {
		body = *payload.Body
	}
	info := s.sms.ComputeSegments(body)
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleSMSSend(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureSMS(); err != nil {
		writeError(w, err)
		return
	}
	var payload struct {
		To                    *string `json:"to"`
		Body                  *string `json:"body"`
		SubID                 *int    `json:"subId"`
		RequestDeliveryReport *bool   `json:"requestDeliveryReport"`
	}
	if err := decodeJSONObject(r, &payload, false); err != nil {
		writeError(w, err)
		return
	}

	to := ""
	if payload.To != nil {
		to = strings.TrimSpace(*payload.To)
	}
	body := ""
	if payload.Body != nil {
		body = *payload.Body
	}
	if to == "" || body == "" {
		writeError(w, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "to and body are required"))
		return
	}

	req := domain.SendSMSRequest{
		To:    to,
		Body:  body,
		SubID: payload.SubID,
	}
	if payload.RequestDeliveryReport != nil {
		req.RequestDeliveryReport = *payload.RequestDeliveryReport
	}

	msg, err := s.sms.SendSMS(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, msg)
}

func (s *Server) handleSMSMarkRead(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureSMS(); err != nil {
		writeError(w, err)
		return
	}
	id, err := parsePathInt64(r, "id")
	if err != nil {
		writeError(w, err)
		return
	}
	var payload struct {
		Read *bool `json:"read"`
	}
	if err := decodeJSONObject(r, &payload, true); err != nil {
		writeError(w, err)
		return
	}
	readVal := true
	if payload.Read != nil {
		readVal = *payload.Read
	}
	if err := s.sms.MarkRead(r.Context(), id, readVal); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"id":   id,
		"read": readVal,
	})
}

func (s *Server) handleSMSMarkThreadRead(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureSMS(); err != nil {
		writeError(w, err)
		return
	}
	threadID, err := parsePathInt64(r, "threadId")
	if err != nil {
		writeError(w, err)
		return
	}
	var payload struct {
		Read *bool `json:"read"`
	}
	if err := decodeJSONObject(r, &payload, true); err != nil {
		writeError(w, err)
		return
	}
	readVal := true
	if payload.Read != nil {
		readVal = *payload.Read
	}
	if err := s.sms.MarkThreadRead(r.Context(), threadID, readVal); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"threadId": threadID,
		"read":     readVal,
	})
}

func (s *Server) handleSMSDeleteMessage(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureSMS(); err != nil {
		writeError(w, err)
		return
	}
	id, err := parsePathInt64(r, "id")
	if err != nil {
		writeError(w, err)
		return
	}
	if err := s.sms.DeleteMessage(r.Context(), id); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"deleted": true,
		"id":      id,
	})
}

func (s *Server) handleSMSDeleteThread(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureSMS(); err != nil {
		writeError(w, err)
		return
	}
	threadID, err := parsePathInt64(r, "threadId")
	if err != nil {
		writeError(w, err)
		return
	}
	deletedCount, err := s.sms.DeleteThread(r.Context(), threadID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"threadId":     threadID,
		"deleted":      deletedCount,
		"deletedCount": deletedCount,
	})
}
