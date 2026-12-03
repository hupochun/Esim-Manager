package server

import (
	"net/http"
	"strings"

	"esim-manager/internal/domain"
)

func (s *Server) ensureMock() error {
	if !s.sys.MockMode || s.mock == nil {
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "mock control endpoints are only enabled in --mock mode")
	}
	return nil
}

func (s *Server) handleMockSMSReceive(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureMock(); err != nil {
		writeError(w, err)
		return
	}
	var payload struct {
		From  *string `json:"from"`
		Body  *string `json:"body"`
		SubID *int    `json:"subId"`
	}
	if err := decodeJSONObject(r, &payload, false); err != nil {
		writeError(w, err)
		return
	}
	fromAddr := ""
	if payload.From != nil {
		fromAddr = strings.TrimSpace(*payload.From)
	}
	body := ""
	if payload.Body != nil {
		body = *payload.Body
	}
	if fromAddr == "" {
		writeError(w, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "from is required"))
		return
	}

	msg, err := s.mock.SimulateIncomingSMS(r.Context(), domain.SimulateSMSRequest{
		From:  fromAddr,
		Body:  body,
		SubID: payload.SubID,
	})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, msg)
}

func (s *Server) handleMockCallsIncoming(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureMock(); err != nil {
		writeError(w, err)
		return
	}
	var payload struct {
		Number *string `json:"number"`
		SubID  *int    `json:"subId"`
	}
	if err := decodeJSONObject(r, &payload, false); err != nil {
		writeError(w, err)
		return
	}
	number := ""
	if payload.Number != nil {
		number = strings.TrimSpace(*payload.Number)
	}
	if number == "" {
		writeError(w, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "number is required"))
		return
	}

	call, err := s.mock.SimulateIncomingCall(r.Context(), domain.SimulateCallRequest{
		Number: number,
		SubID:  payload.SubID,
	})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, call)
}

func (s *Server) handleMockCallsRemoteAnswer(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureMock(); err != nil {
		writeError(w, err)
		return
	}
	callID := strings.TrimSpace(r.PathValue("callId"))
	var body map[string]any
	if err := decodeJSONObject(r, &body, true); err != nil {
		writeError(w, err)
		return
	}
	call, err := s.mock.SimulateRemoteAnswer(r.Context(), callID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, call)
}

func (s *Server) handleMockCallsRemoteHangup(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureMock(); err != nil {
		writeError(w, err)
		return
	}
	callID := strings.TrimSpace(r.PathValue("callId"))
	var body map[string]any
	if err := decodeJSONObject(r, &body, true); err != nil {
		writeError(w, err)
		return
	}
	call, err := s.mock.SimulateRemoteHangup(r.Context(), callID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, call)
}
