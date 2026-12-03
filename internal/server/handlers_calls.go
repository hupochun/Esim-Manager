package server

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"esim-manager/internal/domain"
)

func (s *Server) ensureCalls() error {
	if s.calls == nil {
		return domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "call service is unavailable")
	}
	return nil
}

func (s *Server) handleCallsActive(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureCalls(); err != nil {
		writeError(w, err)
		return
	}
	calls, err := s.calls.GetActiveCalls(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	if calls == nil {
		calls = []domain.CallInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"calls": calls,
		"items": calls,
	})
}

func parseCallTypeFilter(raw string) (*int, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "all" {
		return nil, nil
	}
	if n, err := strconv.Atoi(s); err == nil {
		if n < 1 || n > 7 {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid call history type integer")
		}
		return &n, nil
	}
	var mapped int
	switch s {
	case "incoming":
		mapped = domain.CallHistoryIncoming
	case "outgoing":
		mapped = domain.CallHistoryOutgoing
	case "missed":
		mapped = domain.CallHistoryMissed
	case "voicemail":
		mapped = domain.CallHistoryVoicemail
	case "rejected":
		mapped = domain.CallHistoryRejected
	case "blocked":
		mapped = domain.CallHistoryBlocked
	case "answered_externally":
		mapped = domain.CallHistoryAnsweredExternal
	default:
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid call history type filter")
	}
	return &mapped, nil
}

func (s *Server) handleCallsHistory(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureCalls(); err != nil {
		writeError(w, err)
		return
	}
	callType, err := parseCallTypeFilter(r.URL.Query().Get("type"))
	if err != nil {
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

	filter := domain.CallHistoryFilter{
		Type:   callType,
		SubID:  subID,
		Query:  strings.TrimSpace(r.URL.Query().Get("q")),
		Limit:  limit,
		Offset: offset,
	}
	page, err := s.calls.GetHistory(r.Context(), filter)
	if err != nil {
		writeError(w, err)
		return
	}
	if page == nil {
		page = &domain.CallHistoryPage{Items: []domain.CallHistoryEntry{}, Limit: limit, Offset: offset}
	} else if page.Items == nil {
		page.Items = []domain.CallHistoryEntry{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"items":   page.Items,
		"history": page.Items,
		"total":   page.Total,
		"limit":   page.Limit,
		"offset":  page.Offset,
	})
}

func (s *Server) handleCallsDeleteHistory(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureCalls(); err != nil {
		writeError(w, err)
		return
	}
	id, err := parsePathInt64(r, "id")
	if err != nil {
		writeError(w, err)
		return
	}
	if err := s.calls.DeleteHistory(r.Context(), id); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"deleted": true,
		"id":      id,
	})
}

func (s *Server) handleCallsDial(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureCalls(); err != nil {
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
	call, err := s.calls.Dial(r.Context(), domain.DialRequest{
		Number: number,
		SubID:  payload.SubID,
	})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, call)
}

func (s *Server) findActiveCall(ctx context.Context, callID string) *domain.CallInfo {
	calls, err := s.calls.GetActiveCalls(ctx)
	if err != nil {
		return nil
	}
	for i := range calls {
		if calls[i].CallID == callID {
			c := calls[i]
			return &c
		}
	}
	return nil
}

func (s *Server) handleCallsAnswer(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureCalls(); err != nil {
		writeError(w, err)
		return
	}
	callID := strings.TrimSpace(r.PathValue("callId"))
	var body map[string]any
	if err := decodeJSONObject(r, &body, true); err != nil {
		writeError(w, err)
		return
	}
	if err := s.calls.Answer(r.Context(), callID); err != nil {
		writeError(w, err)
		return
	}
	if call := s.findActiveCall(r.Context(), callID); call != nil {
		writeJSON(w, http.StatusOK, call)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"callId": callID,
		"state":  domain.CallStateActive,
	})
}

func (s *Server) handleCallsHangup(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureCalls(); err != nil {
		writeError(w, err)
		return
	}
	callID := strings.TrimSpace(r.PathValue("callId"))
	var body map[string]any
	if err := decodeJSONObject(r, &body, true); err != nil {
		writeError(w, err)
		return
	}
	if err := s.calls.Hangup(r.Context(), callID); err != nil {
		writeError(w, err)
		return
	}
	if call := s.findActiveCall(r.Context(), callID); call != nil {
		writeJSON(w, http.StatusOK, call)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"callId": callID,
		"state":  domain.CallStateDisconnected,
	})
}

func (s *Server) handleCallsDTMF(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureCalls(); err != nil {
		writeError(w, err)
		return
	}
	callID := strings.TrimSpace(r.PathValue("callId"))
	var payload struct {
		Digit *string `json:"digit"`
	}
	if err := decodeJSONObject(r, &payload, false); err != nil {
		writeError(w, err)
		return
	}
	digit := ""
	if payload.Digit != nil {
		digit = *payload.Digit
	}
	if len(digit) != 1 || !isValidDTMFChar(digit[0]) {
		writeError(w, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			"digit must be a single DTMF character (0-9, *, #, A-D)"))
		return
	}
	if err := s.calls.SendDTMF(r.Context(), callID, strings.ToUpper(digit)); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"callId": callID,
		"digit":  strings.ToUpper(digit),
		"sent":   true,
	})
}

func isValidDTMFChar(c byte) bool {
	return (c >= '0' && c <= '9') || c == '*' || c == '#' ||
		(c >= 'A' && c <= 'D') || (c >= 'a' && c <= 'd')
}

func (s *Server) handleCallsControl(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureCalls(); err != nil {
		writeError(w, err)
		return
	}
	callID := strings.TrimSpace(r.PathValue("callId"))
	var req domain.CallControlRequest
	if err := decodeJSONObject(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	call, err := s.calls.Control(r.Context(), callID, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, call)
}

func (s *Server) handleCallsAudioCapabilities(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureCalls(); err != nil {
		writeError(w, err)
		return
	}
	caps, err := s.calls.GetAudioCapabilities(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, caps)
}

func (s *Server) handleCallsAudioWS(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureCalls(); err != nil {
		writeError(w, err)
		return
	}
	callID := strings.TrimSpace(r.PathValue("callId"))

	streamCtx, cancelStream := context.WithCancel(s.shutdownCtx)
	defer cancelStream()

	// Open audio session before hijacking so HAL_VOICE_PATH_ISOLATED (501),
	// unknown callId (404), or inactive call (409) return proper JSON HTTP errors.
	stream, err := s.calls.OpenAudioSession(streamCtx, callID)
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() {
		_ = stream.Close()
	}()

	ws, err := UpgradeWebSocket(w, r, defaultWSMaxMessageSize)
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() {
		_ = ws.Close()
	}()

	sess, _ := AuthSessionFromContext(r.Context())
	if sess != nil && sess.Claims != nil {
		unreg := s.streams.Register(sess.Claims.SID, func() {
			cancelStream()
			_ = ws.CloseWithCode(WSClosePolicyViolation, "session invalidated")
			_ = stream.Close()
		})
		defer unreg()

		if _, verifyErr := s.sessions.Verify(sess.Token); verifyErr != nil {
			_ = ws.CloseWithCode(WSClosePolicyViolation, "session invalidated")
			return
		}
	}

	downErrCh := make(chan error, 1)
	go func() {
		for {
			frame, rErr := stream.ReadFrame(streamCtx)
			if rErr != nil {
				downErrCh <- rErr
				return
			}
			if wErr := ws.WriteBinary(domain.EncodeAudioFrame(frame)); wErr != nil {
				downErrCh <- wErr
				return
			}
		}
	}()

	upErrCh := make(chan error, 1)
	go func() {
		for {
			op, payload, rErr := ws.ReadMessage()
			if rErr != nil {
				upErrCh <- rErr
				return
			}
			if op != WSOpcodeBinary {
				continue
			}
			frame, decErr := domain.DecodeAudioFrame(payload)
			if decErr != nil {
				_ = ws.CloseWithCode(WSCloseProtocolError, "malformed binary audio frame")
				upErrCh <- decErr
				return
			}
			if wErr := stream.WriteFrame(streamCtx, frame); wErr != nil {
				upErrCh <- wErr
				return
			}
		}
	}()

	expiryTicker := time.NewTicker(time.Second)
	defer expiryTicker.Stop()

	pingTicker := time.NewTicker(20 * time.Second)
	defer pingTicker.Stop()

	for {
		select {
		case <-streamCtx.Done():
			return
		case <-downErrCh:
			return
		case <-upErrCh:
			return
		case <-expiryTicker.C:
			if sess != nil {
				if _, verifyErr := s.sessions.Verify(sess.Token); verifyErr != nil {
					_ = ws.CloseWithCode(WSClosePolicyViolation, "session invalidated")
					return
				}
			}
		case <-pingTicker.C:
			if err := ws.WritePing([]byte("audio")); err != nil {
				return
			}
		}
	}
}
