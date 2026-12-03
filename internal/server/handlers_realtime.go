package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func (s *Server) handleEventsWS(w http.ResponseWriter, r *http.Request) {
	ws, err := UpgradeWebSocket(w, r, defaultWSMaxMessageSize)
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() {
		_ = ws.Close()
	}()

	evtCh, unsub := s.events.Subscribe()
	defer unsub()

	streamCtx, cancelStream := context.WithCancel(s.shutdownCtx)
	defer cancelStream()

	sess, _ := AuthSessionFromContext(r.Context())
	if sess != nil && sess.Claims != nil {
		unreg := s.streams.Register(sess.Claims.SID, func() {
			cancelStream()
			_ = ws.CloseWithCode(WSClosePolicyViolation, "session invalidated")
		})
		defer unreg()

		if _, verifyErr := s.sessions.Verify(sess.Token); verifyErr != nil {
			_ = ws.CloseWithCode(WSClosePolicyViolation, "session invalidated")
			return
		}
	}

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			_, _, rErr := ws.ReadMessage()
			if rErr != nil {
				cancelStream()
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
		case <-readDone:
			return
		case evt, ok := <-evtCh:
			if !ok {
				return
			}
			if sess != nil {
				if _, verifyErr := s.sessions.Verify(sess.Token); verifyErr != nil {
					_ = ws.CloseWithCode(WSClosePolicyViolation, "session invalidated")
					return
				}
			}
			if err := ws.WriteJSON(evt); err != nil {
				return
			}
		case <-expiryTicker.C:
			if sess != nil {
				if _, verifyErr := s.sessions.Verify(sess.Token); verifyErr != nil {
					_ = ws.CloseWithCode(WSClosePolicyViolation, "session invalidated")
					return
				}
			}
		case <-pingTicker.C:
			if err := ws.WritePing([]byte("keepalive")); err != nil {
				return
			}
		}
	}
}

func (s *Server) handleEventsSSE(w http.ResponseWriter, r *http.Request) {
	evtCh, unsub := s.events.Subscribe()
	defer unsub()

	streamCtx, cancelStream := context.WithCancel(s.shutdownCtx)
	defer cancelStream()

	sess, _ := AuthSessionFromContext(r.Context())
	if sess != nil && sess.Claims != nil {
		unreg := s.streams.Register(sess.Claims.SID, cancelStream)
		defer unreg()

		if _, verifyErr := s.sessions.Verify(sess.Token); verifyErr != nil {
			writeError(w, verifyErr)
			return
		}
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	flush := func() {
		rc := http.NewResponseController(w)
		if err := rc.Flush(); err == nil {
			return
		}
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
	}

	if _, err := w.Write([]byte(": connected\n\n")); err != nil {
		return
	}
	flush()

	keepaliveTicker := time.NewTicker(15 * time.Second)
	defer keepaliveTicker.Stop()

	expiryTicker := time.NewTicker(time.Second)
	defer expiryTicker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-streamCtx.Done():
			return
		case evt, ok := <-evtCh:
			if !ok {
				return
			}
			if sess != nil {
				if _, verifyErr := s.sessions.Verify(sess.Token); verifyErr != nil {
					return
				}
			}
			rawJSON, err := json.Marshal(evt)
			if err != nil {
				continue
			}
			evtID := sanitizeSSELine(evt.ID)
			topic := sanitizeSSELine(evt.Topic)
			if topic == "" {
				topic = "message"
			}
			var chunk string
			if evtID != "" {
				chunk = fmt.Sprintf("id: %s\nevent: %s\ndata: %s\n\n", evtID, topic, string(rawJSON))
			} else {
				chunk = fmt.Sprintf("event: %s\ndata: %s\n\n", topic, string(rawJSON))
			}
			if _, err := w.Write([]byte(chunk)); err != nil {
				return
			}
			flush()
		case <-expiryTicker.C:
			if sess != nil {
				if _, verifyErr := s.sessions.Verify(sess.Token); verifyErr != nil {
					return
				}
			}
		case <-keepaliveTicker.C:
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			flush()
		}
	}
}

func sanitizeSSELine(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return strings.TrimSpace(s)
}
