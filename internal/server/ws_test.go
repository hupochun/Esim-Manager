package server

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWebSocketRFC6455PayloadsFragmentationPingPongAndProtocolGuards(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := UpgradeWebSocket(w, r, 256*1024) // 256 KiB max for test
		if err != nil {
			writeError(w, err)
			return
		}
		defer ws.Close()

		for {
			op, data, rErr := ws.ReadMessage()
			if rErr != nil {
				return
			}
			// Echo back using identical opcode (text or binary)
			if err := ws.WriteFrame(op, data); err != nil {
				return
			}
		}
	}))
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	// 1. Handshake validation: bad Sec-WebSocket-Version returns 400 + Sec-WebSocket-Version: 13
	reqBadVer, _ := http.NewRequest(http.MethodGet, ts.URL, nil)
	reqBadVer.Header.Set("Connection", "Upgrade")
	reqBadVer.Header.Set("Upgrade", "websocket")
	reqBadVer.Header.Set("Sec-WebSocket-Version", "8")
	reqBadVer.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	respBadVer, err := http.DefaultClient.Do(reqBadVer)
	if err != nil {
		t.Fatalf("bad version request failed: %v", err)
	}
	respBadVer.Body.Close()
	if respBadVer.StatusCode != http.StatusBadRequest || respBadVer.Header.Get("Sec-WebSocket-Version") != "13" {
		t.Fatalf("bad version = (%d, %q), want (400, 13)", respBadVer.StatusCode, respBadVer.Header.Get("Sec-WebSocket-Version"))
	}

	// 2. Valid RFC 6455 upgrade + 7-bit, 16-bit, and 64-bit binary/text round-trips
	cli, status, _, err := dialTestWS(wsURL, nil)
	if err != nil || status != http.StatusSwitchingProtocols {
		t.Fatalf("dialTestWS failed: status=%d err=%v", status, err)
	}
	defer cli.close()

	for _, size := range []int{0, 42, 125, 126, 2048, 65535, 70000} {
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte((i * 31) & 0xFF)
		}
		if err := cli.writeMaskedFrame(true, WSOpcodeBinary, payload); err != nil {
			t.Fatalf("writeMaskedFrame(size=%d): %v", size, err)
		}
		op, got, err := cli.readServerFrame(3 * time.Second)
		if err != nil {
			t.Fatalf("readServerFrame(size=%d): %v", size, err)
		}
		if op != WSOpcodeBinary || !bytes.Equal(got, payload) {
			t.Fatalf("echo mismatch for size=%d: op=0x%x len=%d", size, op, len(got))
		}
	}

	// 3. Fragmented UTF-8 text message interleaved with Ping -> automatic Pong before reassembled echo
	if err := cli.writeMaskedFrame(false, WSOpcodeText, []byte("Hello, ")); err != nil {
		t.Fatal(err)
	}
	if err := cli.writeMaskedFrame(true, WSOpcodePing, []byte("ping-mid-frag")); err != nil {
		t.Fatal(err)
	}
	opPong, pongData, err := cli.readServerFrame(2 * time.Second)
	if err != nil || opPong != WSOpcodePong || string(pongData) != "ping-mid-frag" {
		t.Fatalf("expected Pong('ping-mid-frag'), got op=0x%x data=%q err=%v", opPong, string(pongData), err)
	}
	if err := cli.writeMaskedFrame(false, WSOpcodeContinuation, []byte("RFC 6455 ")); err != nil {
		t.Fatal(err)
	}
	if err := cli.writeMaskedFrame(true, WSOpcodeContinuation, []byte("World!")); err != nil {
		t.Fatal(err)
	}
	opTxt, txtData, err := cli.readServerFrame(2 * time.Second)
	if err != nil || opTxt != WSOpcodeText || string(txtData) != "Hello, RFC 6455 World!" {
		t.Fatalf("fragmented echo = (0x%x, %q, %v)", opTxt, string(txtData), err)
	}

	// 4. Unmasked client frame must be rejected with Close 1002 Protocol Error
	cliUnmasked, _, _, err := dialTestWS(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cliUnmasked.conn.Close()
	_, _ = cliUnmasked.conn.Write([]byte{0x81, 0x02, 'h', 'i'}) // MASK=0 from client
	opClose, closePayload, err := cliUnmasked.readServerFrame(2 * time.Second)
	if err != nil || opClose != WSOpcodeClose || len(closePayload) < 2 {
		t.Fatalf("expected Close frame on unmasked client frame, got op=0x%x err=%v", opClose, err)
	}
	if code := binary.BigEndian.Uint16(closePayload[:2]); code != WSCloseProtocolError {
		t.Fatalf("close code = %d, want %d (WSCloseProtocolError)", code, WSCloseProtocolError)
	}

	// 5. Oversized message (> 256 KiB) must be rejected with Close 1009 Message Too Big
	cliBig, _, _, err := dialTestWS(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cliBig.conn.Close()
	huge := make([]byte, 300*1024)
	_ = cliBig.writeMaskedFrame(true, WSOpcodeBinary, huge)
	opBig, bigClose, err := cliBig.readServerFrame(2 * time.Second)
	if err != nil || opBig != WSOpcodeClose || len(bigClose) < 2 {
		t.Fatalf("expected Close on oversized frame, got op=0x%x err=%v", opBig, err)
	}
	if code := binary.BigEndian.Uint16(bigClose[:2]); code != WSCloseMessageTooBig {
		t.Fatalf("oversized close code = %d, want %d", code, WSCloseMessageTooBig)
	}
}
