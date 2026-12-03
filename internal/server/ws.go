package server

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"esim-manager/internal/domain"
)

const (
	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	WSOpcodeContinuation byte = 0x0
	WSOpcodeText         byte = 0x1
	WSOpcodeBinary       byte = 0x2
	WSOpcodeClose        byte = 0x8
	WSOpcodePing         byte = 0x9
	WSOpcodePong         byte = 0xA

	WSCloseNormalClosure     uint16 = 1000
	WSCloseGoingAway         uint16 = 1001
	WSCloseProtocolError     uint16 = 1002
	WSCloseUnsupportedData   uint16 = 1003
	WSCloseNoStatusReceived  uint16 = 1005
	WSCloseAbnormalClosure   uint16 = 1006
	WSCloseInvalidPayload    uint16 = 1007
	WSClosePolicyViolation   uint16 = 1008
	WSCloseMessageTooBig     uint16 = 1009
	WSCloseInternalServerErr uint16 = 1011

	defaultWSMaxMessageSize int64 = 4 << 20 // 4 MiB
	defaultWSWriteTimeout         = 10 * time.Second
)

// WSCloseError is returned when the peer sends a WebSocket Close frame.
type WSCloseError struct {
	Code   uint16
	Reason string
}

func (e *WSCloseError) Error() string {
	if e == nil {
		return "websocket closed"
	}
	if e.Reason != "" {
		return fmt.Sprintf("websocket closed (%d): %s", e.Code, e.Reason)
	}
	return fmt.Sprintf("websocket closed (%d)", e.Code)
}

// WSConn represents a hijacked server-side RFC 6455 WebSocket connection.
type WSConn struct {
	conn           net.Conn
	br             *bufio.Reader
	maxMessageSize int64
	writeTimeout   time.Duration

	writeMu   sync.Mutex
	closeSent bool

	closeOnce sync.Once
	closedCh  chan struct{}

	OnPing func([]byte)
	OnPong func([]byte)
}

// ComputeWebSocketAccept computes the RFC 6455 Sec-WebSocket-Accept header value.
func ComputeWebSocketAccept(secKey string) string {
	sum := sha1.Sum([]byte(strings.TrimSpace(secKey) + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func headerContainsToken(h http.Header, name, wantToken string) bool {
	for _, line := range h.Values(name) {
		for _, part := range strings.Split(line, ",") {
			if strings.EqualFold(strings.TrimSpace(part), wantToken) {
				return true
			}
		}
	}
	return false
}

// IsWebSocketUpgrade reports whether r carries WebSocket upgrade headers.
func IsWebSocketUpgrade(r *http.Request) bool {
	if r == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

// UpgradeWebSocket performs the RFC 6455 server handshake and hijacks w into a *WSConn.
func UpgradeWebSocket(w http.ResponseWriter, r *http.Request, maxMessageSize int64) (*WSConn, error) {
	if r.Method != http.MethodGet {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "websocket upgrade requires GET")
	}
	if !headerContainsToken(r.Header, "Connection", "upgrade") ||
		!strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "missing Connection: Upgrade or Upgrade: websocket header")
	}
	if !headerContainsToken(r.Header, "Sec-WebSocket-Version", "13") {
		w.Header().Set("Sec-WebSocket-Version", "13")
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "unsupported Sec-WebSocket-Version (expected 13)")
	}

	secKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if secKey == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "missing Sec-WebSocket-Key header")
	}
	decodedKey, err := base64.StdEncoding.DecodeString(secKey)
	if err != nil || len(decodedKey) != 16 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid Sec-WebSocket-Key header")
	}

	conn, rw, err := hijackResponse(w)
	if err != nil {
		return nil, domain.WrapError(domain.ErrInternal, domain.CodeInternal, "failed to hijack connection for websocket", err)
	}

	// Clear HTTP server request/response deadlines on the hijacked socket.
	_ = conn.SetDeadline(time.Time{})

	accept := ComputeWebSocketAccept(secKey)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"

	if _, err := rw.Writer.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := rw.Writer.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}

	if maxMessageSize <= 0 {
		maxMessageSize = defaultWSMaxMessageSize
	}

	return &WSConn{
		conn:           conn,
		br:             rw.Reader,
		maxMessageSize: maxMessageSize,
		writeTimeout:   defaultWSWriteTimeout,
		closedCh:       make(chan struct{}),
	}, nil
}

func hijackResponse(w http.ResponseWriter) (net.Conn, *bufio.ReadWriter, error) {
	rc := http.NewResponseController(w)
	if conn, rw, err := rc.Hijack(); err == nil {
		return conn, rw, nil
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("http.ResponseWriter does not support Hijacker")
	}
	return hj.Hijack()
}

// SetReadDeadline sets the read deadline on the underlying socket.
func (c *WSConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

// SetMaxMessageSize updates the maximum allowed message size in bytes.
func (c *WSConn) SetMaxMessageSize(limit int64) {
	if limit > 0 {
		c.maxMessageSize = limit
	}
}

// Done returns a channel closed when the underlying connection is closed.
func (c *WSConn) Done() <-chan struct{} {
	return c.closedCh
}

// ReadMessage reads the next complete data message (text or binary), transparently
// handling interleaved Ping/Pong/Close control frames and message fragmentation.
func (c *WSConn) ReadMessage() (byte, []byte, error) {
	var (
		inFragment bool
		fragOpcode byte
		fragBuf    []byte
	)

	for {
		fin, opcode, payload, err := c.readRawFrame()
		if err != nil {
			return 0, nil, err
		}

		if opcode >= 0x8 {
			switch opcode {
			case WSOpcodePing:
				_ = c.WritePong(payload)
				if c.OnPing != nil {
					c.OnPing(payload)
				}
				continue
			case WSOpcodePong:
				if c.OnPong != nil {
					c.OnPong(payload)
				}
				continue
			case WSOpcodeClose:
				if len(payload) == 1 {
					_ = c.CloseWithCode(WSCloseProtocolError, "invalid 1-byte close payload")
					return 0, nil, &WSCloseError{Code: WSCloseProtocolError, Reason: "invalid close payload"}
				}
				code := WSCloseNoStatusReceived
				reason := ""
				if len(payload) >= 2 {
					code = binary.BigEndian.Uint16(payload[:2])
					if !isValidReceivedCloseCode(code) {
						_ = c.CloseWithCode(WSCloseProtocolError, "invalid close code")
						return 0, nil, &WSCloseError{Code: WSCloseProtocolError, Reason: "invalid close code"}
					}
					if len(payload) > 2 {
						if !utf8.Valid(payload[2:]) {
							_ = c.CloseWithCode(WSCloseInvalidPayload, "invalid UTF-8 close reason")
							return 0, nil, &WSCloseError{Code: WSCloseInvalidPayload, Reason: "invalid UTF-8 close reason"}
						}
						reason = string(payload[2:])
					}
				}
				echoCode := code
				if echoCode == WSCloseNoStatusReceived {
					echoCode = WSCloseNormalClosure
				}
				_ = c.CloseWithCode(echoCode, "")
				return 0, nil, &WSCloseError{Code: code, Reason: reason}
			default:
				_ = c.CloseWithCode(WSCloseProtocolError, "unknown control opcode")
				return 0, nil, fmt.Errorf("websocket protocol error: unknown control opcode 0x%x", opcode)
			}
		}

		switch opcode {
		case WSOpcodeContinuation:
			if !inFragment {
				_ = c.CloseWithCode(WSCloseProtocolError, "unexpected continuation frame")
				return 0, nil, errors.New("websocket protocol error: unexpected continuation frame")
			}
			if int64(len(fragBuf))+int64(len(payload)) > c.maxMessageSize {
				_ = c.CloseWithCode(WSCloseMessageTooBig, "message too big")
				return 0, nil, errors.New("websocket message exceeds maximum size")
			}
			fragBuf = append(fragBuf, payload...)
			if fin {
				if fragOpcode == WSOpcodeText && !utf8.Valid(fragBuf) {
					_ = c.CloseWithCode(WSCloseInvalidPayload, "invalid UTF-8 text")
					return 0, nil, errors.New("websocket invalid UTF-8 text message")
				}
				out := fragBuf
				fragBuf = nil
				inFragment = false
				return fragOpcode, out, nil
			}

		case WSOpcodeText, WSOpcodeBinary:
			if inFragment {
				_ = c.CloseWithCode(WSCloseProtocolError, "interleaved data frame during fragmentation")
				return 0, nil, errors.New("websocket protocol error: data frame started before FIN")
			}
			if fin {
				if opcode == WSOpcodeText && !utf8.Valid(payload) {
					_ = c.CloseWithCode(WSCloseInvalidPayload, "invalid UTF-8 text")
					return 0, nil, errors.New("websocket invalid UTF-8 text message")
				}
				return opcode, payload, nil
			}
			inFragment = true
			fragOpcode = opcode
			fragBuf = make([]byte, len(payload))
			copy(fragBuf, payload)

		default:
			_ = c.CloseWithCode(WSCloseProtocolError, "unsupported opcode")
			return 0, nil, fmt.Errorf("websocket protocol error: unsupported opcode 0x%x", opcode)
		}
	}
}

func (c *WSConn) readRawFrame() (bool, byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}

	b0, b1 := hdr[0], hdr[1]
	if b0&0x70 != 0 {
		_ = c.CloseWithCode(WSCloseProtocolError, "unexpected RSV bits")
		return false, 0, nil, errors.New("websocket protocol error: non-zero RSV bits")
	}

	fin := (b0 & 0x80) != 0
	opcode := b0 & 0x0F
	masked := (b1 & 0x80) != 0
	if !masked {
		_ = c.CloseWithCode(WSCloseProtocolError, "client frame must be masked")
		return false, 0, nil, errors.New("websocket protocol error: unmasked client frame")
	}

	payloadLen := int64(b1 & 0x7F)
	switch payloadLen {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		payloadLen = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		u64 := binary.BigEndian.Uint64(ext[:])
		if u64>>63 != 0 {
			_ = c.CloseWithCode(WSCloseProtocolError, "invalid 64-bit length MSB")
			return false, 0, nil, errors.New("websocket protocol error: 64-bit frame length MSB set")
		}
		payloadLen = int64(u64)
	}

	if opcode >= 0x8 {
		if !fin {
			_ = c.CloseWithCode(WSCloseProtocolError, "fragmented control frame")
			return false, 0, nil, errors.New("websocket protocol error: fragmented control frame")
		}
		if payloadLen > 125 {
			_ = c.CloseWithCode(WSCloseProtocolError, "control frame payload > 125 bytes")
			return false, 0, nil, errors.New("websocket protocol error: control frame too large")
		}
	}

	if payloadLen > c.maxMessageSize {
		_ = c.CloseWithCode(WSCloseMessageTooBig, "frame exceeds maximum size")
		return false, 0, nil, fmt.Errorf("websocket frame length %d exceeds max %d", payloadLen, c.maxMessageSize)
	}

	var maskKey [4]byte
	if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
		return false, 0, nil, err
	}

	var payload []byte
	if payloadLen > 0 {
		payload = make([]byte, payloadLen)
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return false, 0, nil, err
		}
		for i := range payload {
			payload[i] ^= maskKey[i&3]
		}
	}

	return fin, opcode, payload, nil
}

func isValidReceivedCloseCode(code uint16) bool {
	switch {
	case code < 1000:
		return false
	case code == 1004 || code == 1005 || code == 1006 || code == 1015:
		return false
	case code >= 1016 && code < 3000:
		return false
	case code >= 5000:
		return false
	default:
		return true
	}
}

// WriteFrame writes a single unmasked server-to-client WebSocket frame safely under a write lock.
func (c *WSConn) WriteFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.closeSent && opcode != WSOpcodeClose {
		return net.ErrClosed
	}
	return c.writeFrameLocked(opcode, payload, c.writeTimeout)
}

func (c *WSConn) writeFrameLocked(opcode byte, payload []byte, timeout time.Duration) error {
	length := len(payload)
	var header [10]byte
	header[0] = 0x80 | (opcode & 0x0F)
	hdrLen := 2

	switch {
	case length < 126:
		header[1] = byte(length)
	case length <= 65535:
		header[1] = 126
		binary.BigEndian.PutUint16(header[2:4], uint16(length))
		hdrLen = 4
	default:
		header[1] = 127
		binary.BigEndian.PutUint64(header[2:10], uint64(length))
		hdrLen = 10
	}

	if timeout > 0 {
		_ = c.conn.SetWriteDeadline(time.Now().Add(timeout))
		defer func() {
			_ = c.conn.SetWriteDeadline(time.Time{})
		}()
	}

	buf := make([]byte, hdrLen+length)
	copy(buf[:hdrLen], header[:hdrLen])
	copy(buf[hdrLen:], payload)

	for len(buf) > 0 {
		n, err := c.conn.Write(buf)
		if err != nil {
			return err
		}
		buf = buf[n:]
	}
	return nil
}

// WriteText sends a UTF-8 text message frame (opcode 0x1).
func (c *WSConn) WriteText(data []byte) error {
	return c.WriteFrame(WSOpcodeText, data)
}

// WriteJSON marshals v as JSON and sends it as a UTF-8 text frame (opcode 0x1).
func (c *WSConn) WriteJSON(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.WriteFrame(WSOpcodeText, data)
}

// WriteBinary sends a binary message frame (opcode 0x2).
func (c *WSConn) WriteBinary(data []byte) error {
	return c.WriteFrame(WSOpcodeBinary, data)
}

// WritePing sends a Ping control frame (opcode 0x9, payload <= 125 bytes).
func (c *WSConn) WritePing(payload []byte) error {
	if len(payload) > 125 {
		payload = payload[:125]
	}
	return c.WriteFrame(WSOpcodePing, payload)
}

// WritePong sends a Pong control frame (opcode 0xA, payload <= 125 bytes).
func (c *WSConn) WritePong(payload []byte) error {
	if len(payload) > 125 {
		payload = payload[:125]
	}
	return c.WriteFrame(WSOpcodePong, payload)
}

// FormatClosePayload encodes a 2-byte big-endian close code + optional UTF-8 reason (<= 125 bytes total).
func FormatClosePayload(code uint16, reason string) []byte {
	maxReason := 123
	reasonBytes := []byte(reason)
	if len(reasonBytes) > maxReason {
		reasonBytes = reasonBytes[:maxReason]
		for len(reasonBytes) > 0 && !utf8.Valid(reasonBytes) {
			reasonBytes = reasonBytes[:len(reasonBytes)-1]
		}
	}
	buf := make([]byte, 2+len(reasonBytes))
	binary.BigEndian.PutUint16(buf[:2], code)
	copy(buf[2:], reasonBytes)
	return buf
}

// CloseWithCode sends a Close control frame once (if not already sent) and closes the underlying TCP/TLS socket.
func (c *WSConn) CloseWithCode(code uint16, reason string) error {
	c.writeMu.Lock()
	if !c.closeSent {
		c.closeSent = true
		_ = c.writeFrameLocked(WSOpcodeClose, FormatClosePayload(code, reason), 1*time.Second)
	}
	c.writeMu.Unlock()

	var closeErr error
	c.closeOnce.Do(func() {
		close(c.closedCh)
		closeErr = c.conn.Close()
	})
	return closeErr
}

// Close gracefully closes the WebSocket connection with status 1000.
func (c *WSConn) Close() error {
	return c.CloseWithCode(WSCloseNormalClosure, "")
}
