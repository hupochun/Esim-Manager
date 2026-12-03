"""Pure-Python RFC 6455 WebSocket (text JSON + binary audio) & SSE client."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import time
from typing import Any, Callable
import urllib.parse

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class WebSocketError(RuntimeError):
    """Raised on WebSocket handshake or protocol failure."""

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.headers = headers or {}


class WebSocketClosed(WebSocketError):
    """Raised when the WebSocket peer sends a Close frame."""

    def __init__(self, code: int = 1000, reason: str = "") -> None:
        super().__init__(f"WebSocket closed (code={code}, reason={reason!r})")
        self.code = code
        self.reason = reason


@dataclass(frozen=True)
class BinaryAudioFrame:
    frame_type: int
    seq: int
    timestamp: int
    payload: bytes


class WebSocketClient:
    """RFC 6455 client supporting ws://, wss://, JSON events, and binary PCM framing."""

    def __init__(
        self,
        ws_url: str,
        headers: dict[str, str] | None = None,
        origin: str | None = None,
        insecure_tls: bool = True,
        ca_file: str | Path | None = None,
        timeout: float = 5.0,
    ) -> None:
        self.ws_url = ws_url
        self.timeout = timeout
        parsed = urllib.parse.urlsplit(ws_url)
        if parsed.scheme not in ("ws", "wss") or not parsed.hostname:
            raise ValueError(f"Invalid WebSocket URL: {ws_url!r}")
        self._scheme = parsed.scheme
        self._host = parsed.hostname
        self._port = parsed.port or (443 if self._scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        raw_sock = socket.create_connection((self._host, self._port), timeout=timeout)
        if self._scheme == "wss":
            if ca_file is not None:
                ctx = ssl.create_default_context(cafile=str(ca_file))
            elif not insecure_tls:
                ctx = ssl.create_default_context()
            else:
                ctx = ssl._create_unverified_context()
            self._sock: socket.socket = ctx.wrap_socket(raw_sock, server_hostname=self._host)
        else:
            self._sock = raw_sock

        self._rx_buf = bytearray()
        self._closed = False
        self._close_sent = False

        try:
            self._handshake(parsed.netloc, path, headers=headers, origin=origin)
        except Exception:
            self.close_socket()
            raise

    def _handshake(
        self,
        netloc: str,
        path: str,
        *,
        headers: dict[str, str] | None,
        origin: str | None,
    ) -> None:
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {netloc}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}",
            "Sec-WebSocket-Version: 13",
        ]
        if origin is not None:
            req_lines.append(f"Origin: {origin}")
        if headers:
            for k, v in headers.items():
                if k.lower() in ("host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version"):
                    continue
                req_lines.append(f"{k}: {v}")
        req_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8")
        self._sock.settimeout(self.timeout)
        self._sock.sendall(req_bytes)

        while b"\r\n\r\n" not in self._rx_buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise WebSocketError("EOF during WebSocket handshake")
            self._rx_buf.extend(chunk)

        sep_idx = self._rx_buf.index(b"\r\n\r\n")
        header_raw = bytes(self._rx_buf[:sep_idx]).decode("latin-1")
        del self._rx_buf[: sep_idx + 4]

        lines = header_raw.split("\r\n")
        status_line = lines[0]
        parts = status_line.split(" ", 2)
        try:
            status_code = int(parts[1])
        except (IndexError, ValueError) as exc:
            raise WebSocketError(f"Malformed HTTP status line: {status_line!r}") from exc

        resp_headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                resp_headers[k.strip()] = v.strip()

        if status_code != 101:
            raise WebSocketError(
                f"WebSocket upgrade rejected with HTTP {status_code}",
                status=status_code,
                headers=resp_headers,
            )

        accept_val = ""
        for k, v in resp_headers.items():
            if k.lower() == "sec-websocket-accept":
                accept_val = v
                break
        expected = base64.b64encode(
            hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        if accept_val != expected:
            raise WebSocketError(
                f"Invalid Sec-WebSocket-Accept: got {accept_val!r}, expected {expected!r}",
                status=status_code,
                headers=resp_headers,
            )

    def _read_exact(self, n: int, timeout: float | None) -> bytes:
        eff_timeout = self.timeout if timeout is None else timeout
        deadline = time.monotonic() + eff_timeout
        while len(self._rx_buf) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out waiting for {n} bytes on WebSocket")
            self._sock.settimeout(remaining)
            try:
                chunk = self._sock.recv(max(4096, n - len(self._rx_buf)))
            except socket.timeout as exc:
                raise TimeoutError(f"WebSocket read timed out after {eff_timeout}s") from exc
            if not chunk:
                raise WebSocketClosed(1006, "unexpected EOF")
            self._rx_buf.extend(chunk)
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes, fin: bool = True) -> None:
        b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
        length = len(payload)
        header = bytearray([b0])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        mask_key = os.urandom(4)
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        self._sock.settimeout(self.timeout)
        self._sock.sendall(bytes(header) + masked)

    def _read_raw_frame(self, timeout: float | None) -> tuple[bool, int, bytes]:
        b0, b1 = self._read_exact(2, timeout)
        fin = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        length = b1 & 0x7F
        if length == 126:
            (length,) = struct.unpack("!H", self._read_exact(2, timeout))
        elif length == 127:
            (length,) = struct.unpack("!Q", self._read_exact(8, timeout))
        mask_key = self._read_exact(4, timeout) if masked else b""
        payload = self._read_exact(length, timeout) if length > 0 else b""
        if masked:
            payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        return fin, opcode, payload

    def recv_frame(self, timeout: float | None = None) -> tuple[int, bytes]:
        eff_timeout = self.timeout if timeout is None else timeout
        deadline = time.monotonic() + eff_timeout
        frag_opcode: int | None = None
        frag_buf = bytearray()

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out waiting for WebSocket frame ({eff_timeout}s)")
            fin, opcode, payload = self._read_raw_frame(remaining)

            # Control frames (may be interleaved during fragmented messages)
            if opcode == 0x9:  # Ping -> Pong
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:  # Pong
                continue
            if opcode == 0x8:  # Close
                code = 1005
                reason = ""
                if len(payload) >= 2:
                    (code,) = struct.unpack("!H", payload[:2])
                    reason = payload[2:].decode("utf-8", errors="replace")
                if not self._close_sent:
                    try:
                        self._send_frame(0x8, struct.pack("!H", code))
                        self._close_sent = True
                    except OSError:
                        pass
                self._closed = True
                raise WebSocketClosed(code, reason)

            if opcode == 0x0:
                if frag_opcode is None:
                    raise WebSocketError("Received unexpected continuation frame (opcode=0x0)")
                frag_buf.extend(payload)
                if fin:
                    return frag_opcode, bytes(frag_buf)
            elif opcode in (0x1, 0x2):
                if not fin:
                    frag_opcode = opcode
                    frag_buf = bytearray(payload)
                else:
                    return opcode, payload
            else:
                raise WebSocketError(f"Unsupported WebSocket opcode: 0x{opcode:x}")

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def send_json(self, obj: Any) -> None:
        self.send_text(json.dumps(obj))

    def send_binary(self, data: bytes) -> None:
        self._send_frame(0x2, data)

    def send_ping(self, payload: bytes = b"") -> None:
        self._send_frame(0x9, payload)

    def recv_json(self, timeout: float | None = None) -> Any:
        opcode, payload = self.recv_frame(timeout=timeout)
        if opcode != 0x1:
            raise WebSocketError(f"Expected text frame (0x1), got opcode 0x{opcode:x}")
        return json.loads(payload.decode("utf-8"))

    def recv_json_until(
        self, predicate: Callable[[Any], bool], timeout: float = 5.0
    ) -> Any:
        deadline = time.monotonic() + timeout
        seen: list[Any] = []
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"WebSocket predicate not satisfied within {timeout}s; seen={seen!r}"
                )
            try:
                msg = self.recv_json(timeout=remaining)
            except TimeoutError as exc:
                raise TimeoutError(
                    f"WebSocket predicate not satisfied within {timeout}s; seen={seen!r}"
                ) from exc
            seen.append(msg)
            if predicate(msg):
                return msg

    def send_binary_audio(
        self, frame_type: int, seq: int, ts: int, payload: bytes
    ) -> None:
        header = struct.pack("<BII", frame_type & 0xFF, seq & 0xFFFFFFFF, ts & 0xFFFFFFFF)
        self.send_binary(header + payload)

    def recv_binary_audio(self, timeout: float | None = None) -> BinaryAudioFrame:
        opcode, data = self.recv_frame(timeout=timeout)
        if opcode != 0x2:
            raise WebSocketError(f"Expected binary frame (0x2), got opcode 0x{opcode:x}")
        if len(data) < 9:
            raise WebSocketError(
                f"Binary audio frame too short ({len(data)} bytes < 9-byte header)"
            )
        frame_type, seq, ts = struct.unpack("<BII", data[:9])
        return BinaryAudioFrame(
            frame_type=frame_type,
            seq=seq,
            timestamp=ts,
            payload=data[9:],
        )

    def close_socket(self) -> None:
        if not self._closed:
            self._closed = True
        try:
            self._sock.close()
        except OSError:
            pass

    def close(self, code: int = 1000, reason: str = "") -> None:
        if not self._closed and not self._close_sent:
            try:
                payload = struct.pack("!H", code) + reason.encode("utf-8")
                self._send_frame(0x8, payload)
                self._close_sent = True
            except OSError:
                pass
        self.close_socket()

    def __enter__(self) -> WebSocketClient:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()


class SSEError(RuntimeError):
    """Raised on SSE connection or HTTP status errors."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class SSEEvent:
    event: str
    data: str
    id: str | None = None
    retry: int | None = None
    json_data: Any | None = None


class SSEClient:
    """Server-Sent Events (text/event-stream) client over HTTP/HTTPS."""

    def __init__(
        self,
        sse_url: str,
        headers: dict[str, str] | None = None,
        insecure_tls: bool = True,
        ca_file: str | Path | None = None,
        timeout: float = 5.0,
    ) -> None:
        self.sse_url = sse_url
        self.timeout = timeout
        parsed = urllib.parse.urlsplit(sse_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid SSE URL: {sse_url!r}")
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        req_headers = {"Accept": "text/event-stream", "Cache-Control": "no-cache"}
        if headers:
            req_headers.update(headers)

        if parsed.scheme == "https":
            if ca_file is not None:
                ctx = ssl.create_default_context(cafile=str(ca_file))
            elif not insecure_tls:
                ctx = ssl.create_default_context()
            else:
                ctx = ssl._create_unverified_context()
            self._conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                host, port, timeout=timeout, context=ctx
            )
        else:
            self._conn = http.client.HTTPConnection(host, port, timeout=timeout)

        try:
            self._conn.request("GET", path, headers=req_headers)
            self._resp = self._conn.getresponse()
            if self._resp.status != 200:
                status = self._resp.status
                self._resp.read()
                self._conn.close()
                raise SSEError(f"SSE rejected with HTTP {status}", status=status)
        except Exception:
            try:
                self._conn.close()
            except Exception:
                pass
            raise

    def read_event(self, timeout: float = 5.0) -> SSEEvent | None:
        deadline = time.monotonic() + timeout
        event_name = "message"
        data_lines: list[str] = []
        event_id: str | None = None
        retry_val: int | None = None

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            if self._conn.sock is not None:
                self._conn.sock.settimeout(remaining)
            try:
                raw_line = self._resp.fp.readline()
            except socket.timeout:
                return None
            if not raw_line:
                if data_lines:
                    break
                return None
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            if line == "":
                if data_lines:
                    break
                # Blank line after comment/keepalive -> keep waiting
                event_name = "message"
                event_id = None
                retry_val = None
                continue
            if line.startswith(":"):
                continue
            if ":" in line:
                field, val = line.split(":", 1)
                if val.startswith(" "):
                    val = val[1:]
            else:
                field, val = line, ""

            if field == "event":
                event_name = val
            elif field == "data":
                data_lines.append(val)
            elif field == "id":
                event_id = val
            elif field == "retry":
                try:
                    retry_val = int(val)
                except ValueError:
                    pass

        data_str = "\n".join(data_lines)
        parsed_json: Any | None = None
        stripped = data_str.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                parsed_json = json.loads(data_str)
            except json.JSONDecodeError:
                parsed_json = None
        return SSEEvent(
            event=event_name,
            data=data_str,
            id=event_id,
            retry=retry_val,
            json_data=parsed_json,
        )

    def read_event_until(
        self, predicate: Callable[[SSEEvent], bool], timeout: float = 5.0
    ) -> SSEEvent:
        deadline = time.monotonic() + timeout
        seen: list[SSEEvent] = []
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"SSE predicate not satisfied within {timeout}s; seen={seen!r}"
                )
            evt = self.read_event(timeout=remaining)
            if evt is None:
                raise TimeoutError(
                    f"SSE stream ended or timed out within {timeout}s; seen={seen!r}"
                )
            seen.append(evt)
            if predicate(evt):
                return evt

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass

    def __enter__(self) -> SSEClient:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()
