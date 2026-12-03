#!/usr/bin/env python3
"""Protocol-conformant HTTP/HTTPS/WS/SSE subprocess test double (--target self-check ONLY)."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import fcntl
import hashlib
import hmac
import http.server
from http.cookies import SimpleCookie
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import secrets
import select
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

_GSM7_BASIC = frozenset(
    "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./"
    "0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿"
    "abcdefghijklmnopqrstuvwxyzäöñüà"
)
_GSM7_EXT = frozenset("^{}\\[~]|€")


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _default_wecom_config() -> dict[str, Any]:
    return {
        "enabled": False,
        "webhookUrl": "",
        "msgType": "markdown",
        "includeSimInfo": True,
        "deviceName": "",
        "mentionedList": [],
        "mentionedMobileList": [],
        "filterKeywords": [],
        "retryCount": 3,
    }


def _clean_str_list(items: Any) -> list[str]:
    if not isinstance(items, list):
        return []
    out: list[str] = []
    for item in items:
        if isinstance(item, str):
            s = item.strip()
            if s:
                out.append(s)
    return out


def _mask_secret_tail(secret: str) -> str:
    s = secret.strip()
    if len(s) <= 4:
        return "****"
    return "****" + s[-4:]


def _mask_wecom_webhook_url(raw: str) -> str:
    s = raw.strip()
    if not s:
        return ""
    parsed = urllib.parse.urlsplit(s)
    if not parsed.scheme or not parsed.netloc:
        return _mask_secret_tail(s)
    # Strip userinfo and fragment
    host_port = parsed.hostname or ""
    if ":" in host_port:
        host_port = f"[{host_port}]"
    if parsed.port is not None:
        host_port = f"{host_port}:{parsed.port}"
    scheme = parsed.scheme.lower()
    if parsed.query:
        q = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        masked_any = False
        parts: list[str] = []
        for k in sorted(q.keys()):
            lk = k.lower()
            is_secret = lk in ("key", "token", "secret", "access_token")
            for v in q[k]:
                if is_secret:
                    masked_any = True
                    parts.append(f"{urllib.parse.quote_plus(k)}={_mask_secret_tail(v)}")
                else:
                    parts.append(f"{urllib.parse.quote_plus(k)}={urllib.parse.quote_plus(v)}")
        if masked_any:
            return f"{scheme}://{host_port}{parsed.path}?{'&'.join(parts)}"
    path = parsed.path
    if path and path != "/":
        trimmed = path.rstrip("/")
        idx = trimmed.rfind("/")
        if idx >= 0 and idx + 1 < len(trimmed):
            path = trimmed[: idx + 1] + _mask_secret_tail(trimmed[idx + 1 :])
    if parsed.query:
        return f"{scheme}://{host_port}{path}?{parsed.query}"
    return f"{scheme}://{host_port}{path}"


def _validate_wecom_webhook_url(raw: str) -> str | None:
    s = raw.strip()
    if not s:
        return "webhookUrl cannot be empty"
    if any(ch in s for ch in (" ", "\t", "\r", "\n")):
        return "webhookUrl must not contain whitespace"
    try:
        parsed = urllib.parse.urlsplit(s)
    except ValueError as exc:
        return f"invalid webhookUrl: {exc}"
    if parsed.scheme.lower() not in ("http", "https"):
        return f"invalid webhookUrl scheme {parsed.scheme!r} (must be http or https)"
    if not parsed.netloc or not parsed.hostname:
        return "webhookUrl must include a non-empty host"
    return None


def _normalize_wecom_config(raw: Any) -> dict[str, Any]:
    cfg = _default_wecom_config()
    if isinstance(raw, dict):
        if isinstance(raw.get("enabled"), bool):
            cfg["enabled"] = raw["enabled"]
        if isinstance(raw.get("webhookUrl"), str):
            cfg["webhookUrl"] = raw["webhookUrl"].strip()
        if isinstance(raw.get("msgType"), str) and raw["msgType"].strip():
            cfg["msgType"] = raw["msgType"].strip().lower()
        if isinstance(raw.get("includeSimInfo"), bool):
            cfg["includeSimInfo"] = raw["includeSimInfo"]
        if isinstance(raw.get("deviceName"), str):
            cfg["deviceName"] = raw["deviceName"].strip()
        if isinstance(raw.get("mentionedList"), list):
            cfg["mentionedList"] = _clean_str_list(raw["mentionedList"])
        if isinstance(raw.get("mentionedMobileList"), list):
            cfg["mentionedMobileList"] = _clean_str_list(raw["mentionedMobileList"])
        if isinstance(raw.get("filterKeywords"), list):
            cfg["filterKeywords"] = _clean_str_list(raw["filterKeywords"])
        rc = raw.get("retryCount")
        if isinstance(rc, int) and not isinstance(rc, bool):
            cfg["retryCount"] = rc
    return cfg


def _apply_wecom_update(current: dict[str, Any], upd: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    cand = dict(current)
    cand["mentionedList"] = list(current.get("mentionedList") or [])
    cand["mentionedMobileList"] = list(current.get("mentionedMobileList") or [])
    cand["filterKeywords"] = list(current.get("filterKeywords") or [])

    if "enabled" in upd and upd["enabled"] is not None:
        if not isinstance(upd["enabled"], bool):
            return cand, "wecomPush.enabled must be a boolean"
        cand["enabled"] = upd["enabled"]

    clear_webhook = upd.get("clearWebhook")
    if clear_webhook is not None and not isinstance(clear_webhook, bool):
        return cand, "wecomPush.clearWebhook must be a boolean"
    if clear_webhook:
        cand["webhookUrl"] = ""
    elif "webhookUrl" in upd and upd["webhookUrl"] is not None:
        if not isinstance(upd["webhookUrl"], str):
            return cand, "wecomPush.webhookUrl must be a string"
        trimmed = upd["webhookUrl"].strip()
        if trimmed:
            cand["webhookUrl"] = trimmed

    if "msgType" in upd and upd["msgType"] is not None:
        if not isinstance(upd["msgType"], str):
            return cand, "wecomPush.msgType must be a string"
        cand["msgType"] = upd["msgType"].strip().lower()

    if "includeSimInfo" in upd and upd["includeSimInfo"] is not None:
        if not isinstance(upd["includeSimInfo"], bool):
            return cand, "wecomPush.includeSimInfo must be a boolean"
        cand["includeSimInfo"] = upd["includeSimInfo"]

    if "deviceName" in upd and upd["deviceName"] is not None:
        if not isinstance(upd["deviceName"], str):
            return cand, "wecomPush.deviceName must be a string"
        cand["deviceName"] = upd["deviceName"].strip()

    for list_key in ("mentionedList", "mentionedMobileList", "filterKeywords"):
        if list_key in upd and upd[list_key] is not None:
            if not isinstance(upd[list_key], list) or not all(isinstance(x, str) for x in upd[list_key]):
                return cand, f"wecomPush.{list_key} must be an array of strings"
            cand[list_key] = _clean_str_list(upd[list_key])

    if "retryCount" in upd and upd["retryCount"] is not None:
        rc = upd["retryCount"]
        if isinstance(rc, bool) or not isinstance(rc, int):
            return cand, "wecomPush.retryCount must be an integer"
        cand["retryCount"] = rc

    if not cand["msgType"]:
        cand["msgType"] = "markdown"
    if cand["msgType"] not in ("markdown", "text"):
        return cand, f"invalid wecomPush.msgType {cand['msgType']!r} (must be 'markdown' or 'text')"
    if cand["retryCount"] < 0 or cand["retryCount"] > 5:
        return cand, f"invalid wecomPush.retryCount {cand['retryCount']} (must be between 0 and 5)"

    url_s = cand["webhookUrl"].strip()
    if cand["enabled"]:
        if not url_s:
            return cand, "wecomPush.webhookUrl is required when wecomPush.enabled=true"
        err = _validate_wecom_webhook_url(url_s)
        if err:
            return cand, err
    elif url_s:
        err = _validate_wecom_webhook_url(url_s)
        if err:
            return cand, err

    return cand, None


def _wecom_redacted_view(cfg: dict[str, Any]) -> dict[str, Any]:
    url_s = str(cfg.get("webhookUrl") or "").strip()
    view: dict[str, Any] = {
        "enabled": bool(cfg.get("enabled", False)),
        "webhookConfigured": bool(url_s),
        "msgType": str(cfg.get("msgType") or "markdown"),
        "includeSimInfo": bool(cfg.get("includeSimInfo", True)),
        "retryCount": int(cfg.get("retryCount", 3)),
    }
    if url_s:
        view["webhookUrlMasked"] = _mask_wecom_webhook_url(url_s)
    device_name = str(cfg.get("deviceName") or "").strip()
    if device_name:
        view["deviceName"] = device_name
    for list_key in ("mentionedList", "mentionedMobileList", "filterKeywords"):
        vals = cfg.get(list_key) or []
        if vals:
            view[list_key] = list(vals)
    return view


def _build_wecom_test_payload(cfg: dict[str, Any]) -> dict[str, Any]:
    time_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    device = str(cfg.get("deviceName") or "").strip()
    if cfg.get("msgType") == "text":
        lines = ["✅ Esim-Manager 企业微信短信推送测试成功"]
        if device:
            lines.append(f"设备: {device}")
        lines.append(f"时间: {time_str}")
        text_obj: dict[str, Any] = {"content": "\n".join(lines)}
        if cfg.get("mentionedList"):
            text_obj["mentioned_list"] = list(cfg["mentionedList"])
        if cfg.get("mentionedMobileList"):
            text_obj["mentioned_mobile_list"] = list(cfg["mentionedMobileList"])
        return {"msgtype": "text", "text": text_obj}

    lines = ["### ✅ Esim-Manager 企业微信短信推送测试成功"]
    if device:
        lines.append(f"> **设备**: {device}")
    lines.append(f"> **时间**: {time_str}")
    return {"msgtype": "markdown", "markdown": {"content": "\n".join(lines)}}


def _build_wecom_sms_payload(cfg: dict[str, Any], msg: dict[str, Any], sim_label: str) -> dict[str, Any]:
    ts_ms = int(msg.get("date") or 0)
    ts_sec = ts_ms / 1000.0 if ts_ms > 0 else time.time()
    time_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts_sec))
    sender = str(msg.get("address") or "").strip() or "Unknown"
    body = str(msg.get("body") or "")
    device = str(cfg.get("deviceName") or "").strip()

    if cfg.get("msgType") == "text":
        title = f"📩 新短信通知 [{device}]" if device else "📩 新短信通知"
        lines = [title, f"发件人: {sender}"]
        if sim_label:
            lines.append(f"接收卡: {sim_label}")
        lines.append(f"时间: {time_str}")
        lines.append("")
        lines.append(body)
        text_obj: dict[str, Any] = {"content": "\n".join(lines)}
        if cfg.get("mentionedList"):
            text_obj["mentioned_list"] = list(cfg["mentionedList"])
        if cfg.get("mentionedMobileList"):
            text_obj["mentioned_mobile_list"] = list(cfg["mentionedMobileList"])
        return {"msgtype": "text", "text": text_obj}

    title = f"### 📩 新短信通知 [{device}]" if device else "### 📩 新短信通知"
    lines = [title, f"> **发件人**: `{sender.replace('`', chr(39))}`"]
    if sim_label:
        lines.append(f"> **接收卡**: {sim_label}")
    lines.append(f"> **时间**: {time_str}")
    lines.append("")
    lines.append(body)
    return {"msgtype": "markdown", "markdown": {"content": "\n".join(lines)}}


def _post_wecom_webhook(
    webhook_url: str, payload: dict[str, Any], timeout: float = 5.0
) -> tuple[int, str, int, str | None]:
    start = time.monotonic()
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=data,
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = resp.status
            raw = resp.read(65536)
    except urllib.error.HTTPError as exc:
        latency_ms = int((time.monotonic() - start) * 1000)
        return 0, "", latency_ms, f"wecom webhook returned HTTP {exc.code}"
    except Exception as exc:
        latency_ms = int((time.monotonic() - start) * 1000)
        return 0, "", latency_ms, f"failed to reach wecom webhook: {exc}"

    latency_ms = int((time.monotonic() - start) * 1000)
    if status != 200:
        return 0, "", latency_ms, f"wecom webhook returned HTTP {status}"
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception:
        return 0, "", latency_ms, "wecom webhook returned invalid JSON response"
    errcode = int(parsed.get("errcode", 0))
    errmsg = str(parsed.get("errmsg", ""))
    if errcode != 0:
        return errcode, errmsg, latency_ms, f"wecom webhook rejected message (errcode={errcode}): {errmsg}"
    return 0, errmsg or "ok", latency_ms, None


def _compute_sms_segments(body: str) -> dict[str, Any]:
    septets = 0
    is_gsm7 = True
    for ch in body:
        if ch in _GSM7_BASIC:
            septets += 1
        elif ch in _GSM7_EXT:
            septets += 2
        else:
            is_gsm7 = False
            break

    if is_gsm7:
        char_count = septets
        if char_count == 0:
            segments = 0
            remaining = 160
        elif char_count <= 160:
            segments = 1
            remaining = 160 - char_count
        else:
            segments = (char_count + 152) // 153
            remaining = segments * 153 - char_count
        per_seg = 160 if segments <= 1 else 153
        return {
            "encoding": "GSM7",
            "charCount": char_count,
            "segmentCount": segments,
            "perSegmentLimit": per_seg,
            "singleLimit": 160,
            "remaining": remaining,
        }

    # UCS-2 / UTF-16 code units
    utf16_units = len(body.encode("utf-16-le")) // 2
    if utf16_units == 0:
        segments = 0
        remaining = 70
    elif utf16_units <= 70:
        segments = 1
        remaining = 70 - utf16_units
    else:
        segments = (utf16_units + 66) // 67
        remaining = segments * 67 - utf16_units
    per_seg = 70 if segments <= 1 else 67
    return {
        "encoding": "UCS2",
        "charCount": utf16_units,
        "segmentCount": segments,
        "perSegmentLimit": per_seg,
        "singleLimit": 70,
        "remaining": remaining,
    }


def _hash_password(password: str, salt_bytes: bytes) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 100_000)
    return dk.hex()


def _is_loopback_host(host: str) -> bool:
    h = host.strip().strip("[]").lower()
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _parse_host_port(listen_str: str) -> tuple[str, int]:
    s = listen_str.strip()
    if s.startswith("["):
        end = s.index("]")
        host = s[1:end]
        rest = s[end + 1 :]
        port = int(rest[1:]) if rest.startswith(":") else 8765
        return host, port
    if ":" in s:
        host, port_s = s.rsplit(":", 1)
        return (host or "127.0.0.1"), int(port_s)
    return s, 8765


_STREAM_REVOKE = object()


class _SessionStreamHandle:
    """Thread-safe revocation handle bound to an active WS or SSE stream."""

    def __init__(
        self,
        *,
        q: queue.Queue[Any] | None = None,
        wake_fd: int | None = None,
    ) -> None:
        self.revoked = threading.Event()
        self._q = q
        self._wake_fd = wake_fd
        self._fd_lock = threading.Lock()

    def close_wake_fd(self) -> None:
        with self._fd_lock:
            self._wake_fd = None

    def revoke(self) -> None:
        self.revoked.set()
        if self._q is not None:
            while True:
                try:
                    self._q.put_nowait(_STREAM_REVOKE)
                    break
                except queue.Full:
                    try:
                        self._q.get_nowait()
                    except queue.Empty:
                        break
        with self._fd_lock:
            if self._wake_fd is not None:
                try:
                    os.write(self._wake_fd, b"x")
                except OSError:
                    pass


class EventBus:
    """Thread-safe pub/sub event bus for WebSocket and SSE streams."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subs: dict[int, queue.Queue[Any]] = {}
        self._next_id = 1
        self._seq = 0

    def subscribe(self) -> tuple[queue.Queue[Any], Any]:
        q: queue.Queue[Any] = queue.Queue(maxsize=256)
        with self._lock:
            sub_id = self._next_id
            self._next_id += 1
            self._subs[sub_id] = q

        def unsubscribe() -> None:
            with self._lock:
                self._subs.pop(sub_id, None)

        return q, unsubscribe

    def publish(self, topic: str, data: dict[str, Any]) -> None:
        with self._lock:
            self._seq += 1
            evt = {
                "id": f"evt-{self._seq}",
                "seq": self._seq,
                "topic": topic,
                "timestamp": _iso_now(),
                "data": data,
            }
            queues = list(self._subs.values())
        for q in queues:
            try:
                q.put_nowait(evt)
            except queue.Full:
                try:
                    q.get_nowait()
                except queue.Empty:
                    pass
                try:
                    q.put_nowait(evt)
                except queue.Full:
                    pass


class ServerState:
    """Thread-safe stateful store for Auth, Settings, SGP.22 eUICC, SMS, and Calls."""

    def __init__(
        self,
        config_path: Path,
        config: dict[str, Any],
        *,
        mock_mode: bool,
    ) -> None:
        self.lock = threading.RLock()
        self.config_path = config_path
        self.config = config
        self.mock_mode = mock_mode
        self.started_at = time.monotonic()
        self.bus = EventBus()

        self.sessions: dict[str, dict[str, Any]] = {}
        self.session_streams: dict[str, set[_SessionStreamHandle]] = {}
        self.login_failures: dict[str, list[float]] = {}
        self.login_lockouts: dict[str, float] = {}

        # eUICC state
        self.channels: dict[str, dict[str, Any]] = {
            "slot-0": {
                "channelId": "slot-0",
                "slotId": 0,
                "portId": 0,
                "label": "Internal eUICC",
                "type": "internal",
                "isInternal": True,
                "isRemovable": False,
                "available": True,
                "isdrAid": "A0000005591010FFFFFFFF8900000100",
                "driver": "qmi-uim-mock",
                "atr": "3B9F96803FC7A08031E073FE211B66D001612302900055",
                "eid": "89049032001001234500012345678901",
                "ports": [0, 1],
                "mepSupported": True,
                "defaultDpAddress": "smdp.gsma.example.com",
                "rootDsAddress": "smds.gsma.example.com",
                "euiccInfo1": {
                    "svn": "3.0.0",
                    "ciPkIdsForVerification": ["81370F5125D0B1D408D4C3B232E6D25E795BEBF2"],
                    "ciPkIdsForSigning": ["81370F5125D0B1D408D4C3B232E6D25E795BEBF2"],
                    "euiccCiPKIdListForVerification": ["81370F5125D0B1D408D4C3B232E6D25E795BEBF2"],
                    "euiccCiPKIdListForSigning": ["81370F5125D0B1D408D4C3B232E6D25E795BEBF2"],
                },
                "euiccInfo2": {
                    "profileVersion": "3.0.0",
                    "svn": "3.0.0",
                    "firmwareVersion": "4.2.1",
                    "euiccFirmwareVer": "4.2.1",
                    "extCardResource": {
                        "installedApplication": 3,
                        "freeNonVolatileMemory": 524288,
                        "freeVolatileMemory": 32768,
                    },
                    "uiccCapability": ["usim", "isim", "csim"],
                    "rspCapability": ["additionalProfile", "testProfileSupport"],
                    "ts102241Version": "15.0.0",
                    "globalPlatformVersion": "2.3.1",
                    "globalplatformVersion": "2.3.1",
                    "sasAccreditationNumber": "GSMA-SAS-UP-MOCK-001",
                    "sasAcreditationNumber": "GSMA-SAS-UP-MOCK-001",
                    "lpaMode": "mep",
                    "availablePortCount": 2,
                },
                "profiles": [
                    {
                        "iccid": "8901260000000000001",
                        "isdpAid": "A0000005591010FFFFFFFF8900001001",
                        "profileState": "enabled",
                        "profileNickname": "Primary Work",
                        "serviceProviderName": "Carrier Alpha",
                        "profileName": "Work Unlimited",
                        "iconType": "png",
                        "icon": "",
                        "profileClass": "operational",
                        "notificationConfig": [{"profileManagementOperation": "install", "notificationAddress": "smdp.gsma.example.com"}],
                        "notificationConfigurationInfo": [{"operation": "install", "address": "smdp.gsma.example.com"}],
                        "policyRules": {"ppr1DisableDisallowed": False, "ppr2DeleteDisallowed": False, "ppr3DeleteOnDisable": False, "rawMask": 0},
                        "profilePolicyRules": {"ppr1": False, "ppr2": False, "ppr3": False},
                        "portId": 0,
                        "port": 0,
                    },
                    {
                        "iccid": "8901260000000000002",
                        "isdpAid": "A0000005591010FFFFFFFF8900001002",
                        "profileState": "disabled",
                        "profileNickname": "Travel Backup",
                        "serviceProviderName": "Global Roam",
                        "profileName": "EU 10GB",
                        "iconType": "png",
                        "icon": "",
                        "profileClass": "operational",
                        "notificationConfig": [],
                        "notificationConfigurationInfo": [],
                        "policyRules": {"ppr1DisableDisallowed": False, "ppr2DeleteDisallowed": False, "ppr3DeleteOnDisable": False, "rawMask": 0},
                        "profilePolicyRules": {"ppr1": False, "ppr2": False, "ppr3": False},
                        "portId": 0,
                        "port": 0,
                    },
                    {
                        "iccid": "8901260000000000003",
                        "isdpAid": "A0000005591010FFFFFFFF8900001003",
                        "profileState": "disabled",
                        "profileNickname": "",
                        "serviceProviderName": "GSMA Test",
                        "profileName": "Test Profile",
                        "iconType": "png",
                        "icon": "",
                        "profileClass": "test",
                        "notificationConfig": [],
                        "notificationConfigurationInfo": [],
                        "policyRules": {"ppr1DisableDisallowed": False, "ppr2DeleteDisallowed": True, "ppr3DeleteOnDisable": False, "rawMask": 2},
                        "profilePolicyRules": {"ppr1": False, "ppr2": True, "ppr3": False},
                        "portId": 0,
                        "port": 0,
                    },
                ],
                "notifications": [
                    {
                        "seqNumber": 1,
                        "profileManagementOperation": "install",
                        "notificationAddress": "smdp.gsma.example.com",
                        "iccid": "8901260000000000001",
                    }
                ],
                "nextNotifSeq": 2,
                "apduLog": [
                    {
                        "timestamp": _iso_now(),
                        "channelId": "slot-0",
                        "label": "SELECT_ISDR",
                        "commandHex": "00A4040010A0000005591010FFFFFFFF8900000100",
                        "responseHex": "6F108410A0000005591010FFFFFFFF89000001009000",
                        "command": "00A4040010A0000005591010FFFFFFFF8900000100",
                        "response": "6F108410A0000005591010FFFFFFFF89000001009000",
                        "sw1": 0x90,
                        "sw2": 0x00,
                        "sw": "9000",
                        "durationMs": 2,
                        "tag": "SELECT_ISDR",
                    },
                    {
                        "timestamp": _iso_now(),
                        "channelId": "slot-0",
                        "label": "BF3E",
                        "commandHex": "80E2910006BF3E035C015A",
                        "responseHex": "BF3E125A10890490320010012345000123456789019000",
                        "command": "80E2910006BF3E035C015A",
                        "response": "BF3E125A10890490320010012345000123456789019000",
                        "sw1": 0x90,
                        "sw2": 0x00,
                        "sw": "9000",
                        "durationMs": 3,
                        "tag": "BF3E",
                    },
                ],
            },
            "slot-1": {
                "channelId": "slot-1",
                "slotId": 1,
                "portId": 0,
                "label": "Removable eSIM (5ber/eSIM.me)",
                "type": "removable",
                "isInternal": False,
                "isRemovable": True,
                "available": True,
                "isdrAid": "A0000005591010FFFFFFFF8900000100",
                "driver": "omapi-mock",
                "atr": "3B9F95801FC78031E073FE211B66D001712302900044",
                "eid": "89049032009998887766554433221100",
                "ports": [0],
                "mepSupported": False,
                "defaultDpAddress": "smdp.removable.example.com",
                "rootDsAddress": "smds.gsma.example.com",
                "euiccInfo1": {
                    "svn": "2.4.0",
                    "ciPkIdsForVerification": ["81370F5125D0B1D408D4C3B232E6D25E795BEBF2"],
                    "ciPkIdsForSigning": ["81370F5125D0B1D408D4C3B232E6D25E795BEBF2"],
                    "euiccCiPKIdListForVerification": ["81370F5125D0B1D408D4C3B232E6D25E795BEBF2"],
                    "euiccCiPKIdListForSigning": ["81370F5125D0B1D408D4C3B232E6D25E795BEBF2"],
                },
                "euiccInfo2": {
                    "profileVersion": "2.2.2",
                    "svn": "2.4.0",
                    "firmwareVersion": "2.8.0",
                    "euiccFirmwareVer": "2.8.0",
                    "extCardResource": {
                        "installedApplication": 2,
                        "freeNonVolatileMemory": 262144,
                        "freeVolatileMemory": 16384,
                    },
                    "uiccCapability": ["usim", "isim"],
                    "rspCapability": ["additionalProfile"],
                    "ts102241Version": "13.0.0",
                    "globalPlatformVersion": "2.3.0",
                    "globalplatformVersion": "2.3.0",
                    "sasAccreditationNumber": "GSMA-SAS-UP-MOCK-002",
                    "sasAcreditationNumber": "GSMA-SAS-UP-MOCK-002",
                    "lpaMode": "single",
                    "availablePortCount": 1,
                },
                "profiles": [
                    {
                        "iccid": "8901260000000000011",
                        "isdpAid": "A0000005591010FFFFFFFF8900002011",
                        "profileState": "enabled",
                        "profileNickname": "Locked Carrier",
                        "serviceProviderName": "Carrier Beta",
                        "profileName": "PPR1 Locked",
                        "iconType": "png",
                        "icon": "",
                        "profileClass": "operational",
                        "notificationConfig": [],
                        "notificationConfigurationInfo": [],
                        "policyRules": {"ppr1DisableDisallowed": True, "ppr2DeleteDisallowed": False, "ppr3DeleteOnDisable": False, "rawMask": 1},
                        "profilePolicyRules": {"ppr1": True, "ppr2": False, "ppr3": False},
                        "portId": 0,
                        "port": 0,
                    },
                    {
                        "iccid": "8901260000000000012",
                        "isdpAid": "A0000005591010FFFFFFFF8900002012",
                        "profileState": "disabled",
                        "profileNickname": "Protected Backup",
                        "serviceProviderName": "Carrier Beta",
                        "profileName": "PPR2 Protected",
                        "iconType": "png",
                        "icon": "",
                        "profileClass": "operational",
                        "notificationConfig": [],
                        "notificationConfigurationInfo": [],
                        "policyRules": {"ppr1DisableDisallowed": False, "ppr2DeleteDisallowed": True, "ppr3DeleteOnDisable": False, "rawMask": 2},
                        "profilePolicyRules": {"ppr1": False, "ppr2": True, "ppr3": False},
                        "portId": 0,
                        "port": 0,
                    },
                ],
                "notifications": [],
                "nextNotifSeq": 1,
                "apduLog": [
                    {
                        "timestamp": _iso_now(),
                        "channelId": "slot-1",
                        "label": "SELECT_ISDR",
                        "commandHex": "00A4040010A0000005591010FFFFFFFF8900000100",
                        "responseHex": "9000",
                        "command": "00A4040010A0000005591010FFFFFFFF8900000100",
                        "response": "9000",
                        "sw1": 0x90,
                        "sw2": 0x00,
                        "sw": "9000",
                        "durationMs": 2,
                        "tag": "SELECT_ISDR",
                    }
                ],
            },
            "usb-ccid-0": {
                "channelId": "usb-ccid-0",
                "slotId": 2,
                "portId": 0,
                "label": "USB CCID Reader #0",
                "type": "usb_ccid",
                "isInternal": False,
                "isRemovable": True,
                "available": True,
                "isdrAid": "A0000005591010FFFFFFFF8900000100",
                "driver": "usbfs-ccid-mock",
                "atr": "3B9F94801FC78031E073FE211B66D001812302900033",
                "eid": "89049032005554443322110099887766",
                "ports": [0],
                "mepSupported": False,
                "defaultDpAddress": "smdp.usb.example.com",
                "rootDsAddress": "smds.gsma.example.com",
                "euiccInfo1": {
                    "svn": "2.2.0",
                    "ciPkIdsForVerification": ["81370F5125D0B1D408D4C3B232E6D25E795BEBF2"],
                    "ciPkIdsForSigning": ["81370F5125D0B1D408D4C3B232E6D25E795BEBF2"],
                    "euiccCiPKIdListForVerification": ["81370F5125D0B1D408D4C3B232E6D25E795BEBF2"],
                    "euiccCiPKIdListForSigning": ["81370F5125D0B1D408D4C3B232E6D25E795BEBF2"],
                },
                "euiccInfo2": {
                    "profileVersion": "2.2.0",
                    "svn": "2.2.0",
                    "firmwareVersion": "2.1.0",
                    "euiccFirmwareVer": "2.1.0",
                    "extCardResource": {
                        "installedApplication": 1,
                        "freeNonVolatileMemory": 393216,
                        "freeVolatileMemory": 16384,
                    },
                    "uiccCapability": ["usim"],
                    "rspCapability": ["additionalProfile"],
                    "ts102241Version": "12.0.0",
                    "globalPlatformVersion": "2.2.1",
                    "globalplatformVersion": "2.2.1",
                    "sasAccreditationNumber": "GSMA-SAS-UP-MOCK-003",
                    "sasAcreditationNumber": "GSMA-SAS-UP-MOCK-003",
                    "lpaMode": "single",
                    "availablePortCount": 1,
                },
                "profiles": [
                    {
                        "iccid": "8901260000000000021",
                        "isdpAid": "A0000005591010FFFFFFFF8900003021",
                        "profileState": "enabled",
                        "profileNickname": "USB Card Profile",
                        "serviceProviderName": "Carrier Gamma",
                        "profileName": "USB Data",
                        "iconType": "png",
                        "icon": "",
                        "profileClass": "operational",
                        "notificationConfig": [],
                        "notificationConfigurationInfo": [],
                        "policyRules": {"ppr1DisableDisallowed": False, "ppr2DeleteDisallowed": False, "ppr3DeleteOnDisable": False, "rawMask": 0},
                        "profilePolicyRules": {"ppr1": False, "ppr2": False, "ppr3": False},
                        "portId": 0,
                        "port": 0,
                    }
                ],
                "notifications": [],
                "nextNotifSeq": 1,
                "apduLog": [
                    {
                        "timestamp": _iso_now(),
                        "channelId": "usb-ccid-0",
                        "label": "SELECT_ISDR",
                        "commandHex": "00A4040010A0000005591010FFFFFFFF8900000100",
                        "responseHex": "9000",
                        "command": "00A4040010A0000005591010FFFFFFFF8900000100",
                        "response": "9000",
                        "sw1": 0x90,
                        "sw2": 0x00,
                        "sw": "9000",
                        "durationMs": 2,
                        "tag": "SELECT_ISDR",
                    }
                ],
            },
        }
        self.download_sessions: dict[str, dict[str, Any]] = {}
        self.next_iccid_counter = 100

        # SMS state
        self.sms_sims: list[dict[str, Any]] = [
            {"subId": 1, "slotIndex": 0, "displayName": "Work Unlimited (eSIM)", "carrierName": "Carrier Alpha", "number": "+15550001111", "iccid": "8901260000000000001", "mccMnc": "310260", "isEmbedded": True, "isActive": True},
            {"subId": 2, "slotIndex": 1, "displayName": "Physical SIM 2", "carrierName": "Carrier Beta", "number": "+15550002222", "iccid": "8901260000000000011", "mccMnc": "310410", "isEmbedded": False, "isActive": True},
        ]
        now_ms = int(time.time() * 1000)
        self.sms_messages: list[dict[str, Any]] = [
            {"id": 1, "threadId": 101, "address": "+15550101", "date": now_ms - 600_000, "dateSent": now_ms - 601_000, "read": False, "seen": False, "type": 1, "box": "inbox", "status": -1, "body": "Welcome to Carrier Alpha eSIM!", "subId": 1, "locked": False},
            {"id": 2, "threadId": 101, "address": "+15550101", "date": now_ms - 500_000, "dateSent": now_ms - 500_000, "read": True, "seen": True, "type": 2, "box": "sent", "status": 0, "body": "Thanks, eSIM active.", "subId": 1, "locked": False},
            {"id": 3, "threadId": 102, "address": "+15550202", "date": now_ms - 400_000, "dateSent": 0, "read": True, "seen": True, "type": 3, "box": "draft", "status": -1, "body": "Draft note", "subId": 2, "locked": False},
            {"id": 4, "threadId": 103, "address": "+15550303", "date": now_ms - 300_000, "dateSent": now_ms - 300_000, "read": True, "seen": True, "type": 4, "box": "outbox", "status": 32, "body": "Sending outbox msg", "subId": 1, "locked": False},
            {"id": 5, "threadId": 104, "address": "+15550404", "date": now_ms - 200_000, "dateSent": now_ms - 200_000, "read": True, "seen": True, "type": 5, "box": "failed", "status": 128, "body": "Failed delivery", "subId": 2, "locked": False},
            {"id": 6, "threadId": 105, "address": "+15550505", "date": now_ms - 100_000, "dateSent": now_ms - 100_000, "read": True, "seen": True, "type": 6, "box": "queued", "status": 64, "body": "Queued SMS", "subId": 1, "locked": False},
        ]
        self.next_sms_id = 7
        self.next_thread_id = 106

        # Call state
        self.active_calls: dict[str, dict[str, Any]] = {}
        self.call_history: list[dict[str, Any]] = [
            {"id": 1, "number": "+15551000", "type": 1, "typeLabel": "incoming", "date": now_ms - 3_600_000, "duration": 42, "new": False, "subId": 1, "name": "Alice"},
            {"id": 2, "number": "+15552000", "type": 2, "typeLabel": "outgoing", "date": now_ms - 1_800_000, "duration": 15, "new": False, "subId": 2, "name": "Bob"},
            {"id": 3, "number": "+15553000", "type": 3, "typeLabel": "missed", "date": now_ms - 900_000, "duration": 0, "new": True, "subId": 1, "name": "Missed Caller"},
        ]
        self.next_call_seq = 1
        self.next_history_id = 4

        # WeCom Group Robot Webhook SMS Push state
        self.wecom_cfg: dict[str, Any] = _normalize_wecom_config(config.get("wecomPush"))
        self.config["wecomPush"] = dict(self.wecom_cfg)
        self.wecom_sent_count = 0
        self.wecom_failed_count = 0
        self.wecom_last_success_at: str | None = None
        self.wecom_last_error: str = ""
        self.wecom_last_error_at: str | None = None

    def settings_view(self) -> dict[str, Any]:
        view = dict(self.config["settings"])
        view["wecomPush"] = _wecom_redacted_view(self.wecom_cfg)
        return view

    def wecom_status_snapshot(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "enabled": bool(self.wecom_cfg.get("enabled", False)),
            "webhookConfigured": bool(str(self.wecom_cfg.get("webhookUrl") or "").strip()),
            "sentCount": self.wecom_sent_count,
            "failedCount": self.wecom_failed_count,
        }
        if self.wecom_last_success_at:
            out["lastSuccessAt"] = self.wecom_last_success_at
        if self.wecom_last_error:
            out["lastError"] = self.wecom_last_error
        if self.wecom_last_error_at:
            out["lastErrorAt"] = self.wecom_last_error_at
        return out

    def _resolve_sim_label_locked(self, sub_id: int) -> str:
        fallback = f"SIM #{sub_id}"
        for sim in self.sms_sims:
            if int(sim.get("subId", -1)) != sub_id:
                continue
            name = str(sim.get("displayName") or sim.get("carrierName") or "").strip()
            slot = int(sim.get("slotIndex", -1))
            if slot >= 0 and name:
                return f"SIM {slot + 1} · {name} (#{sub_id})"
            if slot >= 0:
                return f"SIM {slot + 1} (#{sub_id})"
            if name:
                return f"{name} (#{sub_id})"
            return fallback
        return fallback

    def dispatch_wecom_sms_async(self, msg: dict[str, Any]) -> None:
        with self.lock:
            cfg = dict(self.wecom_cfg)
            if not cfg.get("enabled") or not str(cfg.get("webhookUrl") or "").strip():
                return
            keywords = [k.lower() for k in (cfg.get("filterKeywords") or []) if k.strip()]
            if keywords:
                body_l = str(msg.get("body") or "").lower()
                addr_l = str(msg.get("address") or "").lower()
                if not any(kw in body_l or kw in addr_l for kw in keywords):
                    return
            sim_label = ""
            sub_id = int(msg.get("subId") or 0)
            if cfg.get("includeSimInfo") and sub_id > 0:
                sim_label = self._resolve_sim_label_locked(sub_id)

        payload = _build_wecom_sms_payload(cfg, msg, sim_label)
        webhook_url = str(cfg["webhookUrl"])

        def _worker() -> None:
            _, _, _, err = _post_wecom_webhook(webhook_url, payload, timeout=5.0)
            now_iso = _iso_now()
            with self.lock:
                if err is None:
                    self.wecom_sent_count += 1
                    self.wecom_last_success_at = now_iso
                    self.wecom_last_error = ""
                else:
                    self.wecom_failed_count += 1
                    self.wecom_last_error = err.replace(webhook_url, _mask_wecom_webhook_url(webhook_url))
                    self.wecom_last_error_at = now_iso

        threading.Thread(target=_worker, daemon=True).start()

    def is_session_active(self, session_id: str) -> bool:
        handles: list[_SessionStreamHandle] = []
        with self.lock:
            sess = self.sessions.get(session_id)
            if not sess:
                return False
            if sess["expiresAt"] <= time.time():
                self.sessions.pop(session_id, None)
                handles = list(self.session_streams.pop(session_id, set()))
            else:
                return True
        for h in handles:
            h.revoke()
        return False

    def register_session_stream(self, session_id: str, handle: _SessionStreamHandle) -> bool:
        with self.lock:
            sess = self.sessions.get(session_id)
            if not sess or sess["expiresAt"] <= time.time():
                return False
            self.session_streams.setdefault(session_id, set()).add(handle)
            return True

    def unregister_session_stream(self, session_id: str, handle: _SessionStreamHandle) -> None:
        with self.lock:
            bucket = self.session_streams.get(session_id)
            if bucket is not None:
                bucket.discard(handle)
                if not bucket:
                    self.session_streams.pop(session_id, None)

    def revoke_session_locked(self, session_id: str) -> list[_SessionStreamHandle]:
        self.sessions.pop(session_id, None)
        return list(self.session_streams.pop(session_id, set()))

    def revoke_all_sessions_locked(self) -> list[_SessionStreamHandle]:
        self.sessions.clear()
        handles: list[_SessionStreamHandle] = []
        for bucket in self.session_streams.values():
            handles.extend(bucket)
        self.session_streams.clear()
        return handles

    def persist_config(self) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.config_path.with_suffix(f".tmp.{os.getpid()}.{threading.get_ident()}")
        tmp.write_text(json.dumps(self.config, indent=2), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.config_path)

    def hal_voice_isolated(self) -> bool:
        if "halVoicePathIsolated" in self.config:
            return bool(self.config["halVoicePathIsolated"])
        mock_cfg = self.config.get("mock")
        if isinstance(mock_cfg, dict) and "halVoicePathIsolated" in mock_cfg:
            return bool(mock_cfg["halVoicePathIsolated"])
        return False

    def audio_capabilities(self) -> dict[str, Any]:
        isolated = self.hal_voice_isolated()
        if isolated:
            return {
                "supported": False,
                "driver": "isolated",
                "reason": "HAL_VOICE_PATH_ISOLATED",
                "controlOnly": True,
                "drivers": [],
                "sampleRateHz": 16000,
                "sampleRate": 16000,
                "channels": 1,
                "bitDepth": 16,
                "frameDurationMs": 20,
                "codec": "pcm_s16le",
                "encoding": "pcm_s16le",
            }
        return {
            "supported": True,
            "driver": "mock-pcm16",
            "reason": "OK",
            "controlOnly": False,
            "drivers": ["mock-pcm16"],
            "sampleRateHz": 16000,
            "sampleRate": 16000,
            "channels": 1,
            "bitDepth": 16,
            "frameDurationMs": 20,
            "codec": "pcm_s16le",
            "encoding": "pcm_s16le",
        }

    def append_apdu(self, channel: dict[str, Any], tag: str, cmd_hex: str, resp_hex: str, sw: str = "9000") -> None:
        log = channel["apduLog"]
        sw1 = int(sw[:2], 16) if len(sw) >= 4 else 0x90
        sw2 = int(sw[2:4], 16) if len(sw) >= 4 else 0x00
        log.append(
            {
                "timestamp": _iso_now(),
                "channelId": channel["channelId"],
                "label": tag,
                "commandHex": cmd_hex,
                "responseHex": resp_hex,
                "command": cmd_hex,
                "response": resp_hex,
                "sw1": sw1,
                "sw2": sw2,
                "sw": sw,
                "durationMs": 2,
                "tag": tag,
            }
        )
        if len(log) > 500:
            del log[: len(log) - 500]

    def add_notification(self, channel: dict[str, Any], op: str, iccid: str, address: str | None = None) -> dict[str, Any]:
        seq = channel["nextNotifSeq"]
        channel["nextNotifSeq"] += 1
        notif = {
            "seqNumber": seq,
            "profileManagementOperation": op,
            "notificationAddress": address or channel["defaultDpAddress"],
            "iccid": iccid,
        }
        settings = self.config.get("settings", {})
        if settings.get("autoSendNotifications", True):
            if settings.get("autoDeleteAfterSend", True):
                # Auto-sent and deleted immediately; still notify event bus
                self.bus.publish(
                    "euicc.notifications.changed",
                    {"channelId": channel["channelId"], "autoProcessedSeq": seq, "count": len(channel["notifications"])},
                )
                return notif
        channel["notifications"].append(notif)
        self.bus.publish(
            "euicc.notifications.changed",
            {"channelId": channel["channelId"], "count": len(channel["notifications"])},
        )
        return notif


def _parse_activation_code_str(raw: str) -> dict[str, Any]:
    s = raw.strip()
    if not s:
        raise ValueError("Empty activation code")
    low = s.lower()
    if not low.startswith("lpa:"):
        raise ValueError("Activation code must start with 'LPA:'")
    body = s[4:]
    parts = body.split("$")
    if len(parts) < 3 or parts[0] != "1":
        raise ValueError("Invalid activation code format; expected LPA:1$<smdp>$<matchingId>")
    smdp = parts[1].strip()
    matching_id = parts[2].strip()
    if not smdp:
        raise ValueError("Activation code missing SM-DP+ / SM-DS address")
    is_smds = matching_id == "" and len(parts) == 3
    if not matching_id and not is_smds:
        raise ValueError("Activation code missing matchingId")
    oid = parts[3].strip() if len(parts) >= 4 else ""
    cc_flag = parts[4].strip() if len(parts) >= 5 else ""
    cc_required = cc_flag in ("1", "true", "TRUE")
    return {
        "raw": s,
        "format": parts[0],
        "smdpAddress": smdp,
        "matchingId": matching_id,
        "oid": oid,
        "confirmationCodeRequired": cc_required,
        "confCodeRequired": cc_required,
        "isSmds": is_smds,
    }


class SelfCheckHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: ThreadedSelfCheckServer

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default noisy stderr logging per request
        return

    def _client_ip(self) -> str:
        peer = self.client_address[0]
        trusted = self.server.state.config.get("trustedProxies") or []
        if peer in trusted:
            xff = self.headers.get("X-Forwarded-For")
            if xff:
                return xff.split(",")[0].strip()
        return peer

    def _is_secure_request(self) -> bool:
        if self.server.is_tls:
            return True
        peer = self.client_address[0]
        trusted = self.server.state.config.get("trustedProxies") or []
        if peer in trusted:
            return (self.headers.get("X-Forwarded-Proto") or "").lower() == "https"
        return False

    def _send_json(
        self,
        status: int,
        payload: Any,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def _send_error(
        self,
        status: int,
        code: str,
        message: str,
        *,
        extra_headers: dict[str, str] | None = None,
        **extra_fields: Any,
    ) -> None:
        err_obj: dict[str, Any] = {"code": code, "message": message}
        err_obj.update(extra_fields)
        payload: dict[str, Any] = {"error": err_obj, "code": code, "message": message}
        payload.update(extra_fields)
        self._send_json(status, payload, extra_headers=extra_headers)

    def _send_static(self, status: int, content: str, content_type: str) -> None:
        body = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def _send_html(self, status: int, html: str) -> None:
        self._send_static(status, html, "text/html; charset=utf-8")

    def _read_body(self) -> bytes:
        cl = self.headers.get("Content-Length")
        if not cl:
            return b""
        try:
            length = int(cl)
        except ValueError as exc:
            raise ValueError("invalid Content-Length") from exc
        if length < 0:
            raise ValueError("invalid Content-Length")
        if length == 0:
            return b""
        return self.rfile.read(length)

    def _read_json_object(self) -> dict[str, Any]:
        raw = self._read_body()
        if not raw or not raw.strip():
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Invalid JSON body: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("expected_json_object")
        return parsed

    @staticmethod
    def _opt_str(body: dict[str, Any], key: str, default: str = "") -> str:
        if key not in body or body[key] is None:
            return default
        val = body[key]
        if not isinstance(val, str):
            raise ValueError(f"invalid_field_type: {key} must be a string")
        return val

    @staticmethod
    def _opt_int(body: dict[str, Any], key: str, default: int) -> int:
        if key not in body or body[key] is None:
            return default
        val = body[key]
        if isinstance(val, bool) or not isinstance(val, int):
            raise ValueError(f"invalid_field_type: {key} must be an integer")
        return val

    @staticmethod
    def _opt_bool(body: dict[str, Any], key: str, default: bool) -> bool:
        if key not in body or body[key] is None:
            return default
        val = body[key]
        if not isinstance(val, bool):
            raise ValueError(f"invalid_field_type: {key} must be a boolean")
        return val

    @staticmethod
    def _query_int(raw: str | None, name: str, default: int, *, min_val: int = 0) -> int:
        if raw is None or raw == "":
            return default
        try:
            val = int(raw)
        except ValueError as exc:
            raise ValueError(f"invalid_query_param: {name} must be an integer") from exc
        if val < min_val:
            raise ValueError(f"invalid_query_param: {name} must be >= {min_val}")
        return val

    def _validate_origin(self, *, require_present: bool = False) -> bool:
        origin = (self.headers.get("Origin") or "").strip()
        is_origin_hdr = True
        if not origin:
            ref = (self.headers.get("Referer") or "").strip()
            if not ref:
                return not require_present
            origin = ref
            is_origin_hdr = False
        if origin in ("*", "null", "NULL"):
            return False
        parsed = urllib.parse.urlsplit(origin)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or parsed.username is not None:
            return False
        if is_origin_hdr and (parsed.path or parsed.query or parsed.fragment):
            return False
        req_host_hdr = (self.headers.get("Host") or "").strip()
        if req_host_hdr and parsed.netloc.lower() == req_host_hdr.lower():
            return True
        allowed = self.server.state.config.get("allowedOrigins") or self.server.state.config.get("settings", {}).get("allowedOrigins") or []
        norm_origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        for cand in allowed:
            if isinstance(cand, str) and cand.strip().lower() in (norm_origin, parsed.netloc.lower()):
                return True
        return False

    def _authenticate(self) -> tuple[dict[str, Any] | None, str]:
        """Return (session_dict, auth_via: 'cookie'|'bearer'|'both'|'')."""
        state = self.server.state
        cookie_token: str | None = None
        cookie_hdr = self.headers.get("Cookie")
        if cookie_hdr:
            sc = SimpleCookie()
            try:
                sc.load(cookie_hdr)
                if "esim_session" in sc:
                    cookie_token = sc["esim_session"].value
            except Exception:
                cookie_token = None

        bearer_token: str | None = None
        auth_hdr = self.headers.get("Authorization")
        if auth_hdr and auth_hdr.lower().startswith("bearer "):
            bearer_token = auth_hdr[7:].strip()

        def verify_tok(tok: str | None) -> dict[str, Any] | None:
            if not tok:
                return None
            parts = tok.split(".")
            if len(parts) != 3:
                return None
            sid, exp_s, sig_hex = parts
            with state.lock:
                secret = state.config["auth"]["hmacSecret"]
                expected_sig = hmac.new(
                    secret.encode("utf-8"),
                    f"{sid}.{exp_s}".encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
                if not hmac.compare_digest(sig_hex, expected_sig):
                    return None
                sess = state.sessions.get(sid)
                if not sess or sess["expiresAt"] <= time.time():
                    state.sessions.pop(sid, None)
                    return None
                return sess

        c_sess = verify_tok(cookie_token)
        b_sess = verify_tok(bearer_token)
        if c_sess and b_sess:
            return b_sess, "both"
        if b_sess:
            return b_sess, "bearer"
        if c_sess:
            return c_sess, "cookie"
        return None, ""

    def _check_csrf(self, sess: dict[str, Any], auth_via: str) -> bool:
        csrf_hdr = self.headers.get("X-CSRF-Token")
        if auth_via == "cookie":
            if not csrf_hdr:
                return False
            return hmac.compare_digest(csrf_hdr, sess["csrfToken"])
        if csrf_hdr is not None:
            return hmac.compare_digest(csrf_hdr, sess["csrfToken"])
        return True

    def _issue_session(self) -> tuple[dict[str, Any], str]:
        state = self.server.state
        now = time.time()
        ttl = int(state.config["auth"].get("sessionTtlSec", 3600))
        exp = int(now + ttl)
        sid = secrets.token_urlsafe(18)
        csrf = secrets.token_urlsafe(24)
        secret = state.config["auth"]["hmacSecret"]
        sig = hmac.new(
            secret.encode("utf-8"),
            f"{sid}.{exp}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        token = f"{sid}.{exp}.{sig}"
        sess = {
            "id": sid,
            "token": token,
            "csrfToken": csrf,
            "expiresAt": exp,
        }
        state.sessions[sid] = sess
        cookie_parts = [
            f"esim_session={token}",
            "Path=/",
            "HttpOnly",
            "SameSite=Strict",
            f"Max-Age={ttl}",
        ]
        if self._is_secure_request():
            cookie_parts.append("Secure")
        return sess, "; ".join(cookie_parts)

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def _dispatch(self, method: str) -> None:
        try:
            self._handle_route(method)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            return
        except ValueError as exc:
            self._send_error(400, "INVALID_ARGUMENT", str(exc))
        except Exception as exc:
            self._send_error(500, "INTERNAL_ERROR", f"internal_error: {exc}")

    def _handle_route(self, method: str) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        state = self.server.state

        def q1(name: str, default: str | None = None) -> str | None:
            vals = qs.get(name)
            return vals[0] if vals else default

        # Public static WebUI & SPA assets
        if method == "GET" and path in ("/", "/index.html"):
            self._send_html(200, _SELF_CHECK_SPA_HTML)
            return
        if method == "GET" and path == "/assets/style.css":
            self._send_static(200, _SELF_CHECK_SPA_CSS, "text/css; charset=utf-8")
            return
        if method == "GET" and path == "/assets/app.js":
            self._send_static(200, _SELF_CHECK_SPA_JS, "application/javascript; charset=utf-8")
            return

        # Public health endpoint
        if method == "GET" and path == "/api/v1/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "version": "1.0.0-selfcheck",
                    "mockMode": state.mock_mode,
                },
            )
            return

        # SPA HTML fallback for non-/api/ GET client-side routes without file extension
        if method == "GET" and not path.startswith("/api/") and "." not in path.rsplit("/", 1)[-1]:
            self._send_html(200, _SELF_CHECK_SPA_HTML)
            return

        # Origin check on all state-changing HTTP requests & WS upgrade
        is_ws_upgrade = (self.headers.get("Upgrade") or "").lower() == "websocket"
        if method in ("POST", "PUT", "PATCH", "DELETE") or is_ws_upgrade:
            if not self._validate_origin(require_present=False):
                self._send_error(403, "FORBIDDEN", "forbidden_origin")
                return

        # Public auth endpoints
        if method == "POST" and path == "/api/v1/auth/login":
            self._handle_login()
            return

        if method == "POST" and path == "/api/v1/auth/local-exchange":
            self._handle_local_exchange()
            return

        # All remaining /api/v1/* endpoints require authentication
        sess, auth_via = self._authenticate()
        if sess is None:
            # Also check ?token= query param on WS / SSE endpoints
            q_tok = q1("token")
            if q_tok and method == "GET" and (is_ws_upgrade or path == "/api/v1/events"):
                parts = q_tok.split(".")
                if len(parts) == 3:
                    sid_q, exp_q, sig_q = parts
                    with state.lock:
                        sec = state.config["auth"]["hmacSecret"]
                        exp_sig = hmac.new(sec.encode("utf-8"), f"{sid_q}.{exp_q}".encode("utf-8"), hashlib.sha256).hexdigest()
                        if hmac.compare_digest(sig_q, exp_sig):
                            cand_sess = state.sessions.get(sid_q)
                            if cand_sess and cand_sess["expiresAt"] > time.time():
                                sess = cand_sess
                                auth_via = "bearer"
            if sess is None:
                self._send_error(401, "UNAUTHORIZED", "unauthorized")
                return

        if method in ("POST", "PUT", "PATCH", "DELETE"):
            if auth_via == "cookie" and not self._validate_origin(require_present=True):
                self._send_error(403, "FORBIDDEN", "missing or invalid Origin/Referer header")
                return
            if not self._check_csrf(sess, auth_via):
                self._send_error(403, "FORBIDDEN", "csrf_invalid")
                return

        # WebSocket endpoints
        if method == "GET" and path == "/api/v1/ws" and is_ws_upgrade:
            self._handle_ws_events(sess["id"])
            return

        m_audio = re.fullmatch(r"/api/v1/calls/([^/]+)/audio", path)
        if method == "GET" and m_audio:
            call_id = urllib.parse.unquote(m_audio.group(1))
            self._handle_ws_audio(call_id, sess["id"])
            return

        # SSE endpoint
        if method == "GET" and path == "/api/v1/events":
            self._handle_sse(sess["id"])
            return

        # Auth authenticated endpoints
        if method == "POST" and path == "/api/v1/auth/logout":
            self._read_json_object()
            with state.lock:
                handles = state.revoke_session_locked(sess["id"])
            for h in handles:
                h.revoke()
            self._send_json(
                200,
                {"ok": True},
                extra_headers={"Set-Cookie": "esim_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"},
            )
            return

        if method == "POST" and path == "/api/v1/auth/change-password":
            body = self._read_json_object()
            cur_pw = self._opt_str(body, "currentPassword", "")
            new_pw = self._opt_str(body, "newPassword", "")
            handles: list[_SessionStreamHandle] = []
            with state.lock:
                salt = bytes.fromhex(state.config["auth"]["passwordSalt"])
                cur_hash = _hash_password(cur_pw, salt)
                if not hmac.compare_digest(cur_hash, state.config["auth"]["passwordHash"]):
                    self._send_json(401, {"error": "invalid_current_password"})
                    return
                if len(new_pw) < 4:
                    self._send_json(400, {"error": "newPassword must be at least 4 characters"})
                    return
                new_salt = secrets.token_bytes(16)
                state.config["auth"]["passwordSalt"] = new_salt.hex()
                state.config["auth"]["passwordHash"] = _hash_password(new_pw, new_salt)
                state.config["auth"]["hmacSecret"] = secrets.token_hex(32)
                handles = state.revoke_all_sessions_locked()
                state.persist_config()
            for h in handles:
                h.revoke()
            self._send_json(200, {"ok": True})
            return

        # System & Settings
        if method == "GET" and path == "/api/v1/system/status":
            with state.lock:
                self._send_json(
                    200,
                    {
                        "version": "1.0.0-selfcheck",
                        "rootManager": "KernelSU",
                        "arch": "arm64",
                        "androidAbi": "arm64-v8a",
                        "androidApi": 34,
                        "uptimeSec": int(time.monotonic() - state.started_at),
                        "mockMode": state.mock_mode,
                        "activeDrivers": ["mock-qmi-uim", "mock-omapi", "mock-usbfs-ccid"],
                        "audioCapabilities": state.audio_capabilities(),
                    },
                )
            return

        if method == "GET" and path == "/api/v1/settings":
            with state.lock:
                self._send_json(200, state.settings_view())
            return

        if method == "PUT" and path == "/api/v1/settings":
            body = self._read_json_object()
            with state.lock:
                merged = dict(state.config["settings"])
                cand_wecom = dict(state.wecom_cfg)
                for k, v in body.items():
                    if v is None:
                        continue
                    if k == "wecomPush":
                        if not isinstance(v, dict):
                            self._send_error(400, "INVALID_ARGUMENT", "invalid wecomPush object")
                            return
                        cand_wecom, wecom_err = _apply_wecom_update(cand_wecom, v)
                        if wecom_err is not None:
                            self._send_error(400, "INVALID_ARGUMENT", wecom_err)
                            return
                    elif k == "tls":
                        if not isinstance(v, dict):
                            self._send_error(400, "INVALID_ARGUMENT", "invalid tls object")
                            return
                        tls_merged = dict(merged.get("tls") or {})
                        tls_merged.update({tk: tv for tk, tv in v.items() if tv is not None})
                        merged["tls"] = tls_merged
                    elif k == "uiPrefs":
                        if not isinstance(v, dict):
                            self._send_error(400, "INVALID_ARGUMENT", "invalid uiPrefs object")
                            return
                        ui_merged = dict(merged.get("uiPrefs") or {})
                        ui_merged.update({uk: uv for uk, uv in v.items() if uv is not None})
                        if "language" in ui_merged and "locale" not in v:
                            ui_merged["locale"] = ui_merged["language"]
                        merged["uiPrefs"] = ui_merged
                    elif k in ("autoSendNotifications", "autoDeleteAfterSend", "autoDeleteNotificationsAfterSend"):
                        if not isinstance(v, bool):
                            self._send_error(400, "INVALID_ARGUMENT", f"{k} must be a boolean")
                            return
                        merged[k] = v
                        if k == "autoDeleteNotificationsAfterSend":
                            merged["autoDeleteAfterSend"] = v
                        elif k == "autoDeleteAfterSend":
                            merged["autoDeleteNotificationsAfterSend"] = v
                    else:
                        merged[k] = v

                if "listenAddr" in body and body["listenAddr"] is not None:
                    la = body["listenAddr"]
                    if not isinstance(la, str) or ":" not in la.strip():
                        self._send_error(400, "INVALID_ARGUMENT", "invalid listenAddr")
                        return
                    try:
                        la_host, la_port = _parse_host_port(la.strip())
                    except Exception:
                        self._send_error(400, "INVALID_ARGUMENT", "invalid listenAddr")
                        return
                    if la_port < 1 or la_port > 65535 or not la_host:
                        self._send_error(400, "INVALID_ARGUMENT", "invalid listenAddr port")
                        return
                    merged["listenAddr"] = f"{la_host}:{la_port}"
                    merged["bindAddress"] = la_host
                    merged["port"] = la_port
                else:
                    port = merged.get("port")
                    if isinstance(port, bool) or not isinstance(port, int) or port < 1 or port > 65535:
                        self._send_error(400, "INVALID_ARGUMENT", "invalid port")
                        return
                    bind_addr = merged.get("bindAddress")
                    if not isinstance(bind_addr, str) or not bind_addr.strip():
                        self._send_error(400, "INVALID_ARGUMENT", "empty bindAddress")
                        return
                    merged["bindAddress"] = bind_addr.strip()
                    merged["listenAddr"] = f"{merged['bindAddress']}:{port}"

                ttl_min = merged.get("sessionTtlMinutes", 1440)
                if isinstance(ttl_min, bool) or not isinstance(ttl_min, int) or ttl_min <= 0:
                    self._send_error(400, "INVALID_ARGUMENT", "sessionTtlMinutes must be > 0")
                    return
                merged["sessionTtlMinutes"] = ttl_min

                aids = merged.get("customIsdrAids")
                if aids is not None:
                    if not isinstance(aids, list) or not all(
                        isinstance(a, str) and re.fullmatch(r"[0-9A-Fa-f]{10,32}", a) and len(a) % 2 == 0
                        for a in aids
                    ):
                        self._send_error(400, "INVALID_ARGUMENT", "invalid customIsdrAids")
                        return
                    merged["customIsdrAids"] = [a.upper() for a in aids]
                state.config["settings"] = merged
                state.wecom_cfg = cand_wecom
                state.config["wecomPush"] = dict(cand_wecom)
                state.persist_config()
                self._send_json(200, state.settings_view())
            return

        # ------------------------------------------------------------------
        # eSIM / OpenEUICC endpoints
        # ------------------------------------------------------------------
        if method == "GET" and path == "/api/v1/euicc/channels":
            with state.lock:
                items = [
                    {
                        "channelId": ch["channelId"],
                        "slotId": ch["slotId"],
                        "portId": ch.get("portId", 0),
                        "label": ch["label"],
                        "type": ch["type"],
                        "isInternal": ch["isInternal"],
                        "isRemovable": ch["isRemovable"],
                        "available": ch["available"],
                        "isdrAid": ch["isdrAid"],
                        "driver": ch["driver"],
                        "atr": ch["atr"],
                        "eid": ch["eid"],
                        "ports": ch["ports"],
                        "mepSupported": ch["mepSupported"],
                    }
                    for ch in state.channels.values()
                ]
            self._send_json(200, {"channels": items, "items": items})
            return

        if method == "GET" and path == "/api/v1/euicc/compatibility":
            with state.lock:
                reports = [
                    {
                        "channelId": ch["channelId"],
                        "driver": ch["driver"],
                        "target": ch["label"],
                        "available": True,
                        "supported": True,
                        "compatible": True,
                        "eid": ch["eid"],
                        "atr": ch["atr"],
                        "isdrSelected": True,
                        "omapiAvailable": ch["type"] == "removable",
                        "mepSupported": ch["mepSupported"],
                        "reason": "OK",
                        "checks": [
                            {"name": "SELECT_ISDR", "passed": True, "detail": ch["isdrAid"]},
                            {"name": "GET_EID", "passed": True, "detail": ch["eid"]},
                        ],
                    }
                    for ch in state.channels.values()
                ]
            self._send_json(200, {"reports": reports, "items": reports})
            return

        if method == "GET" and path == "/api/v1/euicc/isdr-aids":
            with state.lock:
                aids_list = list(state.config["settings"].get("customIsdrAids", []))
                self._send_json(200, {"aids": aids_list, "items": aids_list})
            return

        if method == "PUT" and path == "/api/v1/euicc/isdr-aids":
            raw_b = self._read_body()
            if not raw_b or not raw_b.strip():
                self._send_error(400, "INVALID_ARGUMENT", "empty body")
                return
            try:
                parsed_b = json.loads(raw_b.decode("utf-8"))
            except Exception as exc:
                self._send_error(400, "INVALID_ARGUMENT", f"invalid JSON: {exc}")
                return
            if isinstance(parsed_b, list):
                aids = parsed_b
            elif isinstance(parsed_b, dict):
                aids = parsed_b.get("aids")
            else:
                self._send_error(400, "INVALID_ARGUMENT", "expected object or array")
                return
            if not isinstance(aids, list) or not aids or not all(
                isinstance(a, str) and re.fullmatch(r"[0-9A-Fa-f]{10,32}", a) and len(a) % 2 == 0
                for a in aids
            ):
                self._send_error(400, "INVALID_ARGUMENT", "invalid aids list")
                return
            norm = [a.upper() for a in aids]
            with state.lock:
                state.config["settings"]["customIsdrAids"] = norm
                state.persist_config()
            self._send_json(200, {"aids": norm, "items": norm})
            return

        if method == "POST" and path == "/api/v1/euicc/activation-code/parse":
            body = self._read_json_object()
            raw = self._opt_str(body, "raw", "")
            parsed_ac = _parse_activation_code_str(raw)
            self._send_json(200, parsed_ac)
            return

        m = re.fullmatch(r"/api/v1/euicc/channels/([^/]+)/info", path)
        if method == "GET" and m:
            cid = urllib.parse.unquote(m.group(1))
            with state.lock:
                ch = state.channels.get(cid)
                if not ch:
                    self._send_error(404, "NOT_FOUND", "channel_not_found")
                    return
                port_infos = []
                for pid in ch["ports"]:
                    en_prof = next(
                        (p for p in ch["profiles"] if p["profileState"] == "enabled" and p.get("portId", p.get("port", 0)) == pid),
                        None,
                    )
                    port_infos.append(
                        {
                            "portId": pid,
                            "active": en_prof is not None or pid == 0,
                            "enabledIccid": en_prof["iccid"] if en_prof else "",
                            "slotIndex": ch["slotId"],
                        }
                    )
                self._send_json(
                    200,
                    {
                        "channelId": ch["channelId"],
                        "eid": ch["eid"],
                        "atr": ch["atr"],
                        "ports": port_infos,
                        "mepSupported": ch["mepSupported"],
                        "defaultDpAddress": ch["defaultDpAddress"],
                        "rootDsAddress": ch["rootDsAddress"],
                        "euiccInfo1": ch["euiccInfo1"],
                        "euiccInfo2": ch["euiccInfo2"],
                    },
                )
            return

        m = re.fullmatch(r"/api/v1/euicc/channels/([^/]+)/default-dp", path)
        if method == "PUT" and m:
            cid = urllib.parse.unquote(m.group(1))
            body = self._read_json_object()
            smdp = self._opt_str(body, "smdpAddress", "").strip()
            if not smdp or not re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", smdp):
                self._send_error(400, "INVALID_ARGUMENT", "invalid smdpAddress FQDN")
                return
            with state.lock:
                ch = state.channels.get(cid)
                if not ch:
                    self._send_error(404, "NOT_FOUND", "channel_not_found")
                    return
                ch["defaultDpAddress"] = smdp
                state.append_apdu(ch, "BF3F", f"80E21100{len(smdp)+4:02X}BF3F", "BF3F038001009000")
                self._send_json(200, {"defaultDpAddress": smdp})
            return

        m = re.fullmatch(r"/api/v1/euicc/channels/([^/]+)/profiles", path)
        if method == "GET" and m:
            cid = urllib.parse.unquote(m.group(1))
            unfiltered = (q1("unfiltered", "false") or "false").lower() == "true"
            with state.lock:
                ch = state.channels.get(cid)
                if not ch:
                    self._send_error(404, "NOT_FOUND", "channel_not_found")
                    return
                profs = [
                    p
                    for p in ch["profiles"]
                    if unfiltered or p["profileClass"] not in ("test", "provisioning")
                ]
            self._send_json(200, {"profiles": profs, "items": profs})
            return

        m = re.fullmatch(r"/api/v1/euicc/channels/([^/]+)/download/initiate", path)
        if method == "POST" and m:
            cid = urllib.parse.unquote(m.group(1))
            body = self._read_json_object()
            ac_raw = self._opt_str(body, "activationCode", "").strip()
            imei = body.get("imei")
            if imei is not None and not isinstance(imei, str):
                self._send_error(400, "INVALID_ARGUMENT", "invalid_field_type: imei must be a string")
                return
            if ac_raw:
                ac = _parse_activation_code_str(ac_raw)
                smdp = ac["smdpAddress"]
                matching_id = ac["matchingId"]
                if not matching_id:
                    self._send_error(400, "INVALID_ARGUMENT", "matchingId required for download")
                    return
                cc_req = ac["confirmationCodeRequired"]
            else:
                smdp = self._opt_str(body, "smdpAddress", "").strip()
                matching_id = self._opt_str(body, "matchingId", "").strip()
                cc_req = self._opt_bool(body, "confirmationCodeRequired", False)
                if not smdp or not matching_id:
                    self._send_error(400, "INVALID_ARGUMENT", "activationCode or smdpAddress+matchingId required")
                    return

            if matching_id == "MATCH-USED":
                self._send_error(
                    409,
                    "SMDP_ERROR",
                    "matching_id_already_used",
                    subjectCode="8.2.6",
                    reasonCode="3.3",
                )
                return

            with state.lock:
                ch = state.channels.get(cid)
                if not ch:
                    self._send_error(404, "NOT_FOUND", "channel_not_found")
                    return
                session_id = f"dl_{secrets.token_hex(8)}"
                tx_id = secrets.token_hex(8).upper()
                cc_required = cc_req or matching_id.startswith("MATCH-CC")
                has_ppr = matching_id.startswith("MATCH-PPR")
                ppr_warnings = ["PPR1_DISABLE_DISALLOWED"] if has_ppr else []
                meta = {
                    "iccid": f"890126000000000{state.next_iccid_counter:04d}",
                    "serviceProviderName": f"SP ({smdp})",
                    "profileName": f"Profile {matching_id}",
                    "profileClass": "operational",
                    "policyRules": {
                        "ppr1DisableDisallowed": has_ppr,
                        "ppr2DeleteDisallowed": False,
                        "ppr3DeleteOnDisable": False,
                        "rawMask": 1 if has_ppr else 0,
                    },
                    "profilePolicyRules": {
                        "ppr1": has_ppr,
                        "ppr2": False,
                        "ppr3": False,
                    },
                }
                sess_obj = {
                    "sessionId": session_id,
                    "channelId": cid,
                    "transactionId": tx_id,
                    "smdpAddress": smdp,
                    "matchingId": matching_id,
                    "imei": body.get("imei"),
                    "ccRequired": cc_required,
                    "pprWarning": ppr_warnings,
                    "profileMetadata": meta,
                    "state": "awaiting_confirmation",
                    "status": "awaiting_confirmation",
                    "createdAt": _iso_now(),
                    "expiresAt": _iso_now(),
                }
                state.download_sessions[session_id] = sess_obj
                state.append_apdu(ch, "BF2E", "80E2110003BF2E00", "BF2E1280100102030405060708090A0B0C0D0E0F109000")
                state.append_apdu(ch, "BF38", "80E2110004BF3800", "BF38049000")
                state.bus.publish(
                    "euicc.download.progress",
                    {"sessionId": session_id, "channelId": cid, "stage": "authenticated", "progress": 40},
                )
            self._send_json(200, sess_obj)
            return

        m = re.fullmatch(r"/api/v1/euicc/download/([^/]+)/confirm", path)
        if method == "POST" and m:
            sid = urllib.parse.unquote(m.group(1))
            body = self._read_json_object()
            confirm = self._opt_bool(body, "confirm", False)
            cc = body.get("confirmationCode")
            if cc is not None and not isinstance(cc, str):
                self._send_error(400, "INVALID_ARGUMENT", "invalid_field_type: confirmationCode must be a string")
                return
            with state.lock:
                dl = state.download_sessions.get(sid)
                if not dl:
                    self._send_error(404, "NOT_FOUND", "download_session_not_found")
                    return
                if not confirm:
                    dl["status"] = "cancelled"
                    dl["state"] = "cancelled"
                    state.download_sessions.pop(sid, None)
                    self._send_json(200, {"sessionId": sid, "channelId": dl["channelId"], "iccid": "", "notificationSent": False, "status": "cancelled"})
                    return
                if dl["ccRequired"] and cc != "1234":
                    self._send_error(
                        400,
                        "CONFIRMATION_REQUIRED",
                        "invalid_confirmation_code",
                        subjectCode="8.2.5",
                        reasonCode="3.1",
                    )
                    return
                ch = state.channels[dl["channelId"]]
                state.next_iccid_counter += 1
                iccid = f"890126000000000{state.next_iccid_counter:04d}"
                meta = dl["profileMetadata"]
                new_profile = {
                    "iccid": iccid,
                    "isdpAid": f"A0000005591010FFFFFFFF89{state.next_iccid_counter:08X}",
                    "profileState": "disabled",
                    "profileNickname": "",
                    "serviceProviderName": meta["serviceProviderName"],
                    "profileName": meta["profileName"],
                    "iconType": "png",
                    "icon": "",
                    "profileClass": "operational",
                    "notificationConfig": [{"profileManagementOperation": "install", "notificationAddress": dl["smdpAddress"]}],
                    "notificationConfigurationInfo": [{"operation": "install", "address": dl["smdpAddress"]}],
                    "policyRules": meta["policyRules"],
                    "profilePolicyRules": meta["profilePolicyRules"],
                    "portId": 0,
                    "port": 0,
                }
                ch["profiles"].append(new_profile)
                ext = ch["euiccInfo2"]["extCardResource"]
                ext["installedApplication"] += 1
                ext["freeNonVolatileMemory"] = max(0, ext["freeNonVolatileMemory"] - 32768)
                state.append_apdu(ch, "BF21", "80E2110004BF2100", "BF21049000")
                state.append_apdu(ch, "BF36", "80E2910080BF36...", "BF37049000")
                state.bus.publish(
                    "euicc.download.progress",
                    {"sessionId": sid, "channelId": ch["channelId"], "stage": "loading_bpp", "progress": 75, "iccid": iccid},
                )
                notif = state.add_notification(ch, "install", iccid, address=dl["smdpAddress"])
                state.download_sessions.pop(sid, None)
                state.bus.publish(
                    "euicc.download.progress",
                    {"sessionId": sid, "channelId": ch["channelId"], "stage": "installed", "progress": 100, "iccid": iccid},
                )
                state.bus.publish(
                    "euicc.profiles.changed",
                    {"channelId": ch["channelId"], "iccid": iccid, "action": "install"},
                )
            self._send_json(
                200,
                {
                    "sessionId": sid,
                    "channelId": dl["channelId"],
                    "status": "installed",
                    "iccid": iccid,
                    "profile": new_profile,
                    "notificationSeq": notif["seqNumber"],
                    "notificationSent": bool(state.config.get("settings", {}).get("autoSendNotifications", True)),
                },
            )
            return

        m = re.fullmatch(r"/api/v1/euicc/download/([^/]+)/cancel", path)
        if method == "POST" and m:
            sid = urllib.parse.unquote(m.group(1))
            body = self._read_json_object()
            reason = self._opt_int(body, "reason", 0)
            with state.lock:
                dl = state.download_sessions.pop(sid, None)
                if not dl:
                    self._send_error(404, "NOT_FOUND", "download_session_not_found")
                    return
                ch = state.channels[dl["channelId"]]
                state.append_apdu(ch, "BF41", "80E2110004BF4100", "BF41049000")
            self._send_json(200, {"sessionId": sid, "status": "cancelled", "reason": reason})
            return

        m = re.fullmatch(r"/api/v1/euicc/channels/([^/]+)/smds/discover", path)
        if method == "POST" and m:
            cid = urllib.parse.unquote(m.group(1))
            body = self._read_json_object()
            smds_req = self._opt_str(body, "smdsAddress", "").strip()
            with state.lock:
                ch = state.channels.get(cid)
                if not ch:
                    self._send_error(404, "NOT_FOUND", "channel_not_found")
                    return
                smds = smds_req or ch["rootDsAddress"]
                if smds == "invalid.smds.local":
                    self._send_error(502, "SMDP_ERROR", "smds_unreachable", smdsAddress=smds)
                    return
                events = [
                    {
                        "eventId": "EVT-SMDS-001",
                        "rspServerAddress": ch["defaultDpAddress"],
                        "matchingId": "MATCH-SMDS-NORMAL",
                        "activationCode": f"LPA:1${ch['defaultDpAddress']}$MATCH-SMDS-NORMAL",
                        "serviceProviderName": "SM-DS Carrier",
                        "profileName": "Discovered Travel Plan",
                    },
                    {
                        "eventId": "EVT-SMDS-002",
                        "rspServerAddress": ch["defaultDpAddress"],
                        "matchingId": "MATCH-CC-SMDS",
                        "activationCode": f"LPA:1${ch['defaultDpAddress']}$MATCH-CC-SMDS$$1",
                        "serviceProviderName": "SM-DS Protected Carrier",
                        "profileName": "CC Protected Plan",
                    },
                ]
            self._send_json(200, {"smdsAddress": smds, "events": events, "items": events})
            return

        m = re.fullmatch(r"/api/v1/euicc/channels/([^/]+)/profiles/([^/]+)/enable", path)
        if method == "POST" and m:
            cid, iccid = urllib.parse.unquote(m.group(1)), urllib.parse.unquote(m.group(2))
            body = self._read_json_object()
            port_id = self._opt_int(body, "portId", 0)
            _ = self._opt_bool(body, "refreshFlag", True)
            with state.lock:
                ch = state.channels.get(cid)
                if not ch:
                    self._send_error(404, "NOT_FOUND", "channel_not_found")
                    return
                if port_id not in ch["ports"]:
                    self._send_error(400, "INVALID_ARGUMENT", "invalid_port_id")
                    return
                target = next((p for p in ch["profiles"] if p["iccid"] == iccid), None)
                if not target:
                    self._send_error(404, "NOT_FOUND", "profile_not_found")
                    return
                for p in ch["profiles"]:
                    if p is not target and p["profileState"] == "enabled" and p.get("portId", p.get("port", 0)) == port_id:
                        p["profileState"] = "disabled"
                target["profileState"] = "enabled"
                target["portId"] = port_id
                target["port"] = port_id
                state.append_apdu(ch, "BF31", "80E2110010BF31...", "BF31038001009000")
                state.add_notification(ch, "enable", iccid)
                state.bus.publish("euicc.profiles.changed", {"channelId": cid, "iccid": iccid, "action": "enable"})
            self._send_json(200, {"iccid": iccid, "profileState": "enabled", "portId": port_id, "port": port_id})
            return

        m = re.fullmatch(r"/api/v1/euicc/channels/([^/]+)/profiles/([^/]+)/disable", path)
        if method == "POST" and m:
            cid, iccid = urllib.parse.unquote(m.group(1)), urllib.parse.unquote(m.group(2))
            body = self._read_json_object()
            force = self._opt_bool(body, "force", False)
            _ = self._opt_bool(body, "refreshFlag", True)
            with state.lock:
                ch = state.channels.get(cid)
                if not ch:
                    self._send_error(404, "NOT_FOUND", "channel_not_found")
                    return
                target = next((p for p in ch["profiles"] if p["iccid"] == iccid), None)
                if not target:
                    self._send_error(404, "NOT_FOUND", "profile_not_found")
                    return
                ppr1 = bool(target.get("policyRules", {}).get("ppr1DisableDisallowed", target.get("profilePolicyRules", {}).get("ppr1", False)))
                if ppr1 and not force:
                    self._send_error(403, "PPR_DISALLOWED", "disallowed_by_policy_ppr1")
                    return
                if target["profileState"] != "enabled":
                    self._send_error(409, "CONFLICT", "profile_not_enabled")
                    return
                enabled_op = [
                    p
                    for p in ch["profiles"]
                    if p["profileState"] == "enabled" and p["profileClass"] == "operational"
                ]
                if len(enabled_op) <= 1 and target in enabled_op and not force:
                    self._send_error(409, "CONFLICT", "cannot_disable_last_operational_profile")
                    return
                target["profileState"] = "disabled"
                state.append_apdu(ch, "BF32", "80E2110010BF32...", "BF32038001009000")
                state.add_notification(ch, "disable", iccid)
                state.bus.publish("euicc.profiles.changed", {"channelId": cid, "iccid": iccid, "action": "disable"})
            self._send_json(200, {"iccid": iccid, "profileState": "disabled"})
            return

        m = re.fullmatch(r"/api/v1/euicc/channels/([^/]+)/profiles/([^/]+)", path)
        if method == "DELETE" and m:
            cid, iccid = urllib.parse.unquote(m.group(1)), urllib.parse.unquote(m.group(2))
            with state.lock:
                ch = state.channels.get(cid)
                if not ch:
                    self._send_error(404, "NOT_FOUND", "channel_not_found")
                    return
                idx = next((i for i, p in enumerate(ch["profiles"]) if p["iccid"] == iccid), None)
                if idx is None:
                    self._send_error(404, "NOT_FOUND", "profile_not_found")
                    return
                target = ch["profiles"][idx]
                if target["profileState"] != "disabled":
                    self._send_error(409, "CONFLICT", "profile_not_disabled")
                    return
                ppr2 = bool(target.get("policyRules", {}).get("ppr2DeleteDisallowed", target.get("profilePolicyRules", {}).get("ppr2", False)))
                if ppr2:
                    self._send_error(403, "PPR_DISALLOWED", "disallowed_by_policy_ppr2")
                    return
                ch["profiles"].pop(idx)
                ext = ch["euiccInfo2"]["extCardResource"]
                ext["installedApplication"] = max(0, ext["installedApplication"] - 1)
                ext["freeNonVolatileMemory"] += 32768
                state.append_apdu(ch, "BF33", "80E2110010BF33...", "BF33038001009000")
                state.add_notification(ch, "delete", iccid)
                state.bus.publish("euicc.profiles.changed", {"channelId": cid, "iccid": iccid, "action": "delete"})
            self._send_json(200, {"deleted": True, "iccid": iccid})
            return

        m = re.fullmatch(r"/api/v1/euicc/channels/([^/]+)/profiles/([^/]+)/nickname", path)
        if method == "PATCH" and m:
            cid, iccid = urllib.parse.unquote(m.group(1)), urllib.parse.unquote(m.group(2))
            body = self._read_json_object()
            nickname = self._opt_str(body, "nickname", "")
            if len(nickname.encode("utf-8")) > 64:
                self._send_error(400, "INVALID_ARGUMENT", "nickname exceeds 64 UTF-8 bytes")
                return
            with state.lock:
                ch = state.channels.get(cid)
                if not ch:
                    self._send_error(404, "NOT_FOUND", "channel_not_found")
                    return
                target = next((p for p in ch["profiles"] if p["iccid"] == iccid), None)
                if not target:
                    self._send_error(404, "NOT_FOUND", "profile_not_found")
                    return
                target["profileNickname"] = nickname
                state.append_apdu(ch, "BF29", "80E2110010BF29...", "BF29038001009000")
                state.bus.publish("euicc.profiles.changed", {"channelId": cid, "iccid": iccid, "action": "nickname"})
            self._send_json(200, {"iccid": iccid, "nickname": nickname})
            return

        m = re.fullmatch(r"/api/v1/euicc/channels/([^/]+)/notifications", path)
        if method == "GET" and m:
            cid = urllib.parse.unquote(m.group(1))
            op_filter = q1("op")
            with state.lock:
                ch = state.channels.get(cid)
                if not ch:
                    self._send_error(404, "NOT_FOUND", "channel_not_found")
                    return
                notifs = [
                    n
                    for n in ch["notifications"]
                    if not op_filter or n["profileManagementOperation"] == op_filter
                ]
            self._send_json(200, {"notifications": notifs, "items": notifs})
            return

        m = re.fullmatch(r"/api/v1/euicc/channels/([^/]+)/notifications/process-all", path)
        if method == "POST" and m:
            cid = urllib.parse.unquote(m.group(1))
            body = self._read_json_object()
            remove_after = self._opt_bool(body, "removeAfter", True)
            with state.lock:
                ch = state.channels.get(cid)
                if not ch:
                    self._send_error(404, "NOT_FOUND", "channel_not_found")
                    return
                results = [
                    {"seqNumber": n["seqNumber"], "success": True, "removed": remove_after}
                    for n in ch["notifications"]
                ]
                processed = len(results)
                removed_cnt = processed if remove_after else 0
                if remove_after:
                    ch["notifications"].clear()
                state.append_apdu(ch, "BF2B", "80E2110003BF2B00", "BF2B049000")
                state.bus.publish("euicc.notifications.changed", {"channelId": cid, "action": "process_all", "count": len(ch["notifications"])})
            self._send_json(
                200,
                {
                    "total": processed,
                    "succeeded": processed,
                    "failed": 0,
                    "removed": removed_cnt,
                    "results": results,
                    "processed": processed,
                    "remaining": len(ch["notifications"]),
                },
            )
            return

        m = re.fullmatch(r"/api/v1/euicc/channels/([^/]+)/notifications/([0-9]+)/process", path)
        if method == "POST" and m:
            cid, seq = urllib.parse.unquote(m.group(1)), int(m.group(2))
            body = self._read_json_object()
            remove_after = self._opt_bool(body, "removeAfter", True)
            with state.lock:
                ch = state.channels.get(cid)
                if not ch:
                    self._send_error(404, "NOT_FOUND", "channel_not_found")
                    return
                idx = next((i for i, n in enumerate(ch["notifications"]) if n["seqNumber"] == seq), None)
                if idx is None:
                    self._send_error(404, "NOT_FOUND", "notification_not_found")
                    return
                if remove_after:
                    ch["notifications"].pop(idx)
                    state.append_apdu(ch, "BF30", "80E2110004BF30...", "BF30038001009000")
                state.bus.publish("euicc.notifications.changed", {"channelId": cid, "action": "process", "seqNumber": seq, "count": len(ch["notifications"])})
            self._send_json(200, {"seqNumber": seq, "processed": True, "removed": remove_after})
            return

        m = re.fullmatch(r"/api/v1/euicc/channels/([^/]+)/notifications/([0-9]+)", path)
        if method == "DELETE" and m:
            cid, seq = urllib.parse.unquote(m.group(1)), int(m.group(2))
            with state.lock:
                ch = state.channels.get(cid)
                if not ch:
                    self._send_error(404, "NOT_FOUND", "channel_not_found")
                    return
                idx = next((i for i, n in enumerate(ch["notifications"]) if n["seqNumber"] == seq), None)
                if idx is None:
                    self._send_error(404, "NOT_FOUND", "notification_not_found")
                    return
                ch["notifications"].pop(idx)
                state.append_apdu(ch, "BF30", "80E2110004BF30...", "BF30038001009000")
                state.bus.publish("euicc.notifications.changed", {"channelId": cid, "action": "delete", "seqNumber": seq, "count": len(ch["notifications"])})
            self._send_json(200, {"deleted": True, "seqNumber": seq})
            return

        m = re.fullmatch(r"/api/v1/euicc/channels/([^/]+)/memory-reset", path)
        if method == "POST" and m:
            cid = urllib.parse.unquote(m.group(1))
            body = self._read_json_object()
            suffix = self._opt_str(body, "confirmEidSuffix", "").strip()
            opts = body.get("resetOptions")
            if opts is None:
                del_op, del_test, reset_dp = True, False, False
            elif isinstance(opts, int) and not isinstance(opts, bool):
                del_op = bool(opts & 1)
                del_test = bool(opts & 2)
                reset_dp = bool(opts & 4)
            elif isinstance(opts, dict):
                del_op = self._opt_bool(opts, "deleteOperationalProfiles", True)
                del_test = self._opt_bool(opts, "deleteFieldLoadedTestProfiles", False)
                if "resetDefaultSmdpAddress" in opts:
                    reset_dp = self._opt_bool(opts, "resetDefaultSmdpAddress", False)
                else:
                    reset_dp = self._opt_bool(opts, "resetDefaultSMDPAddress", False)
            else:
                raise ValueError("invalid_field_type: resetOptions must be an integer bitmask or object")
            with state.lock:
                ch = state.channels.get(cid)
                if not ch:
                    self._send_error(404, "NOT_FOUND", "channel_not_found")
                    return
                if len(suffix) < 4 or not ch["eid"].endswith(suffix):
                    self._send_error(403, "FORBIDDEN", "eid_confirmation_mismatch")
                    return
                kept = []
                for p in ch["profiles"]:
                    if p["profileClass"] == "operational" and del_op:
                        continue
                    if p["profileClass"] == "test" and del_test:
                        continue
                    kept.append(p)
                removed_count = len(ch["profiles"]) - len(kept)
                ch["profiles"] = kept
                if reset_dp:
                    ch["defaultDpAddress"] = ""
                ext = ch["euiccInfo2"]["extCardResource"]
                ext["installedApplication"] = len(kept)
                ext["freeNonVolatileMemory"] += removed_count * 32768
                state.append_apdu(ch, "BF34", "80E2110005BF34...", "BF34038001009000")
                state.bus.publish("euicc.profiles.changed", {"channelId": cid, "action": "memory_reset"})
            self._send_json(200, {"reset": True, "removedProfiles": removed_count})
            return

        m = re.fullmatch(r"/api/v1/euicc/channels/([^/]+)/apdu-log", path)
        if method == "GET" and m:
            cid = urllib.parse.unquote(m.group(1))
            limit = self._query_int(q1("limit"), "limit", 200, min_val=0)
            with state.lock:
                ch = state.channels.get(cid)
                if not ch:
                    self._send_error(404, "NOT_FOUND", "channel_not_found")
                    return
                entries = [] if limit == 0 else ch["apduLog"][-limit:]
            self._send_json(200, {"channelId": cid, "entries": entries, "items": entries})
            return

        m = re.fullmatch(r"/api/v1/euicc/channels/([^/]+)/diagnostics/export", path)
        if method == "GET" and m:
            cid = urllib.parse.unquote(m.group(1))
            with state.lock:
                ch = state.channels.get(cid)
                if not ch:
                    self._send_error(404, "NOT_FOUND", "channel_not_found")
                    return
                bundle = {
                    "generatedAt": _iso_now(),
                    "exportedAt": _iso_now(),
                    "channelId": cid,
                    "eid": ch["eid"],
                    "atr": ch["atr"],
                    "driver": ch["driver"],
                    "channel": {
                        "channelId": ch["channelId"],
                        "label": ch["label"],
                        "driver": ch["driver"],
                        "slotId": ch["slotId"],
                        "portId": ch.get("portId", 0),
                        "isInternal": ch["isInternal"],
                        "isRemovable": ch["isRemovable"],
                        "mepSupported": ch["mepSupported"],
                        "eid": ch["eid"],
                        "atr": ch["atr"],
                        "available": True,
                    },
                    "chipInfo": {
                        "channelId": cid,
                        "eid": ch["eid"],
                        "atr": ch["atr"],
                        "defaultDpAddress": ch["defaultDpAddress"],
                        "rootDsAddress": ch["rootDsAddress"],
                        "euiccInfo1": ch["euiccInfo1"],
                        "euiccInfo2": ch["euiccInfo2"],
                    },
                    "euiccInfo2": ch["euiccInfo2"],
                    "profiles": ch["profiles"],
                    "notifications": ch["notifications"],
                    "apduLog": ch["apduLog"],
                    "compatibility": [
                        {
                            "driver": ch["driver"],
                            "target": ch["label"],
                            "available": True,
                            "supported": True,
                            "channelId": cid,
                            "eid": ch["eid"],
                        }
                    ],
                }
            self._send_json(200, bundle)
            return

        # ------------------------------------------------------------------
        # SMS endpoints
        # ------------------------------------------------------------------
        if method == "GET" and path == "/api/v1/sms/push/wecom/status":
            with state.lock:
                self._send_json(200, state.wecom_status_snapshot())
            return

        if method == "POST" and path == "/api/v1/sms/push/wecom/test":
            body = self._read_json_object()
            with state.lock:
                effective = dict(state.wecom_cfg)
                effective["mentionedList"] = list(state.wecom_cfg.get("mentionedList") or [])
                effective["mentionedMobileList"] = list(state.wecom_cfg.get("mentionedMobileList") or [])
            if "webhookUrl" in body and body["webhookUrl"] is not None:
                if not isinstance(body["webhookUrl"], str):
                    self._send_error(400, "INVALID_ARGUMENT", "webhookUrl must be a string")
                    return
                if body["webhookUrl"].strip():
                    effective["webhookUrl"] = body["webhookUrl"].strip()
            if "msgType" in body and body["msgType"] is not None:
                if not isinstance(body["msgType"], str):
                    self._send_error(400, "INVALID_ARGUMENT", "msgType must be a string")
                    return
                if body["msgType"].strip():
                    effective["msgType"] = body["msgType"].strip().lower()
            if "deviceName" in body and body["deviceName"] is not None:
                if not isinstance(body["deviceName"], str):
                    self._send_error(400, "INVALID_ARGUMENT", "deviceName must be a string")
                    return
                effective["deviceName"] = body["deviceName"].strip()
            for list_key in ("mentionedList", "mentionedMobileList"):
                if list_key in body and body[list_key] is not None:
                    if not isinstance(body[list_key], list) or not all(isinstance(x, str) for x in body[list_key]):
                        self._send_error(400, "INVALID_ARGUMENT", f"{list_key} must be an array of strings")
                        return
                    effective[list_key] = _clean_str_list(body[list_key])
            if not effective.get("msgType"):
                effective["msgType"] = "markdown"
            if effective["msgType"] not in ("markdown", "text"):
                self._send_error(400, "INVALID_ARGUMENT", f"invalid msgType {effective['msgType']!r}")
                return
            url_s = str(effective.get("webhookUrl") or "").strip()
            if not url_s:
                self._send_error(400, "INVALID_ARGUMENT", "wecomPush.webhookUrl is required to send a test message")
                return
            url_err = _validate_wecom_webhook_url(url_s)
            if url_err:
                self._send_error(400, "INVALID_ARGUMENT", url_err)
                return
            payload = _build_wecom_test_payload(effective)
            errcode, errmsg, latency_ms, post_err = _post_wecom_webhook(url_s, payload, timeout=5.0)
            if post_err is not None:
                self._send_error(503, "SERVICE_UNAVAILABLE", post_err)
                return
            self._send_json(
                200,
                {
                    "ok": True,
                    "errcode": errcode,
                    "errmsg": errmsg or "ok",
                    "latencyMs": latency_ms,
                },
            )
            return

        if method == "GET" and path == "/api/v1/sms/sims":
            with state.lock:
                sims_copy = list(state.sms_sims)
                self._send_json(200, {"sims": sims_copy, "items": sims_copy})
            return

        if method == "POST" and path == "/api/v1/sms/segments/preview":
            body = self._read_json_object()
            text = self._opt_str(body, "body", "")
            self._send_json(200, _compute_sms_segments(text))
            return

        if method == "GET" and path == "/api/v1/sms/conversations":
            q_str = (q1("q") or "").lower()
            sub_filter = q1("subId")
            limit = self._query_int(q1("limit"), "limit", 50, min_val=0)
            offset = self._query_int(q1("offset"), "offset", 0, min_val=0)
            with state.lock:
                threads: dict[int, list[dict[str, Any]]] = {}
                for msg in state.sms_messages:
                    if sub_filter is not None and str(msg["subId"]) != sub_filter:
                        continue
                    threads.setdefault(msg["threadId"], []).append(msg)
                convs = []
                for tid, msgs in threads.items():
                    msgs_sorted = sorted(msgs, key=lambda x: x["date"], reverse=True)
                    latest = msgs_sorted[0]
                    if q_str and q_str not in latest["address"].lower() and not any(
                        q_str in m["body"].lower() for m in msgs_sorted
                    ):
                        continue
                    convs.append(
                        {
                            "threadId": tid,
                            "address": latest["address"],
                            "snippet": latest["body"][:80],
                            "date": latest["date"],
                            "messageCount": len(msgs_sorted),
                            "unreadCount": sum(1 for m in msgs_sorted if not m["read"]),
                            "subId": latest["subId"],
                        }
                    )
                convs.sort(key=lambda c: c["date"], reverse=True)
                page = convs[offset : offset + limit]
                self._send_json(
                    200,
                    {"items": page, "conversations": page, "total": len(convs), "limit": limit, "offset": offset},
                )
            return

        m = re.fullmatch(r"/api/v1/sms/threads/([0-9]+)", path)
        if method == "GET" and m:
            tid = int(m.group(1))
            limit = self._query_int(q1("limit"), "limit", 50, min_val=0)
            offset = self._query_int(q1("offset"), "offset", 0, min_val=0)
            with state.lock:
                msgs = sorted(
                    [msg for msg in state.sms_messages if msg["threadId"] == tid],
                    key=lambda x: x["date"],
                )
                if not msgs:
                    self._send_error(404, "NOT_FOUND", "thread_not_found")
                    return
                page = msgs[offset : offset + limit]
                self._send_json(
                    200,
                    {"threadId": tid, "items": page, "messages": page, "total": len(msgs), "limit": limit, "offset": offset},
                )
            return

        if method == "GET" and path == "/api/v1/sms/messages":
            box = q1("box", "all") or "all"
            sub_filter = q1("subId")
            read_filter = q1("read")
            q_str = (q1("q") or "").lower()
            limit = self._query_int(q1("limit"), "limit", 50, min_val=0)
            offset = self._query_int(q1("offset"), "offset", 0, min_val=0)
            with state.lock:
                matched = []
                for msg in sorted(state.sms_messages, key=lambda x: x["date"], reverse=True):
                    if box != "all" and msg["box"] != box:
                        continue
                    if sub_filter is not None and str(msg["subId"]) != sub_filter:
                        continue
                    if read_filter is not None:
                        want_read = read_filter.lower() in ("1", "true")
                        if bool(msg["read"]) != want_read:
                            continue
                    if q_str and q_str not in msg["body"].lower() and q_str not in msg["address"].lower():
                        continue
                    matched.append(msg)
                page = matched[offset : offset + limit]
                self._send_json(
                    200,
                    {"items": page, "messages": page, "total": len(matched), "limit": limit, "offset": offset},
                )
            return

        if method == "POST" and path == "/api/v1/sms/send":
            body = self._read_json_object()
            to = self._opt_str(body, "to", "").strip()
            msg_body = self._opt_str(body, "body", "")
            sub_id = self._opt_int(body, "subId", 1)
            delivery_report = self._opt_bool(body, "requestDeliveryReport", False)
            if not to or not msg_body:
                self._send_json(400, {"error": "to and body are required"})
                return
            with state.lock:
                if not any(s["subId"] == sub_id for s in state.sms_sims):
                    self._send_json(400, {"error": f"unknown subId {sub_id}"})
                    return
                existing_tid = next((m["threadId"] for m in state.sms_messages if m["address"] == to), None)
                if existing_tid is None:
                    existing_tid = state.next_thread_id
                    state.next_thread_id += 1
                mid = state.next_sms_id
                state.next_sms_id += 1
                now_ms = int(time.time() * 1000)
                seg_info = _compute_sms_segments(msg_body)
                msg = {
                    "id": mid,
                    "threadId": existing_tid,
                    "address": to,
                    "date": now_ms,
                    "dateSent": now_ms,
                    "read": True,
                    "seen": True,
                    "type": 2,
                    "box": "sent",
                    "status": 0 if delivery_report else -1,
                    "body": msg_body,
                    "subId": sub_id,
                    "segmentCount": seg_info["segmentCount"],
                    "encoding": seg_info["encoding"],
                }
                state.sms_messages.append(msg)
                state.bus.publish("sms.status", {"messageId": mid, "status": "sending"})
                state.bus.publish("sms.status", {"messageId": mid, "status": "sent"})
                if delivery_report:
                    state.bus.publish("sms.status", {"messageId": mid, "status": "delivered"})
            self._send_json(200, msg)
            return

        m = re.fullmatch(r"/api/v1/sms/messages/([0-9]+)/read", path)
        if method == "PATCH" and m:
            mid = int(m.group(1))
            body = self._read_json_object()
            read_flag = self._opt_bool(body, "read", True)
            with state.lock:
                msg = next((x for x in state.sms_messages if x["id"] == mid), None)
                if not msg:
                    self._send_json(404, {"error": "message_not_found"})
                    return
                msg["read"] = read_flag
                msg["seen"] = True
            self._send_json(200, msg)
            return

        m = re.fullmatch(r"/api/v1/sms/threads/([0-9]+)/read", path)
        if method == "PATCH" and m:
            tid = int(m.group(1))
            body = self._read_json_object()
            read_flag = self._opt_bool(body, "read", True)
            with state.lock:
                matched = [x for x in state.sms_messages if x["threadId"] == tid]
                if not matched:
                    self._send_json(404, {"error": "thread_not_found"})
                    return
                for x in matched:
                    x["read"] = read_flag
                    x["seen"] = True
            self._send_json(200, {"threadId": tid, "updated": len(matched), "read": read_flag})
            return

        m = re.fullmatch(r"/api/v1/sms/messages/([0-9]+)", path)
        if method == "DELETE" and m:
            mid = int(m.group(1))
            with state.lock:
                idx = next((i for i, x in enumerate(state.sms_messages) if x["id"] == mid), None)
                if idx is None:
                    self._send_json(404, {"error": "message_not_found"})
                    return
                state.sms_messages.pop(idx)
            self._send_json(200, {"deleted": True, "id": mid})
            return

        m = re.fullmatch(r"/api/v1/sms/threads/([0-9]+)", path)
        if method == "DELETE" and m:
            tid = int(m.group(1))
            with state.lock:
                before = len(state.sms_messages)
                state.sms_messages = [x for x in state.sms_messages if x["threadId"] != tid]
                deleted_count = before - len(state.sms_messages)
                if deleted_count == 0:
                    self._send_json(404, {"error": "thread_not_found"})
                    return
            self._send_json(200, {"deleted": deleted_count, "threadId": tid})
            return

        # ------------------------------------------------------------------
        # Calls & Voice Audio endpoints
        # ------------------------------------------------------------------
        if method == "GET" and path == "/api/v1/calls/active":
            with state.lock:
                calls = [c for c in state.active_calls.values() if c["state"] != "DISCONNECTED"]
            self._send_json(200, {"calls": calls, "items": calls})
            return

        if method == "GET" and path == "/api/v1/calls/history":
            type_f = q1("type")
            sub_f = q1("subId")
            q_str = (q1("q") or "").lower()
            limit = self._query_int(q1("limit"), "limit", 50, min_val=0)
            offset = self._query_int(q1("offset"), "offset", 0, min_val=0)
            with state.lock:
                matched = []
                for h in sorted(state.call_history, key=lambda x: x["date"], reverse=True):
                    if type_f is not None and str(h["type"]) != type_f and h.get("typeLabel") != type_f:
                        continue
                    if sub_f is not None and str(h["subId"]) != sub_f:
                        continue
                    if q_str and q_str not in h["number"].lower() and q_str not in h.get("name", "").lower():
                        continue
                    matched.append(h)
                page = matched[offset : offset + limit]
                self._send_json(
                    200,
                    {"items": page, "history": page, "total": len(matched), "limit": limit, "offset": offset},
                )
            return

        m = re.fullmatch(r"/api/v1/calls/history/([0-9]+)", path)
        if method == "DELETE" and m:
            hid = int(m.group(1))
            with state.lock:
                idx = next((i for i, h in enumerate(state.call_history) if h["id"] == hid), None)
                if idx is None:
                    self._send_error(404, "NOT_FOUND", "history_entry_not_found")
                    return
                state.call_history.pop(idx)
            self._send_json(200, {"deleted": True, "id": hid})
            return

        if method == "GET" and path == "/api/v1/calls/audio/capabilities":
            with state.lock:
                self._send_json(200, state.audio_capabilities())
            return

        if method == "POST" and path == "/api/v1/calls/dial":
            body = self._read_json_object()
            number = self._opt_str(body, "number", "").strip()
            sub_id = self._opt_int(body, "subId", 1)
            if not number or not re.fullmatch(r"[0-9+*#,;]+", number):
                self._send_error(400, "INVALID_ARGUMENT", "invalid phone number")
                return
            with state.lock:
                if not any(s["subId"] == sub_id for s in state.sms_sims):
                    self._send_error(400, "INVALID_ARGUMENT", f"unknown subId {sub_id}")
                    return
                call_id = f"call_{state.next_call_seq}"
                state.next_call_seq += 1
                now_ms = int(time.time() * 1000)
                call = {
                    "callId": call_id,
                    "direction": "outgoing",
                    "number": number,
                    "contactName": "",
                    "state": "DIALING_OUTGOING",
                    "subId": sub_id,
                    "startedAt": _iso_now(),
                    "_startedMs": now_ms,
                    "_connectedMs": 0,
                    "connectedAt": None,
                    "endedAt": None,
                    "durationSec": 0,
                    "muted": False,
                    "speakerOn": False,
                    "onHold": False,
                    "dtmfSent": [],
                    "disconnectCause": "",
                }
                state.active_calls[call_id] = call
                pub_call = {k: v for k, v in call.items() if not k.startswith("_")}
                state.bus.publish("call.state", pub_call)
            self._send_json(200, pub_call)
            return

        m = re.fullmatch(r"/api/v1/calls/([^/]+)/answer", path)
        if method == "POST" and m:
            cid = urllib.parse.unquote(m.group(1))
            self._read_json_object()
            with state.lock:
                call = state.active_calls.get(cid)
                if not call:
                    self._send_error(404, "NOT_FOUND", "call_not_found")
                    return
                if call["state"] != "RINGING_INCOMING":
                    self._send_error(409, "CONFLICT", f"cannot answer call in state {call['state']}")
                    return
                call["state"] = "ACTIVE"
                call["_connectedMs"] = int(time.time() * 1000)
                call["connectedAt"] = _iso_now()
                pub_call = {k: v for k, v in call.items() if not k.startswith("_")}
                state.bus.publish("call.state", pub_call)
            self._send_json(200, pub_call)
            return

        m = re.fullmatch(r"/api/v1/calls/([^/]+)/hangup", path)
        if method == "POST" and m:
            cid = urllib.parse.unquote(m.group(1))
            self._read_json_object()
            with state.lock:
                call = state.active_calls.get(cid)
                if not call:
                    self._send_error(404, "NOT_FOUND", "call_not_found")
                    return
                if call["state"] != "DISCONNECTED":
                    was_connected = bool(call.get("_connectedMs"))
                    was_incoming = call["direction"] == "incoming"
                    call["state"] = "DISCONNECTED"
                    now_ms = int(time.time() * 1000)
                    call["endedAt"] = _iso_now()
                    if was_connected:
                        call["durationSec"] = max(1, (now_ms - call["_connectedMs"]) // 1000)
                    call["disconnectCause"] = "LOCAL_HANGUP"
                    hid = state.next_history_id
                    state.next_history_id += 1
                    htype = (5 if not was_connected else 1) if was_incoming else 2
                    hlabel = ("rejected" if not was_connected else "incoming") if was_incoming else "outgoing"
                    state.call_history.append(
                        {
                            "id": hid,
                            "number": call["number"],
                            "type": htype,
                            "typeLabel": hlabel,
                            "date": call.get("_startedMs", now_ms),
                            "duration": call["durationSec"],
                            "new": False,
                            "subId": call["subId"],
                            "name": call["contactName"],
                        }
                    )
                    pub_call = {k: v for k, v in call.items() if not k.startswith("_")}
                    state.bus.publish("call.state", pub_call)
                    state.bus.publish("call.history.changed", {"id": hid})
                else:
                    pub_call = {k: v for k, v in call.items() if not k.startswith("_")}
            self._send_json(200, pub_call)
            return

        m = re.fullmatch(r"/api/v1/calls/([^/]+)/dtmf", path)
        if method == "POST" and m:
            cid = urllib.parse.unquote(m.group(1))
            body = self._read_json_object()
            digit = self._opt_str(body, "digit", "")
            if not re.fullmatch(r"[0-9*#ABCDabcd]", digit):
                self._send_error(400, "INVALID_ARGUMENT", "invalid DTMF digit")
                return
            digit = digit.upper()
            with state.lock:
                call = state.active_calls.get(cid)
                if not call:
                    self._send_error(404, "NOT_FOUND", "call_not_found")
                    return
                if call["state"] != "ACTIVE":
                    self._send_error(409, "CONFLICT", f"DTMF requires ACTIVE state, got {call['state']}")
                    return
                call["dtmfSent"].append(digit)
            self._send_json(200, {"callId": cid, "digit": digit, "sent": True})
            return

        m = re.fullmatch(r"/api/v1/calls/([^/]+)/control", path)
        if method == "POST" and m:
            cid = urllib.parse.unquote(m.group(1))
            body = self._read_json_object()
            for bool_key in ("muted", "speakerOn", "onHold"):
                if bool_key in body and body[bool_key] is not None and not isinstance(body[bool_key], bool):
                    raise ValueError(f"invalid_field_type: {bool_key} must be a boolean")
            with state.lock:
                call = state.active_calls.get(cid)
                if not call:
                    self._send_error(404, "NOT_FOUND", "call_not_found")
                    return
                if call["state"] not in ("ACTIVE", "HOLDING"):
                    self._send_error(409, "CONFLICT", f"control requires ACTIVE/HOLDING state, got {call['state']}")
                    return
                if body.get("muted") is not None:
                    call["muted"] = body["muted"]
                if body.get("speakerOn") is not None:
                    call["speakerOn"] = body["speakerOn"]
                if body.get("onHold") is not None:
                    hold = body["onHold"]
                    call["onHold"] = hold
                    call["state"] = "HOLDING" if hold else "ACTIVE"
                pub_call = {k: v for k, v in call.items() if not k.startswith("_")}
                state.bus.publish("call.state", pub_call)
            self._send_json(200, pub_call)
            return

        # ------------------------------------------------------------------
        # Mock control endpoints (--mock ONLY)
        # ------------------------------------------------------------------
        if path.startswith("/api/v1/mock/"):
            if not state.mock_mode:
                self._send_error(404, "NOT_FOUND", "mock_disabled")
                return

            if method == "POST" and path == "/api/v1/mock/sms/receive":
                body = self._read_json_object()
                from_addr = self._opt_str(body, "from", "").strip()
                msg_body = self._opt_str(body, "body", "")
                sub_id = self._opt_int(body, "subId", 1)
                if not from_addr:
                    self._send_error(400, "INVALID_ARGUMENT", "from is required")
                    return
                with state.lock:
                    tid = next((x["threadId"] for x in state.sms_messages if x["address"] == from_addr), None)
                    if tid is None:
                        tid = state.next_thread_id
                        state.next_thread_id += 1
                    mid = state.next_sms_id
                    state.next_sms_id += 1
                    now_ms = int(time.time() * 1000)
                    msg = {
                        "id": mid,
                        "threadId": tid,
                        "address": from_addr,
                        "date": now_ms,
                        "dateSent": now_ms,
                        "read": False,
                        "seen": False,
                        "type": 1,
                        "box": "inbox",
                        "status": -1,
                        "body": msg_body,
                        "subId": sub_id,
                        "locked": False,
                    }
                    state.sms_messages.append(msg)
                    state.bus.publish("sms.received", dict(msg))
                state.dispatch_wecom_sms_async(dict(msg))
                self._send_json(200, msg)
                return

            if method == "POST" and path == "/api/v1/mock/calls/incoming":
                body = self._read_json_object()
                number = self._opt_str(body, "number", "").strip()
                sub_id = self._opt_int(body, "subId", 1)
                if not number:
                    self._send_error(400, "INVALID_ARGUMENT", "number is required")
                    return
                with state.lock:
                    call_id = f"call_{state.next_call_seq}"
                    state.next_call_seq += 1
                    now_ms = int(time.time() * 1000)
                    call = {
                        "callId": call_id,
                        "direction": "incoming",
                        "number": number,
                        "contactName": "",
                        "state": "RINGING_INCOMING",
                        "subId": sub_id,
                        "startedAt": _iso_now(),
                        "_startedMs": now_ms,
                        "_connectedMs": 0,
                        "connectedAt": None,
                        "endedAt": None,
                        "durationSec": 0,
                        "muted": False,
                        "speakerOn": False,
                        "onHold": False,
                        "dtmfSent": [],
                        "disconnectCause": "",
                    }
                    state.active_calls[call_id] = call
                    pub_call = {k: v for k, v in call.items() if not k.startswith("_")}
                    state.bus.publish("call.incoming", pub_call)
                    state.bus.publish("call.state", pub_call)
                self._send_json(200, pub_call)
                return

            m = re.fullmatch(r"/api/v1/mock/calls/([^/]+)/remote-answer", path)
            if method == "POST" and m:
                cid = urllib.parse.unquote(m.group(1))
                self._read_json_object()
                with state.lock:
                    call = state.active_calls.get(cid)
                    if not call:
                        self._send_error(404, "NOT_FOUND", "call_not_found")
                        return
                    call["state"] = "ACTIVE"
                    call["_connectedMs"] = int(time.time() * 1000)
                    call["connectedAt"] = _iso_now()
                    pub_call = {k: v for k, v in call.items() if not k.startswith("_")}
                    state.bus.publish("call.state", pub_call)
                self._send_json(200, pub_call)
                return

            m = re.fullmatch(r"/api/v1/mock/calls/([^/]+)/remote-hangup", path)
            if method == "POST" and m:
                cid = urllib.parse.unquote(m.group(1))
                self._read_json_object()
                with state.lock:
                    call = state.active_calls.get(cid)
                    if not call:
                        self._send_error(404, "NOT_FOUND", "call_not_found")
                        return
                    if call["state"] != "DISCONNECTED":
                        was_connected = bool(call.get("_connectedMs"))
                        was_incoming = call["direction"] == "incoming"
                        call["state"] = "DISCONNECTED"
                        now_ms = int(time.time() * 1000)
                        call["endedAt"] = _iso_now()
                        if was_connected:
                            call["durationSec"] = max(1, (now_ms - call["_connectedMs"]) // 1000)
                        call["disconnectCause"] = "REMOTE_HANGUP"
                        hid = state.next_history_id
                        state.next_history_id += 1
                        htype = (3 if not was_connected else 1) if was_incoming else 2
                        hlabel = ("missed" if not was_connected else "incoming") if was_incoming else "outgoing"
                        state.call_history.append(
                            {
                                "id": hid,
                                "number": call["number"],
                                "type": htype,
                                "typeLabel": hlabel,
                                "date": call.get("_startedMs", now_ms),
                                "duration": call["durationSec"],
                                "new": htype == 3,
                                "subId": call["subId"],
                                "name": call["contactName"],
                            }
                        )
                        pub_call = {k: v for k, v in call.items() if not k.startswith("_")}
                        state.bus.publish("call.state", pub_call)
                        state.bus.publish("call.history.changed", {"id": hid})
                    else:
                        pub_call = {k: v for k, v in call.items() if not k.startswith("_")}
                self._send_json(200, pub_call)
                return

        self._send_error(404, "NOT_FOUND", "not_found", path=path)

    def _handle_login(self) -> None:
        state = self.server.state
        body = self._read_json_object()
        password = self._opt_str(body, "password", "")
        ip = self._client_ip()
        now = time.time()

        with state.lock:
            auth_cfg = state.config["auth"]
            max_fail = int(auth_cfg.get("rateLimitMaxFailures", 5))
            window_sec = float(auth_cfg.get("rateLimitWindowSec", 60))
            lockout_sec = float(auth_cfg.get("rateLimitLockoutSec", 60))

            locked_until = state.login_lockouts.get(ip, 0.0)
            if locked_until > now:
                retry_after = max(1, int(locked_until - now + 0.999))
                self._send_error(
                    429,
                    "RATE_LIMITED",
                    f"too many failed login attempts; retry after {retry_after}s",
                    extra_headers={"Retry-After": str(retry_after)},
                    retryAfterSec=retry_after,
                    retryAfter=retry_after,
                )
                return

            salt = bytes.fromhex(auth_cfg["passwordSalt"])
            cand_hash = _hash_password(password, salt)
            if not hmac.compare_digest(cand_hash, auth_cfg["passwordHash"]):
                fails = [t for t in state.login_failures.get(ip, []) if now - t <= window_sec]
                fails.append(now)
                state.login_failures[ip] = fails
                if len(fails) >= max_fail:
                    state.login_lockouts[ip] = now + lockout_sec
                    state.login_failures[ip] = []
                self._send_error(401, "UNAUTHORIZED", "invalid_credentials")
                return

            state.login_failures.pop(ip, None)
            state.login_lockouts.pop(ip, None)
            sess, cookie_hdr = self._issue_session()

        self._send_json(
            200,
            {
                "token": sess["token"],
                "csrfToken": sess["csrfToken"],
                "expiresAt": sess["expiresAt"],
            },
            extra_headers={"Set-Cookie": cookie_hdr},
        )

    def _handle_local_exchange(self) -> None:
        # Strictly verify raw peer IP is loopback (never trust X-Forwarded-For!)
        peer_ip = self.client_address[0]
        if not _is_loopback_host(peer_ip):
            self._send_json(403, {"error": "loopback_only"})
            return

        state = self.server.state
        body = self._read_json_object()
        nonce = self._opt_str(body, "nonce", "").strip()
        if not nonce:
            self._send_json(401, {"error": "missing_nonce"})
            return

        nonce_file = state.config_path.parent / ".auth_nonces.json"
        lock_file = state.config_path.parent / ".auth_nonces.lock"
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        now = time.time()
        valid = False

        with lock_file.open("a+", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                records: list[dict[str, Any]] = []
                if nonce_file.is_file():
                    try:
                        records = json.loads(nonce_file.read_text(encoding="utf-8"))
                    except Exception:
                        records = []
                pruned = [r for r in records if float(r.get("expiresAt", 0)) > now]
                for rec in pruned:
                    if (
                        not rec.get("used", False)
                        and hmac.compare_digest(str(rec.get("nonce", "")), nonce)
                    ):
                        rec["used"] = True
                        valid = True
                        break
                tmp = nonce_file.with_suffix(".tmp")
                tmp.write_text(json.dumps(pruned), encoding="utf-8")
                os.replace(tmp, nonce_file)
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

        if not valid:
            self._send_json(401, {"error": "invalid_or_expired_nonce"})
            return

        with state.lock:
            sess, cookie_hdr = self._issue_session()

        self._send_json(
            200,
            {
                "token": sess["token"],
                "csrfToken": sess["csrfToken"],
                "expiresAt": sess["expiresAt"],
            },
            extra_headers={"Set-Cookie": cookie_hdr},
        )

    # ------------------------------------------------------------------
    # WebSocket & SSE helpers
    # ------------------------------------------------------------------
    def _upgrade_websocket(self) -> bool:
        ws_key = self.headers.get("Sec-WebSocket-Key")
        if not ws_key:
            self._send_json(400, {"error": "missing Sec-WebSocket-Key"})
            return False
        accept = base64.b64encode(
            hashlib.sha1((ws_key.strip() + _WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.wfile.flush()
        return True

    @staticmethod
    def _ws_send_frame(sock: socket.socket, send_lock: threading.Lock, opcode: int, payload: bytes) -> None:
        header = bytearray([0x80 | (opcode & 0x0F)])
        length = len(payload)
        if length < 126:
            header.append(length)
        elif length < 65536:
            header.append(126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(127)
            header.extend(struct.pack("!Q", length))
        with send_lock:
            sock.sendall(bytes(header) + payload)

    @staticmethod
    def _ws_recv_exact(sock: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise EOFError("WebSocket EOF")
            buf.extend(chunk)
        return bytes(buf)

    @classmethod
    def _ws_read_frame(cls, sock: socket.socket) -> tuple[bool, int, bytes]:
        b0, b1 = cls._ws_recv_exact(sock, 2)
        fin = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        length = b1 & 0x7F
        if length == 126:
            (length,) = struct.unpack("!H", cls._ws_recv_exact(sock, 2))
        elif length == 127:
            (length,) = struct.unpack("!Q", cls._ws_recv_exact(sock, 8))
        mask_key = cls._ws_recv_exact(sock, 4) if masked else b""
        payload = cls._ws_recv_exact(sock, length) if length > 0 else b""
        if masked:
            payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        return fin, opcode, payload

    def _handle_ws_events(self, session_id: str) -> None:
        state = self.server.state
        q, unsub = state.bus.subscribe()
        handle = _SessionStreamHandle(q=q)
        if not state.register_session_stream(session_id, handle):
            unsub()
            self._send_json(401, {"error": "unauthorized"})
            return

        sock = self.connection
        send_lock = threading.Lock()
        stop_evt = threading.Event()
        reader_thread: threading.Thread | None = None

        try:
            if not self._upgrade_websocket():
                return
            sock.settimeout(0.5)

            def reader() -> None:
                frag_op: int | None = None
                frag_buf = bytearray()
                try:
                    while (
                        not stop_evt.is_set()
                        and not handle.revoked.is_set()
                        and not self.server.shutting_down.is_set()
                    ):
                        try:
                            fin, op, payload = self._ws_read_frame(sock)
                        except socket.timeout:
                            continue
                        if op == 0x9:  # Ping -> Pong
                            self._ws_send_frame(sock, send_lock, 0xA, payload)
                        elif op == 0x8:  # Close
                            try:
                                self._ws_send_frame(sock, send_lock, 0x8, payload[:2])
                            except OSError:
                                pass
                            break
                        elif op == 0x0 and frag_op is not None:
                            frag_buf.extend(payload)
                            if fin:
                                frag_op = None
                                frag_buf.clear()
                        elif op in (0x1, 0x2):
                            if not fin:
                                frag_op = op
                                frag_buf = bytearray(payload)
                except Exception:
                    pass
                finally:
                    stop_evt.set()

            reader_thread = threading.Thread(target=reader, daemon=True)
            reader_thread.start()

            while (
                not stop_evt.is_set()
                and not handle.revoked.is_set()
                and not self.server.shutting_down.is_set()
            ):
                try:
                    evt = q.get(timeout=0.25)
                except queue.Empty:
                    if not state.is_session_active(session_id):
                        handle.revoke()
                        break
                    continue
                if (
                    evt is _STREAM_REVOKE
                    or handle.revoked.is_set()
                    or not state.is_session_active(session_id)
                ):
                    handle.revoke()
                    break
                self._ws_send_frame(sock, send_lock, 0x1, json.dumps(evt).encode("utf-8"))

            if handle.revoked.is_set():
                try:
                    self._ws_send_frame(
                        sock,
                        send_lock,
                        0x8,
                        struct.pack("!H", 1008) + b"session invalidated",
                    )
                except OSError:
                    pass
        except Exception:
            pass
        finally:
            stop_evt.set()
            state.unregister_session_stream(session_id, handle)
            unsub()
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            if reader_thread is not None and reader_thread.is_alive():
                reader_thread.join(timeout=0.5)
            self.close_connection = True

    def _handle_ws_audio(self, call_id: str, session_id: str) -> None:
        state = self.server.state
        with state.lock:
            if state.hal_voice_isolated():
                self._send_error(
                    501,
                    "HAL_VOICE_PATH_ISOLATED",
                    "voice audio path is hardware-isolated; signaling control only",
                    controlOnly=True,
                )
                return
            call = state.active_calls.get(call_id)
            if not call:
                self._send_error(404, "NOT_FOUND", "call_not_found")
                return
            if call["state"] == "DISCONNECTED":
                self._send_error(409, "CONFLICT", "call_disconnected")
                return

        wake_r, wake_w = os.pipe()
        os.set_blocking(wake_r, False)
        os.set_blocking(wake_w, False)
        handle = _SessionStreamHandle(wake_fd=wake_w)
        if not state.register_session_stream(session_id, handle):
            handle.close_wake_fd()
            for fd in (wake_r, wake_w):
                try:
                    os.close(fd)
                except OSError:
                    pass
            self._send_error(401, "UNAUTHORIZED", "unauthorized")
            return

        sock = self.connection
        send_lock = threading.Lock()
        try:
            if not self._upgrade_websocket():
                return
            sock.settimeout(0.5)
            connected_mono = time.monotonic()
            next_downlink = connected_mono + 0.12
            dl_seq = 0
            tone_pcm = struct.pack("<320h", *[(i % 16) * 250 for i in range(320)])

            while not handle.revoked.is_set() and not self.server.shutting_down.is_set():
                if not state.is_session_active(session_id):
                    handle.revoke()
                    break
                now_m = time.monotonic()
                if now_m >= next_downlink:
                    with state.lock:
                        cur_call = state.active_calls.get(call_id)
                        is_active = bool(cur_call and cur_call.get("state") == "ACTIVE")
                    if is_active:
                        dl_seq += 1
                        dl_ts = dl_seq * 20
                        dl_frame = struct.pack("<BII", 0x01, dl_seq, dl_ts) + tone_pcm
                        self._ws_send_frame(sock, send_lock, 0x2, dl_frame)
                    next_downlink = now_m + 0.08

                has_pending = isinstance(sock, ssl.SSLSocket) and sock.pending() > 0
                if not has_pending:
                    wait_sec = max(0.01, min(0.1, next_downlink - time.monotonic()))
                    readable, _, _ = select.select([sock, wake_r], [], [], wait_sec)
                    if wake_r in readable or handle.revoked.is_set():
                        handle.revoke()
                        break
                    if not readable:
                        continue
                try:
                    fin, op, payload = self._ws_read_frame(sock)
                except socket.timeout:
                    continue
                if op == 0x9:
                    self._ws_send_frame(sock, send_lock, 0xA, payload)
                elif op == 0x8:
                    try:
                        self._ws_send_frame(sock, send_lock, 0x8, payload[:2])
                    except OSError:
                        pass
                    break
                elif op == 0x2 and fin:
                    if len(payload) < 9:
                        self._ws_send_frame(sock, send_lock, 0x8, struct.pack("!H", 1002))
                        break
                    frame_type, seq, ts = struct.unpack("<BII", payload[:9])
                    pcm = payload[9:]
                    reply = struct.pack("<BII", frame_type, seq, ts) + pcm
                    self._ws_send_frame(sock, send_lock, 0x2, reply)

            if handle.revoked.is_set():
                try:
                    self._ws_send_frame(
                        sock,
                        send_lock,
                        0x8,
                        struct.pack("!H", 1008) + b"session invalidated",
                    )
                except OSError:
                    pass
        except Exception:
            pass
        finally:
            handle.close_wake_fd()
            state.unregister_session_stream(session_id, handle)
            for fd in (wake_r, wake_w):
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.close_connection = True

    def _handle_sse(self, session_id: str) -> None:
        state = self.server.state
        q, unsub = state.bus.subscribe()
        handle = _SessionStreamHandle(q=q)
        if not state.register_session_stream(session_id, handle):
            unsub()
            self._send_json(401, {"error": "unauthorized"})
            return

        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()

            while not handle.revoked.is_set() and not self.server.shutting_down.is_set():
                try:
                    evt = q.get(timeout=0.5)
                except queue.Empty:
                    if handle.revoked.is_set() or not state.is_session_active(session_id):
                        break
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    continue
                if (
                    evt is _STREAM_REVOKE
                    or handle.revoked.is_set()
                    or not state.is_session_active(session_id)
                ):
                    break
                chunk = (
                    f"event: {evt['topic']}\n"
                    f"id: {evt['seq']}\n"
                    f"data: {json.dumps(evt)}\n\n"
                ).encode("utf-8")
                self.wfile.write(chunk)
                self.wfile.flush()
        except Exception:
            pass
        finally:
            state.unregister_session_stream(session_id, handle)
            unsub()
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.close_connection = True


_SELF_CHECK_SPA_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Esim-Manager</title>
  <link rel="stylesheet" href="./assets/style.css" />
</head>
<body>
  <div id="app">
    <h1>Esim-Manager</h1>
    <div id="esim-section">eSIM Manager</div>
    <div id="sms-section">SMS Manager</div>
    <div id="calls-section">Call Control</div>
  </div>
  <script>
    window.__ESIM_BRIDGE__ = {
      hasKsu: typeof window.ksu !== 'undefined',
      loginEndpoint: '/api/v1/auth/login',
      localExchangeEndpoint: '/api/v1/auth/local-exchange',
      wsEndpoint: '/api/v1/ws'
    };
  </script>
  <script type="module" src="./assets/app.js"></script>
</body>
</html>
"""

_SELF_CHECK_SPA_CSS = """body { margin: 0; font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; }
#app { max-width: 1120px; margin: 0 auto; padding: 1.5rem; }
"""

_SELF_CHECK_SPA_JS = """(function () {
  window.__ESIM_SPA_LOADED__ = true;
  if (typeof window.ksu !== 'undefined' && typeof window.ksu.exec === 'function') {
    window.__ESIM_KSU_READY__ = true;
  }
})();
"""


class ThreadedSelfCheckServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[http.server.BaseHTTPRequestHandler],
        state: ServerState,
        is_tls: bool,
    ) -> None:
        self.state = state
        self.is_tls = is_tls
        self.shutting_down = threading.Event()
        super().__init__(server_address, handler_cls)


def _generate_auto_tls_certs(config_dir: Path) -> tuple[Path, Path]:
    config_dir.mkdir(parents=True, exist_ok=True)
    cert_path = config_dir / "auto_cert.pem"
    key_path = config_dir / "auto_key.pem"
    cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-days",
        "30",
        "-subj",
        "/CN=127.0.0.1",
        "-addext",
        "subjectAltName=IP:127.0.0.1,DNS:localhost",
        "-addext",
        "basicConstraints=CA:FALSE",
        "-addext",
        "keyUsage=digitalSignature,keyEncipherment",
        "-addext",
        "extendedKeyUsage=serverAuth",
        "-keyout",
        str(key_path),
        "-out",
        str(cert_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=15.0)
    if res.returncode != 0:
        raise RuntimeError(f"Auto-TLS openssl failed: {res.stderr.strip()}")
    return cert_path, key_path


def _parse_cli_args(argv: list[str]) -> dict[str, Any]:
    """Parse flags both before and after subcommand ('version' / 'auth-nonce')."""
    subcommand: str | None = None
    config_path = "/data/adb/esim_manager/config.json"
    listen: str | None = None
    mock = False
    bootstrap_password: str | None = None

    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("version", "auth-nonce") and subcommand is None:
            subcommand = arg
            i += 1
        elif arg == "--config" and i + 1 < len(argv):
            config_path = argv[i + 1]
            i += 2
        elif arg.startswith("--config="):
            config_path = arg.split("=", 1)[1]
            i += 1
        elif arg == "--listen" and i + 1 < len(argv):
            listen = argv[i + 1]
            i += 2
        elif arg.startswith("--listen="):
            listen = arg.split("=", 1)[1]
            i += 1
        elif arg == "--mock":
            mock = True
            i += 1
        elif arg == "--bootstrap-password" and i + 1 < len(argv):
            bootstrap_password = argv[i + 1]
            i += 2
        elif arg.startswith("--bootstrap-password="):
            bootstrap_password = arg.split("=", 1)[1]
            i += 1
        else:
            print(f"Unknown or incomplete CLI argument: {arg}", file=sys.stderr)
            sys.exit(2)

    return {
        "subcommand": subcommand,
        "config_path": Path(config_path),
        "listen": listen,
        "mock": mock,
        "bootstrap_password": bootstrap_password,
    }


def _cmd_auth_nonce(config_path: Path) -> int:
    cfg_dir = config_path.parent
    cfg_dir.mkdir(parents=True, exist_ok=True)
    nonce_file = cfg_dir / ".auth_nonces.json"
    lock_file = cfg_dir / ".auth_nonces.lock"
    nonce = secrets.token_urlsafe(32)
    now = time.time()
    entry = {"nonce": nonce, "expiresAt": now + 60.0, "used": False}

    with lock_file.open("a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            records: list[dict[str, Any]] = []
            if nonce_file.is_file():
                try:
                    records = json.loads(nonce_file.read_text(encoding="utf-8"))
                except Exception:
                    records = []
            pruned = [r for r in records if float(r.get("expiresAt", 0)) > now]
            pruned.append(entry)
            tmp = nonce_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(pruned), encoding="utf-8")
            os.replace(tmp, nonce_file)
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    print(nonce, flush=True)
    return 0


def _default_config() -> dict[str, Any]:
    return {
        "listen": "127.0.0.1:8765",
        "tls": {
            "enabled": False,
            "certPath": "",
            "keyPath": "",
            "autoSelfSigned": True,
        },
        "auth": {
            "passwordHash": "",
            "passwordSalt": "",
            "hmacSecret": "",
            "sessionTtlSec": 3600,
            "rateLimitMaxFailures": 5,
            "rateLimitWindowSec": 60,
            "rateLimitLockoutSec": 60,
        },
        "settings": {
            "listenAddr": "127.0.0.1:8765",
            "runtimeDir": "/data/adb/esim_manager",
            "bindAddress": "127.0.0.1",
            "port": 8765,
            "sessionTtlMinutes": 1440,
            "passwordInitialized": True,
            "tls": {"enabled": False, "certFile": "", "keyFile": "", "certPath": "", "keyPath": "", "autoSelfSigned": True},
            "autoSendNotifications": True,
            "autoDeleteNotificationsAfterSend": False,
            "autoDeleteAfterSend": False,
            "customIsdrAids": ["A0000005591010FFFFFFFF8900000100"],
            "uiPrefs": {"theme": "system", "language": "zh-CN", "locale": "zh-CN"},
            "audioConfig": {
                "enabled": False,
                "driver": "auto",
                "sampleRateHz": 16000,
                "channels": 1,
                "bitDepth": 16,
                "frameDurationMs": 20,
            },
        },
        "trustedProxies": [],
        "wecomPush": _default_wecom_config(),
        "mock": {
            "halVoicePathIsolated": False,
        },
    }


def _deep_merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    res = dict(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(res.get(k), dict):
            res[k] = _deep_merge(res[k], v)
        else:
            res[k] = v
    return res


def main(argv: list[str] | None = None) -> int:
    args = _parse_cli_args(sys.argv[1:] if argv is None else argv)
    sub = args["subcommand"]
    if sub == "version":
        print("esim-managerd 1.0.0-selfcheck (mock-capable)", flush=True)
        return 0
    if sub == "auth-nonce":
        return _cmd_auth_nonce(args["config_path"])

    config_path: Path = args["config_path"]
    cfg = _default_config()
    if config_path.is_file():
        loaded = json.loads(config_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            cfg = _deep_merge(cfg, loaded)

    # Support camelCase alias listenAddr
    listen_str = args["listen"] or cfg.get("listenAddr") or cfg.get("listen") or "127.0.0.1:8765"
    host, port = _parse_host_port(str(listen_str))
    cfg["listen"] = f"{host}:{port}"

    auth_cfg = cfg["auth"]
    if not auth_cfg.get("hmacSecret"):
        auth_cfg["hmacSecret"] = secrets.token_hex(32)

    if not auth_cfg.get("passwordHash"):
        if args["bootstrap_password"]:
            pw = args["bootstrap_password"]
        elif not _is_loopback_host(host):
            print(
                f"ERROR: Refusing to bind non-loopback address {host!r} without initialized password hash or --bootstrap-password",
                file=sys.stderr,
                flush=True,
            )
            return 1
        else:
            pw = secrets.token_urlsafe(18)
            print(f"BOOTSTRAP_PASSWORD={pw}", flush=True)
        salt = secrets.token_bytes(16)
        auth_cfg["passwordSalt"] = salt.hex()
        auth_cfg["passwordHash"] = _hash_password(pw, salt)

    state = ServerState(config_path, cfg, mock_mode=bool(args["mock"]))
    state.persist_config()

    tls_cfg = cfg.get("tls", {})
    is_tls = bool(tls_cfg.get("enabled", False))
    httpd = ThreadedSelfCheckServer((host, port), SelfCheckHandler, state, is_tls=is_tls)
    actual_host, actual_port = httpd.server_address[:2]

    if is_tls:
        cert_s = str(tls_cfg.get("certPath") or tls_cfg.get("certFile") or "")
        key_s = str(tls_cfg.get("keyPath") or tls_cfg.get("keyFile") or "")
        if cert_s and key_s:
            cert_path, key_path = Path(cert_s), Path(key_s)
        else:
            cert_path, key_path = _generate_auto_tls_certs(config_path.parent)
            tls_cfg["certPath"] = str(cert_path)
            tls_cfg["keyPath"] = str(key_path)
            state.persist_config()
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        httpd.socket = ssl_ctx.wrap_socket(httpd.socket, server_side=True)

    def _handle_sig(signum: int, frame: Any) -> None:
        httpd.shutting_down.set()
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    scheme = "https" if is_tls else "http"
    print(f"Listening on {scheme}://{actual_host}:{actual_port}", flush=True)
    try:
        httpd.serve_forever(poll_interval=0.2)
    finally:
        httpd.shutting_down.set()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
