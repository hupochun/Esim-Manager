"""HTTP/HTTPS REST client covering every Esim-Manager API endpoint (PROJECT.md § 2)."""

from __future__ import annotations

from dataclasses import dataclass
import http.client
from http.cookies import SimpleCookie
import json
from pathlib import Path
import ssl
from typing import Any
import urllib.parse

_UNSET = object()


@dataclass
class ApiResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    json_data: Any | None
    all_headers: list[tuple[str, str]] | None = None

    def header(self, name: str, default: str | None = None) -> str | None:
        target = name.lower()
        for k, v in self.headers.items():
            if k.lower() == target:
                return v
        return default

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class EsimClient:
    """Stateful HTTP/HTTPS client with Cookie/Bearer, CSRF, Origin, and TLS support."""

    def __init__(
        self,
        base_url: str,
        tls_verify: bool = False,
        insecure_tls: bool = True,
        ca_file: str | Path | None = None,
        default_origin: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        parsed = urllib.parse.urlsplit(self.base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid base_url: {base_url!r}")
        self._scheme = parsed.scheme
        self._host = parsed.hostname
        self._port = parsed.port or (443 if self._scheme == "https" else 80)
        self._netloc = parsed.netloc
        self._base_path = parsed.path.rstrip("/")
        self.default_origin = default_origin or f"{self._scheme}://{self._netloc}"
        self.timeout = timeout

        if ca_file is not None:
            self._ssl_ctx: ssl.SSLContext | None = ssl.create_default_context(cafile=str(ca_file))
        elif tls_verify and not insecure_tls:
            self._ssl_ctx = ssl.create_default_context()
        else:
            self._ssl_ctx = ssl._create_unverified_context()

        self.cookies: dict[str, str] = {}
        self.bearer_token: str | None = None
        self.csrf_token: str | None = None
        self.auth_mode: str = "cookie"  # "cookie" | "bearer" | "both" | "none"

    def _update_cookies(self, set_cookie_headers: list[str]) -> None:
        for hdr in set_cookie_headers:
            sc = SimpleCookie()
            sc.load(hdr)
            for name, morsel in sc.items():
                max_age = morsel.get("max-age")
                if morsel.value == "" or (max_age is not None and str(max_age) == "0"):
                    self.cookies.pop(name, None)
                else:
                    self.cookies[name] = morsel.value

    def auth_headers(self, include_cookie: bool = True, include_bearer: bool = True) -> dict[str, str]:
        out: dict[str, str] = {}
        if include_cookie and self.cookies:
            out["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if include_bearer and self.bearer_token:
            out["Authorization"] = f"Bearer {self.bearer_token}"
        return out

    def raw_request(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        json_body: Any = _UNSET,
        raw_body: bytes | str | None = None,
        headers: dict[str, str | None] | None = None,
        include_auth: bool = True,
        include_csrf: bool = True,
        include_origin: bool = True,
        origin: str | None = None,
        timeout: float | None = None,
        update_cookies: bool = True,
    ) -> ApiResponse:
        method_up = method.upper()
        full_path = f"{self._base_path}{path}" if path.startswith("/") else f"{self._base_path}/{path}"
        if query:
            params: list[tuple[str, str]] = []
            for k, v in query.items():
                if v is None:
                    continue
                if isinstance(v, bool):
                    params.append((k, "true" if v else "false"))
                else:
                    params.append((k, str(v)))
            if params:
                sep = "&" if "?" in full_path else "?"
                full_path = f"{full_path}{sep}{urllib.parse.urlencode(params)}"

        req_headers: dict[str, str] = {"Accept": "application/json"}
        body_bytes: bytes | None = None

        if json_body is not _UNSET:
            body_bytes = json.dumps(json_body).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
        elif raw_body is not None:
            body_bytes = raw_body.encode("utf-8") if isinstance(raw_body, str) else raw_body

        if include_auth and self.auth_mode != "none":
            if self.auth_mode in ("cookie", "both") and self.cookies:
                req_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            if self.auth_mode in ("bearer", "both") and self.bearer_token:
                req_headers["Authorization"] = f"Bearer {self.bearer_token}"

        if method_up in ("POST", "PUT", "PATCH", "DELETE"):
            if include_origin:
                req_headers["Origin"] = origin if origin is not None else self.default_origin
            if include_csrf and self.csrf_token:
                req_headers["X-CSRF-Token"] = self.csrf_token

        if headers:
            for k, v in headers.items():
                # Case-insensitive replacement or removal (if None)
                existing_keys = [ek for ek in req_headers if ek.lower() == k.lower()]
                for ek in existing_keys:
                    del req_headers[ek]
                if v is not None:
                    req_headers[k] = v

        req_timeout = timeout if timeout is not None else self.timeout
        conn: http.client.HTTPConnection
        if self._scheme == "https":
            conn = http.client.HTTPSConnection(
                self._host, self._port, timeout=req_timeout, context=self._ssl_ctx
            )
        else:
            conn = http.client.HTTPConnection(self._host, self._port, timeout=req_timeout)

        try:
            conn.request(method_up, full_path, body=body_bytes, headers=req_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            all_hdrs = resp.getheaders()
            hdr_dict: dict[str, str] = {}
            for k, v in all_hdrs:
                if k in hdr_dict:
                    hdr_dict[k] = f"{hdr_dict[k]}, {v}"
                else:
                    hdr_dict[k] = v
            if update_cookies:
                set_cookies = resp.headers.get_all("Set-Cookie") or []
                if set_cookies:
                    self._update_cookies(set_cookies)
        finally:
            conn.close()

        content_type = (hdr_dict.get("Content-Type") or hdr_dict.get("content-type") or "").lower()
        stripped = resp_body.lstrip()
        parsed_json: Any | None = None
        if "json" in content_type or stripped.startswith((b"{", b"[")):
            try:
                parsed_json = json.loads(resp_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed_json = None

        return ApiResponse(
            status=resp.status,
            headers=hdr_dict,
            body=resp_body,
            json_data=parsed_json,
            all_headers=all_hdrs,
        )

    @staticmethod
    def _q(val: str | int) -> str:
        return urllib.parse.quote(str(val), safe="")

    # ------------------------------------------------------------------
    # System & Auth (PROJECT.md § 2)
    # ------------------------------------------------------------------
    def health(self) -> ApiResponse:
        return self.raw_request("GET", "/api/v1/health", include_auth=False)

    def system_status(self) -> ApiResponse:
        return self.raw_request("GET", "/api/v1/system/status")

    def login(
        self,
        password: str,
        *,
        auth_mode: str = "cookie",
        update_state: bool = True,
    ) -> ApiResponse:
        resp = self.raw_request(
            "POST",
            "/api/v1/auth/login",
            json_body={"password": password},
            include_auth=False,
            include_csrf=False,
            update_cookies=update_state,
        )
        if update_state and resp.status == 200 and isinstance(resp.json_data, dict):
            self.auth_mode = auth_mode
            self.bearer_token = resp.json_data.get("token")
            self.csrf_token = resp.json_data.get("csrfToken")
        return resp

    def logout(self) -> ApiResponse:
        resp = self.raw_request("POST", "/api/v1/auth/logout")
        if resp.status == 200:
            self.cookies.clear()
            self.bearer_token = None
            self.csrf_token = None
        return resp

    def change_password(self, current_password: str, new_password: str) -> ApiResponse:
        return self.raw_request(
            "POST",
            "/api/v1/auth/change-password",
            json_body={"currentPassword": current_password, "newPassword": new_password},
        )

    def local_exchange(
        self,
        nonce: str,
        *,
        auth_mode: str = "cookie",
        update_state: bool = True,
    ) -> ApiResponse:
        resp = self.raw_request(
            "POST",
            "/api/v1/auth/local-exchange",
            json_body={"nonce": nonce},
            include_auth=False,
            include_csrf=False,
            update_cookies=update_state,
        )
        if update_state and resp.status == 200 and isinstance(resp.json_data, dict):
            self.auth_mode = auth_mode
            self.bearer_token = resp.json_data.get("token")
            self.csrf_token = resp.json_data.get("csrfToken")
        return resp

    def get_settings(self) -> ApiResponse:
        return self.raw_request("GET", "/api/v1/settings")

    def update_settings(self, settings: dict[str, Any]) -> ApiResponse:
        return self.raw_request("PUT", "/api/v1/settings", json_body=settings)

    # ------------------------------------------------------------------
    # eSIM / OpenEUICC (PROJECT.md § 2)
    # ------------------------------------------------------------------
    def list_channels(self) -> ApiResponse:
        return self.raw_request("GET", "/api/v1/euicc/channels")

    def compatibility_check(self) -> ApiResponse:
        return self.raw_request("GET", "/api/v1/euicc/compatibility")

    def get_chip_info(self, channel_id: str) -> ApiResponse:
        return self.raw_request("GET", f"/api/v1/euicc/channels/{self._q(channel_id)}/info")

    def set_default_dp(self, channel_id: str, smdp_address: str) -> ApiResponse:
        return self.raw_request(
            "PUT",
            f"/api/v1/euicc/channels/{self._q(channel_id)}/default-dp",
            json_body={"smdpAddress": smdp_address},
        )

    def list_profiles(self, channel_id: str, unfiltered: bool = False) -> ApiResponse:
        return self.raw_request(
            "GET",
            f"/api/v1/euicc/channels/{self._q(channel_id)}/profiles",
            query={"unfiltered": unfiltered},
        )

    def parse_activation_code(self, raw: str) -> ApiResponse:
        return self.raw_request(
            "POST",
            "/api/v1/euicc/activation-code/parse",
            json_body={"raw": raw},
        )

    def initiate_download(
        self,
        channel_id: str,
        *,
        activation_code: str | None = None,
        smdp_address: str | None = None,
        matching_id: str | None = None,
        imei: str | None = None,
    ) -> ApiResponse:
        payload: dict[str, Any] = {}
        if activation_code is not None:
            payload["activationCode"] = activation_code
        if smdp_address is not None:
            payload["smdpAddress"] = smdp_address
        if matching_id is not None:
            payload["matchingId"] = matching_id
        if imei is not None:
            payload["imei"] = imei
        return self.raw_request(
            "POST",
            f"/api/v1/euicc/channels/{self._q(channel_id)}/download/initiate",
            json_body=payload,
        )

    def confirm_download(
        self,
        session_id: str,
        *,
        confirm: bool = True,
        confirmation_code: str | None = None,
    ) -> ApiResponse:
        payload: dict[str, Any] = {"confirm": confirm}
        if confirmation_code is not None:
            payload["confirmationCode"] = confirmation_code
        return self.raw_request(
            "POST",
            f"/api/v1/euicc/download/{self._q(session_id)}/confirm",
            json_body=payload,
        )

    def cancel_download(self, session_id: str, reason: int = 0) -> ApiResponse:
        return self.raw_request(
            "POST",
            f"/api/v1/euicc/download/{self._q(session_id)}/cancel",
            json_body={"reason": reason},
        )

    def discover_smds(self, channel_id: str, smds_address: str | None = None) -> ApiResponse:
        payload: dict[str, Any] = {}
        if smds_address is not None:
            payload["smdsAddress"] = smds_address
        return self.raw_request(
            "POST",
            f"/api/v1/euicc/channels/{self._q(channel_id)}/smds/discover",
            json_body=payload,
        )

    def enable_profile(
        self,
        channel_id: str,
        iccid: str,
        *,
        refresh_flag: bool = True,
        port_id: int | None = None,
    ) -> ApiResponse:
        payload: dict[str, Any] = {"refreshFlag": refresh_flag}
        if port_id is not None:
            payload["portId"] = port_id
        return self.raw_request(
            "POST",
            f"/api/v1/euicc/channels/{self._q(channel_id)}/profiles/{self._q(iccid)}/enable",
            json_body=payload,
        )

    def disable_profile(
        self,
        channel_id: str,
        iccid: str,
        *,
        refresh_flag: bool = True,
        force: bool = False,
    ) -> ApiResponse:
        return self.raw_request(
            "POST",
            f"/api/v1/euicc/channels/{self._q(channel_id)}/profiles/{self._q(iccid)}/disable",
            json_body={"refreshFlag": refresh_flag, "force": force},
        )

    def delete_profile(self, channel_id: str, iccid: str) -> ApiResponse:
        return self.raw_request(
            "DELETE",
            f"/api/v1/euicc/channels/{self._q(channel_id)}/profiles/{self._q(iccid)}",
        )

    def set_nickname(self, channel_id: str, iccid: str, nickname: str) -> ApiResponse:
        return self.raw_request(
            "PATCH",
            f"/api/v1/euicc/channels/{self._q(channel_id)}/profiles/{self._q(iccid)}/nickname",
            json_body={"nickname": nickname},
        )

    def list_notifications(self, channel_id: str, op: str | None = None) -> ApiResponse:
        return self.raw_request(
            "GET",
            f"/api/v1/euicc/channels/{self._q(channel_id)}/notifications",
            query={"op": op},
        )

    def process_notification(
        self, channel_id: str, seq: int, *, remove_after: bool = True
    ) -> ApiResponse:
        return self.raw_request(
            "POST",
            f"/api/v1/euicc/channels/{self._q(channel_id)}/notifications/{self._q(seq)}/process",
            json_body={"removeAfter": remove_after},
        )

    def process_all_notifications(
        self, channel_id: str, *, remove_after: bool = True
    ) -> ApiResponse:
        return self.raw_request(
            "POST",
            f"/api/v1/euicc/channels/{self._q(channel_id)}/notifications/process-all",
            json_body={"removeAfter": remove_after},
        )

    def delete_notification(self, channel_id: str, seq: int) -> ApiResponse:
        return self.raw_request(
            "DELETE",
            f"/api/v1/euicc/channels/{self._q(channel_id)}/notifications/{self._q(seq)}",
        )

    def memory_reset(
        self,
        channel_id: str,
        *,
        reset_options: dict[str, Any] | int,
        confirm_eid_suffix: str,
    ) -> ApiResponse:
        """Reset eUICC memory; prefer dict MemoryResetOptions for Go backend compatibility."""
        return self.raw_request(
            "POST",
            f"/api/v1/euicc/channels/{self._q(channel_id)}/memory-reset",
            json_body={
                "resetOptions": reset_options,
                "confirmEidSuffix": confirm_eid_suffix,
            },
        )

    def get_apdu_log(self, channel_id: str, limit: int = 200) -> ApiResponse:
        return self.raw_request(
            "GET",
            f"/api/v1/euicc/channels/{self._q(channel_id)}/apdu-log",
            query={"limit": limit},
        )

    def export_diagnostics(self, channel_id: str) -> ApiResponse:
        return self.raw_request(
            "GET",
            f"/api/v1/euicc/channels/{self._q(channel_id)}/diagnostics/export",
        )

    def get_isdr_aids(self) -> ApiResponse:
        return self.raw_request("GET", "/api/v1/euicc/isdr-aids")

    def set_isdr_aids(self, aids: list[str]) -> ApiResponse:
        return self.raw_request("PUT", "/api/v1/euicc/isdr-aids", json_body={"aids": aids})

    # ------------------------------------------------------------------
    # SMS (PROJECT.md § 2)
    # ------------------------------------------------------------------
    def list_sms_sims(self) -> ApiResponse:
        return self.raw_request("GET", "/api/v1/sms/sims")

    def list_conversations(
        self,
        *,
        q: str | None = None,
        sub_id: int | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> ApiResponse:
        return self.raw_request(
            "GET",
            "/api/v1/sms/conversations",
            query={"q": q, "subId": sub_id, "limit": limit, "offset": offset},
        )

    def get_thread_messages(
        self,
        thread_id: int,
        *,
        limit: int | None = None,
        offset: int | None = None,
    ) -> ApiResponse:
        return self.raw_request(
            "GET",
            f"/api/v1/sms/threads/{self._q(thread_id)}",
            query={"limit": limit, "offset": offset},
        )

    def list_messages(
        self,
        *,
        box: str | None = None,
        sub_id: int | None = None,
        read: bool | int | None = None,
        q: str | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> ApiResponse:
        return self.raw_request(
            "GET",
            "/api/v1/sms/messages",
            query={
                "box": box,
                "subId": sub_id,
                "read": read,
                "q": q,
                "limit": limit,
                "offset": offset,
            },
        )

    def preview_sms_segments(self, body: str) -> ApiResponse:
        return self.raw_request("POST", "/api/v1/sms/segments/preview", json_body={"body": body})

    def send_sms(
        self,
        to: str,
        body: str,
        *,
        sub_id: int | None = None,
        request_delivery_report: bool = False,
    ) -> ApiResponse:
        payload: dict[str, Any] = {
            "to": to,
            "body": body,
            "requestDeliveryReport": request_delivery_report,
        }
        if sub_id is not None:
            payload["subId"] = sub_id
        return self.raw_request("POST", "/api/v1/sms/send", json_body=payload)

    def mark_message_read(self, message_id: int, read: bool = True) -> ApiResponse:
        return self.raw_request(
            "PATCH",
            f"/api/v1/sms/messages/{self._q(message_id)}/read",
            json_body={"read": read},
        )

    def mark_thread_read(self, thread_id: int, read: bool = True) -> ApiResponse:
        return self.raw_request(
            "PATCH",
            f"/api/v1/sms/threads/{self._q(thread_id)}/read",
            json_body={"read": read},
        )

    def delete_message(self, message_id: int) -> ApiResponse:
        return self.raw_request("DELETE", f"/api/v1/sms/messages/{self._q(message_id)}")

    def delete_thread(self, thread_id: int) -> ApiResponse:
        return self.raw_request("DELETE", f"/api/v1/sms/threads/{self._q(thread_id)}")

    def get_wecom_push_status(self) -> ApiResponse:
        return self.raw_request("GET", "/api/v1/sms/push/wecom/status")

    def test_wecom_push(self, payload: dict[str, Any] | None = None) -> ApiResponse:
        return self.raw_request(
            "POST",
            "/api/v1/sms/push/wecom/test",
            json_body=payload if payload is not None else {},
        )

    # ------------------------------------------------------------------
    # Calls & Audio (PROJECT.md § 2)
    # ------------------------------------------------------------------
    def get_active_calls(self) -> ApiResponse:
        return self.raw_request("GET", "/api/v1/calls/active")

    def get_call_history(
        self,
        *,
        call_type: int | str | None = None,
        sub_id: int | str | None = None,
        q: str | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> ApiResponse:
        return self.raw_request(
            "GET",
            "/api/v1/calls/history",
            query={
                "type": call_type,
                "subId": sub_id,
                "q": q,
                "limit": limit,
                "offset": offset,
            },
        )

    def delete_call_history(self, history_id: int) -> ApiResponse:
        return self.raw_request("DELETE", f"/api/v1/calls/history/{self._q(history_id)}")

    def dial(self, number: str, *, sub_id: int | None = None) -> ApiResponse:
        payload: dict[str, Any] = {"number": number}
        if sub_id is not None:
            payload["subId"] = sub_id
        return self.raw_request("POST", "/api/v1/calls/dial", json_body=payload)

    def answer_call(self, call_id: str) -> ApiResponse:
        return self.raw_request("POST", f"/api/v1/calls/{self._q(call_id)}/answer", json_body={})

    def hangup_call(self, call_id: str) -> ApiResponse:
        return self.raw_request("POST", f"/api/v1/calls/{self._q(call_id)}/hangup", json_body={})

    def send_dtmf(self, call_id: str, digit: str) -> ApiResponse:
        return self.raw_request(
            "POST",
            f"/api/v1/calls/{self._q(call_id)}/dtmf",
            json_body={"digit": digit},
        )

    def control_call(
        self,
        call_id: str,
        *,
        muted: bool | None = None,
        speaker_on: bool | None = None,
        on_hold: bool | None = None,
    ) -> ApiResponse:
        payload: dict[str, Any] = {}
        if muted is not None:
            payload["muted"] = muted
        if speaker_on is not None:
            payload["speakerOn"] = speaker_on
        if on_hold is not None:
            payload["onHold"] = on_hold
        return self.raw_request(
            "POST",
            f"/api/v1/calls/{self._q(call_id)}/control",
            json_body=payload,
        )

    def get_audio_capabilities(self) -> ApiResponse:
        return self.raw_request("GET", "/api/v1/calls/audio/capabilities")

    # ------------------------------------------------------------------
    # Mock Test Control (active ONLY when started with --mock)
    # ------------------------------------------------------------------
    def mock_receive_sms(
        self, from_addr: str, body: str, *, sub_id: int | None = None
    ) -> ApiResponse:
        payload: dict[str, Any] = {"from": from_addr, "body": body}
        if sub_id is not None:
            payload["subId"] = sub_id
        return self.raw_request("POST", "/api/v1/mock/sms/receive", json_body=payload)

    def mock_incoming_call(self, number: str, *, sub_id: int | None = None) -> ApiResponse:
        payload: dict[str, Any] = {"number": number}
        if sub_id is not None:
            payload["subId"] = sub_id
        return self.raw_request("POST", "/api/v1/mock/calls/incoming", json_body=payload)

    def mock_remote_answer(self, call_id: str) -> ApiResponse:
        return self.raw_request(
            "POST", f"/api/v1/mock/calls/{self._q(call_id)}/remote-answer", json_body={}
        )

    def mock_remote_hangup(self, call_id: str) -> ApiResponse:
        return self.raw_request(
            "POST", f"/api/v1/mock/calls/{self._q(call_id)}/remote-hangup", json_body={}
        )

    # ------------------------------------------------------------------
    # Static WebUI Assets
    # ------------------------------------------------------------------
    def get_web_asset(self, path: str = "/") -> ApiResponse:
        norm = path if path.startswith("/") else f"/{path}"
        return self.raw_request("GET", norm, include_auth=False)
