"""Tier 2 Remote WebUI HTTP/HTTPS, Auth, CSRF, Rate-Limit, Nonce & SPA Tests (F15-F17)."""

from __future__ import annotations

from pathlib import Path
import re
import tempfile

from tests.e2e.harness.base import E2ETestCase
from tests.e2e.harness.client import EsimClient
from tests.e2e.harness.daemon import run_cli
from tests.e2e.harness.ws_client import SSEClient, WebSocketClient, WebSocketClosed, WebSocketError


class TestAuthSecurityAndWebUI(E2ETestCase):
    """Validates F15 (HTTP/HTTPS), F16 (Auth/CSRF/RateLimit/Nonce), and F17 (Dual-Entry SPA)."""

    def test_f15_health_cli_version_and_non_loopback_bind_guard(self) -> None:
        ver_res = run_cli(self.cfg, ["version"])
        self.assertEqual(ver_res.returncode, 0, msg=ver_res.stderr)
        self.assertTrue(len(ver_res.stdout.strip()) > 0)

        # Non-loopback bind without initialized password MUST fail closed
        with tempfile.TemporaryDirectory(prefix="esim_t2_nonloop_") as td:
            empty_cfg = Path(td) / "config.json"
            bad_bind = run_cli(
                self.cfg,
                ["--config", str(empty_cfg), "--listen", "0.0.0.0:19876"],
                timeout=5.0,
            )
            self.assertNotEqual(bad_bind.returncode, 0)

        daemon = self.start_daemon()
        client = self.new_client(daemon)

        health = client.health()
        self.assertStatus(health, 200)
        hdata = self.assertJsonHasKeys(health, ("status", "version", "mockMode"))
        self.assertEqual(hdata["status"], "ok")
        self.assertTrue(hdata["mockMode"])
        self.assertEqual(health.header("X-Content-Type-Options"), "nosniff")

    def test_f16_unauthenticated_401_gating_across_protected_endpoints(self) -> None:
        daemon = self.start_daemon()
        anon = self.new_client(daemon)
        anon.auth_mode = "none"

        protected_gets = (
            "/api/v1/system/status",
            "/api/v1/settings",
            "/api/v1/euicc/channels",
            "/api/v1/euicc/compatibility",
            "/api/v1/sms/sims",
            "/api/v1/sms/conversations",
            "/api/v1/sms/messages",
            "/api/v1/calls/active",
            "/api/v1/calls/history",
            "/api/v1/calls/audio/capabilities",
        )
        for route in protected_gets:
            resp = anon.raw_request("GET", route, include_auth=False)
            self.assertErrorResponse(resp, 401)

        with self.assertRaises(WebSocketError) as ws_err:
            WebSocketClient(f"{daemon.ws_url}/api/v1/ws", origin=daemon.base_url)
        self.assertEqual(ws_err.exception.status, 401)

    def test_f16_cookie_bearer_csrf_and_forged_origin_enforcement(self) -> None:
        daemon = self.start_daemon()

        # 1. Login issues HttpOnly + SameSite=Strict session cookie AND Bearer + CSRF tokens
        c_cookie = self.new_client(daemon)
        login_resp = c_cookie.login(daemon.bootstrap_password or "", auth_mode="cookie")
        self.assertStatus(login_resp, 200)
        ldata = self.assertJsonHasKeys(login_resp, ("token", "csrfToken", "expiresAt"))
        self.assertTrue(ldata["token"])
        self.assertTrue(ldata["csrfToken"])

        set_cookie_raw = login_resp.header("Set-Cookie") or ""
        self.assertIn("esim_session=", set_cookie_raw)
        self.assertIn("httponly", set_cookie_raw.lower())
        self.assertIn("samesite=strict", set_cookie_raw.lower())

        sys_resp = c_cookie.system_status()
        self.assertStatus(sys_resp, 200)
        self.assertJsonHasKeys(sys_resp, ("rootManager", "androidApi", "uptimeSec", "mockMode"))

        # 2. Cookie-authenticated state-changing POST without X-CSRF-Token -> 403
        missing_csrf = c_cookie.raw_request(
            "POST",
            "/api/v1/sms/segments/preview",
            json_body={"body": "csrf check"},
            include_csrf=False,
        )
        self.assertErrorResponse(missing_csrf, 403)

        # 3. Cookie-authenticated state-changing POST with wrong X-CSRF-Token -> 403
        wrong_csrf = c_cookie.raw_request(
            "POST",
            "/api/v1/sms/segments/preview",
            json_body={"body": "csrf check"},
            headers={"X-CSRF-Token": "forged-csrf-token"},
        )
        self.assertErrorResponse(wrong_csrf, 403)

        # 4. Forged cross-origin Origin header -> 403 (both HTTP POST and WS upgrade)
        forged_origin = c_cookie.raw_request(
            "POST",
            "/api/v1/sms/segments/preview",
            json_body={"body": "origin check"},
            origin="https://attacker.example.org",
        )
        self.assertErrorResponse(forged_origin, 403)

        null_origin = c_cookie.raw_request(
            "POST",
            "/api/v1/sms/segments/preview",
            json_body={"body": "null origin check"},
            origin="null",
        )
        self.assertErrorResponse(null_origin, 403)

        with self.assertRaises(WebSocketError) as ws_origin_err:
            WebSocketClient(
                f"{daemon.ws_url}/api/v1/ws",
                headers=c_cookie.auth_headers(),
                origin="https://attacker.example.org",
            )
        self.assertEqual(ws_origin_err.exception.status, 403)

        # 5. Valid Cookie + Origin + X-CSRF-Token succeeds
        ok_cookie_post = c_cookie.preview_sms_segments("Valid CSRF cookie request")
        self.assertStatus(ok_cookie_post, 200)

        # 6. Bearer token authentication works without Cookie or X-CSRF-Token
        c_bearer = self.new_client(daemon)
        c_bearer.auth_mode = "bearer"
        c_bearer.bearer_token = ldata["token"]
        ok_bearer = c_bearer.raw_request(
            "POST",
            "/api/v1/sms/segments/preview",
            json_body={"body": "Bearer API call"},
            include_csrf=False,
        )
        self.assertStatus(ok_bearer, 200)

    def test_f16_bruteforce_rate_limit_429_and_retry_after(self) -> None:
        daemon = self.start_daemon()
        client = self.new_client(daemon)

        for _ in range(5):
            bad = client.login("incorrect-password-attempt", update_state=False)
            self.assertErrorResponse(bad, 401)

        locked = client.login("incorrect-password-attempt", update_state=False)
        err = self.assertErrorResponse(locked, 429)
        retry_hdr = locked.header("Retry-After")
        self.assertIsNotNone(retry_hdr)
        self.assertGreaterEqual(int(retry_hdr or "0"), 1)
        if "retryAfterSec" in err:
            self.assertGreaterEqual(int(err["retryAfterSec"]), 1)

    def test_f16_loopback_auth_nonce_single_use_and_password_rotation(self) -> None:
        daemon = self.start_daemon()

        # 1. Loopback KSU/APatch auth-nonce exchange -> single-use enforcement
        nonce = daemon.run_auth_nonce()
        self.assertGreaterEqual(len(nonce), 16)

        c_ksu = self.new_client(daemon)
        ex_ok = c_ksu.local_exchange(nonce)
        self.assertStatus(ex_ok, 200)
        self.assertJsonHasKeys(ex_ok, ("token", "csrfToken", "expiresAt"))
        self.assertStatus(c_ksu.system_status(), 200)

        # Replaying the consumed nonce MUST fail with 401
        c_replay = self.new_client(daemon)
        self.assertErrorResponse(c_replay.local_exchange(nonce), 401)
        self.assertErrorResponse(c_replay.local_exchange(""), (400, 401))

        # 2. Password rotation invalidates existing HTTP sessions and closes live WS with 1008
        c_bearer = self.new_authed_client(daemon, auth_mode="bearer")
        with WebSocketClient(
            f"{daemon.ws_url}/api/v1/ws",
            headers=c_ksu.auth_headers(),
            origin=daemon.base_url,
        ) as ws_old:
            wrong_cur = c_bearer.change_password("WrongCurrentPass!", "NewValidPass!2026")
            self.assertErrorResponse(wrong_cur, (400, 401, 403))

            rot_ok = c_bearer.change_password(daemon.bootstrap_password or "", "NewValidPass!2026")
            self.assertStatus(rot_ok, (200, 204))

            with self.assertRaises(WebSocketClosed) as closed_ctx:
                ws_old.recv_json(timeout=2.0)
            self.assertEqual(closed_ctx.exception.code, 1008)

        self.assertErrorResponse(c_ksu.system_status(), 401)
        self.assertErrorResponse(c_bearer.system_status(), 401)

        # Old password rejected, new password succeeds, logout revokes session
        c_fresh = self.new_client(daemon)
        self.assertErrorResponse(c_fresh.login(daemon.bootstrap_password or "", update_state=False), 401)
        self.assertStatus(c_fresh.login("NewValidPass!2026"), 200)
        self.assertStatus(c_fresh.system_status(), 200)
        self.assertStatus(c_fresh.logout(), (200, 204))
        self.assertErrorResponse(c_fresh.system_status(), 401)

    def test_f15_f17_settings_persistence_tls_https_and_spa_static_assets(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)

        # 1. GET & PUT /api/v1/settings (verifies redacted view + update persistence)
        s_get = client.get_settings()
        self.assertStatus(s_get, 200)
        s_data = s_get.json_data
        self.assertIsInstance(s_data, dict)
        # Password hashes and session secrets must NEVER leak in /api/v1/settings
        self.assertNotIn("passwordHash", s_data)
        self.assertNotIn("sessionSecret", s_data)

        upd_resp = client.update_settings(
            {
                "autoSendNotifications": False,
                "customIsdrAids": [
                    "A0000005591010FFFFFFFF8900000100",
                    "A0000005591010FFFFFFFF8900000102",
                ],
                "uiPrefs": {"theme": "dark", "language": "en"},
            }
        )
        self.assertStatus(upd_resp, 200)

        s_after = client.get_settings()
        self.assertStatus(s_after, 200)
        self.assertFalse(s_after.json_data["autoSendNotifications"])
        self.assertIn("A0000005591010FFFFFFFF8900000102", s_after.json_data["customIsdrAids"])

        # 2. SPA static asset serving (/ + referenced JS & CSS bundles + client route fallback)
        anon = self.new_client(daemon)
        root_html = anon.get_web_asset("/")
        self.assertStatus(root_html, 200)
        self.assertIn("text/html", (root_html.header("Content-Type") or "").lower())
        html_txt = root_html.text
        self.assertIn("<html", html_txt.lower())

        script_srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html_txt, flags=re.IGNORECASE)
        style_hrefs = re.findall(
            r'<link[^>]+rel=["\']stylesheet["\'][^>]+href=["\']([^"\']+)["\']|'
            r'<link[^>]+href=["\']([^"\']+\.css[^"\']*)["\']',
            html_txt,
            flags=re.IGNORECASE,
        )
        css_paths = [a or b for a, b in style_hrefs if (a or b)]

        self.assertGreaterEqual(
            len(script_srcs),
            1,
            msg=f"Expected SPA index.html to reference at least one JS bundle; html={html_txt[:400]!r}",
        )
        for src in script_srcs:
            norm_src = src.lstrip(".")
            js_resp = anon.get_web_asset(norm_src)
            self.assertStatus(js_resp, 200, msg=f"Failed fetching JS bundle {norm_src}")
            self.assertIn("javascript", (js_resp.header("Content-Type") or "").lower())
            self.assertGreater(len(js_resp.body), 20)

        for href in css_paths:
            norm_css = href.lstrip(".")
            css_resp = anon.get_web_asset(norm_css)
            self.assertStatus(css_resp, 200, msg=f"Failed fetching CSS bundle {norm_css}")
            self.assertIn("css", (css_resp.header("Content-Type") or "").lower())
            self.assertGreater(len(css_resp.body), 10)

        # 3. HTTPS TLS auto-self-signed + WSS/SSE real-time transport
        tls_daemon = self.start_daemon(config_overrides={"tls": {"enabled": True}})
        tls_client = EsimClient(tls_daemon.base_url, insecure_tls=True)
        tls_login = tls_client.login(tls_daemon.bootstrap_password or "")
        self.assertStatus(tls_login, 200)
        self.assertIn("secure", (tls_login.header("Set-Cookie") or "").lower())

        with (
            WebSocketClient(
                f"{tls_daemon.ws_url}/api/v1/ws",
                headers=tls_client.auth_headers(),
                origin=tls_daemon.base_url,
                insecure_tls=True,
            ) as wss,
            SSEClient(
                f"{tls_daemon.base_url}/api/v1/events",
                headers=tls_client.auth_headers(),
                insecure_tls=True,
            ) as sse,
        ):
            rx = tls_client.mock_receive_sms("+15557001122", "HTTPS WSS+SSE check", sub_id=1)
            self.assertStatus(rx, 200)
            ws_evt = wss.recv_json_until(lambda m: m.get("topic") == "sms.received", timeout=5.0)
            self.assertEqual(self.extract_sms_from_event(ws_evt).get("body"), "HTTPS WSS+SSE check")
            sse_evt = sse.read_event_until(lambda e: e.event == "sms.received", timeout=5.0)
            self.assertIsNotNone(sse_evt.json_data)
