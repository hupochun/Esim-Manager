"""Harness self-verification smoke tests covering every harness subsystem (0 skips)."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

from tests.e2e.harness.base import E2ETestCase
from tests.e2e.harness.client import EsimClient
from tests.e2e.harness.config import ConfigError, get_active_config, resolve_e2e_config, set_active_config
from tests.e2e.harness.daemon import DaemonProcess, run_cli
from tests.e2e.harness.fixture_zip import build_fixture_zip
from tests.e2e.harness.module_inspector import ZipModuleInspector
from tests.e2e.harness.ws_client import (
    SSEClient,
    SSEError,
    WebSocketClient,
    WebSocketClosed,
    WebSocketError,
)


class TestHarnessSmoke(E2ETestCase):
    """Comprehensive verification of the EM1 E2E harness."""

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        try:
            get_active_config()
        except ConfigError:
            if not os.environ.get("E2E_TARGET"):
                set_active_config(resolve_e2e_config(target="self-check"))
            else:
                raise

    def test_real_target_fails_hard_without_fallback(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        run_e2e = repo_root / "tests" / "e2e" / "run_e2e.py"
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("ESIM_BIN", "ESIM_ZIP", "E2E_TARGET")
        }
        proc = subprocess.run(
            [
                sys.executable,
                str(run_e2e),
                "--target",
                "real",
                "--tier",
                "harness",
                "--bin",
                "/nonexistent/esim-managerd",
                "--zip",
                "/nonexistent/mod.zip",
            ],
            capture_output=True,
            text=True,
            env=clean_env,
            cwd=str(repo_root),
            timeout=15.0,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("E2E CONFIG ERROR", proc.stderr)
        self.assertIn("esim-managerd", proc.stderr)

        # Unconditionally reject self_check_server.py and fixture zips under real target
        self_check_py = Path(__file__).resolve().with_name("self_check_server.py")
        with self.assertRaises(ConfigError):
            resolve_e2e_config(
                target="real",
                bin_path=self_check_py,
                zip_path=self.cfg.zip_path,
            )

        with tempfile.TemporaryDirectory(prefix="esim_smoke_elf_") as td:
            td_path = Path(td)
            fake_elf = td_path / "esim-managerd"
            fake_elf.write_bytes(b"\x7fELF" + b"\x00" * 60)
            os.chmod(fake_elf, 0o755)
            fake_zip = build_fixture_zip(td_path / "esim_manager_fixture_test.zip")
            if sys.platform == "darwin":
                with self.assertRaises(ConfigError):
                    resolve_e2e_config(target="real", bin_path=fake_elf, zip_path=fake_zip)

            host_stub = td_path / "esim-managerd-stub"
            host_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(host_stub, 0o755)
            with self.assertRaises(ConfigError):
                resolve_e2e_config(target="real", bin_path=host_stub, zip_path=fake_zip)

    def test_cli_version_auth_nonce_and_non_loopback_safety(self) -> None:
        res = run_cli(self.cfg, ["version"])
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("esim-managerd", res.stdout)

        daemon = self.start_daemon()
        nonce = daemon.run_auth_nonce()
        self.assertTrue(len(nonce) >= 16)

        # Non-loopback bind without password MUST be refused (SPEC_03 § 5 #1)
        with tempfile.TemporaryDirectory(prefix="esim_nonloopback_") as td:
            cfg_file = Path(td) / "config.json"
            bad_res = run_cli(
                self.cfg,
                ["--config", str(cfg_file), "--listen", "0.0.0.0:19999"],
                timeout=5.0,
            )
            self.assertNotEqual(bad_res.returncode, 0)

        # Loopback bind omitting --bootstrap-password auto-generates password
        daemon_auto = self.start_daemon(omit_bootstrap_password=True)
        out_log, _ = daemon_auto.read_logs()
        self.assertIn("BOOTSTRAP_PASSWORD=", out_log)

    def test_http_auth_csrf_origin_ratelimit_rotation_and_local_exchange(self) -> None:
        daemon = self.start_daemon()
        client = self.new_client(daemon)

        # Public health & WebUI SPA
        h_resp = client.health()
        self.assertStatus(h_resp, 200)
        self.assertJsonHasKeys(h_resp, ("status", "version", "mockMode"))
        self.assertEqual(h_resp.json_data["status"], "ok")
        self.assertTrue(h_resp.json_data["mockMode"])

        spa = client.get_web_asset("/")
        self.assertStatus(spa, 200)
        self.assertIn("Esim-Manager", spa.text)
        if "window.ksu" not in spa.text:
            import re as _re
            js_srcs = _re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', spa.text, flags=_re.IGNORECASE)
            js_texts = [client.get_web_asset(s.lstrip(".")).text for s in js_srcs]
            self.assertTrue(any("ksu" in t for t in js_texts), msg="Expected window.ksu bridge in SPA HTML or JS bundle")

        # Protected route requires auth
        self.assertStatus(client.system_status(), 401)

        # Rate limiting: 5 bad logins -> 6th returns 429 + Retry-After
        for _ in range(5):
            bad = client.login("wrong-password", update_state=False)
            self.assertStatus(bad, 401)
        limited = client.login("wrong-password", update_state=False)
        self.assertStatus(limited, 429)
        self.assertIsNotNone(limited.header("Retry-After"))

        # Fresh daemon for clean auth / CSRF / Origin / rotation / local-exchange tests
        daemon2 = self.start_daemon()
        c_cookie = self.new_authed_client(daemon2, auth_mode="cookie")
        self.assertStatus(c_cookie.system_status(), 200)

        # Missing X-CSRF-Token on cookie POST -> 403
        no_csrf = c_cookie.raw_request(
            "POST",
            "/api/v1/sms/segments/preview",
            json_body={"body": "hi"},
            include_csrf=False,
        )
        self.assertStatus(no_csrf, 403)

        # Bad Origin on state-changing request -> 403
        bad_origin = c_cookie.raw_request(
            "POST",
            "/api/v1/sms/segments/preview",
            json_body={"body": "hi"},
            origin="https://evil.example",
        )
        self.assertStatus(bad_origin, 403)

        # Bearer client does not require CSRF header, and rotation invalidates BOTH sessions
        c_bearer = self.new_authed_client(daemon2, auth_mode="bearer")
        self.assertStatus(c_bearer.system_status(), 200)

        rot = c_bearer.change_password(daemon2.bootstrap_password or "", "NewStrongPass!99")
        self.assertStatus(rot, 200)

        # Both old cookie and old Bearer token must now fail with 401
        self.assertStatus(c_cookie.system_status(), 401)
        self.assertStatus(c_bearer.system_status(), 401)

        # Login with new password succeeds
        c_new = self.new_client(daemon2)
        self.assertStatus(c_new.login("NewStrongPass!99"), 200)
        self.assertStatus(c_new.system_status(), 200)

        # Logout invalidates session
        self.assertStatus(c_new.logout(), 200)
        self.assertStatus(c_new.system_status(), 401)

        # KSU loopback local-exchange: single use only
        nonce = daemon2.run_auth_nonce()
        c_ksu = self.new_client(daemon2)
        self.assertStatus(c_ksu.local_exchange(nonce), 200)
        self.assertStatus(c_ksu.system_status(), 200)
        self.assertStatus(self.new_client(daemon2).local_exchange(nonce), 401)

    def test_https_auto_tls_and_generated_cert_roundtrip(self) -> None:
        # 1. Daemon-generated auto ECDSA P-256 TLS
        daemon_auto = self.start_daemon(config_overrides={"tls": {"enabled": True}})
        self.assertTrue(daemon_auto.is_tls)
        self.assertTrue(daemon_auto.base_url.startswith("https://"))
        self.assertTrue(daemon_auto.ws_url.startswith("wss://"))

        c_auto = self.new_authed_client(daemon_auto)
        status_resp = c_auto.system_status()
        self.assertStatus(status_resp, 200)

        with WebSocketClient(
            f"{daemon_auto.ws_url}/api/v1/ws",
            headers=c_auto.auth_headers(),
            origin=daemon_auto.base_url,
            insecure_tls=True,
        ) as ws:
            ws.send_ping(b"tls-ping")
            c_auto.mock_receive_sms("+15557770001", "TLS push check")
            evt = ws.recv_json_until(lambda m: m.get("topic") == "sms.received", timeout=5.0)
            self.assertEqual(evt["data"]["body"], "TLS push check")

        # 2. Harness-generated TLS cert with strict ca_file verification
        daemon_gen = self.start_daemon(generate_tls_cert=True)
        self.assertIsNotNone(daemon_gen.tls_cert_path)
        c_verified = EsimClient(
            daemon_gen.base_url,
            tls_verify=True,
            insecure_tls=False,
            ca_file=daemon_gen.tls_cert_path,
        )
        self.assertStatus(c_verified.login(daemon_gen.bootstrap_password or ""), 200)
        self.assertStatus(c_verified.system_status(), 200)

    def test_ws_json_and_sse_realtime_push(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)

        # Unauthenticated WS upgrade must be rejected (401)
        with self.assertRaises(WebSocketError) as ctx:
            WebSocketClient(f"{daemon.ws_url}/api/v1/ws", origin=daemon.base_url)
        self.assertEqual(ctx.exception.status, 401)

        # Bad origin WS upgrade must be rejected (403)
        with self.assertRaises(WebSocketError) as ctx_origin:
            WebSocketClient(
                f"{daemon.ws_url}/api/v1/ws",
                headers=client.auth_headers(),
                origin="https://evil.example",
            )
        self.assertEqual(ctx_origin.exception.status, 403)

        with (
            WebSocketClient(
                f"{daemon.ws_url}/api/v1/ws",
                headers=client.auth_headers(),
                origin=daemon.base_url,
            ) as ws,
            SSEClient(
                f"{daemon.base_url}/api/v1/events",
                headers=client.auth_headers(),
            ) as sse,
        ):
            ws.send_ping(b"hello")
            ws.send_json({"type": "ping"})
            rx = client.mock_receive_sms("+15559990001", "Real-time dual push!", sub_id=1)
            self.assertStatus(rx, 200)

            ws_evt = ws.recv_json_until(lambda m: m.get("topic") == "sms.received", timeout=5.0)
            self.assertEqual(ws_evt["data"]["body"], "Real-time dual push!")

            sse_evt = sse.read_event_until(lambda e: e.event == "sms.received", timeout=5.0)
            self.assertIsNotNone(sse_evt.json_data)
            self.assertEqual(sse_evt.json_data["data"]["body"], "Real-time dual push!")

    def test_sgp22_esim_representative_roundtrip(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)

        ch_resp = client.list_channels()
        self.assertStatus(ch_resp, 200)
        ch_ids = [c["channelId"] for c in ch_resp.json_data["channels"]]
        self.assertIn("slot-0", ch_ids)
        self.assertIn("slot-1", ch_ids)
        self.assertIn("usb-ccid-0", ch_ids)

        self.assertStatus(client.compatibility_check(), 200)
        info = client.get_chip_info("slot-0")
        self.assertStatus(info, 200)
        eid = info.json_data["eid"]
        self.assertEqual(len(eid), 32)

        self.assertStatus(client.set_default_dp("slot-0", "smdp.custom.example.com"), 200)

        # Unfiltered toggle hides test profiles
        filt = client.list_profiles("slot-0", unfiltered=False)
        unfilt = client.list_profiles("slot-0", unfiltered=True)
        self.assertStatus(filt, 200)
        self.assertStatus(unfilt, 200)
        self.assertTrue(all(p["profileClass"] == "operational" for p in filt.json_data["profiles"]))
        self.assertTrue(any(p["profileClass"] == "test" for p in unfilt.json_data["profiles"]))

        # Activation code parsing
        ac_ok = client.parse_activation_code("  lpa:1$smdp.example.com$MATCH-001$1.2.3.4$1  ")
        self.assertStatus(ac_ok, 200)
        self.assertTrue(ac_ok.json_data["confCodeRequired"])
        self.assertStatus(client.parse_activation_code("invalid-qr"), 400)

        # SM-DS discovery
        smds = client.discover_smds("slot-0")
        self.assertStatus(smds, 200)
        self.assertTrue(len(smds.json_data["events"]) >= 1)

        # Download with Confirmation Code + retry + cancel + used rejection
        used = client.initiate_download("slot-0", activation_code="LPA:1$smdp.example.com$MATCH-USED")
        self.assertStatus(used, 409)

        init_cancel = client.initiate_download("slot-0", smdp_address="smdp.example.com", matching_id="MATCH-CANCEL")
        self.assertStatus(init_cancel, 200)
        self.assertStatus(client.cancel_download(init_cancel.json_data["sessionId"], reason=0), 200)

        init_cc = client.initiate_download("slot-0", activation_code="LPA:1$smdp.example.com$MATCH-CC-99$$1")
        self.assertStatus(init_cc, 200)
        sid = init_cc.json_data["sessionId"]
        self.assertTrue(init_cc.json_data["ccRequired"])
        self.assertStatus(client.confirm_download(sid, confirm=True, confirmation_code="9999"), 400)
        conf_ok = client.confirm_download(sid, confirm=True, confirmation_code="1234")
        self.assertStatus(conf_ok, 200)
        new_iccid = conf_ok.json_data["iccid"]

        # Nickname <= 64 UTF-8 bytes
        self.assertStatus(client.set_nickname("slot-0", new_iccid, "你" * 22), 400)  # 66 bytes
        self.assertStatus(client.set_nickname("slot-0", new_iccid, "Travel eSIM"), 200)
        self.assertStatus(client.set_nickname("slot-0", new_iccid, ""), 200)

        # Enable/disable/delete + PPR guards
        self.assertStatus(client.enable_profile("slot-0", new_iccid, port_id=0), 200)
        # Cannot delete enabled profile
        self.assertStatus(client.delete_profile("slot-0", new_iccid), 409)
        # Cannot disable PPR1 profile on slot-1
        self.assertStatus(client.disable_profile("slot-1", "8901260000000000011"), 403)
        # Cannot delete PPR2 profile on slot-1
        self.assertStatus(client.delete_profile("slot-1", "8901260000000000012"), 403)
        # Re-enable original profile on slot-0 (auto-disables new_iccid) then delete new_iccid
        self.assertStatus(client.enable_profile("slot-0", "8901260000000000001", port_id=0), 200)
        self.assertStatus(client.delete_profile("slot-0", new_iccid), 200)

        # Notifications, APDU log, Diagnostics, ISD-R AIDs
        self.assertStatus(client.list_notifications("slot-0"), 200)
        self.assertStatus(client.process_all_notifications("slot-0"), 200)
        apdu = client.get_apdu_log("slot-0", limit=50)
        self.assertStatus(apdu, 200)
        self.assertTrue(len(apdu.json_data["entries"]) >= 2)
        self.assertStatus(client.export_diagnostics("slot-0"), 200)
        self.assertStatus(client.set_isdr_aids(["A0000005591010FFFFFFFF8900000100"]), 200)

        # Memory reset guard (MemoryResetOptions dict compatible with both Go & self-check)
        self.assertStatus(
            client.memory_reset(
                "usb-ccid-0",
                reset_options={"deleteOperationalProfiles": True},
                confirm_eid_suffix="0000",
            ),
            403,
        )
        usb_eid = client.get_chip_info("usb-ccid-0").json_data["eid"]
        self.assertStatus(
            client.memory_reset(
                "usb-ccid-0",
                reset_options={"deleteOperationalProfiles": True},
                confirm_eid_suffix=usb_eid[-6:],
            ),
            200,
        )

    def test_sms_segments_send_read_delete(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)

        # GSM-7 boundary: 160 -> 1, 161 -> 2; UCS-2 boundary: 70 -> 1, 71 -> 2
        s160 = client.preview_sms_segments("a" * 160)
        s161 = client.preview_sms_segments("a" * 161)
        u70 = client.preview_sms_segments("你" * 70)
        u71 = client.preview_sms_segments("你" * 71)
        self.assertEqual((s160.json_data["encoding"], s160.json_data["segmentCount"]), ("GSM7", 1))
        self.assertEqual((s161.json_data["encoding"], s161.json_data["segmentCount"]), ("GSM7", 2))
        self.assertEqual((u70.json_data["encoding"], u70.json_data["segmentCount"]), ("UCS2", 1))
        self.assertEqual((u71.json_data["encoding"], u71.json_data["segmentCount"]), ("UCS2", 2))

        self.assertStatus(client.list_sms_sims(), 200)
        sent = client.send_sms("+15553334444", "Hello from E2E", sub_id=1, request_delivery_report=True)
        self.assertStatus(sent, 200)
        msg_id = sent.json_data["id"]
        tid = sent.json_data["threadId"]

        self.assertStatus(client.list_conversations(q="5553334444"), 200)
        self.assertStatus(client.get_thread_messages(tid), 200)
        self.assertStatus(client.list_messages(box="sent"), 200)
        self.assertStatus(client.mark_message_read(msg_id, read=False), 200)
        self.assertStatus(client.mark_thread_read(tid, read=True), 200)
        self.assertStatus(client.delete_message(msg_id), 200)

    def test_call_state_ws_binary_audio_and_hal_isolated_fallback(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)

        caps = client.get_audio_capabilities()
        self.assertStatus(caps, 200)
        self.assertTrue(caps.json_data["supported"])

        with WebSocketClient(
            f"{daemon.ws_url}/api/v1/ws",
            headers=client.auth_headers(),
            origin=daemon.base_url,
        ) as ws:
            inc = client.mock_incoming_call("+15558880001", sub_id=1)
            self.assertStatus(inc, 200)
            call_id = inc.json_data["callId"]

            evt = ws.recv_json_until(lambda m: m.get("topic") == "call.incoming", timeout=5.0)
            self.assertEqual(evt["data"]["callId"], call_id)

            self.assertStatus(client.answer_call(call_id), 200)
            self.assertStatus(client.send_dtmf(call_id, "5"), 200)
            self.assertStatus(client.control_call(call_id, muted=True, speaker_on=True, on_hold=True), 200)
            self.assertStatus(client.control_call(call_id, on_hold=False), 200)

            pcm_payload = struct.pack("<8h", 100, -100, 200, -200, 300, -300, 400, -400)
            with WebSocketClient(
                f"{daemon.ws_url}/api/v1/calls/{call_id}/audio",
                headers=client.auth_headers(),
                origin=daemon.base_url,
            ) as audio_ws:
                audio_ws.send_binary_audio(1, 42, 123456, pcm_payload)
                rx_frame = audio_ws.recv_binary_audio(timeout=5.0)
                self.assertEqual(rx_frame.frame_type, 1)
                self.assertEqual(rx_frame.seq, 42)
                self.assertEqual(rx_frame.timestamp, 123456)
                self.assertEqual(rx_frame.payload, pcm_payload)

            # Idempotent hangup twice
            self.assertStatus(client.hangup_call(call_id), 200)
            self.assertStatus(client.hangup_call(call_id), 200)

        hist = client.get_call_history()
        self.assertStatus(hist, 200)
        self.assertTrue(len(hist.json_data["history"]) >= 1)

        # Isolated HAL mode (both nested mock.halVoicePathIsolated and top-level halVoicePathIsolated)
        for overrides in (
            {"mock": {"halVoicePathIsolated": True}},
            {"halVoicePathIsolated": True},
        ):
            d_iso = self.start_daemon(config_overrides=overrides)
            c_iso = self.new_authed_client(d_iso)
            iso_caps = c_iso.get_audio_capabilities()
            self.assertStatus(iso_caps, 200)
            self.assertFalse(iso_caps.json_data["supported"])
            self.assertEqual(iso_caps.json_data["reason"], "HAL_VOICE_PATH_ISOLATED")
            self.assertTrue(iso_caps.json_data["controlOnly"])

            dialed = c_iso.dial("+15551112222", sub_id=1)
            self.assertStatus(dialed, 200)
            cid = dialed.json_data["callId"]
            with self.assertRaises(WebSocketError) as audio_err:
                WebSocketClient(
                    f"{d_iso.ws_url}/api/v1/calls/{cid}/audio",
                    headers=c_iso.auth_headers(),
                    origin=d_iso.base_url,
                )
            self.assertEqual(audio_err.exception.status, 501)
            self.assertStatus(c_iso.hangup_call(cid), 200)

    def test_fixture_zip_elf_syntax_and_multi_manager_sandbox(self) -> None:
        insp = self.get_zip_inspector()
        props = insp.parse_module_prop()
        self.assertEqual(props["id"], "esim_manager")
        self.assertEqual(insp.read_text("META-INF/com/google/android/updater-script"), "#MAGISK\n")
        self.assertTrue(insp.has_member("skip_mount"))
        self.assertTrue(insp.has_member("sepolicy.rule"))
        webroot_html = insp.read_text("webroot/index.html")
        webroot_all = "\n".join(
            insp.read_text(n)
            for n in insp.namelist()
            if n.startswith("webroot/") and n.endswith((".html", ".js", ".mjs"))
        )
        self.assertIn("<html", webroot_html.lower())
        self.assertIn("ksu", webroot_all)

        # Static ELF checks across all 4 ABIs
        expected_abis = {
            "bin/arm64-v8a/esim-managerd": "arm64-v8a",
            "bin/armeabi-v7a/esim-managerd": "armeabi-v7a",
            "bin/x86_64/esim-managerd": "x86_64",
            "bin/x86/esim-managerd": "x86",
        }
        for member, exp_arch in expected_abis.items():
            elf = insp.inspect_elf(member)
            self.assertEqual(elf.arch, exp_arch)
            self.assertFalse(elf.has_pt_interp)
            self.assertTrue(elf.is_static)

        # POSIX sh & dash -n checks on every script
        for script_member in (
            "META-INF/com/google/android/update-binary",
            "customize.sh",
            "post-fs-data.sh",
            "service.sh",
            "action.sh",
            "uninstall.sh",
        ):
            chk = insp.check_shell_syntax(script_member)
            self.assertTrue(chk.ok, msg=f"{script_member} failed check: {chk}")
            self.assertTrue(chk.dash_available)
            self.assertTrue(chk.dash_ok)
            self.assertFalse(chk.has_crlf)

        # Verify bashism scanner catches [[ ... ]] & bash arrays
        with tempfile.TemporaryDirectory(prefix="esim_bashism_") as td:
            bad_zip = Path(td) / "bad.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("bad.sh", "#!/bin/sh\nif [[ \"$a\" == \"b\" ]]; then\n  arr=(1 2)\nfi\n")
            bad_insp = ZipModuleInspector(bad_zip)
            bad_chk = bad_insp.check_shell_syntax("bad.sh")
            self.assertFalse(bad_chk.ok)
            self.assertTrue(len(bad_chk.bashisms) >= 2)

        # Multi-manager customize.sh sandbox: APatch > KSU > Magisk + ABI selection + upgrade preservation
        with tempfile.TemporaryDirectory(prefix="esim_sb_all_") as td:
            td_path = Path(td)

            # 1. APatch takes precedence even if KSU=true
            ap_wd = td_path / "apatch"
            ap_res = insp.run_customize_sandbox(
                {"APATCH": "true", "KSU": "true", "ARCH": "arm64", "IS64BIT": "true", "API": "34"},
                work_dir=ap_wd,
            )
            self.assertEqual(ap_res.returncode, 0, msg=ap_res.stderr)
            self.assertIn("APatch", ap_res.stdout)
            self.assertEqual(
                (ap_res.modpath / "bin" / "esim-managerd").read_bytes(),
                insp.read_bytes("bin/arm64-v8a/esim-managerd"),
            )

            # Upgrade config preservation
            sentinel_cfg = '{"customMarker": "keep-me", "listen": "127.0.0.1:9999"}\n'
            (ap_res.data_dir / "config.json").write_text(sentinel_cfg, encoding="utf-8")
            ap_upg = insp.run_customize_sandbox(
                {"APATCH": "true", "ARCH": "arm64", "IS64BIT": "true", "API": "34"},
                work_dir=ap_wd,
            )
            self.assertEqual(ap_upg.returncode, 0, msg=ap_upg.stderr)
            self.assertEqual((ap_upg.data_dir / "config.json").read_text(encoding="utf-8"), sentinel_cfg)

            # 2. KernelSU + arm
            ksu_res = insp.run_customize_sandbox(
                {"KSU": "true", "ARCH": "arm", "IS64BIT": "false", "API": "33"},
                work_dir=td_path / "ksu",
            )
            self.assertEqual(ksu_res.returncode, 0, msg=ksu_res.stderr)
            self.assertIn("KernelSU", ksu_res.stdout)
            self.assertEqual(
                (ksu_res.modpath / "bin" / "esim-managerd").read_bytes(),
                insp.read_bytes("bin/armeabi-v7a/esim-managerd"),
            )

            # 3. Magisk + x64
            mag_res = insp.run_customize_sandbox(
                {"MAGISK_VER_CODE": "28000", "ARCH": "x64", "IS64BIT": "true", "API": "34"},
                work_dir=td_path / "magisk",
            )
            self.assertEqual(mag_res.returncode, 0, msg=mag_res.stderr)
            self.assertIn("Magisk", mag_res.stdout)
            self.assertEqual(
                (mag_res.modpath / "bin" / "esim-managerd").read_bytes(),
                insp.read_bytes("bin/x86_64/esim-managerd"),
            )

            # 4. Lifecycle sandboxes: post-fs-data, service, action, uninstall
            lc_wd = td_path / "lifecycle"
            pfsd = insp.run_post_fs_data_sandbox(work_dir=lc_wd)
            self.assertEqual(pfsd.returncode, 0, msg=pfsd.stderr)

            svc = insp.run_service_sandbox(work_dir=lc_wd)
            self.assertEqual(svc.returncode, 0, msg=svc.stderr)
            self.assertTrue(any(c.startswith("esim-managerd ") for c in svc.executed_cmds))

            act = insp.run_action_sandbox(work_dir=lc_wd)
            self.assertEqual(act.returncode, 0, msg=act.stderr)
            self.assertIn("127.0.0.1", act.stdout)

            unin = insp.run_uninstall_sandbox(work_dir=lc_wd)
            self.assertEqual(unin.returncode, 0, msg=unin.stderr)
            self.assertFalse((unin.data_dir / "esim-managerd.pid").exists())

    def test_ws_sse_invalidated_immediately_on_change_password_and_logout(self) -> None:
        daemon = self.start_daemon()
        c_admin = self.new_authed_client(daemon, auth_mode="bearer")
        c_user = self.new_authed_client(daemon, auth_mode="cookie")

        dial_resp = c_admin.dial("+15551234567", sub_id=1)
        self.assertStatus(dial_resp, 200)
        call_id = dial_resp.json_data["callId"]

        ws_ev = WebSocketClient(
            f"{daemon.ws_url}/api/v1/ws",
            headers=c_user.auth_headers(),
            origin=daemon.base_url,
        )
        sse_ev = SSEClient(
            f"{daemon.base_url}/api/v1/events",
            headers=c_user.auth_headers(),
        )
        ws_aud = WebSocketClient(
            f"{daemon.ws_url}/api/v1/calls/{call_id}/audio",
            headers=c_user.auth_headers(),
            origin=daemon.base_url,
        )
        try:
            # Part A: change-password revokes all active sessions and closes WS/Audio WS/SSE
            rot = c_admin.change_password(daemon.bootstrap_password or "", "RotatedPass#2026")
            self.assertStatus(rot, 200)

            with self.assertRaises(WebSocketClosed) as ws_cls:
                ws_ev.recv_json(timeout=1.5)
            self.assertEqual(ws_cls.exception.code, 1008)

            with self.assertRaises(WebSocketClosed) as aud_cls:
                ws_aud.recv_frame(timeout=1.5)
            self.assertEqual(aud_cls.exception.code, 1008)

            c_new = self.new_client(daemon)
            self.assertStatus(c_new.login("RotatedPass#2026"), 200)
            self.assertStatus(c_new.mock_receive_sms("+15550009999", "post-rotation-secret"), 200)

            while True:
                evt = sse_ev.read_event(timeout=1.0)
                if evt is None:
                    break
                self.assertNotIn("post-rotation-secret", evt.data)

            with self.assertRaises(WebSocketError) as reconn_ws:
                WebSocketClient(
                    f"{daemon.ws_url}/api/v1/ws",
                    headers=c_user.auth_headers(),
                    origin=daemon.base_url,
                )
            self.assertEqual(reconn_ws.exception.status, 401)

            with self.assertRaises(SSEError) as reconn_sse:
                SSEClient(
                    f"{daemon.base_url}/api/v1/events",
                    headers=c_user.auth_headers(),
                )
            self.assertEqual(reconn_sse.exception.status, 401)
        finally:
            ws_ev.close()
            sse_ev.close()
            ws_aud.close()

        # Part B: logout revokes only the logged-out session, leaving other active sessions intact
        c_one = self.new_client(daemon)
        self.assertStatus(c_one.login("RotatedPass#2026", auth_mode="cookie"), 200)
        c_two = self.new_client(daemon)
        self.assertStatus(c_two.login("RotatedPass#2026", auth_mode="bearer"), 200)

        ws_one = WebSocketClient(
            f"{daemon.ws_url}/api/v1/ws",
            headers=c_one.auth_headers(),
            origin=daemon.base_url,
        )
        sse_one = SSEClient(
            f"{daemon.base_url}/api/v1/events",
            headers=c_one.auth_headers(),
        )
        ws_two = WebSocketClient(
            f"{daemon.ws_url}/api/v1/ws",
            headers=c_two.auth_headers(),
            origin=daemon.base_url,
        )
        try:
            self.assertStatus(c_one.logout(), 200)

            with self.assertRaises(WebSocketClosed) as one_cls:
                ws_one.recv_json(timeout=1.5)
            self.assertEqual(one_cls.exception.code, 1008)

            self.assertStatus(c_two.mock_receive_sms("+15550008888", "still-authed"), 200)

            while True:
                evt = sse_one.read_event(timeout=1.0)
                if evt is None:
                    break
                self.assertNotIn("still-authed", evt.data)

            two_evt = ws_two.recv_json_until(
                lambda m: m.get("topic") == "sms.received",
                timeout=2.0,
            )
            self.assertEqual(two_evt["data"]["body"], "still-authed")
        finally:
            ws_one.close()
            sse_one.close()
            ws_two.close()

    def test_non_object_json_and_null_field_validation_no_500(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)

        # Non-object JSON payloads must return 400 (never 500)
        non_object_payloads = (b"[]", b"123", b'"str"', b"null", b"true")
        routes = (
            ("POST", "/api/v1/auth/login"),
            ("POST", "/api/v1/auth/change-password"),
            ("PUT", "/api/v1/settings"),
            ("POST", "/api/v1/sms/send"),
            ("POST", "/api/v1/calls/dial"),
            ("POST", "/api/v1/euicc/channels/slot-0/download/initiate"),
            ("POST", "/api/v1/euicc/channels/slot-0/memory-reset"),
            ("POST", "/api/v1/mock/sms/receive"),
            ("POST", "/api/v1/mock/calls/incoming"),
        )
        for method, route in routes:
            for raw in non_object_payloads:
                resp = client.raw_request(
                    method,
                    route,
                    raw_body=raw,
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(
                    resp.status,
                    400,
                    msg=f"{method} {route} with {raw!r} returned {resp.status}: {resp.text}",
                )

        # Explicit null optional fields and invalid typed fields
        self.assertStatus(
            client.raw_request("POST", "/api/v1/sms/send", json_body={"to": "+15550001234", "body": "hi", "subId": None}),
            200,
        )
        self.assertStatus(
            client.raw_request("POST", "/api/v1/sms/send", json_body={"to": "+15550001234", "body": "hi", "subId": "abc"}),
            400,
        )
        self.assertStatus(
            client.raw_request("POST", "/api/v1/calls/dial", json_body={"number": "+15550001234", "subId": None}),
            200,
        )
        self.assertStatus(
            client.raw_request("POST", "/api/v1/mock/sms/receive", json_body={"from": "+15550001234", "body": "hi", "subId": None}),
            200,
        )
        incoming = client.raw_request("POST", "/api/v1/mock/calls/incoming", json_body={"number": "+15550001234", "subId": None})
        self.assertStatus(incoming, 200)
        call_id = incoming.json_data["callId"]
        self.assertStatus(client.answer_call(call_id), 200)
        self.assertStatus(
            client.raw_request(
                "POST",
                f"/api/v1/calls/{call_id}/control",
                json_body={"muted": None, "speakerOn": None, "onHold": None},
            ),
            200,
        )
        self.assertStatus(
            client.raw_request(
                "POST",
                f"/api/v1/calls/{call_id}/control",
                json_body={"muted": "false"},
            ),
            400,
        )
        self.assertStatus(client.hangup_call(call_id), 200)

        self.assertStatus(
            client.raw_request(
                "POST",
                "/api/v1/euicc/channels/slot-0/profiles/8901260000000000002/enable",
                json_body={"portId": None, "refreshFlag": None},
            ),
            200,
        )
        dl = client.initiate_download("slot-0", smdp_address="smdp.example.com", matching_id="MATCH-NULL-CANCEL")
        self.assertStatus(dl, 200)
        self.assertStatus(
            client.raw_request(
                "POST",
                f"/api/v1/euicc/download/{dl.json_data['sessionId']}/cancel",
                json_body={"reason": None},
            ),
            200,
        )
        self.assertStatus(
            client.raw_request(
                "POST",
                "/api/v1/euicc/channels/slot-0/download/initiate",
                json_body={"smdpAddress": None, "matchingId": None},
            ),
            400,
        )

        self.assertStatus(
            client.raw_request(
                "POST",
                "/api/v1/euicc/channels/slot-0/memory-reset",
                json_body={"resetOptions": None, "confirmEidSuffix": "0000"},
            ),
            403,
        )
        self.assertStatus(
            client.raw_request(
                "POST",
                "/api/v1/euicc/channels/slot-0/memory-reset",
                json_body={"resetOptions": "bad", "confirmEidSuffix": "678901"},
            ),
            400,
        )

        self.assertStatus(
            client.raw_request("PUT", "/api/v1/settings", json_body={"port": True}),
            400,
        )
        self.assertStatus(
            client.raw_request("PUT", "/api/v1/settings", json_body={"customIsdrAids": None}),
            200,
        )
        self.assertStatus(client.get_isdr_aids(), 200)

    def test_m1_style_state_dir_background_service_and_skipunzip_sandbox(self) -> None:
        base_insp = self.get_zip_inspector()
        customize_sh = (
            "SKIPUNZIP=1\n"
            "unzip -qo \"$ZIPFILE\" -x 'META-INF/*' -d \"$MODPATH\" || abort 'unzip failed'\n"
            "STATE_DIR=\"${ESIM_STATE_DIR:-/data/adb/esim_manager}\"\n"
            "case \"${ARCH:-}\" in\n"
            "  arm64) TARGET_ABI='arm64-v8a' ;;\n"
            "  arm) TARGET_ABI='armeabi-v7a' ;;\n"
            "  x64) TARGET_ABI='x86_64' ;;\n"
            "  x86) TARGET_ABI='x86' ;;\n"
            "  *) abort 'bad arch' ;;\n"
            "esac\n"
            "cp -f \"$MODPATH/bin/$TARGET_ABI/esim-managerd\" \"$MODPATH/bin/esim-managerd\"\n"
            "chmod 0755 \"$MODPATH/bin/esim-managerd\"\n"
            "mkdir -p \"$STATE_DIR\" \"$STATE_DIR/logs\" \"$STATE_DIR/tmp\" \"$STATE_DIR/data\" \"$STATE_DIR/certs\"\n"
            "if [ ! -f \"$STATE_DIR/config.json\" ]; then\n"
            "  printf '{\"listen\":\"127.0.0.1:8765\"}\\n' > \"$STATE_DIR/config.json\"\n"
            "fi\n"
        )
        post_fs_data_sh = (
            "#!/system/bin/sh\n"
            "STATE_DIR=\"${ESIM_STATE_DIR:-/data/adb/esim_manager}\"\n"
            "mkdir -p \"$STATE_DIR/logs\" \"$STATE_DIR/tmp\" \"$STATE_DIR/data\" \"$STATE_DIR/certs\"\n"
            "rm -f \"$STATE_DIR/tmp/esim-managerd.pid\" \"$STATE_DIR/tmp/service.pid\" \"$STATE_DIR/tmp/stopping\"\n"
            "exit 0\n"
        )
        service_sh = (
            "#!/system/bin/sh\n"
            "MODDIR=${0%/*}\n"
            "STATE_DIR=\"${ESIM_STATE_DIR:-/data/adb/esim_manager}\"\n"
            "BOOT_TIMEOUT=\"${ESIM_BOOT_TIMEOUT:-120}\"\n"
            "POLL_INTERVAL=\"${ESIM_BOOT_POLL_INTERVAL:-2}\"\n"
            "PID_FILE=\"$STATE_DIR/tmp/esim-managerd.pid\"\n"
            "WD_PID_FILE=\"$STATE_DIR/tmp/service.pid\"\n"
            "STOP_MARKER=\"$STATE_DIR/tmp/stopping\"\n"
            "mkdir -p \"$STATE_DIR/logs\" \"$STATE_DIR/tmp\"\n"
            "[ -f \"$STOP_MARKER\" ] && exit 0\n"
            "(\n"
            "  DAEMON_PID=''\n"
            "  cleanup() {\n"
            "    [ -n \"$DAEMON_PID\" ] && kill \"$DAEMON_PID\" 2>/dev/null || true\n"
            "    rm -f \"$PID_FILE\" \"$WD_PID_FILE\"\n"
            "    exit 0\n"
            "  }\n"
            "  trap cleanup TERM INT\n"
            "  _w=0\n"
            "  _booted=0\n"
            "  while [ \"$_w\" -lt \"$BOOT_TIMEOUT\" ]; do\n"
            "    if [ \"$(getprop sys.boot_completed 2>/dev/null || true)\" = \"1\" ]; then\n"
            "      _booted=1\n"
            "      break\n"
            "    fi\n"
            "    sleep \"$POLL_INTERVAL\"\n"
            "    _w=$((_w + POLL_INTERVAL))\n"
            "  done\n"
            "  [ \"$_booted\" -eq 1 ] || exit 1\n"
            "  \"$MODDIR/bin/esim-managerd\" --config \"$STATE_DIR/config.json\" >> \"$STATE_DIR/logs/esim-managerd.log\" 2>&1 &\n"
            "  DAEMON_PID=$!\n"
            "  printf '%s\\n' \"$DAEMON_PID\" > \"$PID_FILE\"\n"
            "  wait \"$DAEMON_PID\" 2>/dev/null || true\n"
            "  rm -f \"$PID_FILE\" \"$WD_PID_FILE\"\n"
            ") >/dev/null 2>&1 &\n"
            "printf '%s\\n' \"$!\" > \"$WD_PID_FILE\"\n"
            "exit 0\n"
        )
        action_sh = (
            "#!/system/bin/sh\n"
            "MODDIR=${0%/*}\n"
            "STATE_DIR=\"${ESIM_STATE_DIR:-/data/adb/esim_manager}\"\n"
            "PID_FILE=\"$STATE_DIR/tmp/esim-managerd.pid\"\n"
            "if [ ! -f \"$PID_FILE\" ]; then\n"
            "  ${ESIM_SH:-sh} \"$MODDIR/service.sh\"\n"
            "fi\n"
            "printf 'WebUI URL: http://127.0.0.1:8765\\n'\n"
            "exit 0\n"
        )
        uninstall_sh = (
            "#!/system/bin/sh\n"
            "STATE_DIR=\"${ESIM_STATE_DIR:-/data/adb/esim_manager}\"\n"
            "mkdir -p \"$STATE_DIR/tmp\"\n"
            ": > \"$STATE_DIR/tmp/stopping\"\n"
            "for pf in \"$STATE_DIR/tmp/service.pid\" \"$STATE_DIR/tmp/esim-managerd.pid\"; do\n"
            "  if [ -f \"$pf\" ]; then\n"
            "    p=$(cat \"$pf\" 2>/dev/null || true)\n"
            "    [ -n \"$p\" ] && kill \"$p\" 2>/dev/null || true\n"
            "  fi\n"
            "done\n"
            "rm -rf \"$STATE_DIR/tmp\"\n"
            "exit 0\n"
        )

        with tempfile.TemporaryDirectory(prefix="esim_m1_style_") as td:
            td_path = Path(td)
            m1_zip = td_path / "m1-style-module.zip"
            with zipfile.ZipFile(m1_zip, "w") as zf:
                zf.writestr("META-INF/com/google/android/updater-script", "#MAGISK\n")
                zf.writestr("META-INF/com/google/android/update-binary", base_insp.read_bytes("META-INF/com/google/android/update-binary"))
                zf.writestr("module.prop", base_insp.read_bytes("module.prop"))
                zf.writestr("customize.sh", customize_sh)
                zf.writestr("post-fs-data.sh", post_fs_data_sh)
                zf.writestr("service.sh", service_sh)
                zf.writestr("action.sh", action_sh)
                zf.writestr("uninstall.sh", uninstall_sh)
                for abi in ("arm64-v8a", "armeabi-v7a", "x86_64", "x86"):
                    zf.writestr(f"bin/{abi}/esim-managerd", base_insp.read_bytes(f"bin/{abi}/esim-managerd"))

            insp = ZipModuleInspector(m1_zip)
            wd = td_path / "sb"

            res1 = insp.run_customize_sandbox(
                {"APATCH": "true", "ARCH": "arm64", "IS64BIT": "true", "API": "34"},
                work_dir=wd,
            )
            self.assertEqual(res1.returncode, 0, msg=res1.stderr)
            self.assertTrue((res1.modpath / "bin" / "esim-managerd").is_file())
            self.assertTrue((res1.data_dir / "tmp").is_dir())

            # Config preservation across upgrade
            sentinel = '{"listen":"127.0.0.1:9876","keep":true}\n'
            (res1.data_dir / "config.json").write_text(sentinel, encoding="utf-8")
            res2 = insp.run_customize_sandbox(
                {"APATCH": "true", "ARCH": "arm64", "IS64BIT": "true", "API": "34"},
                work_dir=wd,
            )
            self.assertEqual(res2.returncode, 0, msg=res2.stderr)
            self.assertEqual((res2.data_dir / "config.json").read_text(encoding="utf-8"), sentinel)

            pfsd = insp.run_post_fs_data_sandbox(work_dir=wd)
            self.assertEqual(pfsd.returncode, 0, msg=pfsd.stderr)

            svc = insp.run_service_sandbox(work_dir=wd)
            self.assertEqual(svc.returncode, 0, msg=svc.stderr)
            self.assertTrue(
                any(c.startswith("esim-managerd ") for c in svc.executed_cmds),
                msg=f"executed_cmds={svc.executed_cmds!r}",
            )
            self.assertTrue((svc.data_dir / "logs" / "esim-managerd.log").is_file())
            self.assertTrue((svc.data_dir / "tmp" / "stopping").is_file())

            # Clear tmp/stopping left by run_service_sandbox before action sandbox test
            (svc.data_dir / "tmp" / "stopping").unlink(missing_ok=True)
            (svc.data_dir / "tmp" / "esim-managerd.pid").unlink(missing_ok=True)

            act = insp.run_action_sandbox(work_dir=wd)
            self.assertEqual(act.returncode, 0, msg=act.stderr)
            self.assertIn("127.0.0.1", act.stdout)

            unin = insp.run_uninstall_sandbox(work_dir=wd)
            self.assertEqual(unin.returncode, 0, msg=unin.stderr)
            self.assertFalse((unin.data_dir / "tmp" / "esim-managerd.pid").exists())

            # Boot timeout termination check when sys.boot_completed=0 (must not hang)
            boot_fail_wd = td_path / "boot_fail"
            boot_fail_wd.mkdir(parents=True, exist_ok=True)
            (boot_fail_wd / "props.env").write_text(
                "sys.boot_completed=0\nro.build.version.sdk=34\nro.product.cpu.abi=arm64-v8a\n",
                encoding="utf-8",
            )
            svc_timeout = insp.run_service_sandbox(work_dir=boot_fail_wd, wait_timeout=1.5)
            self.assertFalse(any(c.startswith("esim-managerd ") for c in svc_timeout.executed_cmds))
