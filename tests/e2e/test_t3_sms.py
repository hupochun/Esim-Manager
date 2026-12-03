"""Tier 3 Complete Multi-SIM SMS Management & Real-Time Push E2E Tests (F18-F20)."""

from __future__ import annotations

import http.server
import json
import threading
import time
from typing import Any

from tests.e2e.harness.base import E2ETestCase
from tests.e2e.harness.ws_client import WebSocketClient


class TestSmsManagementAndRealtime(E2ETestCase):
    """Exercises F18 (SIMs/Conversations/Boxes), F19 (Read/Delete), and F20 (Segments/Send/WS Push)."""

    def test_f18_list_sims_conversations_system_boxes_filters_and_pagination(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)

        # 1. List active SIM subscriptions
        sims_resp = client.list_sms_sims()
        self.assertStatus(sims_resp, 200)
        sims = self.unwrap_list(sims_resp, "sims")
        self.assertGreaterEqual(len(sims), 2, msg=f"Expected >= 2 pre-seeded SIMs in mock mode: {sims!r}")
        sub_ids = {int(s["subId"]) for s in sims}
        self.assertTrue(len(sub_ids) >= 2)
        for sim in sims:
            self.assertIn("slotIndex", sim)
            self.assertTrue(sim.get("displayName") or sim.get("carrierName"))

        # 2. List conversations + pagination + subId filter
        conv_all = client.list_conversations(limit=50, offset=0)
        self.assertStatus(conv_all, 200)
        convs = self.unwrap_list(conv_all, "conversations")
        self.assertGreaterEqual(len(convs), 1)
        total_convs = int(conv_all.json_data.get("total", len(convs)))
        self.assertGreaterEqual(total_convs, len(convs))

        conv_p1 = self.unwrap_list(client.list_conversations(limit=1, offset=0), "conversations")
        self.assertEqual(len(conv_p1), 1)
        if total_convs >= 2:
            conv_p2 = self.unwrap_list(client.list_conversations(limit=1, offset=1), "conversations")
            self.assertEqual(len(conv_p2), 1)
            self.assertNotEqual(conv_p1[0]["threadId"], conv_p2[0]["threadId"])

        first_sub = sorted(sub_ids)[0]
        conv_sub = self.unwrap_list(client.list_conversations(sub_id=first_sub), "conversations")
        self.assertTrue(all(int(c["subId"]) == first_sub for c in conv_sub))

        # 3. List messages across system boxes, read filter, search query, and pagination
        all_msgs_resp = client.list_messages(box="all", limit=100, offset=0)
        self.assertStatus(all_msgs_resp, 200)
        all_msgs = self.unwrap_list(all_msgs_resp, "messages")
        self.assertGreaterEqual(len(all_msgs), 2)

        for box in ("inbox", "sent", "draft", "outbox", "failed", "queued"):
            box_resp = client.list_messages(box=box, limit=50, offset=0)
            self.assertStatus(box_resp, 200)
            box_items = self.unwrap_list(box_resp, "messages")
            for item in box_items:
                self.assertEqual(item["box"], box)

        unread_items = self.unwrap_list(client.list_messages(read=False), "messages")
        self.assertTrue(all(item["read"] is False for item in unread_items))
        read_items = self.unwrap_list(client.list_messages(read=True), "messages")
        self.assertTrue(all(item["read"] is True for item in read_items))

        # Thread messages view
        sample_tid = int(convs[0]["threadId"])
        th_resp = client.get_thread_messages(sample_tid, limit=20, offset=0)
        self.assertStatus(th_resp, 200)
        th_msgs = self.unwrap_list(th_resp, "messages")
        self.assertGreaterEqual(len(th_msgs), 1)
        self.assertTrue(all(int(m["threadId"]) == sample_tid for m in th_msgs))

    def test_f20_gsm7_and_ucs2_segment_calculator_boundaries(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)

        # Empty body
        empty_seg = client.preview_sms_segments("")
        self.assertStatus(empty_seg, 200)
        self.assertEqual(empty_seg.json_data["segmentCount"], 0)

        # GSM-7 single vs multipart boundary (160 -> 1, 161 -> 2, 306 -> 2, 307 -> 3)
        for length, want_segs, want_limit in (
            (1, 1, 160),
            (160, 1, 160),
            (161, 2, 153),
            (306, 2, 153),
            (307, 3, 153),
        ):
            r = client.preview_sms_segments("A" * length)
            self.assertStatus(r, 200)
            self.assertEqual(r.json_data["encoding"], "GSM7", msg=f"len={length}")
            self.assertEqual(r.json_data["charCount"], length, msg=f"len={length}")
            self.assertEqual(r.json_data["segmentCount"], want_segs, msg=f"len={length}")
            self.assertEqual(r.json_data["perSegmentLimit"], want_limit, msg=f"len={length}")

        # GSM-7 extension table character ('€' = 2 septets: 80 * '€' = 160 septets -> 1 seg; 81 * '€' = 162 -> 2 segs)
        ext_80 = client.preview_sms_segments("€" * 80)
        self.assertStatus(ext_80, 200)
        self.assertEqual(ext_80.json_data["encoding"], "GSM7")
        self.assertEqual(ext_80.json_data["charCount"], 160)
        self.assertEqual(ext_80.json_data["segmentCount"], 1)

        ext_81 = client.preview_sms_segments("€" * 81)
        self.assertStatus(ext_81, 200)
        self.assertEqual(ext_81.json_data["encoding"], "GSM7")
        self.assertEqual(ext_81.json_data["charCount"], 162)
        self.assertEqual(ext_81.json_data["segmentCount"], 2)

        # UCS-2 CJK & Emoji boundaries (70 UTF-16 units -> 1 seg, 71 -> 2 segs)
        u70 = client.preview_sms_segments("中" * 70)
        self.assertStatus(u70, 200)
        self.assertEqual(u70.json_data["encoding"], "UCS2")
        self.assertEqual(u70.json_data["charCount"], 70)
        self.assertEqual(u70.json_data["segmentCount"], 1)

        u71 = client.preview_sms_segments("中" * 71)
        self.assertStatus(u71, 200)
        self.assertEqual(u71.json_data["encoding"], "UCS2")
        self.assertEqual(u71.json_data["charCount"], 71)
        self.assertEqual(u71.json_data["segmentCount"], 2)

    def test_f19_f20_send_single_multipart_read_unread_delete_and_ws_incoming_push(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)

        sims = self.unwrap_list(client.list_sms_sims(), "sims")
        sub1 = int(sims[0]["subId"])
        sub2 = int(sims[1]["subId"]) if len(sims) >= 2 else sub1

        # Validation: empty destination or empty body -> 400
        self.assertErrorResponse(client.send_sms("", "hello", sub_id=sub1), 400)
        self.assertErrorResponse(client.send_sms("+15554440001", "", sub_id=sub1), 400)

        with WebSocketClient(
            f"{daemon.ws_url}/api/v1/ws",
            headers=client.auth_headers(),
            origin=daemon.base_url,
        ) as ws:
            # 1. Send single GSM-7 SMS on sub1 + delivery report
            single_resp = client.send_sms(
                "+15554441111",
                "Single GSM-7 verification code 842910",
                sub_id=sub1,
                request_delivery_report=True,
            )
            self.assertStatus(single_resp, 200)
            single_msg = single_resp.json_data
            self.assertEqual(single_msg["address"], "+15554441111")
            self.assertEqual(int(single_msg["subId"]), sub1)
            self.assertEqual(single_msg["box"], "sent")
            single_id = int(single_msg["id"])
            single_tid = int(single_msg["threadId"])

            status_evt = ws.recv_json_until(lambda m: m.get("topic") == "sms.status", timeout=5.0)
            self.assertIsNotNone(status_evt.get("data"))

            # 2. Send multipart UCS-2 SMS on sub2 (> 70 CJK chars)
            long_cjk = "这是一条用于验证双卡多段长短信发送与会话归档的端到端测试消息！" * 3
            multi_resp = client.send_sms("+15554442222", long_cjk, sub_id=sub2)
            self.assertStatus(multi_resp, 200)
            multi_msg = multi_resp.json_data
            self.assertEqual(int(multi_msg["subId"]), sub2)
            self.assertEqual(multi_msg["body"], long_cjk)
            multi_tid = int(multi_msg["threadId"])

            # Search query finds the new conversation and message
            q_convs = self.unwrap_list(client.list_conversations(q="842910"), "conversations")
            self.assertTrue(any(int(c["threadId"]) == single_tid for c in q_convs))

            # 3. Simulate incoming SMS via POST /api/v1/mock/sms/receive & verify real-time sms.received WS push
            inc_text = "【银行验证码】您的动态验证码为 391042，5分钟内有效。"
            rx_resp = client.mock_receive_sms("+15554441111", inc_text, sub_id=sub1)
            self.assertStatus(rx_resp, 200)
            rx_id = int(rx_resp.json_data["id"])

            rx_evt = ws.recv_json_until(
                lambda m: m.get("topic") == "sms.received"
                and self.extract_sms_from_event(m).get("body") == inc_text,
                timeout=5.0,
            )
            rx_data = self.extract_sms_from_event(rx_evt)
            self.assertEqual(rx_data.get("address"), "+15554441111")
            self.assertFalse(rx_data.get("read", True))

        # 4. Mark individual message read/unread & mark entire thread read/unread (F19)
        conv_before = next(
            c
            for c in self.unwrap_list(client.list_conversations(), "conversations")
            if int(c["threadId"]) == single_tid
        )
        self.assertGreaterEqual(int(conv_before["unreadCount"]), 1)

        self.assertStatus(client.mark_message_read(rx_id, read=True), (200, 204))
        self.assertStatus(client.mark_message_read(rx_id, read=False), (200, 204))
        self.assertStatus(client.mark_thread_read(single_tid, read=True), (200, 204))

        conv_after = next(
            c
            for c in self.unwrap_list(client.list_conversations(), "conversations")
            if int(c["threadId"]) == single_tid
        )
        self.assertEqual(int(conv_after["unreadCount"]), 0)

        # 5. Delete individual message & delete entire thread (F19)
        self.assertStatus(client.delete_message(single_id), (200, 204))
        self.assertErrorResponse(client.delete_message(single_id), 404)

        self.assertStatus(client.delete_thread(multi_tid), (200, 204))
        self.assertErrorResponse(client.get_thread_messages(multi_tid), 404)

    def test_f20_wecom_webhook_push_redaction_test_and_incoming_sms(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)

        captured: list[dict[str, Any]] = []
        cond = threading.Condition()

        class _WeComCaptureHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                try:
                    parsed = json.loads(raw.decode("utf-8"))
                except Exception:
                    parsed = None
                with cond:
                    captured.append(
                        {
                            "path": self.path,
                            "contentType": self.headers.get("Content-Type", ""),
                            "payload": parsed,
                        }
                    )
                    cond.notify_all()
                resp_bytes = json.dumps({"errcode": 0, "errmsg": "ok"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.end_headers()
                self.wfile.write(resp_bytes)

        hook_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _WeComCaptureHandler)
        hook_port = hook_server.server_address[1]
        hook_thread = threading.Thread(target=hook_server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        hook_thread.start()

        def _cleanup_hook_server() -> None:
            hook_server.shutdown()
            hook_thread.join(timeout=2.0)
            hook_server.server_close()

        self.addCleanup(_cleanup_hook_server)

        def _wait_for_captures(min_count: int, timeout: float = 5.0) -> list[dict[str, Any]]:
            deadline = time.monotonic() + timeout
            with cond:
                while len(captured) < min_count:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    cond.wait(timeout=rem)
                return list(captured)

        # 1. Baseline settings & status before configuration
        base_settings = client.get_settings()
        self.assertStatus(base_settings, 200)
        base_wecom = base_settings.json_data.get("wecomPush")
        self.assertIsInstance(base_wecom, dict, msg=f"Missing wecomPush in settings: {base_settings.json_data!r}")
        self.assertFalse(base_wecom["enabled"])
        self.assertFalse(base_wecom["webhookConfigured"])

        base_status = client.get_wecom_push_status()
        self.assertStatus(base_status, 200)
        self.assertFalse(base_status.json_data["enabled"])
        self.assertFalse(base_status.json_data["webhookConfigured"])
        self.assertEqual(int(base_status.json_data["sentCount"]), 0)

        # Validation: enabling without webhookUrl must fail with 400
        bad_enable = client.update_settings({"wecomPush": {"enabled": True}})
        self.assertErrorResponse(bad_enable, 400)

        # 2. Configure WeCom webhook push via PUT /api/v1/settings
        secret_key = "e2e-test-secret-9999"
        webhook_url = f"http://127.0.0.1:{hook_port}/cgi-bin/webhook/send?key={secret_key}"
        put_resp = client.update_settings(
            {
                "wecomPush": {
                    "enabled": True,
                    "webhookUrl": webhook_url,
                    "msgType": "markdown",
                    "includeSimInfo": True,
                    "deviceName": "E2E-Lab",
                }
            }
        )
        self.assertStatus(put_resp, 200)
        self.assertNotIn(secret_key, put_resp.text)

        # 3. Verify GET /api/v1/settings strictly redacts webhookUrl
        got_settings = client.get_settings()
        self.assertStatus(got_settings, 200)
        self.assertNotIn(secret_key, got_settings.text)
        wecom_view = got_settings.json_data["wecomPush"]
        self.assertTrue(wecom_view["enabled"])
        self.assertTrue(wecom_view["webhookConfigured"])
        self.assertNotIn("webhookUrl", wecom_view)
        masked_url = str(wecom_view.get("webhookUrlMasked") or "")
        self.assertTrue(
            masked_url.endswith("9999") and "****" in masked_url,
            msg=f"Unexpected webhookUrlMasked: {masked_url!r}",
        )
        self.assertEqual(wecom_view["msgType"], "markdown")
        self.assertTrue(wecom_view["includeSimInfo"])

        # Blank webhookUrl without clearWebhook preserves stored secret
        preserve_resp = client.update_settings(
            {"wecomPush": {"webhookUrl": "", "deviceName": "E2E-Lab-2"}}
        )
        self.assertStatus(preserve_resp, 200)
        preserved_view = preserve_resp.json_data["wecomPush"]
        self.assertTrue(preserved_view["webhookConfigured"])
        self.assertTrue(str(preserved_view.get("webhookUrlMasked") or "").endswith("9999"))
        self.assertEqual(preserved_view.get("deviceName"), "E2E-Lab-2")

        # 4. POST /api/v1/sms/push/wecom/test delivers test markdown payload via saved URL
        test_resp = client.test_wecom_push({})
        self.assertStatus(test_resp, 200)
        self.assertTrue(test_resp.json_data.get("ok"))
        self.assertEqual(int(test_resp.json_data.get("errcode", -1)), 0)
        self.assertEqual(test_resp.json_data.get("errmsg"), "ok")
        self.assertGreaterEqual(int(test_resp.json_data.get("latencyMs", -1)), 0)

        hits_after_test = _wait_for_captures(1, timeout=5.0)
        self.assertGreaterEqual(len(hits_after_test), 1)
        test_hit = hits_after_test[0]
        self.assertEqual(test_hit["path"], f"/cgi-bin/webhook/send?key={secret_key}")
        test_payload = test_hit["payload"]
        self.assertIsInstance(test_payload, dict)
        self.assertEqual(test_payload.get("msgtype"), "markdown")
        test_md = str((test_payload.get("markdown") or {}).get("content") or "")
        self.assertIn("Esim-Manager", test_md)
        self.assertIn("E2E-Lab-2", test_md)

        # Also verify unsaved text-mode override on /test
        text_test_resp = client.test_wecom_push(
            {"msgType": "text", "mentionedList": ["@all"]}
        )
        self.assertStatus(text_test_resp, 200)
        self.assertTrue(text_test_resp.json_data.get("ok"))
        hits_after_text_test = _wait_for_captures(2, timeout=5.0)
        self.assertGreaterEqual(len(hits_after_text_test), 2)
        text_payload = hits_after_text_test[1]["payload"]
        self.assertEqual(text_payload.get("msgtype"), "text")
        self.assertEqual((text_payload.get("text") or {}).get("mentioned_list"), ["@all"])

        # 5. Incoming SMS via POST /api/v1/mock/sms/receive triggers automatic WeCom markdown push
        sims = self.unwrap_list(client.list_sms_sims(), "sims")
        sub1 = int(sims[0]["subId"])
        sender = "+15559990001"
        sms_body = "WeCom E2E OTP code 738291"
        rx_resp = client.mock_receive_sms(sender, sms_body, sub_id=sub1)
        self.assertStatus(rx_resp, 200)

        hits_after_rx = _wait_for_captures(3, timeout=5.0)
        self.assertGreaterEqual(
            len(hits_after_rx),
            3,
            msg=f"Expected automatic WeCom push for incoming SMS, captured={hits_after_rx!r}",
        )
        sms_payload = hits_after_rx[2]["payload"]
        self.assertIsInstance(sms_payload, dict)
        self.assertEqual(sms_payload.get("msgtype"), "markdown")
        sms_md = str((sms_payload.get("markdown") or {}).get("content") or "")
        self.assertIn(sender, sms_md)
        self.assertIn(sms_body, sms_md)
        self.assertTrue(
            f"#{sub1}" in sms_md or "SIM " in sms_md,
            msg=f"Expected SIM info in WeCom markdown payload: {sms_md!r}",
        )

        # 6. GET /api/v1/sms/push/wecom/status reports sentCount >= 1
        status_data: dict[str, Any] = {}
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            st_resp = client.get_wecom_push_status()
            self.assertStatus(st_resp, 200)
            status_data = st_resp.json_data
            if int(status_data.get("sentCount", 0)) >= 1:
                break
            time.sleep(0.05)

        self.assertTrue(status_data.get("enabled"))
        self.assertTrue(status_data.get("webhookConfigured"))
        self.assertGreaterEqual(int(status_data.get("sentCount", 0)), 1, msg=f"Status: {status_data!r}")
        self.assertEqual(int(status_data.get("failedCount", 0)), 0, msg=f"Status: {status_data!r}")
        self.assertTrue(status_data.get("lastSuccessAt"), msg=f"Expected lastSuccessAt in {status_data!r}")

        # 7. Clear webhook and disable cleanly
        clear_resp = client.update_settings(
            {"wecomPush": {"enabled": False, "clearWebhook": True}}
        )
        self.assertStatus(clear_resp, 200)
        cleared_view = clear_resp.json_data["wecomPush"]
        self.assertFalse(cleared_view["enabled"])
        self.assertFalse(cleared_view["webhookConfigured"])
        self.assertFalse(cleared_view.get("webhookUrlMasked"))
