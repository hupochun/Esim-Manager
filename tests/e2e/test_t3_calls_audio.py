"""Tier 3 Call State Machine, Remote Control & Binary WS Voice Audio E2E Tests (F21-F23)."""

from __future__ import annotations

import struct

from tests.e2e.harness.base import E2ETestCase
from tests.e2e.harness.ws_client import BinaryAudioFrame, WebSocketClient, WebSocketError


class TestCallsAndVoiceAudio(E2ETestCase):
    """Exercises F21 (State/History), F22 (Dial/Answer/DTMF/Control/Hangup), and F23 (PCM Audio/HAL)."""

    def test_f21_call_history_list_filters_and_delete(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)

        hist_resp = client.get_call_history(limit=50, offset=0)
        self.assertStatus(hist_resp, 200)
        items = self.unwrap_list(hist_resp, "history")
        self.assertGreaterEqual(len(items), 2, msg=f"Expected pre-seeded call history entries: {items!r}")

        first = items[0]
        self.assertIn("id", first)
        self.assertIn("number", first)
        self.assertIn("type", first)
        self.assertIn("duration", first)

        # Pagination & query filter
        p1 = self.unwrap_list(client.get_call_history(limit=1, offset=0), "history")
        self.assertEqual(len(p1), 1)
        q_match = self.unwrap_list(client.get_call_history(q=str(first["number"])[-4:]), "history")
        self.assertTrue(any(int(e["id"]) == int(first["id"]) for e in q_match))

        # Delete entry -> 404 on second delete
        del_id = int(first["id"])
        self.assertStatus(client.delete_call_history(del_id), (200, 204))
        self.assertErrorResponse(client.delete_call_history(del_id), 404)

    def test_f21_f22_outgoing_dial_remote_answer_dtmf_controls_hangup_and_history_append(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)

        # Invalid dial number rejected with 400
        self.assertErrorResponse(client.dial(""), 400)
        self.assertErrorResponse(client.dial("invalid-phone-abc!"), 400)

        before_total = int(client.get_call_history(limit=1, offset=0).json_data.get("total", 0))

        with WebSocketClient(
            f"{daemon.ws_url}/api/v1/ws",
            headers=client.auth_headers(),
            origin=daemon.base_url,
        ) as ws:
            # 1. Dial outgoing call -> DIALING_OUTGOING
            dial_resp = client.dial("+15556667788", sub_id=1)
            self.assertStatus(dial_resp, 200)
            call_id = dial_resp.json_data["callId"]
            self.assertEqual(dial_resp.json_data["state"], "DIALING_OUTGOING")
            self.assertEqual(dial_resp.json_data["direction"], "outgoing")

            dial_evt = ws.recv_json_until(
                lambda m: m.get("topic") == "call.state"
                and self.extract_call_from_event(m).get("callId") == call_id,
                timeout=5.0,
            )
            self.assertEqual(self.extract_call_from_event(dial_evt).get("state"), "DIALING_OUTGOING")

            active_list = self.unwrap_list(client.get_active_calls(), "calls")
            self.assertTrue(any(c["callId"] == call_id for c in active_list))

            # 2. Simulate remote party answer -> ACTIVE
            ans_resp = client.mock_remote_answer(call_id)
            self.assertStatus(ans_resp, 200)
            self.assertEqual(ans_resp.json_data["state"], "ACTIVE")

            act_evt = ws.recv_json_until(
                lambda m: m.get("topic") == "call.state"
                and self.extract_call_from_event(m).get("callId") == call_id
                and self.extract_call_from_event(m).get("state") == "ACTIVE",
                timeout=5.0,
            )
            self.assertEqual(self.extract_call_from_event(act_evt).get("state"), "ACTIVE")

            # 3. DTMF tones (valid digits 0-9*#A-D vs invalid)
            for digit in ("1", "*", "#", "A"):
                self.assertStatus(client.send_dtmf(call_id, digit), (200, 204))
            self.assertErrorResponse(client.send_dtmf(call_id, "ZZ"), 400)
            self.assertErrorResponse(client.send_dtmf(call_id, ""), 400)

            # 4. Mute / Speaker / Hold / Unhold controls
            ctrl_hold = client.control_call(call_id, muted=True, speaker_on=True, on_hold=True)
            self.assertStatus(ctrl_hold, 200)
            self.assertTrue(ctrl_hold.json_data["muted"])
            self.assertTrue(ctrl_hold.json_data["speakerOn"])
            self.assertTrue(ctrl_hold.json_data["onHold"])
            self.assertEqual(ctrl_hold.json_data["state"], "HOLDING")

            hold_evt = ws.recv_json_until(
                lambda m: m.get("topic") == "call.state"
                and self.extract_call_from_event(m).get("callId") == call_id
                and self.extract_call_from_event(m).get("state") == "HOLDING",
                timeout=5.0,
            )
            self.assertTrue(self.extract_call_from_event(hold_evt).get("onHold"))

            ctrl_resume = client.control_call(call_id, muted=False, on_hold=False)
            self.assertStatus(ctrl_resume, 200)
            self.assertEqual(ctrl_resume.json_data["state"], "ACTIVE")

            # 5. Hangup (idempotent) -> DISCONNECTED + new call history record
            self.assertStatus(client.hangup_call(call_id), (200, 204))
            self.assertStatus(client.hangup_call(call_id), (200, 204))

            disc_evt = ws.recv_json_until(
                lambda m: m.get("topic") == "call.state"
                and self.extract_call_from_event(m).get("callId") == call_id
                and self.extract_call_from_event(m).get("state") == "DISCONNECTED",
                timeout=5.0,
            )
            self.assertEqual(self.extract_call_from_event(disc_evt).get("state"), "DISCONNECTED")

        active_after = self.unwrap_list(client.get_active_calls(), "calls")
        self.assertFalse(any(c["callId"] == call_id for c in active_after))

        hist_after = client.get_call_history(limit=20, offset=0)
        self.assertStatus(hist_after, 200)
        self.assertGreater(int(hist_after.json_data.get("total", 0)), before_total)
        hist_numbers = [h["number"] for h in self.unwrap_list(hist_after, "history")]
        self.assertIn("+15556667788", hist_numbers)

    def test_f21_f22_f23_incoming_call_answer_binary_ws_pcm_audio_and_capabilities(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)

        # 1. Verify /api/v1/calls/audio/capabilities contract
        caps_resp = client.get_audio_capabilities()
        self.assertStatus(caps_resp, 200)
        caps = self.assertJsonHasKeys(caps_resp, ("supported", "controlOnly", "channels"))
        self.assertTrue(caps["supported"])
        self.assertFalse(caps["controlOnly"])
        sample_rate = int(caps.get("sampleRateHz", caps.get("sampleRate", 0)))
        self.assertEqual(sample_rate, 16000)
        self.assertEqual(int(caps["channels"]), 1)

        with WebSocketClient(
            f"{daemon.ws_url}/api/v1/ws",
            headers=client.auth_headers(),
            origin=daemon.base_url,
        ) as ws:
            # 2. Simulate incoming call -> call.incoming WS event -> Answer -> ACTIVE
            inc_resp = client.mock_incoming_call("+15559998877", sub_id=1)
            self.assertStatus(inc_resp, 200)
            call_id = inc_resp.json_data["callId"]
            self.assertEqual(inc_resp.json_data["state"], "RINGING_INCOMING")

            inc_evt = ws.recv_json_until(
                lambda m: m.get("topic") == "call.incoming"
                and self.extract_call_from_event(m).get("callId") == call_id,
                timeout=5.0,
            )
            self.assertEqual(self.extract_call_from_event(inc_evt).get("number"), "+15559998877")

            ans_ok = client.answer_call(call_id)
            self.assertStatus(ans_ok, (200, 204))

            ws.recv_json_until(
                lambda m: m.get("topic") == "call.state"
                and self.extract_call_from_event(m).get("callId") == call_id
                and self.extract_call_from_event(m).get("state") == "ACTIVE",
                timeout=5.0,
            )

            # 3. Unauthenticated audio WS upgrade must be rejected (401)
            with self.assertRaises(WebSocketError) as unauth_aud:
                WebSocketClient(f"{daemon.ws_url}/api/v1/calls/{call_id}/audio", origin=daemon.base_url)
            self.assertEqual(unauth_aud.exception.status, 401)

            # 4. Open binary WebSocket /api/v1/calls/:id/audio & verify 9-byte header + PCM downlink & uplink
            # 20ms @ 16kHz 16-bit mono = 320 samples = 640 bytes
            uplink_pcm = struct.pack("<320h", *[(i * 97) % 16000 - 8000 for i in range(320)])
            received_frames: list[BinaryAudioFrame] = []

            with WebSocketClient(
                f"{daemon.ws_url}/api/v1/calls/{call_id}/audio",
                headers=client.auth_headers(),
                origin=daemon.base_url,
            ) as audio_ws:
                # Receive live downlink frame (0x01) emitted by MockAudioBridge
                dl_frame = audio_ws.recv_binary_audio(timeout=5.0)
                received_frames.append(dl_frame)
                self.assertIn(dl_frame.frame_type, (1, 2))
                self.assertGreater(len(dl_frame.payload), 0)
                self.assertEqual(len(dl_frame.payload) % 2, 0, msg="16-bit PCM payload must be 2-byte aligned")

                # Send 3 uplink (0x02) binary audio frames and read back responses/downlink stream
                for seq_no in (1, 2, 3):
                    audio_ws.send_binary_audio(0x02, seq_no, seq_no * 20, uplink_pcm)
                for _ in range(3):
                    rx = audio_ws.recv_binary_audio(timeout=5.0)
                    received_frames.append(rx)
                    self.assertIn(rx.frame_type, (1, 2, 3))
                    self.assertGreater(len(rx.payload), 0)

            self.assertGreaterEqual(len(received_frames), 4)

            # 5. Remote hangup ends call & records incoming call in history
            rem_end = client.mock_remote_hangup(call_id)
            self.assertStatus(rem_end, 200)
            self.assertEqual(rem_end.json_data["state"], "DISCONNECTED")

        hist = self.unwrap_list(client.get_call_history(limit=20, offset=0), "history")
        self.assertTrue(any(h["number"] == "+15559998877" for h in hist))
