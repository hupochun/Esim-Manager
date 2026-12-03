"""Tier 3 Complete OpenEUICC SGP.22 LPA & Multi-Slot APDU E2E Tests (F05-F14)."""

from __future__ import annotations

from typing import Any

from tests.e2e.harness.base import E2ETestCase
from tests.e2e.harness.client import EsimClient
from tests.e2e.harness.ws_client import WebSocketClient


class TestEuiccOpenEuiccParity(E2ETestCase):
    """Exercises all OpenEUICC-parity SGP.22 features F05-F14 against live --mock daemon."""

    def _discover_channels(self, client: EsimClient) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        resp = client.list_channels()
        self.assertStatus(resp, 200)
        channels = self.unwrap_list(resp, "channels")
        self.assertGreaterEqual(
            len(channels),
            3,
            msg=f"Expected >= 3 mock channels (internal + removable + USB CCID), got {channels!r}",
        )

        internal_ch = next(
            (
                c
                for c in channels
                if c.get("isInternal") is True
                or c.get("type") == "internal"
                or "internal" in str(c.get("label", "")).lower()
            ),
            None,
        )
        usb_ch = next(
            (
                c
                for c in channels
                if "ccid" in str(c.get("driver", "")).lower()
                or "usb" in str(c.get("driver", "")).lower()
                or "ccid" in str(c.get("channelId", "")).lower()
                or "usb" in str(c.get("label", "")).lower()
            ),
            None,
        )
        removable_ch = next(
            (
                c
                for c in channels
                if c is not internal_ch
                and c is not usb_ch
                and (
                    c.get("isRemovable") is True
                    or c.get("type") == "removable"
                    or "removable" in str(c.get("label", "")).lower()
                    or "5ber" in str(c.get("label", "")).lower()
                )
            ),
            None,
        )
        self.assertIsNotNone(internal_ch, msg=f"Missing internal eUICC channel in {channels!r}")
        self.assertIsNotNone(removable_ch, msg=f"Missing removable eSIM channel in {channels!r}")
        self.assertIsNotNone(usb_ch, msg=f"Missing USB CCID channel in {channels!r}")
        return internal_ch or {}, removable_ch or {}, usb_ch or {}

    def test_f05_f06_f07_multislot_channels_compatibility_chip_info_and_default_smdp(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)

        internal_ch, removable_ch, usb_ch = self._discover_channels(client)
        self.assertTrue(internal_ch.get("mepSupported"), msg="Internal mock eUICC should advertise MEP support")

        # Compatibility Check (F07)
        compat_resp = client.compatibility_check()
        self.assertStatus(compat_resp, 200)
        reports = self.unwrap_list(compat_resp, "reports", "compatibility")
        self.assertGreaterEqual(len(reports), 3)
        for rep in reports:
            self.assertIn("driver", rep)
            self.assertTrue(rep.get("supported", rep.get("compatible", False)), msg=f"Expected supported report: {rep!r}")

        # Chip Info across all 3 channels (F05, F06)
        seen_eids: set[str] = set()
        for ch in (internal_ch, removable_ch, usb_ch):
            cid = ch["channelId"]
            info_resp = client.get_chip_info(cid)
            self.assertStatus(info_resp, 200)
            info = self.assertJsonHasKeys(info_resp, ("channelId", "eid", "euiccInfo1", "euiccInfo2"))
            eid = info["eid"]
            self.assertEqual(len(eid), 32, msg=f"EID must be 32 digits on {cid}: {eid!r}")
            self.assertTrue(eid.isdigit(), msg=f"EID must be numeric digits: {eid!r}")
            seen_eids.add(eid)

            info1 = info["euiccInfo1"]
            self.assertIsInstance(info1, dict)
            self.assertTrue(info1.get("svn"))

            info2 = info["euiccInfo2"]
            self.assertIsInstance(info2, dict)
            self.assertTrue(info2.get("svn"))
            self.assertIn("extCardResource", info2)
            self.assertGreaterEqual(int(info2["extCardResource"]["freeNonVolatileMemory"]), 0)

        self.assertEqual(len(seen_eids), 3, msg="Each mock eUICC chip must have a distinct 32-digit EID")

        # MEP ports on internal eUICC
        int_info = client.get_chip_info(internal_ch["channelId"]).json_data
        ports = int_info.get("ports", [])
        self.assertGreaterEqual(len(ports), 2, msg=f"Expected >= 2 MEP ports on internal eUICC: {int_info!r}")

        # Set Default SM-DP+ address (ES10a SetDefaultDpAddress, BF3F)
        new_dp = "smdp-plus.custom-carrier.example.com"
        dp_resp = client.set_default_dp(internal_ch["channelId"], new_dp)
        self.assertStatus(dp_resp, (200, 204))
        updated_info = client.get_chip_info(internal_ch["channelId"]).json_data
        self.assertEqual(updated_info.get("defaultDpAddress"), new_dp)

        # Unknown channel -> 404; empty/invalid SM-DP+ -> 400
        self.assertErrorResponse(client.get_chip_info("nonexistent-channel-999"), 404)
        self.assertErrorResponse(client.set_default_dp(internal_ch["channelId"], ""), 400)

    def test_f08_f09_f11_profiles_filtering_ppr_metadata_ac_parser_and_smds(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)
        internal_ch, removable_ch, usb_ch = self._discover_channels(client)

        # List profiles filtered vs unfiltered (F08)
        filt_resp = client.list_profiles(internal_ch["channelId"], unfiltered=False)
        unfilt_resp = client.list_profiles(internal_ch["channelId"], unfiltered=True)
        self.assertStatus(filt_resp, 200)
        self.assertStatus(unfilt_resp, 200)
        filt_profs = self.unwrap_list(filt_resp, "profiles")
        unfilt_profs = self.unwrap_list(unfilt_resp, "profiles")

        self.assertTrue(all(p["profileClass"] == "operational" for p in filt_profs))
        self.assertGreater(
            len(unfilt_profs),
            len(filt_profs),
            msg="Unfiltered profile list should expose pre-seeded test/provisioning profile(s)",
        )
        self.assertTrue(any(p["profileClass"] in ("test", "provisioning") for p in unfilt_profs))

        # Verify PPR flags exist across pre-seeded profiles
        all_profs: list[dict[str, Any]] = []
        for ch in (internal_ch, removable_ch, usb_ch):
            pr_resp = client.list_profiles(ch["channelId"], unfiltered=True)
            self.assertStatus(pr_resp, 200)
            all_profs.extend(self.unwrap_list(pr_resp, "profiles"))

        for prof in all_profs:
            self.assertTrue(prof.get("iccid"))
            self.assertIn(prof.get("profileState"), ("enabled", "disabled"))
        self.assertTrue(
            any(self.get_ppr_flags(p)[0] or self.get_ppr_flags(p)[1] for p in all_profs),
            msg="Expected at least one pre-seeded profile with PPR1 or PPR2 policy rule",
        )

        # Activation Code parser (F09)
        ac1 = client.parse_activation_code("LPA:1$smdp.gsma.example.com$MATCH-TRAVEL-01")
        self.assertStatus(ac1, 200)
        self.assertEqual(ac1.json_data["smdpAddress"], "smdp.gsma.example.com")
        self.assertEqual(ac1.json_data["matchingId"], "MATCH-TRAVEL-01")
        cc_flag1 = ac1.json_data.get("confirmationCodeRequired", ac1.json_data.get("confCodeRequired"))
        self.assertFalse(cc_flag1)

        ac2 = client.parse_activation_code("  lpa:1$smdp.gsma.example.com$MATCH-CC-02$1.3.6.1.4.1$1  ")
        self.assertStatus(ac2, 200)
        self.assertEqual(ac2.json_data["smdpAddress"], "smdp.gsma.example.com")
        self.assertEqual(ac2.json_data["matchingId"], "MATCH-CC-02")
        self.assertEqual(ac2.json_data.get("oid"), "1.3.6.1.4.1")
        cc_flag2 = ac2.json_data.get("confirmationCodeRequired", ac2.json_data.get("confCodeRequired"))
        self.assertTrue(cc_flag2)

        self.assertErrorResponse(client.parse_activation_code(""), 400)
        self.assertErrorResponse(client.parse_activation_code("https://not-an-lpa-code.example"), 400)

        # SM-DS Discovery (F11)
        smds_resp = client.discover_smds(internal_ch["channelId"])
        self.assertStatus(smds_resp, 200)
        events = self.unwrap_list(smds_resp, "events")
        self.assertGreaterEqual(len(events), 1)
        self.assertTrue(events[0].get("eventId"))
        self.assertTrue(events[0].get("rspServerAddress"))

    def test_f10_two_step_download_install_cc_cancel_and_ws_progress(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)
        internal_ch, _, _ = self._discover_channels(client)
        cid = internal_ch["channelId"]

        chip_info = client.get_chip_info(cid).json_data
        default_smdp = chip_info.get("defaultDpAddress") or "smdp.gsma.example.com"
        smds_events = self.unwrap_list(client.discover_smds(cid), "events")

        before_iccids = {
            p["iccid"] for p in self.unwrap_list(client.list_profiles(cid, unfiltered=True), "profiles")
        }

        with WebSocketClient(
            f"{daemon.ws_url}/api/v1/ws",
            headers=client.auth_headers(),
            origin=daemon.base_url,
        ) as ws:
            # 1. Cancel flow: initiate download -> cancel -> verify session closed
            cancel_init = client.initiate_download(
                cid,
                smdp_address=default_smdp,
                matching_id="MATCH-CANCEL-FLOW",
            )
            if cancel_init.status != 200 and smds_events:
                ev0 = smds_events[0]
                cancel_init = client.initiate_download(
                    cid,
                    smdp_address=ev0["rspServerAddress"],
                    matching_id=ev0.get("matchingId") or "MATCH-001",
                )
            self.assertStatus(cancel_init, 200)
            cancel_sid = cancel_init.json_data["sessionId"]

            cancel_resp = client.cancel_download(cancel_sid, reason=0)
            self.assertStatus(cancel_resp, (200, 204))
            # Confirming an already-cancelled session must fail
            self.assertErrorResponse(client.confirm_download(cancel_sid, confirm=True), (400, 404, 409))

            # 2. Normal 2-step download + segmented BPP install + live WS euicc.download.progress
            normal_ac = next(
                (
                    e["activationCode"]
                    for e in smds_events
                    if e.get("activationCode") and not str(e["activationCode"]).endswith("$1")
                ),
                f"LPA:1${default_smdp}$MATCH-NORMAL-01",
            )
            dl_init = client.initiate_download(cid, activation_code=normal_ac)
            if dl_init.status != 200:
                dl_init = client.initiate_download(
                    cid,
                    smdp_address=default_smdp,
                    matching_id="NORMAL-001",
                )
            self.assertStatus(dl_init, 200)
            dl_sid = dl_init.json_data["sessionId"]
            self.assertFalse(dl_init.json_data.get("ccRequired", False))

            dl_conf = client.confirm_download(dl_sid, confirm=True)
            self.assertStatus(dl_conf, 200)
            installed_iccid = dl_conf.json_data["iccid"]
            self.assertTrue(installed_iccid)
            self.assertNotIn(installed_iccid, before_iccids)

            prog_evt = ws.recv_json_until(
                lambda m: m.get("topic") == "euicc.download.progress"
                and m.get("data", {}).get("sessionId") == dl_sid,
                timeout=5.0,
            )
            self.assertIn("progress", prog_evt["data"])

            # Verify newly installed profile appears in list_profiles
            after_profs = self.unwrap_list(client.list_profiles(cid, unfiltered=True), "profiles")
            self.assertTrue(any(p["iccid"] == installed_iccid for p in after_profs))

            # 3. Confirmation-code protected download flow
            cc_ac = next(
                (
                    e["activationCode"]
                    for e in smds_events
                    if e.get("activationCode") and str(e["activationCode"]).endswith("$1")
                ),
                f"LPA:1${default_smdp}$MATCH-CC-01$$1",
            )
            cc_init = client.initiate_download(cid, activation_code=cc_ac)
            self.assertStatus(cc_init, 200)
            cc_sid = cc_init.json_data["sessionId"]
            self.assertTrue(cc_init.json_data.get("ccRequired"), msg=f"Expected ccRequired=True: {cc_init.json_data!r}")

            # Missing or wrong confirmation code must be rejected
            bad_cc = client.confirm_download(cc_sid, confirm=True, confirmation_code="999999-wrong")
            self.assertErrorResponse(bad_cc, (400, 401, 403, 409, 422, 502))

            # Valid confirmation code (re-initiate if server invalidated session on failed CC attempt)
            cc_ok = None
            for candidate_cc in ("1234", "0000", "123456"):
                attempt = client.confirm_download(cc_sid, confirm=True, confirmation_code=candidate_cc)
                if attempt.status == 404:
                    reinit = client.initiate_download(cid, activation_code=cc_ac)
                    self.assertStatus(reinit, 200)
                    cc_sid = reinit.json_data["sessionId"]
                    attempt = client.confirm_download(cc_sid, confirm=True, confirmation_code=candidate_cc)
                if attempt.status == 200:
                    cc_ok = attempt
                    break
            self.assertIsNotNone(cc_ok, msg="Expected confirmation-code download to succeed with mock CC")
            assert cc_ok is not None
            self.assertTrue(cc_ok.json_data.get("iccid"))

    def test_f12_enable_disable_ppr1_force_nickname_and_delete_guards(self) -> None:
        daemon = self.start_daemon()
        client = self.new_authed_client(daemon)
        internal_ch, removable_ch, usb_ch = self._discover_channels(client)
        cid = internal_ch["channelId"]

        profs = self.unwrap_list(client.list_profiles(cid, unfiltered=False), "profiles")
        enabled_prof = next((p for p in profs if p["profileState"] == "enabled"), None)
        disabled_prof = next(
            (p for p in profs if p["profileState"] == "disabled" and not self.get_ppr_flags(p)[1]),
            None,
        )
        self.assertIsNotNone(enabled_prof)
        self.assertIsNotNone(disabled_prof)
        assert enabled_prof is not None and disabled_prof is not None

        target_iccid = disabled_prof["iccid"]

        # 1. SetNickname (BF29): <= 64 UTF-8 bytes valid, > 64 UTF-8 bytes rejected
        too_long_utf8 = "你" * 22  # 66 UTF-8 bytes
        self.assertErrorResponse(client.set_nickname(cid, target_iccid, too_long_utf8), 400)

        nick_ok = client.set_nickname(cid, target_iccid, "东京旅行 eSIM")
        self.assertStatus(nick_ok, (200, 204))
        refreshed = self.unwrap_list(client.list_profiles(cid, unfiltered=False), "profiles")
        self.assertEqual(
            next(p for p in refreshed if p["iccid"] == target_iccid).get("profileNickname"),
            "东京旅行 eSIM",
        )

        # 2. Enable profile on port 0 -> cannot delete while enabled
        en_resp = client.enable_profile(cid, target_iccid, refresh_flag=True, port_id=0)
        self.assertStatus(en_resp, (200, 204))
        self.assertErrorResponse(client.delete_profile(cid, target_iccid), (400, 409, 422))

        # 3. PPR1 safety check & force override
        ppr1_pair: tuple[str, str] | None = None
        ppr2_pair: tuple[str, str] | None = None
        for ch in (internal_ch, removable_ch, usb_ch):
            ch_id = ch["channelId"]
            for p in self.unwrap_list(client.list_profiles(ch_id, unfiltered=True), "profiles"):
                ppr1, ppr2, _ = self.get_ppr_flags(p)
                if ppr1 and ppr1_pair is None:
                    ppr1_pair = (ch_id, p["iccid"])
                if ppr2 and p["profileState"] == "disabled" and ppr2_pair is None:
                    ppr2_pair = (ch_id, p["iccid"])

        self.assertIsNotNone(ppr1_pair, msg="Expected pre-seeded PPR1 profile in mock channels")
        assert ppr1_pair is not None
        ppr1_cid, ppr1_iccid = ppr1_pair
        # Ensure PPR1 profile is enabled first
        client.enable_profile(ppr1_cid, ppr1_iccid, port_id=0)
        # Disabling PPR1 profile without force MUST be rejected
        self.assertErrorResponse(
            client.disable_profile(ppr1_cid, ppr1_iccid, force=False),
            (403, 409, 422),
        )
        # Disabling PPR1 profile with force=True succeeds
        self.assertStatus(
            client.disable_profile(ppr1_cid, ppr1_iccid, force=True),
            (200, 204),
        )

        # 4. PPR2 delete disallowed check
        self.assertIsNotNone(ppr2_pair, msg="Expected pre-seeded disabled PPR2 profile in mock channels")
        assert ppr2_pair is not None
        self.assertErrorResponse(client.delete_profile(ppr2_pair[0], ppr2_pair[1]), (403, 409, 422))

        # 5. Re-enable original profile on internal channel (or disable target_iccid) and delete target_iccid
        self.assertStatus(client.enable_profile(cid, enabled_prof["iccid"], port_id=0), (200, 204))
        after_switch = self.unwrap_list(client.list_profiles(cid, unfiltered=False), "profiles")
        target_state = next(p for p in after_switch if p["iccid"] == target_iccid)["profileState"]
        if target_state == "enabled":
            self.assertStatus(client.disable_profile(cid, target_iccid, force=True), (200, 204))

        del_ok = client.delete_profile(cid, target_iccid)
        self.assertStatus(del_ok, (200, 204))
        remaining_iccids = [
            p["iccid"] for p in self.unwrap_list(client.list_profiles(cid, unfiltered=True), "profiles")
        ]
        self.assertNotIn(target_iccid, remaining_iccids)

    def test_f13_f07_f14_notifications_apdu_log_diagnostics_isdr_and_memory_reset(self) -> None:
        # Disable autoSendNotifications so profile operations queue pending notifications deterministically
        daemon = self.start_daemon(
            config_overrides={
                "autoSendNotifications": False,
                "settings": {"autoSendNotifications": False, "autoDeleteAfterSend": False},
            }
        )
        client = self.new_authed_client(daemon)
        internal_ch, _, usb_ch = self._discover_channels(client)
        cid = internal_ch["channelId"]

        # Trigger profile enable/disable to ensure multiple notifications are queued
        profs = self.unwrap_list(client.list_profiles(cid, unfiltered=False), "profiles")
        disabled_prof = next((p for p in profs if p["profileState"] == "disabled"), None)
        if disabled_prof:
            client.enable_profile(cid, disabled_prof["iccid"], port_id=0)
            client.disable_profile(cid, disabled_prof["iccid"], force=True)

        # 1. Notifications list / process single (keep) / delete / process-all (F13)
        notifs_resp = client.list_notifications(cid)
        self.assertStatus(notifs_resp, 200)
        notifs = self.unwrap_list(notifs_resp, "notifications")
        self.assertGreaterEqual(len(notifs), 1)

        first_seq = int(notifs[0]["seqNumber"])
        proc_keep = client.process_notification(cid, first_seq, remove_after=False)
        self.assertStatus(proc_keep, (200, 204))

        del_notif = client.delete_notification(cid, first_seq)
        self.assertStatus(del_notif, (200, 204))

        batch_resp = client.process_all_notifications(cid, remove_after=True)
        self.assertStatus(batch_resp, 200)
        self.assertEqual(
            len(self.unwrap_list(client.list_notifications(cid), "notifications")),
            0,
        )

        # 2. APDU trace log & Diagnostics export (F07, F14)
        apdu_resp = client.get_apdu_log(cid, limit=50)
        self.assertStatus(apdu_resp, 200)
        entries = self.unwrap_list(apdu_resp, "entries", "apduLog")
        self.assertGreaterEqual(len(entries), 1)
        sample_entry = entries[-1]
        self.assertTrue(sample_entry.get("commandHex") or sample_entry.get("command"))
        self.assertTrue(sample_entry.get("sw"))

        diag_resp = client.export_diagnostics(cid)
        self.assertStatus(diag_resp, 200)
        self.assertIsInstance(diag_resp.json_data, dict)
        self.assertIn("profiles", diag_resp.json_data)
        self.assertIn("apduLog", diag_resp.json_data)

        # 3. Custom ISD-R AIDs GET / PUT + validation (F07)
        aids_get = client.get_isdr_aids()
        self.assertStatus(aids_get, 200)
        custom_aids = [
            "A0000005591010FFFFFFFF8900000100",
            "A0000005591010FFFFFFFF8900000101",
        ]
        self.assertStatus(client.set_isdr_aids(custom_aids), 200)
        aids_after = self.unwrap_list(client.get_isdr_aids(), "aids", "customIsdrAids")
        self.assertIn("A0000005591010FFFFFFFF8900000101", aids_after)
        self.assertErrorResponse(client.set_isdr_aids(["NOT_HEX_AID"]), 400)

        # 4. Guarded EuiccMemoryReset (BF34): rejects wrong/short EID suffix, succeeds with valid suffix (F14)
        usb_cid = usb_ch["channelId"]
        usb_eid = client.get_chip_info(usb_cid).json_data["eid"]
        wrong_suffix = "999999" if not usb_eid.endswith("999999") else "000000"

        bad_reset = client.memory_reset(
            usb_cid,
            reset_options={"deleteOperationalProfiles": True},
            confirm_eid_suffix=wrong_suffix,
        )
        self.assertErrorResponse(bad_reset, (400, 403, 422))

        # Short suffix (< 4 chars) must also be rejected
        short_reset = client.memory_reset(
            usb_cid,
            reset_options={"deleteOperationalProfiles": True},
            confirm_eid_suffix=usb_eid[-2:],
        )
        self.assertErrorResponse(short_reset, (400, 403, 422))

        # Valid 6-digit EID suffix succeeds and clears operational profiles on usb_cid
        ok_reset = client.memory_reset(
            usb_cid,
            reset_options={"deleteOperationalProfiles": True, "resetDefaultSmdpAddress": True},
            confirm_eid_suffix=usb_eid[-6:],
        )
        self.assertStatus(ok_reset, (200, 204))
        usb_profs_after = self.unwrap_list(client.list_profiles(usb_cid, unfiltered=False), "profiles")
        self.assertEqual(usb_profs_after, [])
