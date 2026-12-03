"""Tier 1/2 Universal Root Module Package & Sandbox Lifecycle E2E Tests (F01-F04)."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import subprocess
import tempfile

from tests.e2e.harness.base import E2ETestCase


class TestModulePackageAndLifecycle(E2ETestCase):
    """Validates universal root module .zip structure, static ELFs, and dash sandboxes (F01-F04)."""

    def test_f01_zip_structure_hygiene_and_metadata(self) -> None:
        insp = self.get_zip_inspector()
        names = set(insp.namelist())

        required_files = {
            "META-INF/com/google/android/update-binary",
            "META-INF/com/google/android/updater-script",
            "module.prop",
            "customize.sh",
            "post-fs-data.sh",
            "service.sh",
            "action.sh",
            "uninstall.sh",
            "sepolicy.rule",
            "skip_mount",
            "webroot/index.html",
            "bin/arm64-v8a/esim-managerd",
            "bin/armeabi-v7a/esim-managerd",
            "bin/x86_64/esim-managerd",
            "bin/x86/esim-managerd",
        }
        missing = sorted(required_files - names)
        self.assertEqual(missing, [], msg=f"Missing required entries in module zip: {missing}")

        for entry in names:
            base = os.path.basename(entry)
            self.assertNotIn(base, (".DS_Store", ".gitkeep"), msg=f"Host junk file in zip: {entry}")
            self.assertFalse(base.startswith("._"), msg=f"AppleDouble file in zip: {entry}")
            self.assertFalse(
                entry.startswith("__MACOSX/")
                or ".git/" in entry
                or "node_modules/" in entry
                or entry.endswith(".go"),
                msg=f"Disallowed source/build artifact in zip: {entry}",
            )

        # updater-script MUST be exact "#MAGISK\n"
        self.assertEqual(
            insp.read_bytes("META-INF/com/google/android/updater-script"),
            b"#MAGISK\n",
        )

        # skip_mount MUST be empty 0-byte marker
        self.assertEqual(insp.read_bytes("skip_mount"), b"")

        # sepolicy.rule MUST use LF and be non-empty
        sepol = insp.read_bytes("sepolicy.rule")
        self.assertNotIn(b"\r", sepol)
        self.assertGreater(len(sepol.strip()), 0)

        # module.prop validation
        props = insp.parse_module_prop()
        self.assertEqual(props["id"], "esim_manager")
        self.assertGreater(int(props["versionCode"]), 0)
        self.assertTrue(props["version"])
        self.assertTrue(props["name"])
        self.assertTrue(props["author"])
        self.assertTrue(props["description"])

    def test_f01_zip_executable_permissions_and_webroot_assets(self) -> None:
        insp = self.get_zip_inspector()
        expected_0755 = (
            "META-INF/com/google/android/update-binary",
            "post-fs-data.sh",
            "service.sh",
            "action.sh",
            "uninstall.sh",
            "bin/arm64-v8a/esim-managerd",
            "bin/armeabi-v7a/esim-managerd",
            "bin/x86_64/esim-managerd",
            "bin/x86/esim-managerd",
        )
        for member in expected_0755:
            mode = insp.get_member_mode(member)
            self.assertEqual(
                mode,
                0o755,
                msg=f"Expected 0755 mode on {member}, got {oct(mode)}",
            )

        html = insp.read_text("webroot/index.html")
        self.assertIn("<html", html.lower())
        self.assertGreater(len(html.strip()), 32)
        webroot_entries = [n for n in insp.namelist() if n.startswith("webroot/") and not n.endswith("/")]
        self.assertGreaterEqual(len(webroot_entries), 1)
        # Either inline script or bundled JS inside webroot/ must reference KSU bridge / API base
        combined_webroot = "\n".join(
            insp.read_text(n)
            for n in webroot_entries
            if n.endswith((".html", ".js", ".mjs"))
        )
        self.assertIn("ksu", combined_webroot.lower())
        self.assertIn("/api/v1", combined_webroot)

    def test_f04_static_elf_4_abi_headers_and_posix_dash_lint(self) -> None:
        insp = self.get_zip_inspector()
        expected_elfs = {
            "bin/arm64-v8a/esim-managerd": (2, 183, "arm64-v8a"),    # ELF64 EM_AARCH64
            "bin/armeabi-v7a/esim-managerd": (1, 40, "armeabi-v7a"),  # ELF32 EM_ARM
            "bin/x86_64/esim-managerd": (2, 62, "x86_64"),            # ELF64 EM_X86_64
            "bin/x86/esim-managerd": (1, 3, "x86"),                   # ELF32 EM_386
        }
        for member, (want_class, want_machine, want_arch) in expected_elfs.items():
            elf = insp.inspect_elf(member)
            self.assertEqual(elf.ei_class, want_class, msg=member)
            self.assertEqual(elf.ei_data, 1, msg=f"{member} must be little-endian")
            self.assertEqual(elf.e_machine, want_machine, msg=member)
            self.assertEqual(elf.arch, want_arch, msg=member)
            self.assertFalse(elf.has_pt_interp, msg=f"{member} must not have PT_INTERP (CGO_ENABLED=0 static)")
            self.assertTrue(elf.is_static, msg=f"{member} must be statically linked")

        shell_members = (
            "META-INF/com/google/android/update-binary",
            "customize.sh",
            "post-fs-data.sh",
            "service.sh",
            "action.sh",
            "uninstall.sh",
        )
        for script in shell_members:
            chk = insp.check_shell_syntax(script)
            self.assertTrue(chk.ok, msg=f"{script} failed POSIX/dash check: {chk.errors}")
            self.assertTrue(chk.sh_ok)
            self.assertTrue(chk.dash_ok)
            self.assertFalse(chk.has_crlf)
            self.assertEqual(chk.bashisms, ())

    def test_f02_multi_manager_install_abi_selection_and_upgrade_preservation(self) -> None:
        insp = self.get_zip_inspector()

        with tempfile.TemporaryDirectory(prefix="esim_t1_mgr_") as td:
            td_path = Path(td)

            # 1. APatch precedence over KSU & MAGISK_VER_CODE + arm64-v8a + pruning
            ap_wd = td_path / "apatch"
            ap = insp.run_customize_sandbox(
                {
                    "APATCH": "true",
                    "KSU": "true",
                    "MAGISK_VER_CODE": "28000",
                    "ARCH": "arm64",
                    "IS64BIT": "true",
                    "API": "34",
                },
                work_dir=ap_wd,
            )
            self.assertEqual(ap.returncode, 0, msg=ap.stderr)
            self.assertIn("APatch", ap.stdout)
            active_bin = ap.modpath / "bin" / "esim-managerd"
            self.assertTrue(active_bin.is_file())
            self.assertEqual(active_bin.read_bytes(), insp.read_bytes("bin/arm64-v8a/esim-managerd"))
            for abi_dir in ("arm64-v8a", "armeabi-v7a", "x86_64", "x86"):
                self.assertFalse(
                    (ap.modpath / "bin" / abi_dir).exists(),
                    msg=f"Unused ABI directory {abi_dir} should be pruned",
                )
            for sub in ("logs", "tmp", "data", "certs"):
                self.assertTrue((ap.data_dir / sub).is_dir(), msg=f"Missing state subdir {sub}")

            # 2. Upgrade config.json preservation + 0600 mode enforcement
            sentinel_cfg = '{"listenAddr":"0.0.0.0:9443","tls":{"enabled":true},"customMarker":"keep"}\n'
            cfg_file = ap.data_dir / "config.json"
            cfg_file.write_text(sentinel_cfg, encoding="utf-8")
            os.chmod(cfg_file, 0o644)

            upg = insp.run_customize_sandbox(
                {"APATCH": "true", "ARCH": "arm64", "IS64BIT": "true", "API": "35"},
                work_dir=ap_wd,
            )
            self.assertEqual(upg.returncode, 0, msg=upg.stderr)
            self.assertEqual(cfg_file.read_text(encoding="utf-8"), sentinel_cfg)
            self.assertEqual(stat.S_IMODE(cfg_file.stat().st_mode), 0o600)

            # 3. KernelSU + arm (armeabi-v7a)
            ksu = insp.run_customize_sandbox(
                {"KSU": "true", "ARCH": "arm", "IS64BIT": "false", "API": "33"},
                work_dir=td_path / "ksu",
            )
            self.assertEqual(ksu.returncode, 0, msg=ksu.stderr)
            self.assertIn("KernelSU", ksu.stdout)
            self.assertEqual(
                (ksu.modpath / "bin" / "esim-managerd").read_bytes(),
                insp.read_bytes("bin/armeabi-v7a/esim-managerd"),
            )

            # 4. Magisk recovery BOOTMODE=false via update-binary OUTFD + x86_64
            mag = insp.run_update_binary_sandbox(
                {"MAGISK_VER_CODE": "28000", "ARCH": "x64", "IS64BIT": "true", "API": "34"},
                work_dir=td_path / "magisk_rec",
                bootmode="false",
                use_outfd_pipe=True,
            )
            self.assertEqual(mag.returncode, 0, msg=mag.stderr)
            self.assertIn("ui_print", mag.stdout)
            self.assertIn("Magisk", mag.stdout)
            self.assertFalse((mag.modpath / "META-INF").exists())
            self.assertEqual(
                (mag.modpath / "bin" / "esim-managerd").read_bytes(),
                insp.read_bytes("bin/x86_64/esim-managerd"),
            )

            # 5. API=28 boundary + x86 + 32-on-64 ABI fallback
            x86 = insp.run_customize_sandbox(
                {"MAGISK_VER_CODE": "27000", "ARCH": "x86", "IS64BIT": "false", "API": "28"},
                work_dir=td_path / "x86_api28",
            )
            self.assertEqual(x86.returncode, 0, msg=x86.stderr)
            self.assertEqual(
                (x86.modpath / "bin" / "esim-managerd").read_bytes(),
                insp.read_bytes("bin/x86/esim-managerd"),
            )

            arm32_on_64 = insp.run_customize_sandbox(
                {"KSU": "true", "ARCH": "arm64", "IS64BIT": "false", "API": "31"},
                work_dir=td_path / "arm32_on_64",
            )
            self.assertEqual(arm32_on_64.returncode, 0, msg=arm32_on_64.stderr)
            self.assertEqual(
                (arm32_on_64.modpath / "bin" / "esim-managerd").read_bytes(),
                insp.read_bytes("bin/armeabi-v7a/esim-managerd"),
            )

            # 6. Negative boundary cases: API=27 (< Android 9) and unsupported ARCH=mips
            bad_api = insp.run_customize_sandbox(
                {"MAGISK_VER_CODE": "28000", "ARCH": "arm64", "IS64BIT": "true", "API": "27"},
                work_dir=td_path / "bad_api",
            )
            self.assertNotEqual(bad_api.returncode, 0)

            bad_arch = insp.run_customize_sandbox(
                {"MAGISK_VER_CODE": "28000", "ARCH": "mips", "IS64BIT": "false", "API": "34"},
                work_dir=td_path / "bad_arch",
            )
            self.assertNotEqual(bad_arch.returncode, 0)

    def test_f03_boot_lifecycle_service_watchdog_action_and_uninstall(self) -> None:
        insp = self.get_zip_inspector()

        with tempfile.TemporaryDirectory(prefix="esim_t1_life_") as td:
            td_path = Path(td)
            wd = td_path / "life"

            # 1. post-fs-data.sh cleans stale markers and never launches daemon
            stale_tmp = wd / "data_adb_esim_manager" / "tmp"
            stale_tmp.mkdir(parents=True, exist_ok=True)
            (stale_tmp / "esim-managerd.pid").write_text("999999\n", encoding="utf-8")
            (stale_tmp / "service.pid").write_text("888888\n", encoding="utf-8")
            (stale_tmp / "stopping").write_text("1\n", encoding="utf-8")

            pfsd = insp.run_post_fs_data_sandbox(work_dir=wd)
            self.assertEqual(pfsd.returncode, 0, msg=pfsd.stderr)
            self.assertFalse((pfsd.data_dir / "tmp" / "esim-managerd.pid").exists())
            self.assertFalse((pfsd.data_dir / "tmp" / "service.pid").exists())
            self.assertFalse((pfsd.data_dir / "tmp" / "stopping").exists())
            self.assertFalse(any(c.startswith("esim-managerd ") for c in pfsd.executed_cmds))

            # 2. Disable marker prevents service.sh from launching daemon
            (pfsd.modpath / "disable").write_text("", encoding="utf-8")
            svc_disabled = insp.run_service_sandbox(work_dir=wd, wait_timeout=0.6)
            self.assertFalse(any(c.startswith("esim-managerd ") for c in svc_disabled.executed_cmds))
            (pfsd.modpath / "disable").unlink(missing_ok=True)
            (pfsd.data_dir / "tmp" / "stopping").unlink(missing_ok=True)
            (pfsd.data_dir / ".stop").unlink(missing_ok=True)

            # 3. Live service.sh boot completion wait & daemon launch
            svc = insp.run_service_sandbox(work_dir=wd)
            self.assertEqual(svc.returncode, 0, msg=svc.stderr)
            self.assertTrue(any("getprop sys.boot_completed" in c for c in svc.executed_cmds))
            self.assertTrue(any(c.startswith("esim-managerd ") for c in svc.executed_cmds))

            # 4. action.sh start / status / stop + HTTPS URL parsing from config.json
            (svc.data_dir / "tmp" / "stopping").unlink(missing_ok=True)
            (svc.data_dir / ".stop").unlink(missing_ok=True)
            (svc.data_dir / "config.json").write_text(
                '{"listenAddr":"127.0.0.1:9443","tls":{"enabled":true}}\n',
                encoding="utf-8",
            )
            act_auto = insp.run_action_sandbox(work_dir=wd)
            self.assertEqual(act_auto.returncode, 0, msg=act_auto.stderr)
            self.assertIn("https://127.0.0.1:9443", act_auto.stdout)

            act_stop = insp.run_action_sandbox(work_dir=wd, args=["stop"])
            self.assertEqual(act_stop.returncode, 0, msg=act_stop.stderr)
            self.assertIn("STOPPED", act_stop.stdout)

            act_status = insp.run_action_sandbox(work_dir=wd, args=["status"])
            self.assertEqual(act_status.returncode, 0, msg=act_status.stderr)
            self.assertIn("https://127.0.0.1:9443", act_status.stdout)

            # 5. Watchdog exponential crash-restart backoff (bounded via ESIM_MAX_RESTARTS=2)
            crash_wd = td_path / "crash_wd"
            crash_init = insp.run_post_fs_data_sandbox(work_dir=crash_wd)
            crash_bin = crash_wd / "crash_daemon.sh"
            crash_bin.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            os.chmod(crash_bin, 0o755)

            _, crash_data, _, crash_env = insp._prepare_sandbox_env(
                crash_wd,
                {
                    "ESIM_DAEMON_BIN": str(crash_bin),
                    "ESIM_BOOT_TIMEOUT": "3",
                    "ESIM_BOOT_POLL_INTERVAL": "1",
                    "ESIM_BACKOFF_BASE": "1",
                    "ESIM_BACKOFF_MAX": "2",
                    "ESIM_MAX_RESTARTS": "2",
                },
            )
            subprocess.run(
                [insp._shell_bin(), str(crash_init.modpath / "service.sh")],
                env=crash_env,
                cwd=str(crash_init.modpath),
                check=True,
                timeout=5.0,
            )
            svc_log = crash_data / "logs" / "service.log"
            for _ in range(200):
                if svc_log.is_file() and "Reached ESIM_MAX_RESTARTS=2" in svc_log.read_text(encoding="utf-8"):
                    break
                subprocess.run(["/bin/sleep", "0.05"], check=False)
            log_txt = svc_log.read_text(encoding="utf-8") if svc_log.is_file() else ""
            self.assertIn("restart #1 in 1s", log_txt)
            self.assertIn("restart #2 in 2s", log_txt)
            self.assertIn("Reached ESIM_MAX_RESTARTS=2", log_txt)

            # 6. uninstall.sh preserves config.json by default, purges state dir with ESIM_PURGE=1
            unin_keep = insp.run_uninstall_sandbox(work_dir=wd, env_vars={"ESIM_PURGE": "0"})
            self.assertEqual(unin_keep.returncode, 0, msg=unin_keep.stderr)
            self.assertFalse((unin_keep.data_dir / "tmp").exists())
            self.assertTrue((unin_keep.data_dir / "config.json").is_file())

            unin_purge = insp.run_uninstall_sandbox(work_dir=wd, env_vars={"ESIM_PURGE": "1"})
            self.assertEqual(unin_purge.returncode, 0, msg=unin_purge.stderr)
            self.assertFalse(unin_purge.data_dir.exists())
