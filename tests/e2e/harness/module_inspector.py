"""Universal root module ZIP, module.prop, ELF, POSIX sh lint & sandbox inspector."""

from __future__ import annotations

import atexit
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import struct
import subprocess
import tempfile
import time
import zipfile

_VALID_MODULE_ID_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9._-]+$")
_CRLF_RE = re.compile(rb"\r\n")

_MANAGER_ENV_KEYS = (
    "APATCH",
    "APATCH_VER",
    "APATCH_VER_CODE",
    "KERNELPATCH_VER",
    "KSU",
    "KSU_VER",
    "KSU_VER_CODE",
    "KSU_KERNEL_VER_CODE",
    "MAGISK_VER",
    "MAGISK_VER_CODE",
)

_BASHISM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("double-bracket [[", re.compile(r"(?:^|[ \t;|&(])\[\[(?:$|[ \t])")),
    ("double-bracket ]]", re.compile(r"(?:^|[ \t])\]\](?:$|[ \t;|&)])")),
    ("source keyword", re.compile(r"(?:^|[;&|]\s*)source\s+")),
    ("declare/typeset/shopt", re.compile(r"(?:^|[;&|]\s*)(?:declare|typeset|shopt)\s+")),
    ("function keyword", re.compile(r"(?:^|[;&|]\s*)function\s+[A-Za-z_][A-Za-z0-9_]*")),
    ("bash array literal", re.compile(r"(?:^|[ \t;&|])[A-Za-z_][A-Za-z0-9_]*=\(")),
    ("== inside [ ... ]", re.compile(r"\[[^\]]*\s==\s[^\]]*\]")),
    ("here-string <<<", re.compile(r"<<<")),
    ("bash redirect &> or |&", re.compile(r"(?:&>|\|&)")),
    ("process substitution <(...) or >(...)", re.compile(r"[<>]\(")),
    ("$RANDOM", re.compile(r"\$RANDOM\b")),
    ("${! indirect expansion", re.compile(r"\$\{!")),
    ("BASH_* variable", re.compile(r"\$\{?BASH_[A-Z0-9_]*")),
)


@dataclass(frozen=True)
class ElfInfo:
    member: str
    arch: str
    ei_class: int
    ei_data: int
    e_type: int
    e_machine: int
    has_pt_interp: bool
    has_pt_dynamic: bool
    is_static: bool


@dataclass(frozen=True)
class ShellCheckResult:
    member: str
    ok: bool
    sh_ok: bool
    dash_ok: bool
    dash_available: bool
    has_crlf: bool
    bashisms: tuple[str, ...]
    errors: tuple[str, ...]


@dataclass(frozen=True)
class SandboxResult:
    returncode: int
    stdout: str
    stderr: str
    work_dir: Path
    modpath: Path
    data_dir: Path
    executed_cmds: tuple[str, ...]


def _strip_single_quoted(line: str) -> str:
    """Replace single-quoted string contents with placeholders so regex checks ignore literals."""
    out: list[str] = []
    in_sq = False
    in_dq = False
    escaped = False
    for ch in line:
        if escaped:
            if not in_sq:
                out.append(ch)
            escaped = False
            continue
        if ch == "\\" and not in_sq:
            out.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            out.append("'")
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            out.append(ch)
            continue
        if in_sq:
            continue
        if ch == "#" and not in_dq:
            # Rest of line is comment
            break
        out.append(ch)
    return "".join(out)


def _scan_bashisms(script_text: str) -> list[str]:
    findings: list[str] = []
    heredoc_end: str | None = None
    heredoc_re = re.compile(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")

    for lineno, raw_line in enumerate(script_text.splitlines(), start=1):
        if heredoc_end is not None:
            if raw_line.strip() == heredoc_end:
                heredoc_end = None
            continue

        cleaned = _strip_single_quoted(raw_line)
        if not cleaned.strip():
            continue

        m_hd = heredoc_re.search(raw_line)
        if m_hd:
            heredoc_end = m_hd.group(1)

        for label, pat in _BASHISM_PATTERNS:
            if pat.search(cleaned):
                findings.append(f"line {lineno}: {label} ({raw_line.strip()})")
    return findings


_AUTO_WORK_DIRS: list[Path] = []

_PID_REL_PATHS: tuple[Path, ...] = (
    Path("esim-managerd.pid"),
    Path("tmp/esim-managerd.pid"),
    Path("tmp/service.pid"),
)

_DAEMON_PID_REL_PATHS: tuple[Path, ...] = (
    Path("esim-managerd.pid"),
    Path("tmp/esim-managerd.pid"),
)


def _cleanup_auto_work_dirs() -> None:
    for wd in list(_AUTO_WORK_DIRS):
        shutil.rmtree(wd, ignore_errors=True)
    _AUTO_WORK_DIRS.clear()


atexit.register(_cleanup_auto_work_dirs)


def _alloc_work_dir(prefix: str, work_dir: Path | str | None) -> Path:
    if work_dir is not None:
        return Path(work_dir)
    wd = Path(tempfile.mkdtemp(prefix=prefix))
    _AUTO_WORK_DIRS.append(wd)
    return wd


def _rewrite_data_dir_refs(script_text: str, data_dir: Path) -> str:
    """Ensure all /data/adb/esim_manager references stay isolated inside sandbox data_dir."""
    return script_text.replace("/data/adb/esim_manager", str(data_dir))


def _rewrite_modpath_scripts(modpath: Path, data_dir: Path) -> None:
    """Rewrite any extracted shell scripts in modpath that still reference /data/adb/esim_manager."""
    if not modpath.is_dir():
        return
    candidates = list(modpath.rglob("*.sh"))
    upd_bin = modpath / "META-INF" / "com" / "google" / "android" / "update-binary"
    if upd_bin.is_file():
        candidates.append(upd_bin)
    for script_path in candidates:
        if not script_path.is_file():
            continue
        text = script_path.read_text(encoding="utf-8", errors="replace")
        if "/data/adb/esim_manager" in text:
            mode = stat.S_IMODE(script_path.stat().st_mode)
            script_path.write_text(_rewrite_data_dir_refs(text, data_dir), encoding="utf-8")
            os.chmod(script_path, mode)


def _read_pid_file(pid_path: Path) -> int | None:
    if not pid_path.is_file():
        return None
    txt = pid_path.read_text(encoding="utf-8", errors="replace").strip()
    if not txt.isdigit():
        return None
    pid = int(txt)
    return pid if pid > 0 else None


def _write_stop_markers(data_dir: Path) -> None:
    try:
        (data_dir / "tmp").mkdir(parents=True, exist_ok=True)
        (data_dir / ".stop").write_text("1\n", encoding="utf-8")
        (data_dir / "tmp" / "stopping").write_text("1\n", encoding="utf-8")
    except OSError:
        pass


def _is_pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError, OSError):
        return False


def _kill_pid_files(data_dir: Path) -> None:
    pids: list[int] = []
    for rel in _PID_REL_PATHS:
        pid = _read_pid_file(data_dir / rel)
        if pid is not None and pid not in pids:
            pids.append(pid)
    if not pids:
        return

    for pid in pids:
        if _is_pid_alive(pid):
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass

    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline:
        if not any(_is_pid_alive(pid) for pid in pids):
            return
        time.sleep(0.05)

    for pid in pids:
        if _is_pid_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def _pgid_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except PermissionError:
        # On BSD/macOS, killpg(pgid, 0) can return EPERM when the session leader is a zombie
        # while child members in the process group are still alive; ESRCH means group is gone.
        return True
    except (ProcessLookupError, OSError):
        return False


def _terminate_process_group(pgid: int, timeout: float = 2.0) -> None:
    if not _pgid_alive(pgid):
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except OSError:
        return
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _pgid_alive(pgid):
            return
        time.sleep(0.05)
    if _pgid_alive(pgid):
        try:
            os.killpg(pgid, signal.SIGKILL)
        except OSError:
            pass


class ZipModuleInspector:
    """Inspect universal APatch/KSU/Magisk module ZIP archives and run sandboxed scripts."""

    def __init__(self, zip_path: Path | str) -> None:
        self.zip_path = Path(zip_path).resolve()
        if not self.zip_path.is_file() or not zipfile.is_zipfile(self.zip_path):
            raise ValueError(f"Invalid module ZIP archive: {self.zip_path}")

    def namelist(self) -> list[str]:
        with zipfile.ZipFile(self.zip_path, "r") as zf:
            return zf.namelist()

    def has_member(self, member: str) -> bool:
        return member in self.namelist()

    def read_bytes(self, member: str) -> bytes:
        with zipfile.ZipFile(self.zip_path, "r") as zf:
            return zf.read(member)

    def read_text(self, member: str, encoding: str = "utf-8") -> str:
        return self.read_bytes(member).decode(encoding)

    def get_member_mode(self, member: str) -> int:
        with zipfile.ZipFile(self.zip_path, "r") as zf:
            info = zf.getinfo(member)
            return stat.S_IMODE(info.external_attr >> 16)

    def parse_module_prop(self) -> dict[str, str]:
        raw = self.read_bytes("module.prop")
        if b"\r\n" in raw:
            raise ValueError("module.prop must use LF line endings (found CRLF)")
        text = raw.decode("utf-8")
        props: dict[str, str] = {}
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if "=" not in line:
                raise ValueError(f"module.prop line {lineno} missing '=': {line!r}")
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()

        for required in ("id", "name", "version", "versionCode", "author", "description"):
            if not props.get(required):
                raise ValueError(f"module.prop missing required field {required!r}")

        mod_id = props["id"]
        if not _VALID_MODULE_ID_RE.match(mod_id):
            raise ValueError(
                f"module.prop id {mod_id!r} fails regex ^[a-zA-Z][a-zA-Z0-9._-]+$"
            )
        try:
            ver_code = int(props["versionCode"])
        except ValueError as exc:
            raise ValueError(
                f"module.prop versionCode {props['versionCode']!r} is not an integer"
            ) from exc
        if ver_code <= 0:
            raise ValueError(f"module.prop versionCode must be > 0 (got {ver_code})")
        return props

    def inspect_elf(self, member: str) -> ElfInfo:
        data = self.read_bytes(member)
        if len(data) < 52 or data[:4] != b"\x7fELF":
            raise ValueError(f"{member}: not a valid ELF binary (bad magic)")

        ei_class = data[4]
        ei_data = data[5]
        endian = "<" if ei_data == 1 else ">" if ei_data == 2 else ""
        if not endian:
            raise ValueError(f"{member}: invalid ELF EI_DATA={ei_data}")

        if ei_class == 2:  # ELF64
            if len(data) < 64:
                raise ValueError(f"{member}: truncated ELF64 header")
            e_type, e_machine = struct.unpack(f"{endian}HH", data[16:20])
            (e_phoff,) = struct.unpack(f"{endian}Q", data[32:40])
            e_phentsize, e_phnum = struct.unpack(f"{endian}HH", data[54:58])
        elif ei_class == 1:  # ELF32
            e_type, e_machine = struct.unpack(f"{endian}HH", data[16:20])
            (e_phoff,) = struct.unpack(f"{endian}I", data[28:32])
            e_phentsize, e_phnum = struct.unpack(f"{endian}HH", data[42:46])
        else:
            raise ValueError(f"{member}: unsupported ELF EI_CLASS={ei_class}")

        arch_map = {
            (2, 183): "arm64-v8a",
            (1, 40): "armeabi-v7a",
            (2, 62): "x86_64",
            (1, 3): "x86",
        }
        arch = arch_map.get((ei_class, e_machine), f"unknown({ei_class},{e_machine})")

        has_pt_interp = False
        has_pt_dynamic = False
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + 4 > len(data):
                break
            (p_type,) = struct.unpack(f"{endian}I", data[off : off + 4])
            if p_type == 3:  # PT_INTERP
                has_pt_interp = True
            elif p_type == 2:  # PT_DYNAMIC
                has_pt_dynamic = True

        return ElfInfo(
            member=member,
            arch=arch,
            ei_class=ei_class,
            ei_data=ei_data,
            e_type=e_type,
            e_machine=e_machine,
            has_pt_interp=has_pt_interp,
            has_pt_dynamic=has_pt_dynamic,
            is_static=not has_pt_interp,
        )

    def check_shell_syntax(self, member: str) -> ShellCheckResult:
        raw = self.read_bytes(member)
        has_crlf = bool(_CRLF_RE.search(raw))
        text = raw.decode("utf-8", errors="replace")
        errors: list[str] = []
        if has_crlf:
            errors.append("Script contains CRLF (\\r\\n) line endings")

        bashisms = tuple(_scan_bashisms(text))
        for b in bashisms:
            errors.append(f"Bashism detected: {b}")

        dash_bin = shutil.which("dash")
        dash_available = dash_bin is not None
        sh_ok = False
        dash_ok = not dash_available

        with tempfile.NamedTemporaryFile(
            mode="wb", suffix=".sh", delete=False
        ) as tf:
            tf.write(raw)
            tmp_script = Path(tf.name)

        try:
            sh_res = subprocess.run(
                ["sh", "-n", str(tmp_script)],
                capture_output=True,
                text=True,
                timeout=10.0,
            )
            sh_ok = sh_res.returncode == 0
            if not sh_ok:
                errors.append(f"sh -n failed: {sh_res.stderr.strip()}")

            if dash_bin is not None:
                dash_res = subprocess.run(
                    [dash_bin, "-n", str(tmp_script)],
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                )
                dash_ok = dash_res.returncode == 0
                if not dash_ok:
                    errors.append(f"dash -n failed: {dash_res.stderr.strip()}")
        finally:
            tmp_script.unlink(missing_ok=True)

        ok = (not has_crlf) and sh_ok and dash_ok and (len(bashisms) == 0)
        return ShellCheckResult(
            member=member,
            ok=ok,
            sh_ok=sh_ok,
            dash_ok=dash_ok,
            dash_available=dash_available,
            has_crlf=has_crlf,
            bashisms=bashisms,
            errors=tuple(errors),
        )

    def _prepare_sandbox_env(
        self,
        work_dir: Path,
        env_vars: dict[str, str] | None = None,
    ) -> tuple[Path, Path, Path, dict[str, str]]:
        modpath = work_dir / "modpath"
        data_dir = work_dir / "data_adb_esim_manager"
        mock_bin = work_dir / "mock_bin"
        tmpdir = work_dir / "tmp"
        cmd_log = work_dir / "cmd_log.txt"
        props_file = work_dir / "props.env"

        modpath.mkdir(parents=True, exist_ok=True)
        data_dir.mkdir(parents=True, exist_ok=True)
        mock_bin.mkdir(parents=True, exist_ok=True)
        tmpdir.mkdir(parents=True, exist_ok=True)

        if not props_file.exists():
            props_file.write_text(
                "sys.boot_completed=1\n"
                "ro.build.version.sdk=34\n"
                "ro.product.cpu.abi=arm64-v8a\n",
                encoding="utf-8",
            )

        def write_stub(name: str, body: str) -> None:
            p = mock_bin / name
            p.write_text("#!/bin/sh\n" + body, encoding="utf-8")
            os.chmod(p, 0o755)

        write_stub(
            "getprop",
            (
                f'printf "getprop %s\\n" "$*" >> "{cmd_log}"\n'
                'key="$1"\n'
                f'if [ -f "{props_file}" ]; then\n'
                f'  line="$(grep -E "^${{key}}=" "{props_file}" | tail -n 1 || true)"\n'
                '  printf "%s\\n" "${line#*=}"\n'
                "fi\n"
            ),
        )
        for stub_name in ("am", "pm", "chcon", "restorecon", "su", "magiskpolicy", "nohup"):
            if stub_name == "nohup":
                write_stub(
                    "nohup",
                    f'printf "nohup %s\\n" "$*" >> "{cmd_log}"\nexec "$@"\n',
                )
            else:
                write_stub(
                    stub_name,
                    f'printf "{stub_name} %s\\n" "$*" >> "{cmd_log}"\nexit 0\n',
                )

        write_stub(
            "id",
            'if [ "$1" = "-u" ]; then echo 0; else echo "uid=0(root) gid=0(root)"; fi\n',
        )
        write_stub(
            "unzip",
            f'printf "unzip %s\\n" "$*" >> "{cmd_log}"\nexec /usr/bin/unzip "$@"\n',
        )
        write_stub(
            "sleep",
            (
                f'printf "sleep %s\\n" "$*" >> "{cmd_log}"\n'
                'if [ "${ESIM_FAST_SLEEP:-1}" = "1" ]; then exec /bin/sleep 0.05; fi\n'
                'exec /bin/sleep "$@"\n'
            ),
        )

        # Scrub host manager variables cleanly before applying test overrides
        env = os.environ.copy()
        for k in _MANAGER_ENV_KEYS:
            env.pop(k, None)

        env["PATH"] = f"{mock_bin}:/bin:/usr/bin:/sbin:/usr/sbin"
        env["MODPATH"] = str(modpath)
        env["MODDIR"] = str(modpath)
        env["ZIPFILE"] = str(self.zip_path)
        env["TMPDIR"] = str(tmpdir)
        env["OUTFD"] = "1"
        env["BOOTMODE"] = "true"
        env["ESIM_DATA_DIR"] = str(data_dir)
        env["ESIM_STATE_DIR"] = str(data_dir)
        env["ESIM_BOOT_TIMEOUT"] = "5"
        env["ESIM_BOOT_POLL_INTERVAL"] = "1"
        env["ESIM_BOOT_MAX_POLLS"] = "5"
        env["ESIM_FAST_SLEEP"] = "1"
        env["ESIM_SH"] = self._shell_bin()
        env["ESIM_STANDALONE_INSTALLER"] = "1"
        if env_vars:
            env.update({k: str(v) for k, v in env_vars.items()})
        return modpath, data_dir, cmd_log, env

    def _unpack_to_modpath(self, modpath: Path, data_dir: Path, *, exclude_meta_inf: bool = True) -> None:
        with zipfile.ZipFile(self.zip_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if exclude_meta_inf and info.filename.startswith("META-INF/"):
                    continue
                target = modpath / info.filename
                target.parent.mkdir(parents=True, exist_ok=True)
                raw = zf.read(info.filename)
                if info.filename.endswith(".sh") or info.filename.endswith("update-binary"):
                    rewritten = _rewrite_data_dir_refs(raw.decode("utf-8"), data_dir)
                    target.write_text(rewritten, encoding="utf-8")
                else:
                    target.write_bytes(raw)
                mode = (info.external_attr >> 16) & 0o777
                if mode:
                    os.chmod(target, mode)

    @staticmethod
    def _read_cmd_log(cmd_log: Path) -> tuple[str, ...]:
        if not cmd_log.is_file():
            return ()
        return tuple(
            line for line in cmd_log.read_text(encoding="utf-8", errors="replace").splitlines() if line
        )

    @staticmethod
    def _shell_bin() -> str:
        return shutil.which("dash") or "sh"

    def run_update_binary_sandbox(
        self,
        env_vars: dict[str, str],
        work_dir: Path | str | None = None,
        *,
        bootmode: str = "true",
        use_outfd_pipe: bool = False,
    ) -> SandboxResult:
        wd = _alloc_work_dir("esim_sb_updbin_", work_dir)
        modpath, data_dir, cmd_log, env = self._prepare_sandbox_env(wd, env_vars)
        env["BOOTMODE"] = bootmode
        upd_path = wd / "update-binary"
        upd_raw = self.read_text("META-INF/com/google/android/update-binary")
        upd_path.write_text(_rewrite_data_dir_refs(upd_raw, data_dir), encoding="utf-8")
        os.chmod(upd_path, 0o755)

        if use_outfd_pipe:
            outfd_log = wd / "outfd.log"
            wrapper = wd / "run_updbin_fd.sh"
            wrapper.write_text(
                "#!/bin/sh\n"
                f'exec "{self._shell_bin()}" "{upd_path}" 3 4 "{self.zip_path}" 4>"{outfd_log}"\n',
                encoding="utf-8",
            )
            os.chmod(wrapper, 0o755)
            proc = subprocess.run(
                [self._shell_bin(), str(wrapper)],
                capture_output=True,
                text=True,
                env=env,
                cwd=str(wd),
                timeout=15.0,
            )
            fd_txt = outfd_log.read_text(encoding="utf-8", errors="replace") if outfd_log.is_file() else ""
            combined_out = (proc.stdout + "\n" + fd_txt).strip()
        else:
            proc = subprocess.run(
                [self._shell_bin(), str(upd_path), "3", "1", str(self.zip_path)],
                capture_output=True,
                text=True,
                env=env,
                cwd=str(wd),
                timeout=15.0,
            )
            combined_out = proc.stdout

        _rewrite_modpath_scripts(modpath, data_dir)
        return SandboxResult(
            returncode=proc.returncode,
            stdout=combined_out,
            stderr=proc.stderr,
            work_dir=wd,
            modpath=modpath,
            data_dir=data_dir,
            executed_cmds=self._read_cmd_log(cmd_log),
        )

    def run_customize_sandbox(
        self,
        env_vars: dict[str, str],
        work_dir: Path | str | None = None,
    ) -> SandboxResult:
        wd = _alloc_work_dir("esim_sb_cust_", work_dir)
        modpath, data_dir, cmd_log, env = self._prepare_sandbox_env(wd, env_vars)
        cust_text = self.read_text("customize.sh")
        skip_unzip = bool(re.search(r"^\s*SKIPUNZIP=1\b", cust_text, re.MULTILINE))

        if skip_unzip:
            cust_path = modpath / "customize.sh"
            cust_path.write_text(_rewrite_data_dir_refs(cust_text, data_dir), encoding="utf-8")
            os.chmod(cust_path, 0o755)
        else:
            self._unpack_to_modpath(modpath, data_dir, exclude_meta_inf=True)

        runner_script = wd / "run_customize.sh"
        runner_script.write_text(
            "#!/bin/sh\n"
            "set -e\n"
            "ui_print() { printf '%s\\n' \"$1\"; }\n"
            "abort() { printf 'ABORT: %s\\n' \"$1\" >&2; exit 1; }\n"
            "set_perm() { chmod \"$4\" \"$1\" 2>/dev/null || true; }\n"
            "set_perm_recursive() { :; }\n"
            "mktouch() { mkdir -p \"$(dirname \"$1\")\" && touch \"$1\"; }\n"
            "grep_prop() { grep -E \"^$1=\" \"$2\" 2>/dev/null | head -n1 | cut -d= -f2-; }\n"
            f'. "{modpath}/customize.sh"\n',
            encoding="utf-8",
        )
        os.chmod(runner_script, 0o755)

        proc = subprocess.run(
            [self._shell_bin(), str(runner_script)],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(modpath),
            timeout=15.0,
        )
        if skip_unzip:
            _rewrite_modpath_scripts(modpath, data_dir)
        return SandboxResult(
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            work_dir=wd,
            modpath=modpath,
            data_dir=data_dir,
            executed_cmds=self._read_cmd_log(cmd_log),
        )

    def run_post_fs_data_sandbox(
        self,
        work_dir: Path | str | None = None,
        env_vars: dict[str, str] | None = None,
    ) -> SandboxResult:
        wd = _alloc_work_dir("esim_sb_pfsd_", work_dir)
        modpath, data_dir, cmd_log, env = self._prepare_sandbox_env(wd, env_vars)
        if not (modpath / "post-fs-data.sh").exists():
            self._unpack_to_modpath(modpath, data_dir)
        else:
            _rewrite_modpath_scripts(modpath, data_dir)

        proc = subprocess.run(
            [self._shell_bin(), str(modpath / "post-fs-data.sh")],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(modpath),
            timeout=2.0,
        )
        return SandboxResult(
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            work_dir=wd,
            modpath=modpath,
            data_dir=data_dir,
            executed_cmds=self._read_cmd_log(cmd_log),
        )

    def run_service_sandbox(
        self,
        work_dir: Path | str | None = None,
        env_vars: dict[str, str] | None = None,
        *,
        install_daemon_shim: bool = True,
        wait_timeout: float = 8.0,
    ) -> SandboxResult:
        wd = _alloc_work_dir("esim_sb_svc_", work_dir)
        modpath, data_dir, cmd_log, env = self._prepare_sandbox_env(wd, env_vars)
        if not (modpath / "service.sh").exists():
            self._unpack_to_modpath(modpath, data_dir)
        else:
            _rewrite_modpath_scripts(modpath, data_dir)

        daemon_bin = modpath / "bin" / "esim-managerd"
        daemon_bin.parent.mkdir(parents=True, exist_ok=True)
        if install_daemon_shim:
            daemon_bin.write_text(
                "#!/bin/sh\n"
                f'printf "esim-managerd %s\\n" "$*" >> "{cmd_log}"\n'
                "trap 'exit 0' TERM INT\n"
                "i=0\n"
                "while [ $i -lt 200 ]; do\n"
                "  /bin/sleep 0.05\n"
                "  i=$((i + 1))\n"
                "done\n",
                encoding="utf-8",
            )
            os.chmod(daemon_bin, 0o755)

        proc = subprocess.Popen(
            [self._shell_bin(), str(modpath / "service.sh")],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            cwd=str(modpath),
            start_new_session=True,
        )

        def _observed_daemon() -> tuple[bool, bool]:
            cmds = self._read_cmd_log(cmd_log)
            has_pid = any(_read_pid_file(data_dir / rel) is not None for rel in _DAEMON_PID_REL_PATHS)
            has_cmd = any(c.startswith("esim-managerd ") for c in cmds)
            return has_cmd, has_pid

        deadline = time.monotonic() + wait_timeout
        seen_daemon = False
        while time.monotonic() < deadline:
            has_cmd, has_pid = _observed_daemon()
            if (has_cmd and has_pid) or (not install_daemon_shim and has_pid):
                seen_daemon = True
                break
            rc_now = proc.poll()
            if rc_now is not None:
                if rc_now != 0:
                    break
                # Daemonizing service.sh exits 0 immediately after forking watchdog into pgid
                wd_pid = _read_pid_file(data_dir / "tmp/service.pid")
                wd_alive = wd_pid is not None and _is_pid_alive(wd_pid)
                if not wd_alive and not _pgid_alive(proc.pid):
                    has_cmd, has_pid = _observed_daemon()
                    if (has_cmd and has_pid) or (not install_daemon_shim and has_pid):
                        seen_daemon = True
                    break
            time.sleep(0.05)

        proc_rc_before_stop = proc.poll()

        # Signal clean stop and terminate both PID-file processes and process group
        _write_stop_markers(data_dir)
        _kill_pid_files(data_dir)
        _terminate_process_group(proc.pid, timeout=1.5)

        try:
            stdout, stderr = proc.communicate(timeout=2.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            stdout, stderr = proc.communicate(timeout=2.0)

        if proc_rc_before_stop is not None:
            rc = proc_rc_before_stop
        else:
            rc = 0 if seen_daemon else (proc.returncode if proc.returncode is not None else 1)

        return SandboxResult(
            returncode=rc,
            stdout=stdout,
            stderr=stderr,
            work_dir=wd,
            modpath=modpath,
            data_dir=data_dir,
            executed_cmds=self._read_cmd_log(cmd_log),
        )

    def run_action_sandbox(
        self,
        work_dir: Path | str | None = None,
        env_vars: dict[str, str] | None = None,
        *,
        args: list[str] | None = None,
        install_daemon_shim: bool = True,
    ) -> SandboxResult:
        wd = _alloc_work_dir("esim_sb_act_", work_dir)
        modpath, data_dir, cmd_log, env = self._prepare_sandbox_env(wd, env_vars)
        if not (modpath / "action.sh").exists():
            self._unpack_to_modpath(modpath, data_dir)
        else:
            _rewrite_modpath_scripts(modpath, data_dir)

        daemon_bin = modpath / "bin" / "esim-managerd"
        daemon_bin.parent.mkdir(parents=True, exist_ok=True)
        if install_daemon_shim and not (daemon_bin.is_file() and b"cmd_log" in daemon_bin.read_bytes()):
            daemon_bin.write_text(
                "#!/bin/sh\n"
                f'printf "esim-managerd %s\\n" "$*" >> "{cmd_log}"\n'
                "trap 'exit 0' TERM INT\n"
                "i=0\n"
                "while [ $i -lt 50 ]; do\n"
                "  /bin/sleep 0.1\n"
                "  i=$((i + 1))\n"
                "done\n",
                encoding="utf-8",
            )
            os.chmod(daemon_bin, 0o755)

        proc = subprocess.Popen(
            [self._shell_bin(), str(modpath / "action.sh"), *(args or [])],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            cwd=str(modpath),
            start_new_session=True,
        )

        timed_out = False
        try:
            proc.wait(timeout=10.0)
        except subprocess.TimeoutExpired:
            timed_out = True

        rc = 1 if timed_out else (proc.returncode if proc.returncode is not None else 1)

        # Clean up any backgrounded daemon/watchdog processes without leaving stale stop markers
        _kill_pid_files(data_dir)
        _terminate_process_group(proc.pid, timeout=1.5)

        try:
            stdout, stderr = proc.communicate(timeout=2.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            stdout, stderr = proc.communicate(timeout=2.0)

        return SandboxResult(
            returncode=rc,
            stdout=stdout,
            stderr=stderr,
            work_dir=wd,
            modpath=modpath,
            data_dir=data_dir,
            executed_cmds=self._read_cmd_log(cmd_log),
        )

    def run_uninstall_sandbox(
        self,
        work_dir: Path | str | None = None,
        env_vars: dict[str, str] | None = None,
    ) -> SandboxResult:
        wd = _alloc_work_dir("esim_sb_unin_", work_dir)
        modpath, data_dir, cmd_log, env = self._prepare_sandbox_env(wd, env_vars)
        if not (modpath / "uninstall.sh").exists():
            self._unpack_to_modpath(modpath, data_dir)
        else:
            _rewrite_modpath_scripts(modpath, data_dir)

        proc = subprocess.run(
            [self._shell_bin(), str(modpath / "uninstall.sh")],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(modpath),
            timeout=10.0,
        )
        _kill_pid_files(data_dir)
        return SandboxResult(
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            work_dir=wd,
            modpath=modpath,
            data_dir=data_dir,
            executed_cmds=self._read_cmd_log(cmd_log),
        )
