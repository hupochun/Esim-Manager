"""Subprocess daemon manager and CLI runner for Esim-Manager E2E tests."""

from __future__ import annotations

import atexit
from dataclasses import dataclass
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from typing import Any, IO

from .config import E2EConfig


class DaemonError(RuntimeError):
    """Raised when esim-managerd fails to start, crashes, or times out."""


@dataclass(frozen=True)
class CliResult:
    returncode: int
    stdout: str
    stderr: str


def run_cli(
    cfg: E2EConfig,
    args: list[str],
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    timeout: float = 10.0,
) -> CliResult:
    """Run an esim-managerd CLI subcommand and return CliResult."""
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        [*cfg.bin_cmd_prefix, *args],
        capture_output=True,
        text=True,
        env=merged_env,
        cwd=str(cwd) if cwd else None,
        timeout=timeout,
    )
    return CliResult(
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def generate_self_signed_tls(out_dir: Path) -> tuple[Path, Path]:
    """Generate a self-signed ECDSA P-256 certificate with localhost/127.0.0.1 SANs."""
    out_dir.mkdir(parents=True, exist_ok=True)
    cert_path = out_dir / "cert.pem"
    key_path = out_dir / "key.pem"
    cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        str(key_path),
        "-out",
        str(cert_path),
        "-days",
        "7",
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
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=15.0)
    if res.returncode != 0:
        raise DaemonError(
            f"openssl cert generation failed (rc={res.returncode}): {res.stderr.strip()}"
        )
    return cert_path, key_path


def _allocate_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _deep_merge(base: dict[str, Any], overrides: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in overrides.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


class DaemonProcess:
    """Isolated esim-managerd subprocess lifecycle manager (context manager)."""

    def __init__(
        self,
        cfg: E2EConfig,
        config_overrides: dict[str, Any] | None = None,
        bootstrap_password: str | None = None,
        mock: bool = True,
        extra_args: list[str] | None = None,
        omit_bootstrap_password: bool = False,
        use_tls: bool = False,
        generate_tls_cert: bool = False,
        startup_timeout: float = 10.0,
    ) -> None:
        self.cfg = cfg
        self.config_overrides = dict(config_overrides) if config_overrides else None
        self.mock = mock
        self.extra_args = list(extra_args) if extra_args else []
        self.omit_bootstrap_password = omit_bootstrap_password
        self.startup_timeout = startup_timeout

        if omit_bootstrap_password:
            self.bootstrap_password: str | None = None
        elif bootstrap_password is None:
            self.bootstrap_password = "E2ePass!" + secrets.token_hex(8)
        else:
            self.bootstrap_password = bootstrap_password

        tls_cfg = (self.config_overrides or {}).get("tls")
        if not isinstance(tls_cfg, dict):
            tls_cfg = {}

        self.is_tls: bool = bool(use_tls or generate_tls_cert or tls_cfg.get("enabled", False))
        has_explicit_cert = bool(
            (tls_cfg.get("certPath") and tls_cfg.get("keyPath"))
            or (tls_cfg.get("certFile") and tls_cfg.get("keyFile"))
        )
        self._generate_tls_cert: bool = bool(
            generate_tls_cert or (use_tls and not has_explicit_cert)
        )
        self.tls_cert_path: Path | None = (
            Path(tls_cfg["certPath"])
            if tls_cfg.get("certPath")
            else (Path(tls_cfg["certFile"]) if tls_cfg.get("certFile") else None)
        )
        self.tls_key_path: Path | None = (
            Path(tls_cfg["keyPath"])
            if tls_cfg.get("keyPath")
            else (Path(tls_cfg["keyFile"]) if tls_cfg.get("keyFile") else None)
        )

        self.port: int = 0
        self.work_dir: Path = Path()
        self.config_path: Path = Path()
        self._stdout_path: Path = Path()
        self._stderr_path: Path = Path()
        self._stdout_fp: IO[str] | None = None
        self._stderr_fp: IO[str] | None = None
        self._proc: subprocess.Popen[str] | None = None
        self._atexit_registered = False

    @property
    def base_url(self) -> str:
        scheme = "https" if self.is_tls else "http"
        return f"{scheme}://127.0.0.1:{self.port}"

    @property
    def ws_url(self) -> str:
        scheme = "wss" if self.is_tls else "ws"
        return f"{scheme}://127.0.0.1:{self.port}"

    def start(self) -> DaemonProcess:
        if self._proc is not None:
            return self

        self.port = _allocate_loopback_port()
        self.work_dir = Path(tempfile.mkdtemp(prefix="esim_e2e_daemon_"))
        self.config_path = self.work_dir / "config.json"
        self._stdout_path = self.work_dir / "daemon.stdout.log"
        self._stderr_path = self.work_dir / "daemon.stderr.log"

        cfg_data: dict[str, Any] | None = None
        if self.config_overrides is not None or self._generate_tls_cert:
            cfg_data = {
                "listenAddr": f"127.0.0.1:{self.port}",
                "runtimeDir": str(self.work_dir),
            }
            if self.config_overrides:
                cfg_data = _deep_merge(cfg_data, self.config_overrides)

        if self._generate_tls_cert:
            cert_path, key_path = generate_self_signed_tls(self.work_dir)
            self.tls_cert_path = cert_path
            self.tls_key_path = key_path
            assert cfg_data is not None
            cfg_data = _deep_merge(
                cfg_data,
                {
                    "tls": {
                        "enabled": True,
                        "autoSelfSigned": False,
                        "certFile": str(cert_path),
                        "keyFile": str(key_path),
                    }
                },
            )

        if cfg_data is not None:
            self.config_path.write_text(json.dumps(cfg_data, indent=2), encoding="utf-8")
            os.chmod(self.config_path, 0o600)

        cmd = [*self.cfg.bin_cmd_prefix, "--config", str(self.config_path)]
        if "--listen" not in self.extra_args:
            cmd.extend(["--listen", f"127.0.0.1:{self.port}"])
        if self.mock and "--mock" not in self.extra_args:
            cmd.append("--mock")
        if not self.omit_bootstrap_password and self.bootstrap_password is not None:
            cmd.extend(["--bootstrap-password", self.bootstrap_password])
        if self.extra_args:
            cmd.extend(self.extra_args)

        self._stdout_fp = self._stdout_path.open("w", encoding="utf-8")
        self._stderr_fp = self._stderr_path.open("w", encoding="utf-8")
        self._proc = subprocess.Popen(
            cmd,
            stdout=self._stdout_fp,
            stderr=self._stderr_fp,
            text=True,
            cwd=str(self.work_dir),
        )

        if not self._atexit_registered:
            atexit.register(self._atexit_stop)
            self._atexit_registered = True

        try:
            self._wait_ready()
        except Exception:
            self.stop()
            raise

        # If auto-TLS generated certs in config_dir, record path if found
        if self.is_tls and self.tls_cert_path is None:
            for cand in (
                self.work_dir / "auto_cert.pem",
                self.work_dir / "data" / "server.crt",
            ):
                if cand.is_file():
                    self.tls_cert_path = cand
                    break
        return self

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + self.startup_timeout
        ssl_ctx = ssl._create_unverified_context() if self.is_tls else None
        last_err: str = "no probe attempted"

        while time.monotonic() < deadline:
            assert self._proc is not None
            rc = self._proc.poll()
            if rc is not None:
                stdout_txt, stderr_txt = self.read_logs()
                raise DaemonError(
                    f"Daemon exited prematurely with rc={rc}.\n"
                    f"--- stdout ---\n{stdout_txt}\n--- stderr ---\n{stderr_txt}"
                )

            conn: http.client.HTTPConnection | None = None
            try:
                if self.is_tls:
                    conn = http.client.HTTPSConnection(
                        "127.0.0.1", self.port, timeout=1.0, context=ssl_ctx
                    )
                else:
                    conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=1.0)
                conn.request("GET", "/api/v1/health")
                resp = conn.getresponse()
                raw = resp.read()
                if resp.status == 200:
                    data = json.loads(raw.decode("utf-8"))
                    if data.get("status") == "ok":
                        return
                last_err = f"unexpected health status={resp.status} body={raw!r}"
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

            time.sleep(0.05)

        stdout_txt, stderr_txt = self.read_logs()
        raise DaemonError(
            f"Daemon failed readiness check within {self.startup_timeout}s ({last_err}).\n"
            f"--- stdout ---\n{stdout_txt}\n--- stderr ---\n{stderr_txt}"
        )

    def run_auth_nonce(self) -> str:
        """Invoke `esim-managerd` auth-nonce subcommand and return the single-use nonce string."""
        attempts = (
            ["--config", str(self.config_path), "auth-nonce"],
            ["auth-nonce", "--config", str(self.config_path)],
        )
        errors: list[str] = []
        for cli_args in attempts:
            try:
                res = run_cli(
                    self.cfg,
                    cli_args,
                    env={"ESIM_CONFIG": str(self.config_path), "ESIM_STATE_DIR": str(self.work_dir)},
                    cwd=self.work_dir,
                    timeout=3.0,
                )
            except subprocess.TimeoutExpired:
                errors.append(f"args={cli_args!r} timed out")
                continue

            if res.returncode != 0:
                errors.append(
                    f"args={cli_args!r} rc={res.returncode} stdout={res.stdout!r} stderr={res.stderr!r}"
                )
                continue

            text = res.stdout.strip()
            if not text:
                errors.append(f"args={cli_args!r} returned empty stdout")
                continue
            if text.startswith("{"):
                parsed = json.loads(text)
                nonce = parsed.get("nonce")
                if not nonce:
                    raise DaemonError(f"auth-nonce JSON missing 'nonce': {parsed!r}")
                return str(nonce)
            return text.splitlines()[-1].strip()

        raise DaemonError("auth-nonce failed across CLI forms: " + "; ".join(errors))

    def read_logs(self) -> tuple[str, str]:
        stdout_txt = ""
        stderr_txt = ""
        try:
            if self._stdout_fp:
                self._stdout_fp.flush()
            if self._stdout_path and self._stdout_path.is_file():
                stdout_txt = self._stdout_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
        try:
            if self._stderr_fp:
                self._stderr_fp.flush()
            if self._stderr_path and self._stderr_path.is_file():
                stderr_txt = self._stderr_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
        return stdout_txt, stderr_txt

    def _atexit_stop(self) -> None:
        self.stop()

    def stop(self) -> None:
        if self._atexit_registered:
            try:
                atexit.unregister(self._atexit_stop)
            except Exception:
                pass
            self._atexit_registered = False

        if self._proc is not None:
            try:
                if self._proc.poll() is None:
                    self._proc.terminate()
                    try:
                        self._proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        self._proc.kill()
                        self._proc.wait(timeout=2.0)
            except Exception:
                pass
            self._proc = None

        if self._stdout_fp is not None:
            try:
                self._stdout_fp.close()
            except Exception:
                pass
            self._stdout_fp = None
        if self._stderr_fp is not None:
            try:
                self._stderr_fp.close()
            except Exception:
                pass
            self._stderr_fp = None

        if str(self.work_dir) and self.work_dir.exists():
            shutil.rmtree(self.work_dir, ignore_errors=True)

    def __enter__(self) -> DaemonProcess:
        return self.start()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()
