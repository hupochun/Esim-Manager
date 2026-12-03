"""Shared unittest base class and assertions for Esim-Manager E2E tests."""

from __future__ import annotations

from typing import Any, Iterable
import unittest

from .client import ApiResponse, EsimClient
from .config import E2EConfig, get_active_config
from .daemon import DaemonProcess
from .module_inspector import ZipModuleInspector


class E2ETestCase(unittest.TestCase):
    """Base TestCase managing isolated daemon instances, clients, and assertions."""

    @property
    def cfg(self) -> E2EConfig:
        return get_active_config()

    def start_daemon(
        self,
        config_overrides: dict[str, Any] | None = None,
        bootstrap_password: str | None = None,
        mock: bool = True,
        extra_args: list[str] | None = None,
        **kwargs: Any,
    ) -> DaemonProcess:
        daemon = DaemonProcess(
            self.cfg,
            config_overrides=config_overrides,
            bootstrap_password=bootstrap_password,
            mock=mock,
            extra_args=extra_args,
            **kwargs,
        )
        daemon.start()
        self.addCleanup(daemon.stop)
        return daemon

    def new_client(self, daemon: DaemonProcess, **kwargs: Any) -> EsimClient:
        if daemon.is_tls and "ca_file" not in kwargs and daemon.tls_cert_path is not None:
            if kwargs.get("tls_verify") and not kwargs.get("insecure_tls", True):
                kwargs["ca_file"] = daemon.tls_cert_path
        return EsimClient(daemon.base_url, **kwargs)

    def new_authed_client(
        self,
        daemon: DaemonProcess,
        *,
        auth_mode: str = "cookie",
        **kwargs: Any,
    ) -> EsimClient:
        client = self.new_client(daemon, **kwargs)
        password = daemon.bootstrap_password
        if not password:
            raise AssertionError("Cannot auto-login when daemon.bootstrap_password is None")
        resp = client.login(password, auth_mode=auth_mode)
        self.assertStatus(resp, 200)
        return client

    def get_zip_inspector(self) -> ZipModuleInspector:
        return ZipModuleInspector(self.cfg.zip_path)

    def assertStatus(
        self,
        resp: ApiResponse,
        expected: int | Iterable[int],
        msg: str | None = None,
    ) -> None:
        if isinstance(expected, int):
            ok = resp.status == expected
            exp_desc = str(expected)
        else:
            allowed = tuple(expected)
            ok = resp.status in allowed
            exp_desc = f"one of {allowed}"
        if not ok:
            detail = f"Expected HTTP {exp_desc}, got {resp.status}. Body={resp.text[:500]!r}"
            if msg:
                detail = f"{msg}: {detail}"
            self.fail(detail)

    def assertJsonHasKeys(
        self,
        resp: ApiResponse,
        keys: Iterable[str],
    ) -> dict[str, Any]:
        if not isinstance(resp.json_data, dict):
            self.fail(
                f"Expected JSON object response, got {type(resp.json_data).__name__}: {resp.text[:500]!r}"
            )
        missing = [k for k in keys if k not in resp.json_data]
        if missing:
            self.fail(f"JSON response missing keys {missing}: {resp.json_data!r}")
        return resp.json_data

    def unwrap_list(self, resp: ApiResponse, *candidate_keys: str) -> list[Any]:
        """Extract list payload from response JSON (`{items:[...]}`, `{<key>:[...]}`, or `[...]`)."""
        data = resp.json_data
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            search_keys = list(candidate_keys) + ["items"]
            for k in search_keys:
                if k in data and isinstance(data[k], list):
                    return data[k]
        self.fail(
            f"Expected list or object with keys {candidate_keys or ('items',)}, got: {resp.text[:500]!r}"
        )
        return []

    def extract_error_info(self, resp: ApiResponse) -> dict[str, Any]:
        """Flexibly extract structured error fields from `{error:{code,...}}` or `{code,...}`."""
        data = resp.json_data
        if isinstance(data, dict):
            err_val = data.get("error")
            if isinstance(err_val, dict):
                out = dict(data)
                out.update(err_val)
                return out
            if isinstance(err_val, str):
                out = dict(data)
                out.setdefault("code", err_val)
                out.setdefault("message", err_val)
                return out
            if "code" in data or "message" in data:
                return dict(data)
        return {"code": "", "message": resp.text.strip()}

    def assertErrorResponse(
        self,
        resp: ApiResponse,
        expected_statuses: int | Iterable[int] = (400, 401, 403, 404, 409, 422, 429, 501, 502),
    ) -> dict[str, Any]:
        self.assertStatus(resp, expected_statuses, msg="Expected error HTTP response")
        err = self.extract_error_info(resp)
        self.assertTrue(
            bool(err.get("code") or err.get("message")),
            msg=f"Expected non-empty error code/message in error response: {resp.text[:500]!r}",
        )
        return err

    @staticmethod
    def extract_call_from_event(evt: dict[str, Any]) -> dict[str, Any]:
        """Extract CallInfo dict from `domain.Event` whether `data` is `CallStateEvent` or `CallInfo`."""
        data = evt.get("data")
        if isinstance(data, dict):
            inner = data.get("call")
            if isinstance(inner, dict):
                return inner
            return data
        return {}

    @staticmethod
    def extract_sms_from_event(evt: dict[str, Any]) -> dict[str, Any]:
        """Extract SMSMessage dict from `domain.Event`."""
        data = evt.get("data")
        if isinstance(data, dict):
            inner = data.get("message")
            if isinstance(inner, dict):
                return inner
            return data
        return {}

    @staticmethod
    def get_ppr_flags(profile: dict[str, Any]) -> tuple[bool, bool, bool]:
        """Return `(ppr1_disable_disallowed, ppr2_delete_disallowed, ppr3_delete_on_disable)`."""
        pr = profile.get("policyRules")
        if isinstance(pr, dict):
            return (
                bool(pr.get("ppr1DisableDisallowed", pr.get("ppr1", False))),
                bool(pr.get("ppr2DeleteDisallowed", pr.get("ppr2", False))),
                bool(pr.get("ppr3DeleteOnDisable", pr.get("ppr3", False))),
            )
        legacy = profile.get("profilePolicyRules")
        if isinstance(legacy, dict):
            return (
                bool(legacy.get("ppr1", legacy.get("ppr1DisableDisallowed", False))),
                bool(legacy.get("ppr2", legacy.get("ppr2DeleteDisallowed", False))),
                bool(legacy.get("ppr3", legacy.get("ppr3DeleteOnDisable", False))),
            )
        return (False, False, False)
