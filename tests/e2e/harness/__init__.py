"""Public E2E harness API for Esim-Manager opaque-box tests."""

from .base import E2ETestCase
from .client import ApiResponse, EsimClient
from .config import (
    ConfigError,
    E2EConfig,
    get_active_config,
    resolve_e2e_config,
    set_active_config,
)
from .daemon import CliResult, DaemonError, DaemonProcess, generate_self_signed_tls, run_cli
from .module_inspector import (
    ElfInfo,
    SandboxResult,
    ShellCheckResult,
    ZipModuleInspector,
)
from .ws_client import (
    BinaryAudioFrame,
    SSEClient,
    SSEError,
    SSEEvent,
    WebSocketClient,
    WebSocketClosed,
    WebSocketError,
)

__all__ = [
    "ApiResponse",
    "BinaryAudioFrame",
    "CliResult",
    "ConfigError",
    "DaemonError",
    "DaemonProcess",
    "E2EConfig",
    "E2ETestCase",
    "ElfInfo",
    "EsimClient",
    "SSEClient",
    "SSEError",
    "SSEEvent",
    "SandboxResult",
    "ShellCheckResult",
    "WebSocketClient",
    "WebSocketClosed",
    "WebSocketError",
    "ZipModuleInspector",
    "generate_self_signed_tls",
    "get_active_config",
    "resolve_e2e_config",
    "run_cli",
    "set_active_config",
]
