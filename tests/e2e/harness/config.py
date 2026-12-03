"""Strict target & artifact configuration resolver for Esim-Manager E2E tests."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import platform
import sys
import zipfile

from .fixture_zip import ensure_fixture_zip


class ConfigError(RuntimeError):
    """Raised when E2E target configuration or required artifacts are invalid/missing."""


@dataclass(frozen=True)
class E2EConfig:
    target: str  # "real" | "self-check"
    repo_root: Path
    bin_path: Path
    bin_cmd_prefix: tuple[str, ...]
    zip_path: Path


_ACTIVE_CONFIG: E2EConfig | None = None

_MACHO_MAGICS = {
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xce",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
}


def set_active_config(cfg: E2EConfig | None) -> None:
    """Cache the active runner-resolved E2EConfig for the current process."""
    global _ACTIVE_CONFIG
    _ACTIVE_CONFIG = cfg


def get_active_config() -> E2EConfig:
    """Return active E2EConfig or resolve from environment."""
    if _ACTIVE_CONFIG is not None:
        return _ACTIVE_CONFIG
    cfg = resolve_e2e_config()
    set_active_config(cfg)
    return cfg


def _host_arch_aliases() -> tuple[str, ...]:
    mach = platform.machine().lower()
    if mach in ("arm64", "aarch64"):
        return ("arm64", "aarch64")
    if mach in ("x86_64", "amd64"):
        return ("amd64", "x86_64")
    return (mach,)


def _is_host_executable(path: Path, *, target: str) -> tuple[bool, str]:
    self_check_path = Path(__file__).resolve().with_name("self_check_server.py").resolve()
    try:
        resolved = path.resolve()
    except OSError as exc:
        return False, f"{path}: failed to resolve ({exc})"

    if target == "real" and resolved == self_check_path:
        return False, f"{path}: self_check_server.py is strictly forbidden under --target real"
    if not path.exists():
        return False, f"{path}: does not exist"
    if not path.is_file():
        return False, f"{path}: is not a regular file"
    if not os.access(path, os.X_OK):
        return False, f"{path}: is not executable (missing +x)"

    try:
        with path.open("rb") as f:
            magic = f.read(4)
    except OSError as exc:
        return False, f"{path}: unreadable ({exc})"

    if len(magic) < 2:
        return False, f"{path}: file too small to be executable"

    if sys.platform == "darwin":
        if magic == b"\x7fELF":
            return (
                False,
                f"{path}: Linux ELF binary cannot execute on macOS darwin host; "
                "build host binary via `go build -o bin/esim-managerd ./cmd/esim-managerd`",
            )
        if magic in _MACHO_MAGICS or magic[:2] == b"#!":
            return True, "ok"
        return False, f"{path}: unrecognized executable format on darwin (magic={magic!r})"

    if sys.platform.startswith("linux"):
        if magic == b"\x7fELF" or magic[:2] == b"#!":
            return True, "ok"
        return False, f"{path}: unrecognized executable format on linux (magic={magic!r})"

    return True, "ok"


def _is_fixture_zip_path(path: Path) -> bool:
    name = path.name.lower()
    if "esim_manager_fixture_" in name:
        return True
    try:
        if path.resolve() == Path(__file__).resolve().with_name("fixture_zip.py"):
            return True
    except OSError:
        pass
    return False


def _validate_zip_file(path: Path, *, target: str) -> tuple[bool, str]:
    if not path.exists():
        return False, f"{path}: does not exist"
    if not path.is_file():
        return False, f"{path}: is not a regular file"
    if target == "real" and _is_fixture_zip_path(path):
        return False, f"{path}: simulated fixture zip is strictly forbidden under --target real"
    if not zipfile.is_zipfile(path):
        return False, f"{path}: not a valid ZIP archive"
    return True, "ok"


def _discover_real_bin(repo_root: Path) -> Path:
    os_name = "darwin" if sys.platform == "darwin" else sys.platform
    candidates: list[Path] = [
        repo_root / "dist" / "esim-managerd",
        repo_root / "bin" / "esim-managerd",
        repo_root / "build" / "esim-managerd",
    ]
    for arch in _host_arch_aliases():
        candidates.extend([
            repo_root / "dist" / f"esim-managerd-{os_name}-{arch}",
            repo_root / "bin" / f"esim-managerd-{os_name}-{arch}",
            repo_root / "build" / f"esim-managerd-{os_name}-{arch}",
        ])
    candidates.append(repo_root / "esim-managerd")

    reasons: list[str] = []
    for cand in candidates:
        ok, reason = _is_host_executable(cand, target="real")
        if ok:
            return cand.resolve()
        reasons.append(f"  - {reason}")

    raise ConfigError(
        "No host-executable `esim-managerd` binary found for `--target real`.\n"
        "Set `--bin PATH` or `ESIM_BIN`, or build a host binary (`make build` -> `dist/esim-managerd`).\n"
        "Probed locations:\n" + "\n".join(reasons)
    )


def _discover_real_zip(repo_root: Path) -> Path:
    patterns = [
        ("dist", "esim-manager-*-universal.zip"),
        ("dist", "esim-manager-*.zip"),
        ("dist", "Esim-Manager-*.zip"),
        ("dist", "*.zip"),
        ("build", "*.zip"),
    ]
    candidates: list[Path] = []
    seen: set[Path] = set()
    for subdir, pattern in patterns:
        base = repo_root / subdir
        if not base.is_dir():
            continue
        matched = sorted(
            base.glob(pattern),
            key=lambda p: p.stat().st_mtime if p.exists() else 0.0,
            reverse=True,
        )
        for item in matched:
            resolved = item.resolve()
            if resolved not in seen:
                seen.add(resolved)
                candidates.append(resolved)

    reasons: list[str] = []
    for cand in candidates:
        ok, reason = _validate_zip_file(cand, target="real")
        if ok:
            return cand
        reasons.append(f"  - {reason}")

    searched = ", ".join(f"{sub}/{pat}" for sub, pat in patterns)
    detail = "\n".join(reasons) if reasons else "  (no matching .zip files found)"
    raise ConfigError(
        "No valid built module `.zip` found for `--target real`.\n"
        f"Set `--zip PATH` or `ESIM_ZIP`, or run module packaging.\n"
        f"Searched globs under {repo_root}: {searched}\n"
        f"Details:\n{detail}"
    )


def resolve_e2e_config(
    target: str | None = None,
    bin_path: str | Path | None = None,
    zip_path: str | Path | None = None,
) -> E2EConfig:
    """Resolve and validate E2E target configuration with zero silent fallback."""
    resolved_target = target or os.environ.get("E2E_TARGET")
    if resolved_target not in ("real", "self-check"):
        raise ConfigError(
            f"Invalid or missing E2E target: {resolved_target!r}. "
            "Must explicitly specify 'real' or 'self-check'."
        )

    env_root = os.environ.get("E2E_REPO_ROOT")
    repo_root = Path(env_root).resolve() if env_root else Path(__file__).resolve().parents[3]

    explicit_bin = bin_path or os.environ.get("ESIM_BIN")
    explicit_zip = zip_path or os.environ.get("ESIM_ZIP")

    if resolved_target == "self-check":
        default_server = Path(__file__).resolve().with_name("self_check_server.py")
        if explicit_bin:
            chosen_bin = Path(explicit_bin).resolve()
            if not chosen_bin.is_file():
                raise ConfigError(f"Self-check binary does not exist: {chosen_bin}")
        else:
            chosen_bin = default_server
            if not chosen_bin.is_file():
                raise ConfigError(f"Missing self_check_server.py at {chosen_bin}")

        if chosen_bin.suffix == ".py":
            cmd_prefix: tuple[str, ...] = (sys.executable, str(chosen_bin))
        else:
            ok, reason = _is_host_executable(chosen_bin, target="self-check")
            if not ok:
                raise ConfigError(reason)
            cmd_prefix = (str(chosen_bin),)

        if explicit_zip:
            chosen_zip = Path(explicit_zip).resolve()
            ok, reason = _validate_zip_file(chosen_zip, target="self-check")
            if not ok:
                raise ConfigError(reason)
        else:
            chosen_zip = ensure_fixture_zip()

        return E2EConfig(
            target="self-check",
            repo_root=repo_root,
            bin_path=chosen_bin,
            bin_cmd_prefix=cmd_prefix,
            zip_path=chosen_zip,
        )

    # Strict --target real: NEVER fall back to self_check_server.py or fixture_zip.py
    if explicit_bin:
        chosen_bin = Path(explicit_bin).resolve()
        ok, reason = _is_host_executable(chosen_bin, target="real")
        if not ok:
            raise ConfigError(f"Invalid --bin / ESIM_BIN for --target real: {reason}")
    else:
        chosen_bin = _discover_real_bin(repo_root)

    if explicit_zip:
        chosen_zip = Path(explicit_zip).resolve()
        ok, reason = _validate_zip_file(chosen_zip, target="real")
        if not ok:
            raise ConfigError(f"Invalid --zip / ESIM_ZIP for --target real: {reason}")
    else:
        chosen_zip = _discover_real_zip(repo_root)

    return E2EConfig(
        target="real",
        repo_root=repo_root,
        bin_path=chosen_bin,
        bin_cmd_prefix=(str(chosen_bin),),
        zip_path=chosen_zip,
    )
