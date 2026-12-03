"""Deterministic simulated universal root module ZIP generator (--target self-check only)."""

from __future__ import annotations

import atexit
import os
from pathlib import Path
import struct
import tempfile
import zipfile

_CACHED_FIXTURE_ZIP: Path | None = None

_FIXED_ZIP_DT = (2026, 1, 1, 0, 0, 0)

_REPO_ROOT = Path(__file__).resolve().parents[3]
_MODULE_DIR = _REPO_ROOT / "module"


def _cleanup_cached_fixture() -> None:
    global _CACHED_FIXTURE_ZIP
    if _CACHED_FIXTURE_ZIP is not None:
        try:
            _CACHED_FIXTURE_ZIP.unlink(missing_ok=True)
        except OSError:
            pass
        _CACHED_FIXTURE_ZIP = None


def _build_static_elf64(e_machine: int, abi_tag: bytes) -> bytes:
    """Build a minimal valid little-endian static ELF64 binary (1 PT_LOAD, no PT_INTERP)."""
    ehdr_size = 64
    phdr_size = 56
    payload = b"\x00" * 16 + abi_tag
    total_size = ehdr_size + phdr_size + len(payload)

    e_ident = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0, 0])  # EI_CLASS=2 (64-bit), EI_DATA=1 (LSB), EI_VERSION=1
        + b"\x00" * 7
    )
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        2,          # e_type = ET_EXEC
        e_machine,
        1,          # e_version
        0x400000 + ehdr_size + phdr_size,  # e_entry
        ehdr_size,  # e_phoff
        0,          # e_shoff
        0,          # e_flags
        ehdr_size,  # e_ehsize
        phdr_size,  # e_phentsize
        1,          # e_phnum
        0,          # e_shentsize
        0,          # e_shnum
        0,          # e_shstrndx
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,          # p_type = PT_LOAD
        5,          # p_flags = PF_R | PF_X
        0,          # p_offset
        0x400000,   # p_vaddr
        0x400000,   # p_paddr
        total_size, # p_filesz
        total_size, # p_memsz
        0x1000,     # p_align
    )
    return ehdr + phdr + payload


def _build_static_elf32(e_machine: int, abi_tag: bytes) -> bytes:
    """Build a minimal valid little-endian static ELF32 binary (1 PT_LOAD, no PT_INTERP)."""
    ehdr_size = 52
    phdr_size = 32
    payload = b"\x00" * 16 + abi_tag
    total_size = ehdr_size + phdr_size + len(payload)

    e_ident = (
        b"\x7fELF"
        + bytes([1, 1, 1, 0, 0])  # EI_CLASS=1 (32-bit), EI_DATA=1 (LSB), EI_VERSION=1
        + b"\x00" * 7
    )
    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        e_ident,
        2,          # e_type = ET_EXEC
        e_machine,
        1,          # e_version
        0x08048000 + ehdr_size + phdr_size,  # e_entry
        ehdr_size,  # e_phoff
        0,          # e_shoff
        0,          # e_flags
        ehdr_size,  # e_ehsize
        phdr_size,  # e_phentsize
        1,          # e_phnum
        0,          # e_shentsize
        0,          # e_shnum
        0,          # e_shstrndx
    )
    phdr = struct.pack(
        "<IIIIIIII",
        1,          # p_type = PT_LOAD
        0,          # p_offset
        0x08048000, # p_vaddr
        0x08048000, # p_paddr
        total_size, # p_filesz
        total_size, # p_memsz
        5,          # p_flags = PF_R | PF_X
        0x1000,     # p_align
    )
    return ehdr + phdr + payload


_WEBROOT_INDEX_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Esim-Manager</title>
  <link rel="stylesheet" href="./assets/style.css" />
</head>
<body>
  <main id="app">
    <h1>Esim-Manager</h1>
    <section id="auth-panel"><button id="login-btn">Login</button></section>
    <section id="esim-panel"><h2>eSIM Profiles</h2></section>
    <section id="sms-panel"><h2>SMS</h2></section>
    <section id="calls-panel"><h2>Calls</h2></section>
  </main>
  <script type="module" src="./assets/app.js"></script>
</body>
</html>
"""

_WEBROOT_STYLE_CSS = """body { margin: 0; font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; }
#app { max-width: 1120px; margin: 0 auto; padding: 1.5rem; }
"""

_WEBROOT_APP_JS = """(function () {
  const hasKsu = typeof window.ksu !== 'undefined';
  window.__ESIM_MANAGER_ENV__ = { hasKsu, apiBase: '/api/v1' };
  async function autoAuthenticate() {
    if (hasKsu && typeof window.ksu.exec === 'function') {
      const nonce = await window.ksu.exec('/data/adb/modules/esim_manager/bin/esim-managerd auth-nonce || esim-managerd auth-nonce');
      return fetch('/api/v1/auth/local-exchange', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ nonce: String(nonce.stdout || '').trim() })
      });
    }
    return null;
  }
  window.__ESIM_AUTO_AUTH__ = autoAuthenticate;
  window.__ESIM_LOGIN_URL__ = '/api/v1/auth/login';
  window.__ESIM_WS_URL__ = '/api/v1/ws';
})();
"""


def _read_module_file(rel: str) -> bytes:
    target = _MODULE_DIR / rel
    if not target.is_file():
        raise FileNotFoundError(f"Missing required template file in module/: {target}")
    return target.read_bytes()


def build_fixture_zip(
    output_path: str | Path,
    version: str | None = None,
    version_code: int | None = None,
) -> Path:
    """Create a deterministic universal APatch/KSU/Magisk module ZIP using real module/* files."""
    out = Path(output_path).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)

    prop_bytes = _read_module_file("module.prop")
    if version is not None or version_code is not None:
        lines = []
        for line in prop_bytes.decode("utf-8").splitlines():
            if version is not None and line.startswith("version="):
                lines.append(f"version={version}")
            elif version_code is not None and line.startswith("versionCode="):
                lines.append(f"versionCode={version_code}")
            else:
                lines.append(line)
        prop_bytes = ("\n".join(lines) + "\n").encode("utf-8")

    # Permissions mirror scripts/package_module.sh:
    # 0755 on update-binary, post-fs-data.sh, service.sh, action.sh, uninstall.sh, bin/*/esim-managerd
    # 0644 on all other regular files (updater-script, module.prop, customize.sh, sepolicy.rule, skip_mount, webroot/*)
    entries: list[tuple[str, bytes, int]] = [
        ("META-INF/com/google/android/updater-script", _read_module_file("META-INF/com/google/android/updater-script"), 0o100644),
        ("META-INF/com/google/android/update-binary", _read_module_file("META-INF/com/google/android/update-binary"), 0o100755),
        ("module.prop", prop_bytes, 0o100644),
        ("customize.sh", _read_module_file("customize.sh"), 0o100644),
        ("post-fs-data.sh", _read_module_file("post-fs-data.sh"), 0o100755),
        ("service.sh", _read_module_file("service.sh"), 0o100755),
        ("action.sh", _read_module_file("action.sh"), 0o100755),
        ("uninstall.sh", _read_module_file("uninstall.sh"), 0o100755),
        ("sepolicy.rule", _read_module_file("sepolicy.rule"), 0o100644),
        ("skip_mount", _read_module_file("skip_mount"), 0o100644),
        ("webroot/index.html", (_WEBROOT_INDEX_HTML + f"<!-- window.ksu bridge -->\n").encode("utf-8"), 0o100644),
        ("webroot/assets/style.css", _WEBROOT_STYLE_CSS.encode("utf-8"), 0o100644),
        ("webroot/assets/app.js", _WEBROOT_APP_JS.encode("utf-8"), 0o100644),
        ("bin/arm64-v8a/esim-managerd", _build_static_elf64(183, b"arm64-v8a"), 0o100755),
        ("bin/armeabi-v7a/esim-managerd", _build_static_elf32(40, b"armeabi-v7a"), 0o100755),
        ("bin/x86_64/esim-managerd", _build_static_elf64(62, b"x86_64"), 0o100755),
        ("bin/x86/esim-managerd", _build_static_elf32(3, b"x86"), 0o100755),
    ]

    tmp_path = out.with_suffix(out.suffix + f".tmp.{os.getpid()}")
    with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, data, mode in entries:
            zi = zipfile.ZipInfo(filename=arcname, date_time=_FIXED_ZIP_DT)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3  # Unix
            zi.external_attr = (mode & 0xFFFF) << 16
            zf.writestr(zi, data)
    os.replace(tmp_path, out)
    return out


def ensure_fixture_zip(
    output_path: str | Path | None = None,
    version: str | None = None,
    version_code: int | None = None,
) -> Path:
    """Return a cached deterministic fixture ZIP path, creating it on first use."""
    global _CACHED_FIXTURE_ZIP
    if output_path is not None:
        return build_fixture_zip(output_path, version=version, version_code=version_code)
    if _CACHED_FIXTURE_ZIP is not None and _CACHED_FIXTURE_ZIP.is_file() and zipfile.is_zipfile(_CACHED_FIXTURE_ZIP):
        return _CACHED_FIXTURE_ZIP
    tmp_zip = Path(tempfile.gettempdir()) / f"esim_manager_fixture_{os.getpid()}.zip"
    _CACHED_FIXTURE_ZIP = build_fixture_zip(tmp_zip, version=version, version_code=version_code)
    atexit.register(_cleanup_cached_fixture)
    return _CACHED_FIXTURE_ZIP
