#!/bin/sh
set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
MODULE_DIR="$REPO_ROOT/module"

MODE="template"
ZIP_PATH=""
ALLOW_TEMPLATE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --template)
      MODE="template"
      ALLOW_TEMPLATE=1
      shift
      ;;
    --zip)
      [ $# -ge 2 ] || { printf 'ERROR: --zip requires a path\n' >&2; exit 1; }
      MODE="zip"
      ZIP_PATH="$2"
      shift 2
      ;;
    --allow-template)
      ALLOW_TEMPLATE=1
      shift
      ;;
    *)
      printf 'Usage: %s [--template | --zip <path> [--allow-template]]\n' "$0" >&2
      exit 1
      ;;
  esac
done

fail() {
  printf 'VALIDATION FAILED: %s\n' "$1" >&2
  exit 1
}

log_ok() {
  printf '[OK] %s\n' "$1"
}

command -v dash >/dev/null 2>&1 || fail "dash is required for POSIX ash validation"
command -v python3 >/dev/null 2>&1 || fail "python3 is required for ZIP/ELF validation"

# 1. POSIX dash -n syntax, CRLF, and anti-bashism lint
dash -n \
  "$MODULE_DIR/META-INF/com/google/android/update-binary" \
  "$MODULE_DIR/customize.sh" \
  "$MODULE_DIR/post-fs-data.sh" \
  "$MODULE_DIR/service.sh" \
  "$MODULE_DIR/action.sh" \
  "$MODULE_DIR/uninstall.sh" \
  "$REPO_ROOT/scripts/build_web.sh" \
  "$REPO_ROOT/scripts/package_module.sh" \
  "$REPO_ROOT/scripts/validate_module.sh" || fail "dash -n syntax check failed"
log_ok "dash -n passed on all module and scripts shell files"

python3 - "$MODULE_DIR" "$REPO_ROOT/scripts" <<'PYEOF'
import pathlib, re, sys

module_dir = pathlib.Path(sys.argv[1])
scripts_dir = pathlib.Path(sys.argv[2])

text_files = [
    module_dir / "module.prop",
    module_dir / "sepolicy.rule",
    module_dir / "META-INF/com/google/android/updater-script",
    module_dir / "META-INF/com/google/android/update-binary",
    *sorted(module_dir.glob("*.sh")),
    *sorted(scripts_dir.glob("*.sh")),
]

bashisms = [
    (re.compile(r"(^|\s)" + r"\[\["), "bashism double-bracket"),
    (re.compile(r"set\s+-o\s+" + r"pipefail"), "bashism pipefail"),
    (re.compile(r"(^|\n)\s*" + r"source\s+"), "bashism source"),
    (re.compile(r"(^|\s)" + r"echo\s+-[ne]"), "non-portable echo flag"),
]

for p in text_files:
    raw = p.read_bytes()
    if b"\r" in raw:
        sys.exit(f"CRLF/CR detected in {p}")
    if p.suffix == ".sh" or p.name == "update-binary":
        txt = raw.decode("utf-8")
        for pat, desc in bashisms:
            if pat.search(txt):
                sys.exit(f"{desc} detected in {p}")

# updater-script must be exact "#MAGISK\n"
us = (module_dir / "META-INF/com/google/android/updater-script").read_bytes()
if us != b"#MAGISK\n":
    sys.exit(f"updater-script bytes mismatch: {us!r}")

# skip_mount must be 0 bytes
sm = module_dir / "skip_mount"
if not sm.exists() or sm.stat().st_size != 0:
    sys.exit("skip_mount must exist and be 0 bytes")

# module.prop validation
props = {}
for line in (module_dir / "module.prop").read_text("utf-8").splitlines():
    if not line.strip() or line.startswith("#") or "=" not in line:
        continue
    k, v = line.split("=", 1)
    props[k.strip()] = v.strip()

for req in ("id", "name", "version", "versionCode", "author", "description"):
    if not props.get(req):
        sys.exit(f"module.prop missing required key: {req}")
if not re.match(r"^[a-zA-Z][a-zA-Z0-9._-]+$", props["id"]):
    sys.exit(f"invalid module.prop id: {props['id']}")
if not re.match(r"^[0-9]+$", props["versionCode"]):
    sys.exit(f"invalid module.prop versionCode: {props['versionCode']}")
PYEOF
log_ok "LF line endings, anti-bashism, updater-script, skip_mount, and module.prop checks passed"

WORK_TMP=$(mktemp -d "${TMPDIR:-/tmp}/esim_val.XXXXXX")
cleanup() {
  rm -rf "$WORK_TMP"
}
trap cleanup EXIT INT TERM

# 2. Build or inspect ZIP archive
if [ "$MODE" = "template" ]; then
  TEST_ZIP="$WORK_TMP/template.zip"
  sh "$REPO_ROOT/scripts/package_module.sh" --allow-template --out "$TEST_ZIP" >/dev/null
  CHECK_ZIP="$TEST_ZIP"
else
  [ -f "$ZIP_PATH" ] || fail "ZIP file not found: $ZIP_PATH"
  CHECK_ZIP="$ZIP_PATH"
fi

python3 - "$CHECK_ZIP" "$ALLOW_TEMPLATE" <<'PYEOF'
import os, stat, struct, sys, zipfile

zip_path = sys.argv[1]
allow_template = sys.argv[2] == "1"

required_exec = {
    "META-INF/com/google/android/update-binary",
    "post-fs-data.sh",
    "service.sh",
    "action.sh",
    "uninstall.sh",
}
required_files = required_exec | {
    "META-INF/com/google/android/updater-script",
    "module.prop",
    "customize.sh",
    "sepolicy.rule",
    "skip_mount",
}

expected_elf_machines = {
    "bin/arm64-v8a/esim-managerd": 183,   # EM_AARCH64
    "bin/armeabi-v7a/esim-managerd": 40,  # EM_ARM
    "bin/x86_64/esim-managerd": 62,       # EM_X86_64
    "bin/x86/esim-managerd": 3,           # EM_386
}

with zipfile.ZipFile(zip_path, "r") as zf:
    names = set(zf.namelist())
    for name in names:
        base = os.path.basename(name)
        if base in (".DS_Store", ".gitkeep") or base.startswith("._"):
            sys.exit(f"disallowed host file in zip: {name}")
        if name.startswith("__MACOSX/") or ".agents/" in name or ".git/" in name or "node_modules/" in name or name.endswith(".go"):
            sys.exit(f"disallowed repo/artifact entry in zip: {name}")

    for req in sorted(required_files):
        if req not in names:
            sys.exit(f"missing required zip entry: {req}")

    if zf.read("META-INF/com/google/android/updater-script") != b"#MAGISK\n":
        sys.exit("updater-script in zip is not exact #MAGISK\\n")

    for exe in sorted(required_exec):
        info = zf.getinfo(exe)
        mode = stat.S_IMODE(info.external_attr >> 16)
        if mode != 0o755:
            sys.exit(f"expected mode 0755 on {exe}, got {oct(mode)}")

    if not allow_template:
        if "webroot/index.html" not in names or len(zf.read("webroot/index.html")) == 0:
            sys.exit("missing or empty webroot/index.html in release zip")
        for bpath, want_machine in expected_elf_machines.items():
            if bpath not in names:
                sys.exit(f"missing ELF binary in release zip: {bpath}")
            info = zf.getinfo(bpath)
            mode = stat.S_IMODE(info.external_attr >> 16)
            if mode != 0o755:
                sys.exit(f"expected mode 0755 on {bpath}, got {oct(mode)}")
            data = zf.read(bpath)
            if len(data) < 20 or data[:4] != b"\x7fELF":
                sys.exit(f"{bpath} is not a valid ELF")
            e_machine = struct.unpack("<H", data[18:20])[0]
            if e_machine != want_machine:
                sys.exit(f"{bpath} e_machine={e_machine}, want {want_machine}")
PYEOF
log_ok "ZIP archive structural validation passed ($CHECK_ZIP)"

# 3. Simulated Manager Dry-Run Tests under /bin/dash
SIM_ZIP="$WORK_TMP/sim_install.zip"
if [ "$ALLOW_TEMPLATE" -eq 1 ]; then
  SIM_STAGE="$WORK_TMP/sim_stage"
  mkdir -p "$SIM_STAGE"
  unzip -qo "$CHECK_ZIP" -d "$SIM_STAGE"
  for abi in arm64-v8a armeabi-v7a x86_64 x86; do
    mkdir -p "$SIM_STAGE/bin/$abi"
    printf '#!/bin/sh\necho "stub-%s"\n' "$abi" > "$SIM_STAGE/bin/$abi/esim-managerd"
    chmod 0755 "$SIM_STAGE/bin/$abi/esim-managerd"
  done
  mkdir -p "$SIM_STAGE/webroot"
  printf '<html><body>stub</body></html>\n' > "$SIM_STAGE/webroot/index.html"
  (cd "$SIM_STAGE" && zip -qrX "$SIM_ZIP" .)
else
  SIM_ZIP="$CHECK_ZIP"
fi

run_installer_case() {
  _name="$1"
  _modpath="$2"
  _statedir="$3"
  _env_extra="$4"
  _bootmode="${5:-true}"
  _outfd="${6:-1}"
  rm -rf "$_modpath"
  mkdir -p "$_modpath"
  # shellcheck disable=SC2086
  env \
    PATH="$PATH" \
    TMPDIR="$WORK_TMP" \
    ESIM_STANDALONE_INSTALLER=1 \
    ESIM_STATE_DIR="$_statedir" \
    MODPATH="$_modpath" \
    BOOTMODE="$_bootmode" \
    $_env_extra \
    dash "$MODULE_DIR/META-INF/com/google/android/update-binary" 3 "$_outfd" "$SIM_ZIP"
}

# 3a. APatch precedence over KSU & MAGISK_VER_CODE
AP_MOD="$WORK_TMP/mod_apatch"
AP_STATE="$WORK_TMP/state_apatch"
AP_OUT=$(run_installer_case "apatch" "$AP_MOD" "$AP_STATE" "APATCH=true KSU=true MAGISK_VER_CODE=28000 ARCH=arm64 IS64BIT=true API=34") || fail "APatch install failed"
printf '%s\n' "$AP_OUT" | grep -q "Root Manager: APatch" || fail "APatch precedence failed: $AP_OUT"
printf '%s\n' "$AP_OUT" | grep -q "Target ABI: arm64-v8a" || fail "APatch ABI mapping failed"
[ -x "$AP_MOD/bin/esim-managerd" ] || fail "APatch active binary missing"
[ ! -d "$AP_MOD/bin/arm64-v8a" ] && [ ! -d "$AP_MOD/bin/armeabi-v7a" ] && [ ! -d "$AP_MOD/bin/x86_64" ] && [ ! -d "$AP_MOD/bin/x86" ] || fail "Unused arch dirs not pruned"
[ ! -d "$AP_MOD/META-INF" ] || fail "META-INF should not be extracted to MODPATH"
[ -d "$AP_STATE/logs" ] && [ -d "$AP_STATE/tmp" ] && [ -d "$AP_STATE/data" ] && [ -d "$AP_STATE/certs" ] || fail "State dirs missing"
log_ok "Dry-run APatch-before-KSU + arm64-v8a install passed"

# 3b. KernelSU arm 32-bit
KSU_MOD="$WORK_TMP/mod_ksu"
KSU_STATE="$WORK_TMP/state_ksu"
KSU_OUT=$(run_installer_case "ksu" "$KSU_MOD" "$KSU_STATE" "APATCH= KSU=true ARCH=arm IS64BIT=false API=33") || fail "KSU install failed"
printf '%s\n' "$KSU_OUT" | grep -q "Root Manager: KernelSU" || fail "KSU detection failed: $KSU_OUT"
printf '%s\n' "$KSU_OUT" | grep -q "Target ABI: armeabi-v7a" || fail "KSU ABI mapping failed"
[ -x "$KSU_MOD/bin/esim-managerd" ] || fail "KSU active binary missing"
log_ok "Dry-run KernelSU + armeabi-v7a install passed"

# 3c. Magisk recovery BOOTMODE=false OUTFD test + x86_64
MAG_MOD="$WORK_TMP/mod_magisk"
MAG_STATE="$WORK_TMP/state_magisk"
OUTFD_LOG="$WORK_TMP/outfd.log"
rm -rf "$MAG_MOD"
mkdir -p "$MAG_MOD"
env \
  PATH="$PATH" \
  TMPDIR="$WORK_TMP" \
  ESIM_STANDALONE_INSTALLER=1 \
  ESIM_STATE_DIR="$MAG_STATE" \
  MODPATH="$MAG_MOD" \
  BOOTMODE=false \
  MAGISK_VER_CODE=28000 \
  ARCH=x64 \
  IS64BIT=true \
  API=35 \
  dash "$MODULE_DIR/META-INF/com/google/android/update-binary" 3 4 "$SIM_ZIP" 4>"$OUTFD_LOG" || fail "Magisk BOOTMODE=false install failed"
grep -q "^ui_print - Root Manager: Magisk" "$OUTFD_LOG" || fail "Magisk OUTFD ui_print missing"
grep -q "^ui_print - Target ABI: x86_64" "$OUTFD_LOG" || fail "Magisk x86_64 ABI missing"
log_ok "Dry-run Magisk BOOTMODE=false OUTFD + x86_64 install passed"

# 3d. API=28 + x86 boundary + config.json preservation
X86_MOD="$WORK_TMP/mod_x86"
X86_STATE="$WORK_TMP/state_x86"
mkdir -p "$X86_STATE"
SENTINEL_CFG='{"listenAddr":"0.0.0.0:9443","tls":{"enabled":true}}'
printf '%s\n' "$SENTINEL_CFG" > "$X86_STATE/config.json"
chmod 0644 "$X86_STATE/config.json"
X86_OUT=$(run_installer_case "x86" "$X86_MOD" "$X86_STATE" "MAGISK_VER_CODE=27000 ARCH=x86 IS64BIT=false API=28") || fail "API 28 / x86 install failed"
printf '%s\n' "$X86_OUT" | grep -q "Target ABI: x86" || fail "x86 ABI mapping failed"
GOT_CFG=$(cat "$X86_STATE/config.json")
[ "$GOT_CFG" = "$SENTINEL_CFG" ] || fail "Existing config.json was overwritten!"
CFG_PERM=$(python3 -c 'import os,sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777))' "$X86_STATE/config.json")
[ "$CFG_PERM" = "0o600" ] || fail "Expected preserved config.json mode 0o600, got $CFG_PERM"
log_ok "Dry-run API=28 + x86 boundary + config.json preservation passed"

# 3e. Negative boundary tests (API=27, ARCH=mips)
BAD_MOD="$WORK_TMP/mod_bad"
if run_installer_case "bad_api" "$BAD_MOD" "$WORK_TMP/state_bad1" "MAGISK_VER_CODE=28000 ARCH=arm64 IS64BIT=true API=27" >/dev/null 2>&1; then
  fail "API=27 should have aborted"
fi
if run_installer_case "bad_arch" "$BAD_MOD" "$WORK_TMP/state_bad2" "MAGISK_VER_CODE=28000 ARCH=mips IS64BIT=false API=33" >/dev/null 2>&1; then
  fail "ARCH=mips should have aborted"
fi
log_ok "Negative boundary tests (API=27, ARCH=mips) passed"

# 4. Lifecycle Simulation: post-fs-data.sh -> service.sh -> action.sh -> crash backoff -> uninstall.sh
LIFE_MOD="$WORK_TMP/mod_life"
LIFE_STATE="$WORK_TMP/state_life"
STUB_BIN_DIR="$WORK_TMP/stub_bin"
mkdir -p "$LIFE_MOD/bin" "$LIFE_STATE/tmp" "$STUB_BIN_DIR"
cp "$MODULE_DIR/post-fs-data.sh" "$MODULE_DIR/service.sh" "$MODULE_DIR/action.sh" "$MODULE_DIR/uninstall.sh" "$LIFE_MOD/"
chmod 0755 "$LIFE_MOD"/*.sh

# Stub getprop returning sys.boot_completed=1
cat > "$STUB_BIN_DIR/getprop" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "sys.boot_completed" ]; then
  printf '1\n'
fi
EOF
chmod 0755 "$STUB_BIN_DIR/getprop"

# Stub daemon that sleeps and exits cleanly on TERM
cat > "$LIFE_MOD/bin/esim-managerd" <<'EOF'
#!/bin/sh
trap 'exit 0' TERM INT
while true; do
  sleep 1
done
EOF
chmod 0755 "$LIFE_MOD/bin/esim-managerd"

printf '999999\n' > "$LIFE_STATE/tmp/esim-managerd.pid"
printf '888888\n' > "$LIFE_STATE/tmp/service.pid"
: > "$LIFE_STATE/tmp/stopping"
ESIM_STATE_DIR="$LIFE_STATE" dash "$LIFE_MOD/post-fs-data.sh"
[ ! -f "$LIFE_STATE/tmp/esim-managerd.pid" ] && [ ! -f "$LIFE_STATE/tmp/service.pid" ] && [ ! -f "$LIFE_STATE/tmp/stopping" ] || \
  fail "post-fs-data.sh failed to clean stale markers"
log_ok "Lifecycle post-fs-data.sh stale marker cleanup passed"

# Write TLS config for action.sh URL parsing verification
printf '{"listenAddr":"127.0.0.1:9443","tls":{"enabled":true}}\n' > "$LIFE_STATE/config.json"

# Disable markers must prevent launch
: > "$LIFE_MOD/disable"
PATH="$STUB_BIN_DIR:$PATH" ESIM_STATE_DIR="$LIFE_STATE" ESIM_BOOT_TIMEOUT=3 ESIM_BOOT_POLL_INTERVAL=1 \
  dash "$LIFE_MOD/service.sh"
sleep 1
[ ! -f "$LIFE_STATE/tmp/esim-managerd.pid" ] || fail "service.sh launched daemon while disable marker present"
rm -f "$LIFE_MOD/disable"

# Live daemon launch via service.sh
PATH="$STUB_BIN_DIR:$PATH" ESIM_STATE_DIR="$LIFE_STATE" ESIM_BOOT_TIMEOUT=5 ESIM_BOOT_POLL_INTERVAL=1 \
  dash "$LIFE_MOD/service.sh"

_wait=0
while [ "$_wait" -lt 10 ]; do
  if [ -f "$LIFE_STATE/tmp/esim-managerd.pid" ] && [ -f "$LIFE_STATE/tmp/service.pid" ]; then
    break
  fi
  sleep 1
  _wait=$((_wait + 1))
done
[ -f "$LIFE_STATE/tmp/esim-managerd.pid" ] || fail "esim-managerd.pid not created"
[ -f "$LIFE_STATE/tmp/service.pid" ] || fail "service.pid not created"
DPID=$(cat "$LIFE_STATE/tmp/esim-managerd.pid")
WPID=$(cat "$LIFE_STATE/tmp/service.pid")
kill -0 "$DPID" 2>/dev/null || fail "daemon PID $DPID not alive"
kill -0 "$WPID" 2>/dev/null || fail "watchdog PID $WPID not alive"

# action.sh status check
ACT_STATUS=$(PATH="$STUB_BIN_DIR:$PATH" ESIM_STATE_DIR="$LIFE_STATE" ESIM_SH=dash dash "$LIFE_MOD/action.sh" status)
printf '%s\n' "$ACT_STATUS" | grep -q "Status: RUNNING (PID=$DPID)" || fail "action.sh status mismatch: $ACT_STATUS"
printf '%s\n' "$ACT_STATUS" | grep -q "https://127.0.0.1:9443" || fail "action.sh URL parse mismatch: $ACT_STATUS"

# uninstall.sh preserves config.json while stopping daemon & watchdog
ESIM_STATE_DIR="$LIFE_STATE" ESIM_PURGE=0 dash "$LIFE_MOD/uninstall.sh"
sleep 1
if kill -0 "$DPID" 2>/dev/null || kill -0 "$WPID" 2>/dev/null; then
  fail "uninstall.sh left daemon or watchdog running"
fi
[ ! -d "$LIFE_STATE/tmp" ] || fail "uninstall.sh did not remove tmp/"
[ -f "$LIFE_STATE/config.json" ] || fail "uninstall.sh removed config.json without ESIM_PURGE=1"
log_ok "Lifecycle service.sh -> action.sh status -> uninstall.sh (preserve) passed"

# Crash-restart backoff test (bounded via ESIM_MAX_RESTARTS=2)
CRASH_BIN="$WORK_TMP/crash_daemon.sh"
cat > "$CRASH_BIN" <<'EOF'
#!/bin/sh
exit 1
EOF
chmod 0755 "$CRASH_BIN"
rm -f "$LIFE_STATE/logs/service.log"
PATH="$STUB_BIN_DIR:$PATH" ESIM_STATE_DIR="$LIFE_STATE" ESIM_DAEMON_BIN="$CRASH_BIN" \
  ESIM_BOOT_TIMEOUT=5 ESIM_BOOT_POLL_INTERVAL=1 ESIM_BACKOFF_BASE=1 ESIM_BACKOFF_MAX=2 ESIM_MAX_RESTARTS=2 \
  dash "$LIFE_MOD/service.sh"
_cw=0
while [ "$_cw" -lt 10 ]; do
  if [ -f "$LIFE_STATE/logs/service.log" ] && grep -q "Reached ESIM_MAX_RESTARTS=2" "$LIFE_STATE/logs/service.log"; then
    break
  fi
  sleep 1
  _cw=$((_cw + 1))
done
grep -q "restart #1 in 1s" "$LIFE_STATE/logs/service.log" || fail "missing restart #1 backoff log"
grep -q "restart #2 in 2s" "$LIFE_STATE/logs/service.log" || fail "missing restart #2 backoff log"
grep -q "Reached ESIM_MAX_RESTARTS=2" "$LIFE_STATE/logs/service.log" || fail "watchdog did not stop at ESIM_MAX_RESTARTS=2"
log_ok "Watchdog exponential crash-restart backoff test passed"

# ESIM_PURGE=1 removes entire state dir
ESIM_STATE_DIR="$LIFE_STATE" ESIM_PURGE=1 dash "$LIFE_MOD/uninstall.sh"
[ ! -d "$LIFE_STATE" ] || fail "uninstall.sh with ESIM_PURGE=1 did not remove state dir"
log_ok "uninstall.sh ESIM_PURGE=1 cleanup passed"

printf 'ALL MODULE VALIDATIONS PASSED\n'
