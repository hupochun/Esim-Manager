# Esim-Manager universal customize.sh (Magisk v24-v28+, KernelSU 0.7-1.x+, APatch 0.10-11xxx+)
# Sourced by installer; do NOT set -e or -u globally.

if ! command -v ui_print >/dev/null 2>&1; then
  ui_print() { printf '%s\n' "$1"; }
fi
if ! command -v abort >/dev/null 2>&1; then
  abort() { ui_print "$1"; exit 1; }
fi
if ! command -v set_perm >/dev/null 2>&1; then
  set_perm() {
    if [ "$(id -u)" -eq 0 ]; then
      chown "$2:$3" "$1" 2>/dev/null || true
    fi
    chmod "$4" "$1" || abort "! chmod $4 $1 failed"
  }
fi
if ! command -v set_perm_recursive >/dev/null 2>&1; then
  set_perm_recursive() {
    [ -e "$1" ] || return 0
    _dmode="$4"
    _fmode="$5"
    _uid="$2"
    _gid="$3"
    find "$1" -type d | while IFS= read -r _d; do set_perm "$_d" "$_uid" "$_gid" "$_dmode"; done
    find "$1" -type f | while IFS= read -r _f; do set_perm "$_f" "$_uid" "$_gid" "$_fmode"; done
  }
fi

[ -n "${MODPATH:-}" ] && [ -d "$MODPATH" ] || abort "! MODPATH is unset or missing"
STATE_DIR="${ESIM_STATE_DIR:-/data/adb/esim_manager}"
MIN_API="${ESIM_MIN_API:-28}"

# 1. Manager detection (MUST check APATCH before KSU before MAGISK_VER_CODE)
if [ "${APATCH:-}" = "true" ]; then
  ROOT_MANAGER="APatch"
  MANAGER_VER="${APATCH_VER:-unknown} (${APATCH_VER_CODE:-0})"
elif [ "${KSU:-}" = "true" ]; then
  ROOT_MANAGER="KernelSU"
  MANAGER_VER="${KSU_VER:-unknown} (${KSU_VER_CODE:-0})"
elif [ -n "${MAGISK_VER_CODE:-}" ]; then
  ROOT_MANAGER="Magisk"
  MANAGER_VER="${MAGISK_VER:-unknown} (${MAGISK_VER_CODE})"
else
  ROOT_MANAGER="Unknown"
  MANAGER_VER="unknown"
fi
ui_print "- Root Manager: $ROOT_MANAGER ($MANAGER_VER)"

# 2. Android API validation (>= 28)
if [ -z "${API:-}" ] && command -v getprop >/dev/null 2>&1; then
  API=$(getprop ro.build.version.sdk 2>/dev/null || true)
fi
case "${API:-}" in
  ''|*[!0-9]*)
    abort "! Unable to determine valid Android API level (API=${API:-unset})"
    ;;
esac
if [ "$API" -lt "$MIN_API" ]; then
  abort "! Android 9 (API $MIN_API) or higher is required; detected API $API"
fi
ui_print "- Android API: $API"

# 3. ABI mapping ($ARCH / $IS64BIT -> arm64-v8a | armeabi-v7a | x86_64 | x86)
TARGET_ABI=""
case "${ARCH:-}" in
  arm64|aarch64|arm64-v8a)
    if [ "${IS64BIT:-true}" = "false" ]; then
      TARGET_ABI="armeabi-v7a"
    else
      TARGET_ABI="arm64-v8a"
    fi
    ;;
  arm|armeabi-v7a|armeabi|armv7*)
    TARGET_ABI="armeabi-v7a"
    ;;
  x64|x86_64|amd64)
    if [ "${IS64BIT:-true}" = "false" ]; then
      TARGET_ABI="x86"
    else
      TARGET_ABI="x86_64"
    fi
    ;;
  x86|i386|i686)
    TARGET_ABI="x86"
    ;;
  *)
    abort "! Unsupported CPU architecture: ARCH=${ARCH:-unset} IS64BIT=${IS64BIT:-unset}"
    ;;
esac
ui_print "- Target ABI: $TARGET_ABI (ARCH=${ARCH}, IS64BIT=${IS64BIT:-unset})"

# 4. Install active binary & prune unused arch directories
SRC_BIN="$MODPATH/bin/$TARGET_ABI/esim-managerd"
DEST_BIN="$MODPATH/bin/esim-managerd"
if [ ! -f "$SRC_BIN" ]; then
  abort "! Missing daemon binary for ABI $TARGET_ABI: $SRC_BIN"
fi
cp -f "$SRC_BIN" "$DEST_BIN" || abort "! Failed to copy $SRC_BIN to $DEST_BIN"
rm -rf \
  "$MODPATH/bin/arm64-v8a" \
  "$MODPATH/bin/armeabi-v7a" \
  "$MODPATH/bin/x86_64" \
  "$MODPATH/bin/x86"
[ -f "$DEST_BIN" ] || abort "! Active binary missing after install: $DEST_BIN"

# 5. Set module permissions
ui_print "- Setting module permissions"
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$DEST_BIN" 0 0 0755
for _script in post-fs-data.sh service.sh action.sh uninstall.sh; do
  if [ -f "$MODPATH/$_script" ]; then
    set_perm "$MODPATH/$_script" 0 0 0755
  fi
done

# 6. Prepare persistent state directory & preserve existing config.json
ui_print "- Preparing persistent state at $STATE_DIR"
mkdir -p "$STATE_DIR" "$STATE_DIR/logs" "$STATE_DIR/tmp" "$STATE_DIR/data" "$STATE_DIR/certs" || \
  abort "! Failed to create state directories under $STATE_DIR"
chmod 0700 "$STATE_DIR" "$STATE_DIR/data" "$STATE_DIR/certs" 2>/dev/null || true
chmod 0755 "$STATE_DIR/logs" "$STATE_DIR/tmp" 2>/dev/null || true

if [ -f "$STATE_DIR/config.json" ]; then
  ui_print "- Preserving existing config: $STATE_DIR/config.json"
  chmod 0600 "$STATE_DIR/config.json" 2>/dev/null || true
else
  ui_print "- First-time install: config will initialize at $STATE_DIR/config.json on boot"
fi

if [ "$ROOT_MANAGER" = "Magisk" ]; then
  ui_print "- Note: On Magisk v28+, tap Action or open http://127.0.0.1:8765 after reboot"
else
  ui_print "- WebUI available in $ROOT_MANAGER Manager or http://127.0.0.1:8765 after reboot"
fi
