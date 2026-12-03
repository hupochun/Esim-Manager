#!/system/bin/sh
MODDIR=${0%/*}
STATE_DIR="${ESIM_STATE_DIR:-/data/adb/esim_manager}"
TMP_DIR="$STATE_DIR/tmp"
PID_FILE="$TMP_DIR/esim-managerd.pid"
WD_PID_FILE="$TMP_DIR/service.pid"
STOP_MARKER="$TMP_DIR/stopping"

mkdir -p "$TMP_DIR" 2>/dev/null || true
: > "$STOP_MARKER" 2>/dev/null || true

stop_pid_file() {
  _pf="$1"
  [ -f "$_pf" ] || return 0
  _p=$(cat "$_pf" 2>/dev/null || true)
  case "$_p" in
    ''|*[!0-9]*) return 0 ;;
  esac
  if kill -0 "$_p" 2>/dev/null; then
    kill "$_p" 2>/dev/null || true
    _i=0
    while [ "$_i" -lt 5 ] && kill -0 "$_p" 2>/dev/null; do
      sleep 1
      _i=$((_i + 1))
    done
    if kill -0 "$_p" 2>/dev/null; then
      kill -9 "$_p" 2>/dev/null || true
    fi
  fi
}

stop_pid_file "$WD_PID_FILE"
stop_pid_file "$PID_FILE"

rm -rf "$TMP_DIR"

if [ "${ESIM_PURGE:-0}" = "1" ] || [ -f "$STATE_DIR/purge_on_uninstall" ]; then
  rm -rf "$STATE_DIR"
fi

exit 0
