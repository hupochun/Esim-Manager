#!/system/bin/sh
MODDIR=${0%/*}
STATE_DIR="${ESIM_STATE_DIR:-/data/adb/esim_manager}"
DAEMON_BIN="${ESIM_DAEMON_BIN:-$MODDIR/bin/esim-managerd}"
CONFIG_FILE="$STATE_DIR/config.json"
LOG_DIR="$STATE_DIR/logs"
TMP_DIR="$STATE_DIR/tmp"
LOG_FILE="$LOG_DIR/esim-managerd.log"
SVC_LOG="$LOG_DIR/service.log"
PID_FILE="$TMP_DIR/esim-managerd.pid"
WD_PID_FILE="$TMP_DIR/service.pid"
STOP_MARKER="$TMP_DIR/stopping"
DISABLE_FILE="$STATE_DIR/disabled"
MOD_DISABLE_FILE="$MODDIR/disable"
MOD_REMOVE_FILE="$MODDIR/remove"

BOOT_TIMEOUT="${ESIM_BOOT_TIMEOUT:-120}"
POLL_INTERVAL="${ESIM_BOOT_POLL_INTERVAL:-2}"
LOG_MAX_BYTES="${ESIM_LOG_MAX_BYTES:-1048576}"
BACKOFF_BASE="${ESIM_BACKOFF_BASE:-2}"
BACKOFF_MAX="${ESIM_BACKOFF_MAX:-60}"
MAX_RESTARTS="${ESIM_MAX_RESTARTS:-0}"

mkdir -p "$STATE_DIR" "$LOG_DIR" "$TMP_DIR" "$STATE_DIR/data" "$STATE_DIR/certs"
chmod 0700 "$STATE_DIR" "$STATE_DIR/data" "$STATE_DIR/certs" 2>/dev/null || true
chmod 0755 "$LOG_DIR" "$TMP_DIR" 2>/dev/null || true

is_disabled() {
  [ -f "$MOD_DISABLE_FILE" ] || [ -f "$MOD_REMOVE_FILE" ] || [ -f "$DISABLE_FILE" ] || [ -f "$STOP_MARKER" ]
}

is_pid_alive() {
  _pf="$1"
  if [ -f "$_pf" ]; then
    _p=$(cat "$_pf" 2>/dev/null || true)
    case "$_p" in
      ''|*[!0-9]*) return 1 ;;
    esac
    kill -0 "$_p" 2>/dev/null && return 0
  fi
  return 1
}

if is_disabled; then
  exit 0
fi

if is_pid_alive "$WD_PID_FILE" || is_pid_alive "$PID_FILE"; then
  exit 0
fi

rm -f "$STOP_MARKER"

(
  DAEMON_PID=""

  log_svc() {
    _ts=$(date '+%Y-%m-%dT%H:%M:%S' 2>/dev/null || printf 'unknown')
    printf '[%s] %s\n' "$_ts" "$1" >> "$SVC_LOG"
  }

  rotate_log() {
    if [ -f "$LOG_FILE" ]; then
      _sz=$(wc -c < "$LOG_FILE" 2>/dev/null | tr -d ' \t\n')
      case "$_sz" in
        ''|*[!0-9]*) _sz=0 ;;
      esac
      if [ "$_sz" -ge "$LOG_MAX_BYTES" ]; then
        mv -f "$LOG_FILE" "$LOG_FILE.1" 2>/dev/null || true
      fi
    fi
  }

  cleanup() {
    if [ -n "$DAEMON_PID" ]; then
      kill "$DAEMON_PID" 2>/dev/null || true
      wait "$DAEMON_PID" 2>/dev/null || true
    fi
    rm -f "$PID_FILE" "$WD_PID_FILE"
    exit 0
  }

  trap cleanup TERM INT

  # Wait for Android boot completion
  _waited=0
  _booted=0
  while [ "$_waited" -lt "$BOOT_TIMEOUT" ]; do
    if is_disabled; then
      log_svc "Module disabled during boot wait; exiting"
      rm -f "$WD_PID_FILE"
      exit 0
    fi
    _bc=$(getprop sys.boot_completed 2>/dev/null || true)
    if [ "$_bc" = "1" ]; then
      _booted=1
      break
    fi
    sleep "$POLL_INTERVAL"
    _waited=$((_waited + POLL_INTERVAL))
  done

  if [ "$_booted" -ne 1 ]; then
    _bc=$(getprop sys.boot_completed 2>/dev/null || true)
    if [ "$_bc" != "1" ]; then
      log_svc "Timed out waiting for sys.boot_completed=1 after ${BOOT_TIMEOUT}s"
      rm -f "$WD_PID_FILE"
      exit 1
    fi
  fi

  if [ ! -x "$DAEMON_BIN" ]; then
    log_svc "Daemon binary missing or not executable: $DAEMON_BIN"
    rm -f "$WD_PID_FILE"
    exit 1
  fi

  _backoff="$BACKOFF_BASE"
  _restarts=0

  while true; do
    if is_disabled; then
      log_svc "Stop/disable marker detected; watchdog exiting"
      break
    fi

    rotate_log
    _start_ts=$(date +%s 2>/dev/null || printf '0')
    case "$_start_ts" in ''|*[!0-9]*) _start_ts=0 ;; esac

    "$DAEMON_BIN" --config "$CONFIG_FILE" >> "$LOG_FILE" 2>&1 &
    DAEMON_PID=$!
    printf '%s\n' "$DAEMON_PID" > "$PID_FILE"
    log_svc "Started esim-managerd (PID=$DAEMON_PID)"

    wait "$DAEMON_PID"
    _rc=$?
    DAEMON_PID=""
    rm -f "$PID_FILE"

    if is_disabled; then
      log_svc "Daemon stopped intentionally (rc=$_rc); watchdog exiting"
      break
    fi

    _end_ts=$(date +%s 2>/dev/null || printf '0')
    case "$_end_ts" in ''|*[!0-9]*) _end_ts=0 ;; esac
    _uptime=$((_end_ts - _start_ts))

    if [ "$_uptime" -ge 30 ]; then
      _backoff="$BACKOFF_BASE"
    fi

    _restarts=$((_restarts + 1))
    log_svc "Daemon exited unexpectedly (rc=$_rc, uptime=${_uptime}s); restart #$_restarts in ${_backoff}s"

    if [ "$MAX_RESTARTS" -gt 0 ] && [ "$_restarts" -ge "$MAX_RESTARTS" ]; then
      log_svc "Reached ESIM_MAX_RESTARTS=$MAX_RESTARTS; exiting"
      break
    fi

    sleep "$_backoff"
    _next=$((_backoff * 2))
    if [ "$_next" -gt "$BACKOFF_MAX" ]; then
      _backoff="$BACKOFF_MAX"
    else
      _backoff="$_next"
    fi
  done

  rm -f "$PID_FILE" "$WD_PID_FILE"
  exit 0
) >/dev/null 2>&1 &

printf '%s\n' "$!" > "$WD_PID_FILE"
exit 0
