#!/system/bin/sh
MODDIR=${0%/*}
STATE_DIR="${ESIM_STATE_DIR:-/data/adb/esim_manager}"
DAEMON_BIN="${ESIM_DAEMON_BIN:-$MODDIR/bin/esim-managerd}"
CONFIG_FILE="$STATE_DIR/config.json"
PID_FILE="$STATE_DIR/tmp/esim-managerd.pid"
WD_PID_FILE="$STATE_DIR/tmp/service.pid"
STOP_MARKER="$STATE_DIR/tmp/stopping"
DISABLE_FILE="$STATE_DIR/disabled"

get_pid() {
  if [ -f "$1" ]; then
    _p=$(cat "$1" 2>/dev/null || true)
    case "$_p" in
      ''|*[!0-9]*) return 1 ;;
    esac
    if kill -0 "$_p" 2>/dev/null; then
      printf '%s\n' "$_p"
      return 0
    fi
  fi
  return 1
}

read_listen_url() {
  _listen="127.0.0.1:8765"
  _scheme="http"
  if [ -f "$CONFIG_FILE" ]; then
    _flat=$(tr -d '\r\n' < "$CONFIG_FILE")
    _v=$(printf '%s' "$_flat" | sed -n 's/.*"listen"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
    if [ -z "$_v" ]; then
      _v=$(printf '%s' "$_flat" | sed -n 's/.*"listenAddr"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
    fi
    [ -n "$_v" ] && _listen="$_v"
    _tls=$(printf '%s' "$_flat" | sed -n 's/.*"tls"[[:space:]]*:[[:space:]]*{[^}]*"enabled"[[:space:]]*:[[:space:]]*true.*/true/p')
    [ "$_tls" = "true" ] && _scheme="https"
  fi
  _host="${_listen%:*}"
  _port="${_listen##*:}"
  case "$_host" in
    0.0.0.0|"::"|"[::]"|"")
      printf '%s://127.0.0.1:%s\n' "$_scheme" "$_port"
      if command -v ip >/dev/null 2>&1; then
        ip -4 addr show 2>/dev/null | sed -n 's/.*inet \([0-9.]*\)\/.*/\1/p' | grep -v '^127\.' | head -n 3 | while IFS= read -r _ip; do
          printf '  LAN/VPN: %s://%s:%s\n' "$_scheme" "$_ip" "$_port"
        done
      fi
      ;;
    *)
      printf '%s://%s\n' "$_scheme" "$_listen"
      ;;
  esac
}

stop_pid_graceful() {
  _pf="$1"
  if _p=$(get_pid "$_pf"); then
    kill "$_p" 2>/dev/null || true
    _w=0
    while [ "$_w" -lt 5 ] && kill -0 "$_p" 2>/dev/null; do
      sleep 1
      _w=$((_w + 1))
    done
    kill -0 "$_p" 2>/dev/null && kill -9 "$_p" 2>/dev/null || true
  fi
}

stop_daemon() {
  mkdir -p "$STATE_DIR/tmp"
  : > "$STOP_MARKER"
  stop_pid_graceful "$WD_PID_FILE"
  stop_pid_graceful "$PID_FILE"
  rm -f "$PID_FILE" "$WD_PID_FILE" "$STOP_MARKER"
}

start_daemon() {
  [ -x "$DAEMON_BIN" ] || { printf 'ERROR: binary not executable: %s\n' "$DAEMON_BIN"; exit 1; }
  rm -f "$DISABLE_FILE" "$STOP_MARKER"
  ${ESIM_SH:-sh} "$MODDIR/service.sh"
  _w=0
  while [ "$_w" -lt 5 ]; do
    if _dp=$(get_pid "$PID_FILE"); then
      printf 'Started esim-managerd (PID=%s)\n' "$_dp"
      return 0
    fi
    sleep 1
    _w=$((_w + 1))
  done
  printf 'Triggered service.sh (daemon still starting; check %s/logs/service.log)\n' "$STATE_DIR"
}

CMD="${1:-auto}"
case "$CMD" in
  stop)
    stop_daemon
    printf 'Status: STOPPED\n'
    ;;
  restart)
    stop_daemon
    start_daemon
    printf 'WebUI URL: '; read_listen_url
    ;;
  start)
    if _dp=$(get_pid "$PID_FILE"); then
      printf 'Status: RUNNING (PID=%s)\n' "$_dp"
    else
      start_daemon
    fi
    printf 'WebUI URL: '; read_listen_url
    ;;
  status)
    if _dp=$(get_pid "$PID_FILE"); then
      printf 'Status: RUNNING (PID=%s)\n' "$_dp"
    else
      printf 'Status: STOPPED\n'
    fi
    printf 'Config: %s\n' "$CONFIG_FILE"
    printf 'Log:    %s/logs/esim-managerd.log\n' "$STATE_DIR"
    printf 'WebUI URL: '; read_listen_url
    ;;
  auto)
    if _dp=$(get_pid "$PID_FILE"); then
      printf 'Status: RUNNING (PID=%s)\n' "$_dp"
    else
      printf 'Daemon was stopped; starting...\n'
      start_daemon
    fi
    printf 'Config: %s\n' "$CONFIG_FILE"
    printf 'Log:    %s/logs/esim-managerd.log\n' "$STATE_DIR"
    printf 'WebUI URL: '; read_listen_url
    ;;
  *)
    printf 'Usage: %s [start|stop|restart|status]\n' "$0"
    exit 1
    ;;
esac
