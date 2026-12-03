#!/system/bin/sh
MODDIR=${0%/*}
STATE_DIR="${ESIM_STATE_DIR:-/data/adb/esim_manager}"

mkdir -p "$STATE_DIR" "$STATE_DIR/logs" "$STATE_DIR/tmp" "$STATE_DIR/data" "$STATE_DIR/certs"
chmod 0700 "$STATE_DIR" "$STATE_DIR/data" "$STATE_DIR/certs" 2>/dev/null || true
chmod 0755 "$STATE_DIR/logs" "$STATE_DIR/tmp" 2>/dev/null || true

# Clean stale PID/stopping markers from previous boot
rm -f "$STATE_DIR/tmp/esim-managerd.pid" "$STATE_DIR/tmp/service.pid" "$STATE_DIR/tmp/stopping"

exit 0
