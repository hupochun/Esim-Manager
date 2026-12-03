#!/bin/sh
set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
REQUIRE_WEB=0

while [ $# -gt 0 ]; do
  case "$1" in
    --require-web)
      REQUIRE_WEB=1
      shift
      ;;
    *)
      printf 'Usage: %s [--require-web]\n' "$0" >&2
      exit 1
      ;;
  esac
done

WEB_DIR="$REPO_ROOT/web"
WEBROOT_DIR="$REPO_ROOT/module/webroot"
SERVER_DIST_DIR="$REPO_ROOT/internal/server/dist"

if [ ! -f "$WEB_DIR/package.json" ]; then
  if [ "$REQUIRE_WEB" -eq 1 ]; then
    printf 'ERROR: %s/package.json not found (--require-web specified)\n' "$WEB_DIR" >&2
    exit 1
  fi
  printf '[build_web] web/package.json not present yet (M1 state); skipping WebUI build.\n'
  exit 0
fi

command -v pnpm >/dev/null 2>&1 || {
  printf 'ERROR: pnpm is required to build WebUI\n' >&2
  exit 1
}

if [ -f "$WEB_DIR/pnpm-lock.yaml" ]; then
  pnpm --dir "$WEB_DIR" install --frozen-lockfile
else
  pnpm --dir "$WEB_DIR" install
fi

pnpm --dir "$WEB_DIR" build

if [ ! -s "$WEB_DIR/dist/index.html" ]; then
  printf 'ERROR: WebUI build did not produce non-empty %s/dist/index.html\n' "$WEB_DIR" >&2
  exit 1
fi

rm -rf "$WEBROOT_DIR"
mkdir -p "$WEBROOT_DIR"
cp -R "$WEB_DIR/dist/." "$WEBROOT_DIR/"

if [ -d "$REPO_ROOT/internal/server" ]; then
  rm -rf "$SERVER_DIST_DIR"
  mkdir -p "$SERVER_DIST_DIR"
  cp -R "$WEB_DIR/dist/." "$SERVER_DIST_DIR/"
fi

printf '[build_web] Synced WebUI assets to %s\n' "$WEBROOT_DIR"
