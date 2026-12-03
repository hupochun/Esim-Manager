#!/bin/sh
set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
MODULE_DIR="$REPO_ROOT/module"
DIST_BIN_DIR="$REPO_ROOT/dist/bin"

ALLOW_TEMPLATE=0
OUT_PATH=""

while [ $# -gt 0 ]; do
  case "$1" in
    --allow-template)
      ALLOW_TEMPLATE=1
      shift
      ;;
    --out)
      [ $# -ge 2 ] || { printf 'ERROR: --out requires a path\n' >&2; exit 1; }
      OUT_PATH="$2"
      shift 2
      ;;
    *)
      printf 'Usage: %s [--allow-template] [--out <zip_path>]\n' "$0" >&2
      exit 1
      ;;
  esac
done

[ -f "$MODULE_DIR/module.prop" ] || {
  printf 'ERROR: missing %s/module.prop\n' "$MODULE_DIR" >&2
  exit 1
}

VERSION=$(sed -n 's/^version=//p' "$MODULE_DIR/module.prop" | head -n 1 | tr -d '\r')
[ -n "$VERSION" ] || VERSION="v0.1.0"

if [ -z "$OUT_PATH" ]; then
  OUT_PATH="$REPO_ROOT/dist/esim-manager-${VERSION}-universal.zip"
fi

case "$OUT_PATH" in
  /*) OUT_ABS="$OUT_PATH" ;;
  *) OUT_ABS="$REPO_ROOT/$OUT_PATH" ;;
esac

ABIS="arm64-v8a armeabi-v7a x86_64 x86"

if [ "$ALLOW_TEMPLATE" -eq 0 ]; then
  for abi in $ABIS; do
    bin="$DIST_BIN_DIR/$abi/esim-managerd"
    if [ ! -s "$bin" ]; then
      printf 'ERROR: missing built binary %s\n' "$bin" >&2
      exit 1
    fi
    if command -v file >/dev/null 2>&1; then
      fdesc=$(file "$bin")
      case "$fdesc" in
        *ELF*) ;;
        *) printf 'ERROR: %s is not an ELF binary: %s\n' "$bin" "$fdesc" >&2; exit 1 ;;
      esac
    fi
  done

  if [ ! -s "$MODULE_DIR/webroot/index.html" ]; then
    printf 'ERROR: missing non-empty %s/webroot/index.html\n' "$MODULE_DIR" >&2
    exit 1
  fi
fi

STAGE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/esim_pkg.XXXXXX")
cleanup() {
  rm -rf "$STAGE_DIR"
}
trap cleanup EXIT INT TERM

PKG_DIR="$STAGE_DIR/pkg"
mkdir -p "$PKG_DIR"
cp -R "$MODULE_DIR/." "$PKG_DIR/"

# Strip unwanted host/repo metadata from staging
rm -f "$PKG_DIR/webroot/.gitkeep"
find "$PKG_DIR" \( -name '.DS_Store' -o -name '._*' -o -name '.gitkeep' \) -exec rm -f {} +

for abi in $ABIS; do
  bin="$DIST_BIN_DIR/$abi/esim-managerd"
  if [ -s "$bin" ]; then
    mkdir -p "$PKG_DIR/bin/$abi"
    cp -f "$bin" "$PKG_DIR/bin/$abi/esim-managerd"
    chmod 0755 "$PKG_DIR/bin/$abi/esim-managerd"
  fi
done

# Deterministic Unix permissions inside package
find "$PKG_DIR" -type d -exec chmod 0755 {} +
find "$PKG_DIR" -type f -exec chmod 0644 {} +

for exe in \
  "$PKG_DIR/META-INF/com/google/android/update-binary" \
  "$PKG_DIR/post-fs-data.sh" \
  "$PKG_DIR/service.sh" \
  "$PKG_DIR/action.sh" \
  "$PKG_DIR/uninstall.sh"
do
  if [ -f "$exe" ]; then
    chmod 0755 "$exe"
  fi
done

if [ -d "$PKG_DIR/bin" ]; then
  find "$PKG_DIR/bin" -type f -name 'esim-managerd' -exec chmod 0755 {} +
fi

mkdir -p "$(dirname -- "$OUT_ABS")"
rm -f "$OUT_ABS"
(cd "$PKG_DIR" && zip -qrX "$OUT_ABS" .)

printf '[package_module] Created %s\n' "$OUT_ABS"
