#!/usr/bin/env bash
# Install the camofox-login browser service. Run as root (sudo) from a checkout of this branch:
#
#   sudo deploy/camofox-login/install.sh
#
# What it does (idempotent; re-run to upgrade; the access key is kept unless --rotate-key):
#   1. system user/group camofox-login: no login shell, home /var/lib/camofox-login (0700)
#   2. builds third_party/camofox-login-service AS camofox-login (never as root) with a pinned,
#      checksum-verified Node, then installs the tree root-owned and read-only at /opt/camofox-login
#   3. generates the access key into /var/lib/camofox-login/access-key (0600 camofox-login) and a copy
#      for $HERMES_USER at ~$HERMES_USER/.config/camofox-login/access-key (0600, dir 0700). The key is
#      never printed, logged or put on a command line.
#   4. installs /etc/systemd/system/camofox-login.service (127.0.0.1:9390, hardened), enables and
#      starts it, and checks /health advertises vault-login
#
# Options: --rotate-key  replace the access key (Hermes' copy too)
#          --no-start    install everything but do not enable/start the unit
# Env:     HERMES_USER   who gets the key copy (default: hermes)
set -euo pipefail

HERMES_USER="${HERMES_USER:-hermes}"
ROTATE_KEY=0
START=1
for arg in "$@"; do
  case "$arg" in
    --rotate-key) ROTATE_KEY=1 ;;
    --no-start) START=0 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "install.sh: unknown option $arg" >&2; exit 2 ;;
  esac
done

SVC_USER=camofox-login
STATE=/var/lib/camofox-login
OPT=/opt/camofox-login
UNIT=/etc/systemd/system/camofox-login.service
PORT=9390
NODE_VERSION=v22.22.2
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/../../third_party/camofox-login-service" && pwd)"

die() { echo "install.sh: $*" >&2; exit 1; }
say() { echo "==> $*"; }

[ "$(id -u)" -eq 0 ] || die "run as root: sudo $0"
command -v systemctl >/dev/null || die "systemd is required"
for tool in git curl python3 tar xz sha256sum runuser getent useradd install ss; do
  command -v "$tool" >/dev/null || die "missing tool: $tool"
done
getent passwd "$HERMES_USER" >/dev/null || die "user $HERMES_USER does not exist (set HERMES_USER)"
case "$(uname -m)" in
  aarch64|arm64) NODE_ARCH=arm64; NODE_SHA256=e9e1930fd321a470e29bb68f30318bf58e3ecb4acb4f1533fb19c58328a091fe ;;
  x86_64)        NODE_ARCH=x64;   NODE_SHA256=88fd1ce767091fd8d4a99fdb2356e98c819f93f3b1f8663853a2dee9b438068a ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac
if ss -ltnH "sport = :$PORT" | grep -q . && ! systemctl is-active --quiet camofox-login; then
  die "port $PORT is already in use by something other than camofox-login"
fi

# 1. Service user. Its home is its state dir; nothing else of it exists on the system.
if ! getent passwd "$SVC_USER" >/dev/null; then
  say "creating system user $SVC_USER"
  useradd --system --user-group --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin \
    --comment "Camofox login browser" "$SVC_USER"
fi
install -d -m 0700 -o "$SVC_USER" -g "$SVC_USER" "$STATE"

# 2. Build as the service user in a private scratch dir, then install root-owned.
BUILD_ROOT="$(mktemp -d /var/tmp/camofox-login-build.XXXXXX)"
trap 'rm -rf "$BUILD_ROOT"' EXIT
chmod 0700 "$BUILD_ROOT"

say "fetching Node $NODE_VERSION ($NODE_ARCH)"
node_tar="node-$NODE_VERSION-linux-$NODE_ARCH.tar.xz"
curl -fsSL --proto '=https' --retry 3 -o "$BUILD_ROOT/$node_tar" "https://nodejs.org/dist/$NODE_VERSION/$node_tar"
echo "$NODE_SHA256  $BUILD_ROOT/$node_tar" | sha256sum -c --quiet - || die "Node tarball checksum mismatch"
mkdir "$BUILD_ROOT/node"
tar -xJf "$BUILD_ROOT/$node_tar" -C "$BUILD_ROOT/node" --strip-components=1 --no-same-owner
rm -f "$BUILD_ROOT/$node_tar"

cp -R "$SRC" "$BUILD_ROOT/src"
chown -R "$SVC_USER:$SVC_USER" "$BUILD_ROOT"
say "building camofox-login-service as $SVC_USER (pinned upstream, verified Camoufox build)"
runuser -u "$SVC_USER" -- env -i PATH="$BUILD_ROOT/node/bin:/usr/bin:/bin" HOME="$BUILD_ROOT" \
  "$BUILD_ROOT/src/build.sh" "$BUILD_ROOT/out" "$BUILD_ROOT/node/bin"

say "installing to $OPT"
NEW="$OPT.new"
rm -rf "$NEW"
install -d -m 0755 "$NEW" "$NEW/bin"
mv "$BUILD_ROOT/out/app" "$NEW/app"
mv "$BUILD_ROOT/out/camoufox" "$NEW/camoufox"
mv "$BUILD_ROOT/out/BUILD_INFO" "$NEW/BUILD_INFO"
mv "$BUILD_ROOT/node" "$NEW/node"
install -m 0755 "$HERE/camofox-login-start" "$NEW/bin/camofox-login-start"
install -m 0644 "$HERE/README.md" "$NEW/README.md"
chown -R root:root "$NEW"
chmod -R u+rwX,go+rX,go-w "$NEW"

# Camoufox bundles its own libs (libmozgtk, a newer libnss3, ...); resolve them from its dir first.
missing="$(LD_LIBRARY_PATH="$NEW/camoufox" ldd "$NEW/camoufox/camoufox-bin" "$NEW/camoufox/libxul.so" 2>&1 | grep 'not found' | sort -u || true)"
[ -z "$missing" ] || die "Camoufox needs system libraries that are missing:
$missing
Install them (e.g. apt-get install libgtk-3-0t64 libdbus-glib-1-2 libasound2t64 libx11-xcb1) and re-run."

if systemctl is-active --quiet camofox-login; then systemctl stop camofox-login; fi
rm -rf "$OPT.prev"
if [ -e "$OPT" ]; then mv "$OPT" "$OPT.prev"; fi
mv "$NEW" "$OPT"

# 3. Access key: generated here, read only by the service user and by $HERMES_USER's copy.
KEY_FILE="$STATE/access-key"
if [ "$ROTATE_KEY" -eq 1 ] || [ ! -s "$KEY_FILE" ]; then
  say "generating access key (not shown)"
  ( umask 077
    python3 -c 'import secrets; print(secrets.token_urlsafe(32), end="")' > "$KEY_FILE.tmp" )
  chown "$SVC_USER:$SVC_USER" "$KEY_FILE.tmp"
  chmod 0600 "$KEY_FILE.tmp"
  mv -f "$KEY_FILE.tmp" "$KEY_FILE"
fi
# The copy is written BY $HERMES_USER (never by root into a path that user controls), from stdin.
say "copying the key for $HERMES_USER"
runuser -u "$HERMES_USER" -- sh -c '
  set -eu
  dir="$HOME/.config/camofox-login"
  umask 077
  mkdir -p "$HOME/.config" "$dir"
  [ ! -L "$dir" ] || { echo "refusing: $dir is a symlink" >&2; exit 1; }
  chmod 0700 "$dir"
  cat > "$dir/access-key.tmp"
  chmod 0600 "$dir/access-key.tmp"
  mv -f "$dir/access-key.tmp" "$dir/access-key"
' < "$KEY_FILE"

# 4. Unit.
install -m 0644 -o root -g root "$HERE/camofox-login.service" "$UNIT"
systemctl daemon-reload
if [ "$START" -eq 0 ]; then
  say "installed; not started (--no-start). Start with: systemctl enable --now camofox-login"
  exit 0
fi
systemctl enable camofox-login >/dev/null
systemctl restart camofox-login

say "waiting for http://127.0.0.1:$PORT/health"
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:$PORT/health" 2>/dev/null | grep -q '"vault-login"'; then
    rm -rf "$OPT.prev"
    say "camofox-login is up on 127.0.0.1:$PORT and advertises vault-login"
    say "Hermes key copy: $(getent passwd "$HERMES_USER" | cut -d: -f6)/.config/camofox-login/access-key"
    exit 0
  fi
  sleep 1
done
echo "install.sh: the service did not become healthy; see: journalctl -u camofox-login -n 50" >&2
if [ -e "$OPT.prev" ]; then echo "install.sh: the previous build is kept at $OPT.prev" >&2; fi
exit 1
