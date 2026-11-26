#!/usr/bin/env bash
# Roll back install.sh. Run as root:
#
#   sudo deploy/camofox-login/uninstall.sh            # stop and remove the service and /opt/camofox-login
#   sudo deploy/camofox-login/uninstall.sh --purge    # also delete the user, its state (browser profiles,
#                                                     # cookies, the access key) and Hermes' key copy
#
# Without --purge the state stays in /var/lib/camofox-login, so a re-install keeps logged-in sessions
# and the same key. Nothing else on the system is touched (port 9380, other services, ~/.hermes).
set -euo pipefail

HERMES_USER="${HERMES_USER:-hermes}"
PURGE=0
for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "uninstall.sh: unknown option $arg" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "uninstall.sh: run as root: sudo $0" >&2; exit 1; }
say() { echo "==> $*"; }

if systemctl list-unit-files camofox-login.service >/dev/null 2>&1; then
  say "stopping and disabling camofox-login"
  systemctl disable --now camofox-login 2>/dev/null || true
fi
rm -f /etc/systemd/system/camofox-login.service
systemctl daemon-reload
systemctl reset-failed camofox-login 2>/dev/null || true
say "removing /opt/camofox-login"
rm -rf /opt/camofox-login /opt/camofox-login.new /opt/camofox-login.prev
rm -rf /var/tmp/camofox-login-build.*

if [ "$PURGE" -eq 1 ]; then
  say "purging state, user and $HERMES_USER's key copy"
  rm -rf /var/lib/camofox-login
  if getent passwd camofox-login >/dev/null; then userdel camofox-login; fi
  if getent group camofox-login >/dev/null; then groupdel camofox-login 2>/dev/null || true; fi
  if getent passwd "$HERMES_USER" >/dev/null; then
    runuser -u "$HERMES_USER" -- sh -c 'rm -f "$HOME/.config/camofox-login/access-key"; rmdir "$HOME/.config/camofox-login" 2>/dev/null || true'
  fi
else
  say "kept /var/lib/camofox-login (profiles, cookies, key) and user camofox-login; --purge removes them"
fi
say "done"
