#!/usr/bin/env bash
# Removes Passgate completely. It logs out first, while the daemon still runs:
# that revokes the Proton session and deletes the Secure Enclave key, which
# nothing can delete once the binaries are gone. Then it removes the
# background agent, the app, pgate, its pgate-ssh-sign link and
# ~/Library/Application Support/Passgate.
#
#   packaging/macos/uninstall.sh            # stops if logout fails
#   packaging/macos/uninstall.sh --force    # removes everything anyway
set -euo pipefail
source "$(dirname "$0")/common.sh"
FORCE=0
[ "${1:-}" = "--force" ] && FORCE=1
INSTALLED=/Applications/Passgate.app
PGATE=/usr/local/bin/pgate
SIGN=/usr/local/bin/pgate-ssh-sign
STATE="$HOME/Library/Application Support/Passgate"

rc=4 # daemon not reachable
if [ -x "$PGATE" ]; then
  echo "Logging out: approve with Touch ID."
  rc=0
  "$PGATE" logout || rc=$?
fi
case "$rc" in
  0 | 7) ;; # logged out, or was not logged in
  *)
    if [ "$FORCE" = 1 ]; then
      echo "WARNING: logout failed (pgate exit $rc); the Secure Enclave key may stay behind." >&2
    else
      echo "ERROR: logout failed (pgate exit $rc). Nothing was removed." >&2
      echo "Fix that and rerun, or rerun with --force to remove everything anyway." >&2
      exit 1
    fi
    ;;
esac

if [ -x "$INSTALLED/Contents/MacOS/pgated" ]; then
  "$INSTALLED/Contents/MacOS/pgated" --unregister || true
fi
launchctl bootout "gui/$(id -u)/$BUNDLE_ID" 2>/dev/null || true
rm -f "$HOME/Library/LaunchAgents/$BUNDLE_ID.plist"
sudo rm -rf "$INSTALLED"
sudo rm -f "$PGATE"
# Only our own link: anything else at that path is left alone.
if [ -L "$SIGN" ] && [ "$(readlink "$SIGN")" = pgate ]; then
  sudo rm -f "$SIGN"
fi
rm -rf "$STATE"
echo "Removed Passgate: session, hardware key, background agent, app, CLI and $STATE."
