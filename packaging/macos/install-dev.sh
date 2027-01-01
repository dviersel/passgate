#!/usr/bin/env bash
# Installs the signed build: app to /Applications, pgate to /usr/local/bin
# (not user-writable, so agents cannot replace it; see THREAT_MODEL.md), and
# registers the background agent through the app (SMAppService, ADR 0007).
set -euo pipefail
source "$(dirname "$0")/common.sh"
[ -d "$APP" ] || { echo "run build-app.sh and sign.sh first" >&2; exit 1; }
INSTALLED=/Applications/Passgate.app
UID_NOW="$(id -u)"
# pgate under a second name, for git commit signing.
SIGN=/usr/local/bin/pgate-ssh-sign
# Checked before anything changes: never overwrite what is not our link.
if [ -e "$SIGN" ] || [ -L "$SIGN" ]; then
  if [ ! -L "$SIGN" ] || [ "$(readlink "$SIGN")" != pgate ]; then
    echo "ERROR: $SIGN exists and is not Passgate's link to pgate. Move it away and rerun." >&2
    exit 1
  fi
fi

# Remove a legacy agent from ~/Library/LaunchAgents (installs before ADR 0007 was revised).
LEGACY="$HOME/Library/LaunchAgents/$BUNDLE_ID.plist"
if [ -f "$LEGACY" ]; then
  launchctl bootout "gui/$UID_NOW/$BUNDLE_ID" 2>/dev/null || true
  rm -f "$LEGACY"
  echo "Removed legacy LaunchAgent $LEGACY"
fi
# Stop the currently registered agent before replacing the app.
if [ -x "$INSTALLED/Contents/MacOS/pgated" ]; then
  "$INSTALLED/Contents/MacOS/pgated" --unregister 2>/dev/null || true
fi

sudo rm -rf "$INSTALLED"
sudo ditto "$APP" "$INSTALLED"
sudo install -m 0755 -o root -g wheel "$DIST/pgate" /usr/local/bin/pgate
[ -L "$SIGN" ] || sudo ln -s pgate "$SIGN"

# Register as the user (not root): the agent runs in the user's session.
# Retry briefly: right after the old job is booted out, launchd can still
# refuse the same label with "Operation not permitted".
for attempt in 1 2 3 4 5; do
  if "$INSTALLED/Contents/MacOS/pgated" --register; then
    break
  fi
  [ "$attempt" = 5 ] && { echo "ERROR: could not register the background agent" >&2; exit 1; }
  echo "retrying in 2 s..." >&2
  sleep 2
done
echo "Installed. Try: pgate status"
