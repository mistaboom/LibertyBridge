#!/bin/bash
# Local entry point for a verified release on a commissioned appliance.
set -euo pipefail
[[ $EUID == 0 && $# == 0 ]] || { echo "Run as root without arguments." >&2; exit 2; }
export PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin
umask 022
script=$(realpath -e -- "$0")
cd -- "$(dirname -- "$script")/.."

# The release provider authenticates the contents before invoking this script.
# Also refuse a stage another user can edit during privileged installation.
if ! unsafe=$(find . \( ! -uid 0 -o -perm /022 -o ! \( -type f -o -type d \) \) -printf x -quit) ||
    [[ -n $unsafe || ! -f deploy/enable-monitor.sh || ! -f libertybridge/schema.sql ]]; then
    echo "Check the staged release files, root ownership and permissions." >&2
    exit 1
fi

# Read the live database as the service user. The worker updater rechecks the
# selected mode under its own lock, including worker health and kernel state.
if ! mode=$(/usr/sbin/runuser -u libertybridge -- /usr/bin/python3 -IB - <<'PY'
import sqlite3

try:
    db = sqlite3.connect("file:/var/lib/libertybridge/libertybridge.sqlite3?mode=ro", uri=True)
    row = db.execute("SELECT requested, mode FROM traffic_state WHERE id=1").fetchone()
except sqlite3.Error:
    raise SystemExit(1)
if row == ("monitor", "monitor"):
    print("monitor")
elif row == ("quota", "quota"):
    print("quota")
PY
); then
    echo "Unable to read the installed internet mode." >&2
    exit 1
fi
case "$mode" in
    monitor) option=--update
        echo "Updating in Monitor only. Usage collection will pause briefly." ;;
    quota) option=--quota-update
        echo "Updating in Enforce quotas. Internet access will pause during maintenance." ;;
    *) echo "A confirmed, unchanged Monitor only or Enforce quotas mode is required." >&2; exit 1 ;;
esac
# Keep aggregate account and plan details from the installer out of pipeline
# output. Preserve diagnostics, signal handling and the updater's exit status.
exec /usr/bin/env -i PATH="$PATH" LANG=C.UTF-8 /bin/bash deploy/enable-monitor.sh "$option" >/dev/null
