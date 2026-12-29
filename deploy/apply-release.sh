#!/bin/bash
# Local entry point for a verified release on an existing appliance.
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

test -L /opt/libertybridge/current
test -d /opt/libertybridge/current
exec 6>/opt/libertybridge/.release-lock
flock -n 6 || { echo "Another release is being installed." >&2; exit 1; }
/bin/bash deploy/install-updater.sh --check

# The worker updater rechecks mode, worker health and kernel state under
# its own lock. A portal that has ever collected traffic is not a preview.
read_mode() {
    /usr/sbin/runuser -u libertybridge -- /usr/bin/python3 -IB - <<'PY'
import sqlite3

try:
    db = sqlite3.connect("file:/var/lib/libertybridge/libertybridge.sqlite3?mode=ro", uri=True)
    row = db.execute("SELECT requested, mode, capture, controller, fault FROM traffic_state WHERE id=1").fetchone()
except sqlite3.Error:
    raise SystemExit(1)
if row == ("monitor", "monitor", 0, 0, 0):
    print("preview")
elif row and row[0] == row[1] and row[1] in ("monitor", "quota") and not row[4]:
    print(row[1])
PY
}

verify_preview() {
    local unit
    [[ $(read_mode) == preview && ! -e /etc/libertybridge-ports &&
       ! -e /etc/network/if-pre-up.d/libertybridge ]] || {
        echo "Review the existing bridge or traffic settings before updating." >&2
        exit 1
    }
    for unit in libertybridge-{monitor,controller}.service; do
        [[ $(systemctl show --property=ActiveState --value "$unit") == inactive &&
           $(systemctl show --property=UnitFileState --value "$unit") == disabled ]] || {
            echo "Review the traffic workers before updating the portal." >&2
            exit 1
        }
    done
    systemctl is-active --quiet libertybridge.service
    if [[ -f /etc/libertybridge-crew/lan.env ]]; then
        systemctl is-active --quiet libertybridge-crew.service
        systemctl is-active --quiet libertybridge-redirect.service
    fi
}

if ! mode=$(read_mode); then
    echo "Unable to read the installed internet mode." >&2
    exit 1
fi
if [[ ${LB_EXPECTED_MODE:-$mode} != "$mode" ]]; then
    echo "Internet mode changed. Review the current mode before retrying." >&2
    exit 1
fi
# Do not include plan, account or backup details in the update service log.
clean=(/usr/bin/env -i PATH="$PATH" LANG=C.UTF-8 /bin/bash)
case "$mode" in
    preview)
        exec 7>/opt/libertybridge/.worker-update-lock
        flock -n 7 || { echo "Another worker update is in progress." >&2; exit 1; }
        verify_preview
        echo "Updating the portal without commissioning traffic workers."
        /usr/local/sbin/libertybridge backup >/dev/null
        "${clean[@]}" deploy/install.sh --app-only >/dev/null
        verify_preview ;;
    monitor) option=--update
        echo "Updating in Monitor only. Usage collection will pause briefly." ;;
    quota) option=--quota-update
        echo "Updating in Enforce quotas. Internet access will pause during maintenance." ;;
    *) echo "Review the internet mode and worker health before updating." >&2; exit 1 ;;
esac
if [[ $mode != preview ]]; then
    "${clean[@]}" deploy/enable-monitor.sh "$option" >/dev/null
fi
"${clean[@]}" deploy/install-updater.sh --install
