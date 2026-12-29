#!/bin/bash
# Commission a two-port monitor or refresh an already commissioned installation.
# Neither path configures interfaces.
set -euo pipefail
umask 022
cd "$(dirname "$(realpath "$0")")/.."
[[ $EUID == 0 ]] || exit 2
case "$#:${1:-}" in
    0:) update=false ;;
    1:--update) update=true ;;
    *) echo "Usage: sudo bash deploy/enable-monitor.sh [--update]" >&2; exit 2 ;;
esac
test -f /etc/libertybridge-ports/lan-enabled
test -f /etc/libertybridge-crew/current/portal.env
test -x /usr/sbin/nft
systemctl is-active --quiet libertybridge-crew.service
base=/opt/libertybridge/current

# Never activate a stale restrictive request or remove existing rules.
verify_monitor() (
    cd "$base"
    runuser -u libertybridge -- env -i LIBERTYBRIDGE_DATA=/var/lib/libertybridge /usr/bin/python3 -B -s -E - "$update" <<'PY'
import sys
from libertybridge import state, traffic
with state.database() as db:
    info = traffic.status(db, state.config(db))
    if info["mode"] != "monitor" or info["requested"] != "monitor" or not traffic.policy(db)[0]:
        raise SystemExit("Check internet mode and local networks before enabling the monitor.")
    if sys.argv[1] == "true" and not info["ready"]:
        raise SystemExit("Check the monitor and controller heartbeats before updating.")
PY
    /usr/bin/python3 -B -s -E - <<'PY'
from libertybridge import traffic_rules
if traffic_rules.current() != "monitor":
    raise SystemExit("Expected no active LibertyBridge rules.")
PY
)

# The health endpoint can briefly report the previous worker's heartbeat.
wait_for_worker() {
    local unit=$1 field=$2 started
    started=$(date +%s)
    for _ in {1..20}; do
        if runuser -u libertybridge -- /usr/bin/python3 -IB -c 'import sqlite3,time,sys
db=sqlite3.connect("file:/var/lib/libertybridge/libertybridge.sqlite3?mode=ro",uri=True)
db.row_factory=sqlite3.Row
stamp=db.execute("SELECT capture,controller FROM traffic_state WHERE id=1").fetchone()[sys.argv[2]]
assert int(sys.argv[1]) < stamp and 0 <= time.time()-stamp < 5' "$started" "$field" 2>/dev/null; then
            systemctl is-active --quiet "$unit"
            return
        fi
        sleep .5
    done
    echo "No fresh heartbeat from $unit. Check the appliance." >&2
    return 1
}

if "$update"; then
    # Never commission an inactive worker or replace service definitions
    # during an application update. The controller stays up during migration.
    for unit in libertybridge{,-crew,-monitor,-controller}.service; do
        systemctl is-active --quiet "$unit" || { echo "Inactive unit: $unit" >&2; exit 1; }
        cmp "deploy/$unit" "/etc/systemd/system/$unit"
    done
    verify_monitor
    /usr/local/sbin/libertybridge backup
    verify_monitor
    # Drain the old writer before changing schema. Attempt to resume
    # collection even on installer failure or a lost SSH session.
    trap 'systemctl start libertybridge-monitor.service' EXIT
    systemctl stop libertybridge-monitor.service
    bash deploy/install.sh --app-only
    systemctl start libertybridge-monitor.service
    trap - EXIT
    wait_for_worker libertybridge-monitor.service capture
fi

for file in libertybridge/*.py libertybridge/schema.sql; do
    cmp "$file" "$base/$file"
done
verify_monitor
if "$update"; then
    systemctl try-restart libertybridge-controller.service
    wait_for_worker libertybridge-controller.service controller
    verify_monitor
    echo "Traffic workers updated. Verified fresh heartbeats and Monitor only."
    exit 0
fi

if getent passwd libertybridge-catalog >/dev/null; then
    [[ "$(getent passwd libertybridge-catalog | cut -d: -f6-)" = /var/lib/libertybridge-catalog:/usr/sbin/nologin ]]
    [[ "$(id -gn libertybridge-catalog)" = libertybridge ]]
else
    /usr/sbin/useradd --system --gid libertybridge --no-create-home --home-dir /var/lib/libertybridge-catalog --shell /usr/sbin/nologin libertybridge-catalog
fi
units=(libertybridge-monitor.service libertybridge-controller.service libertybridge-catalog.timer)
for file in "${units[@]}" libertybridge-catalog.service; do
    install -m 0644 "deploy/$file" /etc/systemd/system/
done
systemctl daemon-reload
systemctl restart libertybridge-monitor.service
wait_for_worker libertybridge-monitor.service capture
systemctl restart libertybridge-controller.service
systemctl enable "${units[@]}"
systemctl start libertybridge-catalog.timer
systemctl start --no-block libertybridge-catalog.service
