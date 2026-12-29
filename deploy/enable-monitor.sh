#!/bin/bash
# Opt in on a commissioned two-port bridge. Does not configure interfaces.
set -euo pipefail
umask 022
cd "$(dirname "$(realpath "$0")")/.."
[[ $EUID == 0 && $# == 0 ]] || exit 2
test -f /etc/libertybridge-ports/lan-enabled
test -f /etc/libertybridge-crew/current/portal.env
test -x /usr/sbin/nft
systemctl is-active --quiet libertybridge-crew.service
base=/opt/libertybridge/current
for file in libertybridge/{traffic,traffic_runtime,traffic_rules,live_meter,observe,packet_ring,catalog,catalog_build,catalog_update,policy_domains,policy_data,policy_events,unassigned,domain_names,dns_hints,transfers,provider_data,providers}.py; do
    cmp "$file" "$base/$file"
done
# Never activate a stale restrictive request or remove existing rules.
(
cd "$base"
runuser -u libertybridge -- env -i LIBERTYBRIDGE_DATA=/var/lib/libertybridge /usr/bin/python3 -B -s -E - <<'PY'
from libertybridge import state, traffic
with state.database() as db:
    row = db.execute("SELECT mode,requested FROM traffic_state").fetchone()
    if tuple(row) != ("monitor","monitor") or not traffic.policy(db)[0]:
        raise SystemExit("Check internet mode and local networks before enabling the monitor.")
PY
/usr/bin/python3 -B -s -E - <<'PY'
from libertybridge import traffic_rules
if traffic_rules.current() != "monitor":
    raise SystemExit("Expected no active LibertyBridge rules.")
PY
)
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
started=$(date +%s)
for _ in {1..20}; do
    if runuser -u libertybridge -- /usr/bin/python3 -IB -c 'import sqlite3,time,sys
db=sqlite3.connect("file:/var/lib/libertybridge/libertybridge.sqlite3?mode=ro",uri=True)
capture=db.execute("SELECT capture FROM traffic_state").fetchone()[0]
assert int(sys.argv[1]) < capture and 0 <= time.time()-capture < 5' "$started" 2>/dev/null; then
        systemctl restart libertybridge-controller.service
        systemctl enable "${units[@]}"
        systemctl start libertybridge-catalog.timer
        systemctl start --no-block libertybridge-catalog.service
        exit 0
    fi
    sleep .5
done
echo "No monitor heartbeat. Controller not started." >&2
exit 1
