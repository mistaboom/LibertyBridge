#!/bin/bash
# Commission a two-port monitor or refresh an already commissioned installation.
# Neither path configures interfaces.
set -euo pipefail
umask 022
cd "$(dirname "$(realpath "$0")")/.."
[[ $EUID == 0 ]] || exit 2
mode=monitor
legacy=false
case "$#:${1:-}" in
    0:) update=false ;;
    1:--update) update=true ;;
    1:--update-legacy-frames) update=true; legacy=true ;;
    1:--quota-update) update=true; mode=quota ;;
    *) echo "Usage: sudo bash deploy/enable-monitor.sh [--update | --quota-update]" >&2; exit 2 ;;
esac
test -f /etc/libertybridge-ports/lan-enabled
test -f /etc/libertybridge-crew/current/portal.env
test -x /usr/sbin/nft
systemctl is-active --quiet libertybridge-crew.service
base=/opt/libertybridge/current
exec 7>/opt/libertybridge/.worker-update-lock
flock -n 7 || { echo "Another worker update is in progress." >&2; exit 1; }

shutdown_unit=libertybridge-shutdown.service
shutdown_path=/etc/systemd/system/$shutdown_unit
test -f "deploy/$shutdown_unit" && test ! -L "deploy/$shutdown_unit" || exit 1
if [[ -L $shutdown_path || -e $shutdown_path ]]; then
    [[ -f $shutdown_path && ! -L $shutdown_path && $(stat -c %u:%g:%a "$shutdown_path") == 0:0:644 ]] &&
        cmp -s "deploy/$shutdown_unit" "$shutdown_path" || {
        echo "Review the customized shutdown guard before commissioning." >&2
        exit 1
    }
fi

# The advisory worker has no part in holding or releasing the forwarding gate.
# Run only after verification. Preserve custom units and deliberate stops.
start_upstream() {
    local unit=libertybridge-upstream.service path=/etc/systemd/system/libertybridge-upstream.service
    local first=false
    if [[ -e $path || -L $path ]]; then
        if [[ -L $path || ! -f $path || $(stat -c %u:%g:%a "$path") != 0:0:644 ]] ||
            ! cmp -s "deploy/$unit" "$path"; then
            echo "Leaving the customized upstream observer unchanged." >&2
            return 0
        fi
    else
        install -m 0644 "deploy/$unit" "$path" || return 1
        systemctl daemon-reload || return 1
        first=true
    fi
    if "$first" || ! "$update"; then
        systemctl enable --now "$unit"
    else
        systemctl try-restart "$unit"
    fi
}
observe_upstream() {
    start_upstream || echo "Check the upstream observer. Internet controls are independent." >&2
}

# The outgoing release may lack --shutdown. Publish this self-contained entry
# point before pausing workers so it works even if the update is interrupted.
arm_shutdown() (
    local guard=/opt/libertybridge/shutdown/libertybridge replacement dir
    for dir in "${guard%/*}" "$guard"; do
        if [[ ! -e $dir && ! -L $dir ]]; then install -d -m 0755 "$dir"; fi
        [[ -d $dir && ! -L $dir && $(stat -c %u:%g:%a "$dir") == 0:0:755 ]]
    done
    if [[ ! -e $guard/__init__.py ]]; then install -m 0644 /dev/null "$guard/__init__.py"; fi
    if ! cmp -s libertybridge/boot_guard.py "$guard/boot_guard.py"; then
        replacement=$(mktemp "$guard/.boot_guard.XXXXXXXX")
        trap 'rm -f -- "$replacement"' EXIT
        install -m 0644 libertybridge/boot_guard.py "$replacement"
        mv -Tf "$replacement" "$guard/boot_guard.py"
    fi
    if [[ ! -e $shutdown_path ]]; then
        install -m 0644 "deploy/$shutdown_unit" "$shutdown_path"
        systemctl daemon-reload
    fi
    if ! systemctl is-enabled --quiet "$shutdown_unit" || ! systemctl is-active --quiet "$shutdown_unit"; then
        systemctl enable --now "$shutdown_unit"
    fi
    systemctl is-active --quiet "$shutdown_unit"
)

# Commissioning arms the next boot only. Never execute the hook on a live bridge.
ports_hook=/etc/network/if-pre-up.d/libertybridge
check_ports_hook() {
    if [[ -f deploy/bridge/ports && ! -L deploy/bridge/ports &&
          -f $ports_hook && ! -L $ports_hook && -x $ports_hook ]]; then
        cmp -s deploy/bridge/ports "$ports_hook" && return 0
        case "$(sha256sum "$ports_hook" | cut -d' ' -f1)" in
            7bc049ef9abb82ddffb9d8b0a9e66301290ef63d65e532397abd3d742d5cc276|\
            00cec3bb1f3f694683c594c8ab72474a968ef05127a95857f8c404b4a4691187) return 0 ;;
        esac
    fi
    echo "Review the missing or customized bridge pre-up hook before commissioning." >&2
    return 1
}
install_ports_hook() (
    exec 8>/etc/libertybridge-ports/.lock
    flock -w 10 8
    check_ports_hook
    marker=/etc/libertybridge-ports/guard-enabled
    if [[ ! -f $marker ]]; then install -m 0600 /dev/null "$marker"; fi
    if ! cmp -s deploy/bridge/ports "$ports_hook"; then
        replacement=$(mktemp "${ports_hook%/*}/.libertybridge.XXXXXXXX")
        trap 'rm -f -- "$replacement"' EXIT
        install -m 0755 deploy/bridge/ports "$replacement"
        mv -Tf "$replacement" "$ports_hook"
    fi
)

# Require agreement between the requested, confirmed and actual kernel modes.
verify_mode() (
    cd "$base" || exit 1
    runuser -u libertybridge -- env -i LIBERTYBRIDGE_DATA=/var/lib/libertybridge /usr/bin/python3 -B -s -E - "$1" "${2:-true}" "$legacy" <<'PY' || exit 1
import sys
from libertybridge import state, traffic
with state.database() as db:
    info = traffic.status(db, state.config(db))
    if info["mode"] != sys.argv[1] or info["requested"] != sys.argv[1] or not traffic.policy(db)[0]:
        raise SystemExit("Check internet mode and local networks before maintenance.")
    if sys.argv[2] == "true" and not info["ready"]:
        raise SystemExit("Check the monitor and controller heartbeats before updating.")
    if sys.argv[3] == "true":
        # Pre-14 monitors reported even a single old frame as permanently degraded.
        version = db.execute("PRAGMA user_version").fetchone()[0]
        row = dict(db.execute("SELECT * FROM traffic_state WHERE id=1").fetchone())
        if not (11 <= version < 14 and info["mode"] == "monitor" and row["unsupported"] > 0
                and not row["fault"] and not row.get("counter_fault")
                and info["error"] == "Some network frames were unsupported. Usage may be incomplete."):
            raise SystemExit("Cannot confirm a legacy frame warning. Resolve bridge health before updating.")
        print("Confirmed a legacy frame warning with live workers. Keeping cumulative counts.")
PY
    /usr/bin/python3 -B -s -E - "$1" <<'PY'
import sys
from libertybridge import traffic_rules
if traffic_rules.current() != sys.argv[1]:
    raise SystemExit("Unexpected LibertyBridge firewall state.")
PY
)

# Only the controller applies rules. Persist the block before interrupting
# either worker so even a reboot cannot resume grants during migration.
request_gate() (
    cd "$base" || exit 1
    runuser -u libertybridge -- env -i LIBERTYBRIDGE_DATA=/var/lib/libertybridge /usr/bin/python3 -B -s -E - "$1" <<'PY'
import sys
from libertybridge import state, traffic
target = sys.argv[1]
with state.database(write=True) as db:
    if target == "recover":
        target = "block"
    else:
        previous = {"block": "quota", "quota": "block"}[target]
        info = traffic.status(db, state.config(db))
        if not (info["mode"] == info["requested"] == previous and info["ready"] and traffic.policy(db)[0]):
            raise SystemExit("Internet controls changed during maintenance.")
    if db.execute("UPDATE traffic_state SET requested=? WHERE id=1 AND requested<>?", (target, target)).rowcount:
        state.audit(db, "maintenance", f"Worker update requested · {traffic.MODES[target]}")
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
row=db.execute("SELECT * FROM traffic_state WHERE id=1").fetchone()
stamp=row[sys.argv[2]]
if sys.argv[2]=="controller" and "counter_fault" in row.keys(): assert not row["counter_fault"]
assert not sys.argv[3] or (row["mode"]==row["requested"]==sys.argv[3] and not row["fault"])
assert int(sys.argv[1]) < stamp and 0 <= time.time()-stamp < 5' "$started" "$field" "${3:-}" 2>/dev/null; then
            systemctl is-active --quiet "$unit" || return 1
            return 0
        fi
        sleep .5
    done
    echo "No fresh heartbeat from $unit. Check the appliance." >&2
    return 1
}

recover_block() {
    trap - EXIT
    trap '' HUP INT TERM
    echo "Quota update interrupted. Check both workers and internet mode before resuming access." >&2
    systemctl stop libertybridge-controller.service || true
    systemctl start libertybridge-monitor.service || true
    if request_gate recover && systemctl start libertybridge-controller.service &&
        wait_for_worker libertybridge-controller.service controller block && verify_mode block false; then
        echo "Block all internet confirmed. An operator must restore quota enforcement." >&2
    else
        echo "Cannot confirm the block. Check the appliance immediately." >&2
    fi
    exit 1
}

if "$update"; then
    check_ports_hook
    bash deploy/install-updater.sh --check-network
    # Never commission an inactive worker or overwrite customized units.
    redirect=libertybridge-redirect.service
    installed=/etc/systemd/system/$redirect
    migrate_redirect=false
    for unit in libertybridge{,-crew,-monitor,-controller,-redirect}.service; do
        systemctl is-active --quiet "$unit" || { echo "Inactive unit: $unit" >&2; exit 1; }
        # The stock 0.13 redirector needs the socket-aware Uvicorn launcher.
        # Only the exact previous unit qualifies for this one-time migration.
        if [[ $unit == "$redirect" ]] && ! cmp -s "deploy/$unit" "$installed"; then
            [[ $(sha256sum "$installed" | cut -d' ' -f1) == 7be85fecf2e9ef625b8e1c3e6543c7eb4c3ec423dbca36b9b77d36fd343a1701 ]] || {
                echo "Review the customized HTTP redirect service before updating." >&2
                exit 1
            }
            migrate_redirect=true
            continue
        fi
        cmp "deploy/$unit" "/etc/systemd/system/$unit"
    done
    verify_mode "$mode"
    /usr/local/sbin/libertybridge backup
    arm_shutdown
    install_ports_hook
    verify_mode "$mode"
    legacy=false
    if [[ $mode == quota ]]; then
        echo "Pausing external traffic while the quota workers update. Onboard services remain available."
        trap recover_block EXIT
        trap 'exit 1' HUP INT TERM
        request_gate block
        wait_for_worker libertybridge-controller.service controller block
        verify_mode block
        # Older portals do not honor the update lock. Freeze the verified
        # gate and recheck it once the old controller has drained.
        systemctl stop libertybridge-controller.service
        verify_mode block false
    else
        trap 'systemctl start libertybridge-monitor.service' EXIT
    fi
    systemctl stop libertybridge-monitor.service
    bash deploy/install.sh --app-only
    systemctl start libertybridge-monitor.service
    if [[ $mode == monitor ]]; then trap - EXIT; fi
    wait_for_worker libertybridge-monitor.service capture
    if "$migrate_redirect"; then
        install -m 0644 "deploy/$redirect" "$installed"
        systemctl daemon-reload
        systemctl restart "$redirect"
    fi
    systemctl is-active --quiet "$redirect"
fi

for file in libertybridge/*.py libertybridge/schema.sql libertybridge/policy_defaults.json; do
    cmp "$file" "$base/$file"
done
reader=libertybridge/_packet_reader.abi3.so
if [[ -e $base/$reader || -L $base/$reader ]]; then
    [[ -f $base/$reader && ! -L $base/$reader && $(stat -c %u:%g:%a "$base/$reader") == 0:0:644 ]]
fi
if "$update"; then
    if [[ $mode == quota ]]; then
        verify_mode block false
        systemctl is-active --quiet libertybridge-crew.service
        systemctl start libertybridge-controller.service
        wait_for_worker libertybridge-controller.service controller block
        verify_mode block
        systemctl is-active --quiet libertybridge-monitor.service
        request_gate quota
        wait_for_worker libertybridge-controller.service controller quota
        verify_mode quota
        trap - EXIT HUP INT TERM
        observe_upstream
        echo "Traffic workers updated. Verified fresh heartbeats and Enforce quotas."
        exit 0
    fi
    verify_mode monitor
    systemctl try-restart libertybridge-controller.service
    wait_for_worker libertybridge-controller.service controller
    verify_mode monitor
    observe_upstream
    echo "Traffic workers updated. Verified fresh heartbeats and Monitor only."
    exit 0
fi

verify_mode monitor false
check_ports_hook
if getent passwd libertybridge-catalog >/dev/null; then
    [[ "$(getent passwd libertybridge-catalog | cut -d: -f6-)" = /var/lib/libertybridge-catalog:/usr/sbin/nologin ]]
    [[ "$(id -gn libertybridge-catalog)" = libertybridge ]]
else
    /usr/sbin/useradd --system --gid libertybridge --no-create-home --home-dir /var/lib/libertybridge-catalog --shell /usr/sbin/nologin libertybridge-catalog
fi
units=(libertybridge-monitor.service libertybridge-controller.service libertybridge-catalog.timer)
cmp deploy/libertybridge-catalog.path /etc/systemd/system/libertybridge-catalog.path
for file in "${units[@]}" libertybridge-catalog.service; do
    install -m 0644 "deploy/$file" /etc/systemd/system/
done
systemctl daemon-reload
arm_shutdown
systemctl restart libertybridge-monitor.service
wait_for_worker libertybridge-monitor.service capture
systemctl restart libertybridge-controller.service
wait_for_worker libertybridge-controller.service controller monitor
verify_mode monitor
systemctl enable "${units[@]}" libertybridge-catalog.path
# On first commissioning the boot block needs a working, enabled controller
# to lift it. Never arm it on the strength of an unverified network list.
install_ports_hook
systemctl start libertybridge-catalog.timer libertybridge-catalog.path
systemctl start --no-block libertybridge-catalog.service
observe_upstream
