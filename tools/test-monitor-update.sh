#!/bin/bash
# Run as an ordinary user with bubblewrap. Real upload scripts and SQLite,
# simulated transport, service manager and installer in an empty root.
set -euo pipefail
[[ $EUID != 0 && $# == 0 ]] || exit 2
cd "$(dirname "$(realpath "$0")")/.."
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
LIBERTYBRIDGE_DATA="$work" python3 -B -c 'from libertybridge import state; state.init()'
# Docker masks individual proc entries. Reuse only the disposable container's
# read-only process view when a nested proc mount is unavailable.
proc=(--proc /proc)
if [[ -f /.dockerenv ]]; then proc=(--ro-bind /proc /proc); fi
env -i PATH=/usr/bin:/bin LANG=C.UTF-8 bwrap --unshare-all --uid 0 --gid 0 \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --bind "$work" /var/lib/libertybridge \
    --dev /dev "${proc[@]}" --tmpfs /usr/local --tmpfs /usr/sbin --tmpfs /etc --tmpfs /tmp \
    --ro-bind "$PWD/libertybridge" /source/libertybridge \
    --ro-bind "$PWD/tools/upload-portal.sh" /checkout/tools/upload-portal.sh \
    --ro-bind "$PWD/deploy" /source/deploy --chdir /checkout /bin/bash -se <<'LAB'
set -eu -o pipefail
umask 022
export PATH=/tmp/bin:/usr/bin:/bin
mkdir -p /tmp/bin /etc/libertybridge-ports /etc/libertybridge-crew/current /etc/systemd/system /usr/local/sbin /opt/libertybridge local
cp -r /source/{deploy,libertybridge} .
# This checkout models the Python-only uploader, even after local native labs.
rm -f libertybridge/_packet_reader.abi3.so
cp deploy/*.service deploy/libertybridge-catalog.path /etc/systemd/system/
chmod 0644 /etc/systemd/system/*.service
mkdir -p /etc/network/if-pre-up.d
ports_hook=/etc/network/if-pre-up.d/libertybridge
# Reconstruct the previous stock file. The installer independently checks its exact hash.
sed -e '/^guard_ports() (/,/^)/d' -e '/^        allow_lan=true/,/^        fi$/d' \
    -e 's/ && \$allow_lan == true//' -e '/^        guard_ports$/d' deploy/bridge/ports >"$ports_hook"
chmod 0755 "$ports_hook"
touch /etc/libertybridge-ports/lan-enabled /etc/libertybridge-crew/current/portal.env
echo 'https://portal.invalid' > local/admin-url
echo 'portal.invalid' > local/ssh-target
echo 'isolated' > tools/local-known-hosts
ln -s /checkout /opt/libertybridge/current
cp deploy/libertybridge /usr/local/sbin/libertybridge
chmod +x /usr/local/sbin/libertybridge
cat > /tmp/bin/curl <<'CMD'
#!/bin/bash
[[ $* == *"--proto =https --noproxy * --cacert local/libertybridge-root.crt"* ]] || exit 1
if [[ ${!#} == *health ]]; then
    enforced=false
    if [[ ${MODE-monitor} == quota ]]; then enforced=true; fi
    status=ok
    if [[ -f /tmp/degraded ]]; then status=degraded; fi
    echo "{\"status\":\"$status\",\"mode\":\"${MODE-monitor}\",\"enforcement\":${ENFORCE-$enforced},\"monitoring\":${LIVE-true}}"
else
    cat /opt/libertybridge/current/libertybridge/static/app.css
fi
CMD
cat > /tmp/bin/ssh <<'CMD'
#!/bin/bash
[[ $* == *StrictHostKeyChecking=yes* && $* == *UserKnownHostsFile=tools/local-known-hosts* ]] || exit 1
touch /tmp/used-ssh
exec bash -c "${!#}"
CMD
cat > /tmp/bin/sudo <<'CMD'
#!/bin/bash
if [[ $* == "/usr/local/sbin/libertybridge coverage" ]]; then
    echo sample >>/tmp/actions
    exit 0
fi
exec "$@"
CMD
cat > /tmp/bin/runuser <<'CMD'
#!/bin/bash
shift 3
if [[ ${@: -2:1} == - && ( ${!#} == block || ${!#} == quota ) ]]; then
    "$@" || exit 1
    test ! -f /tmp/controller-stopped || exit 1
    exec /tmp/bin/heartbeat controller
fi
exec "$@"
CMD
cp /tmp/bin/runuser /usr/sbin/runuser
cat > /usr/sbin/nft <<'CMD'
#!/bin/bash
[[ $* == '-j list tables' ]] || exit 1
[[ ! -f /tmp/rules ]] || exit 1
if [[ -s /tmp/gate ]]; then
    printf '{"nftables":[{"table":{"name":"libertybridge_access","family":"bridge","handle":1,"comment":"LibertyBridge access v1 %s"}}]}\n' "$(cat /tmp/gate)"
    exit
fi
echo '{"nftables":[{"metainfo":{}}]}'
CMD
cat > /tmp/bin/heartbeat <<'CMD'
#!/bin/bash
if [[ $1 != "${STALE-}" ]]; then
    (sleep 1.1; /usr/bin/python3 -IB - "$1" <<'PY'
import os,sqlite3,sys
db=sqlite3.connect('/var/lib/libertybridge/libertybridge.sqlite3')
if sys.argv[1] == 'controller':
    mode = db.execute("SELECT requested FROM traffic_state").fetchone()[0]
    if mode == "quota" and os.environ.get("FAIL_RESUME"):
        sys.exit()
    if mode == "monitor" and os.environ.get("MODE") == "quota":
        open("/tmp/unsafe", "w").close()
    with open("/tmp/gate", "w") as gate:
        gate.write("" if mode == "monitor" else mode)
    db.execute("UPDATE traffic_state SET controller=unixepoch(),mode=requested")
else:
    db.execute("UPDATE traffic_state SET capture=unixepoch()")
db.commit()
PY
    ) >/dev/null 2>&1 </dev/null 7>&- &
fi
CMD
cat > /tmp/bin/systemctl <<'CMD'
#!/bin/bash
if [[ ${!#} == libertybridge-shutdown.service ]]; then
    case "$1" in
        is-active|is-enabled) test -f /tmp/shutdown-armed; exit ;;
        enable)
            [[ $2 == --now ]] || exit 2
            [[ ! -e /tmp/no-guard ]] || exit 1
            touch /tmp/shutdown-armed ;;
        *) exit 2 ;;
    esac
fi
if [[ $1 == is-active ]]; then [[ $3 != "${INACTIVE-}" ]]; exit; fi
if [[ $1 =~ ^(restart|stop|try-restart)$ && $2 =~ ^libertybridge-(controller|monitor).service$ ]]; then
    test -f /tmp/shutdown-armed || exit 2
fi
echo "$@" >>/tmp/actions
if [[ $1 == stop && $2 == libertybridge-controller.service ]]; then
    touch /tmp/controller-stopped
elif [[ $1 == stop && ${MODE-} == quota && $2 == libertybridge-monitor.service ]]; then
    [[ -f /tmp/controller-stopped && $(cat /tmp/gate) == block ]] || touch /tmp/unsafe
fi
if [[ $1 == start || $1 == try-restart || $1 == restart ]]; then
    if [[ $2 == libertybridge-controller.service ]]; then
        if [[ -e /tmp/controller-stopped ]]; then rm /tmp/controller-stopped; fi
        exec /tmp/bin/heartbeat controller
    fi
    if [[ $2 == libertybridge-monitor.service ]]; then exec /tmp/bin/heartbeat capture; fi
fi
CMD
cat > deploy/install.sh <<'CMD'
#!/bin/bash
set -eu
echo "install $*" >>/tmp/actions
test "$1" = --app-only
[[ ! -d local && ! -d tools ]]
export LIBERTYBRIDGE_DATA=/var/lib/libertybridge
if [[ -f /tmp/controller-stopped ]]; then
    /usr/bin/python3 -B -s -E - <<'PY'
import os
from libertybridge import state,traffic
assert traffic.worker_update_active()
with state.database(write=True) as db:
    assert tuple(db.execute("SELECT mode,requested FROM traffic_state").fetchone()) == ("block","block")
    if os.environ.get("RACE"):
        db.execute("UPDATE traffic_state SET requested='monitor'")
PY
fi
[[ ! -e /tmp/fail-install ]] || exit 1
/usr/bin/python3 -B -s -E -c 'from libertybridge import state; state.init()'
if [[ -e /tmp/degraded ]]; then
    ln -sfn /checkout /opt/libertybridge/current
    rm /tmp/degraded
fi
CMD
chmod +x /tmp/bin/* /usr/sbin/*
export LIBERTYBRIDGE_DATA=/var/lib/libertybridge
reset_state() {
    : > /tmp/actions
    : > /tmp/gate
    if [[ ${2:-monitor} == quota ]]; then echo quota >/tmp/gate; fi
    /usr/bin/python3 -B -s -E - "$1" "${2:-monitor}" <<'PY'
import sys
from libertybridge import state
state.init()
with state.database(write=True) as db:
    db.execute("INSERT OR IGNORE INTO policy(category,address,label) VALUES('network','192.168.0.0/24','local')")
    db.execute("UPDATE traffic_state SET requested=?,mode=?,capture=unixepoch(),controller=unixepoch()", sys.argv[1:])
PY
}
refresh() { bash tools/upload-portal.sh --monitor-update; }
quota_refresh() { MODE=quota bash tools/upload-portal.sh --quota-update; }
check_gate() {
    test ! -e /tmp/unsafe
    test "$(cat /tmp/gate)" = "$1"
    /usr/bin/python3 -B -s -E - "$1" <<'PY'
import sys
from libertybridge import state,traffic
assert not traffic.worker_update_active()
with state.database() as db:
    assert tuple(db.execute("SELECT mode,requested FROM traffic_state").fetchone()) == (sys.argv[1],)*2
PY
}
reset_state monitor
if MODE=preview refresh || MODE=block refresh || LIVE=false refresh; then exit 2; fi
if MODE=quota refresh || MODE=quota bash tools/upload-portal.sh || ENFORCE=false quota_refresh ||
   bash tools/upload-portal.sh --quota-update; then exit 2; fi
test ! -e /tmp/used-ssh
echo "PASS  Reject preview, block and offline before upload"
if INACTIVE=libertybridge-controller.service refresh; then exit 2; fi
test ! -s /tmp/actions
cp "$ports_hook" /tmp/stock-ports
echo '# customized' >> "$ports_hook"
if refresh; then exit 2; fi
grep -qx '# customized' "$ports_hook"
test ! -s /tmp/actions
test ! -e /etc/libertybridge-ports/guard-enabled
cp /tmp/stock-ports "$ports_hook"
echo "PASS  Preserve customized bridge hooks without touching workers"
network=/etc/systemd/system/libertybridge-network@.service
echo '# customized' >> "$network"
if refresh; then exit 2; fi
grep -qx '# customized' "$network"
test ! -s /tmp/actions
cp deploy/libertybridge-network@.service "$network"
echo "PASS  Check network helper before pausing workers"
shutdown=/etc/systemd/system/libertybridge-shutdown.service
echo '# customized' >> "$shutdown"
if refresh; then exit 2; fi
grep -qx '# customized' "$shutdown"
test ! -s /tmp/actions
rm "$shutdown"
echo "PASS  Preserve customized shutdown guards before updating workers"
echo '# changed' >> /etc/systemd/system/libertybridge-monitor.service
if refresh; then exit 2; fi
cp deploy/libertybridge-monitor.service /etc/systemd/system/
test ! -s /tmp/actions
redirect=/etc/systemd/system/libertybridge-redirect.service
echo '# customized' >> "$redirect"
if refresh; then exit 2; fi
test ! -s /tmp/actions
cp deploy/libertybridge-redirect.service "$redirect"
touch /tmp/rules
if refresh; then exit 2; fi
rm /tmp/rules
test ! -s /tmp/actions
reset_state quota
if refresh; then exit 2; fi
test ! -s /tmp/actions
echo "PASS  Reject inactive controller, changed service files, failed firewall check and pending quota"
reset_state monitor
touch /tmp/no-guard
if refresh; then exit 2; fi
test ! -e /tmp/shutdown-armed
cmp deploy/libertybridge-shutdown.service "$shutdown"
cmp libertybridge/boot_guard.py /opt/libertybridge/shutdown/libertybridge/boot_guard.py
test "$(cat /tmp/actions)" = daemon-reload
rm /tmp/no-guard
echo "PASS  Require the shutdown guard before interrupting workers"
reset_state monitor
ln -s /usr/bin/true /tmp/bin/sleep
if STALE=capture refresh; then exit 2; fi
rm /tmp/bin/sleep
cmp deploy/bridge/ports "$ports_hook"
test -x "$ports_hook"
test -f /etc/libertybridge-ports/guard-enabled
grep -qx 'enable --now libertybridge-shutdown.service' /tmp/actions
echo "PASS  Migrate the stock pre-up hook and arm the next boot before changing workers"
grep -qx 'start libertybridge-monitor.service' /tmp/actions
if grep -q controller /tmp/actions; then exit 2; fi
echo "PASS  Require a fresh capture heartbeat before restarting the controller"
reset_state monitor
touch /tmp/fail-install
if refresh; then exit 2; fi
rm /tmp/fail-install
diff -u /tmp/actions - <<'EXPECTED'
stop libertybridge-monitor.service
install --app-only
start libertybridge-monitor.service
EXPECTED
test -s /var/lib/libertybridge/snapshots/*.sqlite3
echo "PASS  Take a backup and resume collection after installer failure"
reset_state monitor
observer=/etc/systemd/system/libertybridge-upstream.service
rm "$observer"
refresh
cmp deploy/libertybridge-upstream.service "$observer"
diff -u /tmp/actions - <<'EXPECTED'
stop libertybridge-monitor.service
install --app-only
start libertybridge-monitor.service
try-restart libertybridge-controller.service
daemon-reload
enable --now libertybridge-upstream.service
EXPECTED
echo "PASS  A commissioned upgrade adds upstream observations after mode verification"
reset_state monitor
echo "# custom" >> "$observer"
refresh
grep -qx "# custom" "$observer"
if grep -q upstream /tmp/actions; then exit 2; fi
cp deploy/libertybridge-upstream.service "$observer"
echo "PASS  Keep customized observer units intact"
reset_state monitor
bash tools/upload-portal.sh
grep -qx 'install --app-only' /tmp/actions
test "$(wc -l </tmp/actions)" = 1
echo "PASS  Update and verify running workers only on explicit request"
reset_state monitor
touch /tmp/degraded
if refresh || bash tools/upload-portal.sh || quota_refresh; then exit 2; fi
test ! -s /tmp/actions
# Reproduce the exact status returned by a schema 13 meter, only until install.
mkdir /tmp/old
cp -r libertybridge /tmp/old/
cat >> /tmp/old/libertybridge/traffic.py <<'PY'

new_status = status
def status(db, cfg, **kwargs):
    info = new_status(db, cfg, **kwargs)
    if info["unsupported"] and not info["error"]:
        info.update(healthy=False, error="Some network frames were unsupported. Usage may be incomplete.")
    return info
PY
ln -sfn /tmp/old /opt/libertybridge/current
/usr/bin/python3 -B -s -E - <<'PY'
from libertybridge import state
with state.database(write=True) as db:
    db.execute("PRAGMA user_version=13")
    db.execute("UPDATE traffic_state SET unsupported=2, counter_fault=1")
PY
if refresh; then exit 2; fi
test ! -s /tmp/actions
/usr/bin/python3 -B -s -E - <<'PY'
from libertybridge import state
with state.database(write=True) as db:
    db.execute("UPDATE traffic_state SET counter_fault=0,capture=unixepoch(),controller=unixepoch()")
PY
refresh
grep -qx "install --app-only" /tmp/actions
/usr/bin/python3 -B -s -E - <<'PY'
from libertybridge import state, traffic
with state.database() as db:
    info = traffic.status(db, state.config(db))
    assert info["healthy"] and info["unsupported"] == 2 and not info["classification_warning"]
PY
echo "PASS  Only the verified legacy monitor warning permits migration from degraded health"
reset_state monitor
sed -i '/^ExecStart=/d' "$redirect"
echo 'ExecStart=/usr/bin/python3 -B -s -E -m uvicorn libertybridge.redirect:app --host ${LB_CREW_HOST} --port 80 --no-proxy-headers --no-access-log --no-server-header --ws none' >> "$redirect"
if bash tools/upload-portal.sh --coverage; then exit 2; fi
bash tools/upload-portal.sh --monitor-update --coverage
cmp deploy/libertybridge-redirect.service "$redirect"
grep -qx 'restart libertybridge-redirect.service' /tmp/actions
echo "PASS  Only the stock legacy redirect unit is upgraded"
test "$(tail -n 1 /tmp/actions)" = sample
echo "PASS  Optional coverage runs after the worker update"
reset_state monitor quota
if quota_refresh; then exit 2; fi
test ! -s /tmp/actions
reset_state quota quota
: > /tmp/gate
if quota_refresh; then exit 2; fi
test ! -s /tmp/actions
echo "PASS  Require explicit quota update and matching portal, database and kernel modes"
reset_state quota quota
touch /tmp/fail-install
if quota_refresh; then exit 2; fi
rm /tmp/fail-install
check_gate block
grep -qx "install --app-only" /tmp/actions
echo "PASS  Installer failure leaves a confirmed, persistent internet block"
reset_state quota quota
if RACE=yes quota_refresh; then exit 2; fi
check_gate block
echo "PASS  A competing legacy portal mode change cannot open the gate during migration"
reset_state quota quota
if FAIL_RESUME=yes quota_refresh; then exit 2; fi
check_gate block
echo "PASS  Missing confirmation on resume restores the persistent block"
reset_state quota quota
quota_refresh
check_gate quota
diff -u /tmp/actions - <<'EXPECTED'
stop libertybridge-controller.service
stop libertybridge-monitor.service
install --app-only
start libertybridge-monitor.service
start libertybridge-controller.service
try-restart libertybridge-upstream.service
EXPECTED
echo "PASS  Suspend quota grants before stopping the meter, resume after fresh verified workers"
mkdir -m 0755 /tmp/release
cp -r deploy libertybridge /tmp/release/
chmod -R go-w /tmp/release
ln -s /tmp/bin/systemctl /usr/local/sbin/systemctl
apply_release() { bash /tmp/release/deploy/apply-release.sh; }
reset_state monitor quota
if apply_release; then exit 2; fi
test ! -s /tmp/actions
reset_state quota quota
chmod g+w /tmp/release/deploy
if apply_release; then exit 2; fi
chmod g-w /tmp/release/deploy
if LB_EXPECTED_MODE=monitor apply_release || LB_EXPECTED_MODE=preview apply_release; then exit 2; fi
updater=/etc/systemd/system/libertybridge-update@.service
echo "# customized" >> "$updater"
if apply_release; then exit 2; fi
grep -qx '# customized' "$updater"
rm "$updater"
test ! -s /tmp/actions
LB_EXPECTED_MODE=quota apply_release
check_gate quota
grep -qx 'stop libertybridge-controller.service' /tmp/actions
cmp deploy/release-signing.pub /etc/libertybridge-updates/release-signing.pub
cmp deploy/libertybridge-update@.service "$updater"
cmp deploy/libertybridge-update.socket /etc/systemd/system/libertybridge-update.socket
echo "PASS  Verified local release refuses unsafe stages, customized units and mode changes, then adopts a quota bridge"

# New installation, no guard installed yet. The fake service manager and
# fake packet filter are the only traffic components in this namespace.
reset_state monitor
rm /etc/libertybridge-ports/guard-enabled /tmp/shutdown-armed
ln -s /usr/bin/true /usr/sbin/useradd
if STALE=controller bash deploy/enable-monitor.sh; then exit 2; fi
test ! -e /etc/libertybridge-ports/guard-enabled
grep -qx 'restart libertybridge-controller.service' /tmp/actions
test "$(grep '^enable ' /tmp/actions)" = 'enable --now libertybridge-shutdown.service'
reset_state monitor
bash deploy/enable-monitor.sh
test -f /etc/libertybridge-ports/guard-enabled
grep -q '^enable .*libertybridge-controller.service' /tmp/actions
grep -q '^enable .*libertybridge-catalog.path' /tmp/actions
grep -q '^start libertybridge-catalog.timer libertybridge-catalog.path' /tmp/actions
grep -qx 'enable --now libertybridge-upstream.service' /tmp/actions
echo "PASS  Commissioning arms the startup guard only after both workers report"
LAB
