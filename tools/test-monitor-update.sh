#!/bin/bash
# Run as an ordinary user with bubblewrap. Real upload scripts and SQLite,
# simulated transport, service manager and installer in an empty root.
set -euo pipefail
[[ $EUID != 0 && $# == 0 ]] || exit 2
cd "$(dirname "$(realpath "$0")")/.."
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
LIBERTYBRIDGE_DATA="$work" python3 -B -c 'from libertybridge import state; state.init()'
env -i PATH=/usr/bin:/bin LANG=C.UTF-8 bwrap --unshare-all --uid 0 --gid 0 \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --bind "$work" /var/lib/libertybridge \
    --dev /dev --proc /proc --tmpfs /usr/local --tmpfs /usr/sbin --tmpfs /etc --tmpfs /tmp \
    --ro-bind "$PWD/libertybridge" /source/libertybridge \
    --ro-bind "$PWD/tools/upload-portal.sh" /checkout/tools/upload-portal.sh \
    --ro-bind "$PWD/deploy" /source/deploy --chdir /checkout /bin/bash -se <<'LAB'
set -eu -o pipefail
export PATH=/tmp/bin:/usr/bin:/bin
mkdir -p /tmp/bin /etc/libertybridge-ports /etc/libertybridge-crew/current /etc/systemd/system /usr/local/sbin /opt/libertybridge local
cp -r /source/{deploy,libertybridge} .
cp deploy/*.service /etc/systemd/system/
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
    echo "{\"status\":\"ok\",\"mode\":\"${MODE-monitor}\",\"enforcement\":false,\"monitoring\":${LIVE-true}}"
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
exec "$@"
CMD
cp /tmp/bin/runuser /usr/sbin/runuser
cat > /usr/sbin/nft <<'CMD'
#!/bin/bash
[[ $* == '-j list tables' ]] || exit 1
[[ ! -f /tmp/rules ]] || exit 1
echo '{"nftables":[{"metainfo":{}}]}'
CMD
cat > /tmp/bin/systemctl <<'CMD'
#!/bin/bash
if [[ $1 == is-active ]]; then [[ $3 != "${INACTIVE-}" ]]; exit; fi
echo "$@" >>/tmp/actions
if [[ $1 == start || $1 == try-restart ]]; then
    field=capture
    if [[ $1 == try-restart ]]; then field=controller; fi
    if [[ $field != "${STALE-}" ]]; then
        (sleep 1.1; /usr/bin/python3 -IB -c "import sqlite3
db=sqlite3.connect('/var/lib/libertybridge/libertybridge.sqlite3')
db.execute('UPDATE traffic_state SET $field=unixepoch()')
db.commit()") >/dev/null 2>&1 </dev/null &
    fi
fi
CMD
cat > deploy/install.sh <<'CMD'
#!/bin/bash
set -eu
echo "install $*" >>/tmp/actions
test "$1" = --app-only
[[ ! -d local && ! -d tools ]]
[[ ! -e /tmp/fail-install ]] || exit 1
export LIBERTYBRIDGE_DATA=/var/lib/libertybridge
/usr/bin/python3 -B -s -E -c 'from libertybridge import state; state.init()'
CMD
chmod +x /tmp/bin/* /usr/sbin/*
export LIBERTYBRIDGE_DATA=/var/lib/libertybridge
reset_state() {
    : > /tmp/actions
    /usr/bin/python3 -B -s -E - "$1" <<'PY'
import sys
from libertybridge import state
state.init()
with state.database(write=True) as db:
    db.execute("INSERT OR IGNORE INTO policy(category,address,label) VALUES('network','192.168.0.0/24','local')")
    db.execute("UPDATE traffic_state SET requested=?, capture=unixepoch(), controller=unixepoch()", (sys.argv[1],))
PY
}
refresh() { bash tools/upload-portal.sh --monitor-update; }
reset_state monitor
if MODE=preview refresh || MODE=block refresh || LIVE=false refresh; then exit 2; fi
test ! -e /tmp/used-ssh
echo "PASS  Reject preview, block and offline before upload"
if INACTIVE=libertybridge-controller.service refresh; then exit 2; fi
test ! -s /tmp/actions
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
ln -s /usr/bin/true /tmp/bin/sleep
if STALE=capture refresh; then exit 2; fi
rm /tmp/bin/sleep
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
refresh
diff -u /tmp/actions - <<'EXPECTED'
stop libertybridge-monitor.service
install --app-only
start libertybridge-monitor.service
try-restart libertybridge-controller.service
EXPECTED
reset_state monitor
bash tools/upload-portal.sh
grep -qx 'install --app-only' /tmp/actions
test "$(wc -l </tmp/actions)" = 1
echo "PASS  Update and verify running workers only on explicit request"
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
LAB
