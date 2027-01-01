#!/bin/bash
# Real staged install and preview upgrade in a disposable network namespace.
# Debian packages must already be installed on the test host. Only the package
# manager, service supervisor and account commands are simulated.
set -euo pipefail
[[ $EUID != 0 && $# == 0 ]] || exit 2
cd "$(dirname "$(realpath "$0")")/.."
# Docker masks individual proc entries. Reuse only the disposable container's
# read-only process view when a nested proc mount is unavailable.
proc=(--proc /proc)
if [[ -f /.dockerenv ]]; then proc=(--ro-bind /proc /proc); fi
env -i PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/bin LANG=C.UTF-8 bwrap \
    --unshare-all --uid 0 --gid 0 --die-with-parent \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --tmpfs /usr/local/sbin --tmpfs /usr/sbin --dev /dev "${proc[@]}" \
    --dir /run/systemd/system --dir /etc/systemd/system --dir /tmp --dir /stage \
    --ro-bind "$PWD/deploy" /source/deploy --ro-bind "$PWD/libertybridge" /source/libertybridge \
    --chdir /stage /bin/bash -se <<'LAB'
set -eu -o pipefail
umask 022
chmod 0700 /stage
cp -r /source/{deploy,libertybridge} .
chmod -R go-w .
mkdir -p /etc/network /var/lib
cp /usr/lib/os-release /etc/os-release
echo 'iface lan0 inet dhcp' >/etc/network/interfaces
echo 'nameserver 192.0.2.1' >/etc/resolv.conf
sha256sum /etc/{network/interfaces,resolv.conf} >/tmp/network
echo 'root:x:0:0:root:/root:/bin/bash' >/etc/passwd
echo 'root:x:0:' >/etc/group
cat >/usr/sbin/useradd <<'FAKE'
#!/bin/bash
echo 'libertybridge:x:120:120::/var/lib/libertybridge:/usr/sbin/nologin' >>/etc/passwd
echo 'libertybridge:x:120:' >>/etc/group
FAKE
cat >/usr/sbin/runuser <<'FAKE'
#!/bin/bash
[[ $1 == -u && $2 == libertybridge && $3 == -- ]] || exit 1
shift 3
exec "$@"
FAKE
# A single-ID user namespace cannot chown files to the simulated service user.
cat >/usr/local/sbin/install <<'FAKE'
#!/bin/bash
if [[ $* == '-d -m 0750 -o libertybridge -g libertybridge /var/lib/libertybridge-policy-requests' ]]; then
    exec /usr/bin/install -d -m 0750 "${!#}"
fi
exec /usr/bin/install "$@"
FAKE
cat >/usr/local/sbin/apt-get <<'FAKE'
#!/bin/bash
echo "$*" >>/tmp/packages
FAKE
cat >/usr/local/sbin/dpkg <<'FAKE'
#!/bin/bash
if [[ $* == --print-architecture ]]; then cat /tmp/architecture; exit; fi
exec /usr/bin/dpkg "$@"
FAKE
cat >/usr/local/sbin/systemctl <<'FAKE'
#!/bin/bash
set -eu
case "$1" in
    is-active) exit 0 ;;
    is-enabled)
        if [[ ${!#} == libertybridge-interfaces.service ]]; then
            test -e /tmp/interfaces-enabled
        else
            test -e /tmp/socket-enabled
        fi
        exit ;;
    show)
        if [[ $2 == --property=ActiveState ]]; then echo inactive
        elif [[ -e /tmp/enabled ]]; then echo enabled
        else echo disabled
        fi
        exit ;;
esac
echo "$*" >> /tmp/actions
if [[ $* == 'enable --now libertybridge-update.socket' ]]; then
    touch /tmp/socket-enabled
elif [[ $* == *libertybridge-interfaces.service* ]]; then
    [[ $1 == enable && $* != *--now* ]]
    touch /tmp/interfaces-enabled
elif [[ $* == 'restart libertybridge.service' ]]; then
    if [[ -e /tmp/pid ]]; then kill "$(cat /tmp/pid)"; sleep .5; fi
    cd /opt/libertybridge/current
    export LIBERTYBRIDGE_DATA=/var/lib/libertybridge
    /usr/bin/python3 -B -s -E -m uvicorn libertybridge.web:app --host 127.0.0.1 --port 8787 \
        </dev/null >/tmp/portal.log 2>&1 6>&- 7>&- 9>&- &
    echo "$!" >/tmp/pid
fi
FAKE
chmod 0755 /usr/{local/,}sbin/*
trap 'test ! -s /tmp/portal.log || cat /tmp/portal.log' ERR
setup() { /bin/bash deploy/setup.sh </dev/null; }
update() { LB_EXPECTED_MODE=preview /bin/bash deploy/apply-release.sh </dev/null; }
db() {
    LIBERTYBRIDGE_DATA=/var/lib/libertybridge /usr/bin/python3 -B -s -E -c \
        "from libertybridge import state
with state.database(write=True) as db:
    $1"
}

# Only the prebuilt module for the reported architecture should be installed.
reader=libertybridge/_packet_reader.abi3.so
for arch in amd64 arm64; do
    mkdir -p "deploy/$arch"
    printf '%s' "$arch" >"deploy/$arch/${reader##*/}"
done
touch libertybridge/unrelated.so
echo riscv64 >/tmp/architecture
sed -i 's/^__version__ = .*/__version__ = "0.0.1"/' libertybridge/__init__.py
setup
test ! -e "/opt/libertybridge/current/$reader"
grep -q 'python3-fastapi' /tmp/packages
grep -q 'nftables' /tmp/packages
test -e /tmp/socket-enabled
test -e /tmp/interfaces-enabled
network=/etc/systemd/system/libertybridge-network@.service
boot=/etc/systemd/system/libertybridge-interfaces.service
cmp deploy/libertybridge-network@.service "$network"
cmp deploy/libertybridge-interfaces.service "$boot"
cmp deploy/libertybridge-shutdown.service /etc/systemd/system/libertybridge-shutdown.service
test ! -e /opt/libertybridge/shutdown
grep -qx 'CapabilityBoundingSet=' "$boot"
grep -qx 'RefuseManualStart=yes' "$boot"
grep -qx 'ConditionPathExists=/var/lib/libertybridge-network/interfaces-next.json' "$boot"
grep -qx 'ReadWritePaths=/etc/network/interfaces /etc/resolv.conf' "$network"
key=/etc/libertybridge-updates/release-signing.pub
socket=/etc/systemd/system/libertybridge-update.socket
updater=/etc/systemd/system/libertybridge-update@.service
cmp deploy/release-signing.pub "$key"
cmp deploy/libertybridge-update.socket "$socket"
cmp deploy/libertybridge-update@.service "$updater"
if grep -Eq '^User=' "$updater"; then exit 2; fi
grep -qx 'NoNewPrivileges=yes' "$updater"
test ! -e /etc/libertybridge-ports
test ! -e /etc/libertybridge-crew
test "$(stat -c %a /var/lib/libertybridge-policy-requests)" = 750
for unit in libertybridge{,-crew}.service; do
    cmp deploy/policy-requests.conf "/etc/systemd/system/$unit.d/policy-requests.conf"
done
cmp deploy/libertybridge-catalog.path /etc/systemd/system/libertybridge-catalog.path
cmp deploy/libertybridge-upstream.service /etc/systemd/system/libertybridge-upstream.service
if grep -E 'monitor|controller|crew|redirect|shutdown|upstream' /tmp/actions; then exit 2; fi
sha256sum -c /tmp/network
echo 'PASS  A clean Debian setup installs the portal and updater without changing networking'

# Recreate the stock 0.16.0 and 0.17.0 unit. Preflight must leave it in place.
sed '/^Type=exec$/a User=root' deploy/libertybridge-update@.service >/tmp/old-updater
cp /tmp/old-updater "$updater"
: >/tmp/actions
bash deploy/install-updater.sh --check
cmp /tmp/old-updater "$updater"
test ! -s /tmp/actions
chmod 0666 "$updater"
if bash deploy/install-updater.sh --install; then exit 2; fi
chmod 0644 "$updater"
echo '# customized' >>"$updater"
if bash deploy/install-updater.sh --install; then exit 2; fi
grep -qx '# customized' "$updater"
test ! -s /tmp/actions
cp /tmp/old-updater "$updater"
bash deploy/install-updater.sh --install
cmp deploy/libertybridge-update@.service "$updater"
bash deploy/install-updater.sh --install
test "$(cat /tmp/actions)" = daemon-reload
echo 'PASS  Upgrade only the original updater service and reload once'

dir=/opt/libertybridge
original=$(readlink "$dir/current")
cp /source/libertybridge/__init__.py libertybridge/__init__.py
: >/tmp/actions
: >/tmp/packages
if bash deploy/install.sh || LB_EXPECTED_MODE=monitor setup; then exit 2; fi
echo '# modified' >>"$key"
if update; then exit 2; fi
grep -q modified "$key"
cp deploy/release-signing.pub "$key"
touch /tmp/enabled
if update; then exit 2; fi
rm /tmp/enabled
mkdir /etc/libertybridge-ports
if update; then exit 2; fi
rmdir /etc/libertybridge-ports
db 'db.execute("UPDATE traffic_state SET capture=1")'
if update || setup; then exit 2; fi
db 'db.execute("UPDATE traffic_state SET capture=0")'
test "$(readlink "$dir/current")" = "$original"
test ! -s /tmp/actions
echo 'PASS  Reject mismatched keys, changed modes and incomplete bridges before replacement'

# Simulate a previous release, including edited files which must survive a
# refused update. The network activation unit is only enabled for future boots.
sed 's/^RestrictAddressFamilies=.*/RestrictAddressFamilies=AF_UNIX/' "$network" >/tmp/old-network
cp /tmp/old-network "$network"
echo '# customized' >>"$boot"
if update; then exit 2; fi
grep -qx '# customized' "$boot"
cmp /tmp/old-network "$network"
rm "$boot" /tmp/interfaces-enabled
echo '# customized' >>"$network"
if update; then exit 2; fi
grep -qx '# customized' "$network"
test ! -e "$boot"
test ! -s /tmp/actions
test "$(readlink "$dir/current")" = "$original"
cp /tmp/old-network "$network"
bash deploy/install-updater.sh --check-network
test ! -e "$boot"
cmp /tmp/old-network "$network"
echo 'PASS  Preserve customized network units and preflight stock migration without writes'

# Adopt a deployment predating the updater. Retain local settings, then update
# again with a configured updater without re-installing its service or key.
rm "$socket" "$key" "$updater" /tmp/socket-enabled
db "db.execute(\"UPDATE settings SET vessel='Test Cutter'\")"
echo 'iface lan0 inet static' >/etc/network/interfaces
mkdir /etc/libertybridge-crew
echo 'LB_INTERFACE=lan0' >/etc/libertybridge-crew/lan.env
sha256sum /etc/{network/interfaces,resolv.conf,libertybridge-crew/lan.env} >/tmp/network
echo amd64 >/tmp/architecture
setup
cmp "deploy/amd64/${reader##*/}" "$dir/current/$reader"
test "$(stat -c %a "$dir/current/$reader")" = 644
test ! -e "$dir/current/libertybridge/unrelated.so"
test -s /var/lib/libertybridge/snapshots/*.sqlite3
test "$(readlink "$dir/previous")" = "$original"
grep -qx '__version__ = "0.0.1"' "$dir/previous/libertybridge/__init__.py"
cmp libertybridge/__init__.py "$dir/current/libertybridge/__init__.py"
test -e /tmp/socket-enabled
cmp deploy/release-signing.pub "$key"
cmp deploy/libertybridge-update.socket "$socket"
cmp deploy/libertybridge-network@.service "$network"
cmp deploy/libertybridge-interfaces.service "$boot"
test -e /tmp/interfaces-enabled
grep -qx 'enable libertybridge-interfaces.service' /tmp/actions
: >/tmp/actions
echo arm64 >/tmp/architecture
update
cmp "deploy/arm64/${reader##*/}" "$dir/current/$reader"
test "$(stat -c %a "$dir/current/$reader")" = 644
: >/tmp/actions
rm "deploy/amd64/${reader##*/}" "deploy/arm64/${reader##*/}"
update
test ! -e "$dir/current/$reader"
echo 'PASS  Select amd64 or arm64 only when available and drop stale binaries'
db 'assert state.config(db)["vessel"] == "Test Cutter"'
test "$(cat /tmp/actions)" = 'restart libertybridge.service'
test ! -s /tmp/packages
sha256sum -c /tmp/network
echo 'PASS  Existing portal adoption and subsequent preview upgrade preserve static settings and data'
LAB
