#!/bin/bash
# Exercise the Debian pre-up hook in a disposable, loopback-only network.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
cd -- "$(dirname "$(realpath "$0")")/.."
if [[ $# -eq 0 ]]; then
    [[ $EUID != 0 ]] || exit 2
    work=$(mktemp -d)
    trap 'rm -r -- "$work"' EXIT
    unshare --map-root-user --net --mount --propagation private --pid --fork --mount-proc \
        bash tools/test-ports.sh "$work" "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)"
    exit
fi
[[ $$ == 1 && $EUID == 0 && $(readlink /proc/self/ns/net) != "$2" && $(readlink /proc/self/ns/mnt) != "$3" ]]
[[ $(ip -o link | cut -d: -f2) == ' lo' ]]
mount -t sysfs sysfs /sys
export checkout="$PWD"
sed -e 's|^cd /etc/libertybridge-ports$|cd -- "$(dirname "$0")"|' \
    -e 's|^    state=/var/lib/libertybridge-network$|    state=.|' \
    -e 's|^    cd /opt/libertybridge/current |    cd "$checkout" |' \
    deploy/bridge/ports >"$1/ports"
cd "$1"
export IFACE=br-lb
for role in router lan; do
    ip link add "$role" type veth peer name "$role-peer"
    ip link set "$role-peer" up
    ip link set "$role" up
    echo "$role $(cat /sys/class/net/$role/address)" >"$role"
done
bash ports
test -d /sys/class/net/br-lb/brif/router
test ! -e /sys/class/net/br-lb/brif/lan
if bash ports arm-lan 2>/dev/null; then exit 1; fi
ip link set lan-peer down
sleep .2
bash ports arm-lan
test -d /sys/class/net/br-lb/brif/lan
ip link del br-lb
bash ports
test -d /sys/class/net/br-lb/brif/lan
ip link set lan-peer up
sleep .2
bridge link
test "$(cat /sys/class/net/br-lb/bridge/vlan_filtering)" = 0
ip link set dev br-lb type bridge vlan_filtering 1
bash ports
test "$(cat /sys/class/net/br-lb/bridge/vlan_filtering)" = 0
nft list table bridge libertybridge_access | grep -q 'LibertyBridge access v1 startup'
nft delete table bridge libertybridge_access
echo 'PASS  Existing and new bridge both operate without a VLAN allowlist'

# One endpoint in a separate network namespace, the other in the test namespace.
# All pings cross the bridge. No host interfaces or network routes are available.
unshare --net sleep 60 &
peer=$!
for i in {1..100}; do
    [[ $(readlink "/proc/$peer/ns/net") != "$(readlink /proc/self/ns/net)" ]] && break
    sleep 0.02
done
[[ $(readlink "/proc/$peer/ns/net") != "$(readlink /proc/self/ns/net)" ]]
ip link set lan-peer netns "$peer"
other() { nsenter --net="/proc/$peer/ns/net" -- "$@"; }
other ip link set lan-peer up
ip addr add 192.0.2.1/24 dev router-peer
other ip addr add 192.0.2.2/24 dev lan-peer
probe=(ping -n -q -c 2 -i .25 -W 1 -s 1472 -M do)
"${probe[@]}" 192.0.2.2
net=0
for tag in 1 2 77 4094; do
    net=$((net + 1))
    ip link add link router-peer name "up$tag" type vlan id "$tag"
    other ip link add link lan-peer name "down$tag" type vlan id "$tag"
    ip link set "up$tag" up
    other ip link set "down$tag" up
    ip addr add "10.10.$net.1/24" dev "up$tag"
    other ip addr add "10.10.$net.2/24" dev "down$tag"
    other "${probe[@]}" -I "down$tag" "10.10.$net.1"
done
# Distinct tags must stay distinct. A reply means the wire lost its tags.
ip link add link router-peer name isolated-a type vlan id 555
other ip link add link lan-peer name isolated-b type vlan id 556
ip addr add 198.51.100.1/24 dev isolated-a
other ip addr add 198.51.100.2/24 dev isolated-b
ip link set isolated-a up
other ip link set isolated-b up
if ping -n -q -c 1 -W 1 -I isolated-a 198.51.100.2 >/dev/null; then exit 1; fi
echo 'PASS  Full-MTU native, VLANs 1, 2, 77, 4094 and mismatched tags remain separate'

# Observe the exact instant the LAN would become a bridge member.
ip() {
    if [[ $* == "link set dev lan master br-lb" && -f guard-enabled ]]; then
        nft list table bridge libertybridge_access >/dev/null || exit 1
    fi
    command ip "$@"
}
export -f ip
gate() (
    cd "$checkout"
    python3 -B -s -E - "$1" <<'PY'
import sys
from ipaddress import ip_network
from libertybridge import traffic_rules
traffic_rules.apply(sys.argv[1], "lan", "router", (ip_network("10.10.0.0/16"),), (), ())
PY
)
blocked() {
    if ping -n -q -c 1 -W 1 192.0.2.2 >/dev/null; then exit 1; fi
}
touch guard-enabled
ip link del br-lb
bash ports
test -d /sys/class/net/br-lb/brif/lan
[[ $(nft list table bridge libertybridge_access) == *'LibertyBridge access v1 startup'* ]]
blocked
if other ping -n -q -c 1 -W 1 -I down1 10.10.1.1 >/dev/null; then exit 1; fi
gate quota
other ping -n -q -c 1 -W 1 -I down1 10.10.1.1 >/dev/null
installed=$(nft -a list tables)
bash ports
test "$installed" = "$(nft -a list tables)"
[[ $(nft list table bridge libertybridge_access) == *'LibertyBridge access v1 quota'* ]]
echo 'PASS  Startup holds native and tagged traffic until the controller installs its gate'
ip link del br-lb
bash ports
test -d /sys/class/net/br-lb/brif/router
test ! -e /sys/class/net/lan/master
echo 'PASS  A fresh bridge refuses an existing quota table before joining the LAN'
gate monitor
bash ports
test -d /sys/class/net/br-lb/brif/lan
gate monitor
ping -n -q -c 1 -W 1 192.0.2.2 >/dev/null
(cd "$checkout" && python3 -B -s -E -m libertybridge.boot_guard --shutdown)
test -d /sys/class/net/br-lb/brif/router
test ! -e /sys/class/net/lan/master
test -f lan-enabled
nft flush ruleset
blocked
for marker in interfaces-failed.json interfaces-next.json; do
    touch "$marker"
    bash ports
    test -d /sys/class/net/br-lb/brif/router
    test ! -e /sys/class/net/lan/master
    blocked
    rm "$marker"
done
echo 'PASS  Unapplied port changes cannot forward using a stale pair'
echo 'PASS  Monitor shutdown isolates the LAN before a firewall flush and preserves the boot profile'
ip link del br-lb
bash ports
ip addr add 198.18.0.1/24 dev br-lb
other ip addr add 198.18.0.2/24 dev lan-peer
other ping -n -q -c 1 -W 1 198.18.0.1 >/dev/null
if other ping -n -q -c 1 -W 1 -I down1 10.10.1.1 >/dev/null; then exit 1; fi
blocked
echo 'PASS  Management remains reachable with forwarding closed, independent of the database'
gate monitor
ip link del br-lb
nft create table bridge libertybridge_access
bash ports
test -d /sys/class/net/br-lb/brif/router
test ! -e /sys/class/net/lan/master
test -f lan-enabled
bash ports disarm-lan
other ip link set lan-peer down
ip link set lan up
sleep .2
if bash ports arm-lan; then exit 1; fi
test ! -e /sys/class/net/lan/master
nft delete table bridge libertybridge_access
bash ports arm-lan
test -d /sys/class/net/br-lb/brif/lan
[[ $(nft list table bridge libertybridge_access) == *'LibertyBridge access v1 startup'* ]]
echo 'PASS  Unknown gate refuses boot and arming without losing upstream management, then guarded rearm succeeds'
bash ports disarm-lan
test ! -e /sys/class/net/lan/master
test ! -e lan-enabled
ip link del br-lb
echo 'router 00:00:00:00:00:00' >router
if bash ports 2>/dev/null; then exit 1; fi
test ! -e /sys/class/net/br-lb
echo 'PASS  Router only, connected LAN refusal, disconnected arming, restart, disarm and wrong MAC refusal'
