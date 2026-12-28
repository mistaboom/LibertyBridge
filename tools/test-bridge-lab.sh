#!/bin/bash
# Disposable smoke test. No arguments, host interfaces, or persistent netns names.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
if (( $# || EUID != 0 )); then
    echo 'Run as root with no arguments on a disposable Debian lab machine.' >&2
    exit 2
fi
for tool in bash unshare nsenter ip nft ping python3 sleep readlink; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 2; }
done
parent_net=$(readlink /proc/self/ns/net)
parent_mnt=$(readlink /proc/self/ns/mnt)
exec unshare --net --mount --propagation private --pid --fork --kill-child --mount-proc \
    -- bash -s -- "$parent_net" "$parent_mnt" <<'LAB'
set -Eeuo pipefail
die() { echo "FAIL  $*" >&2; exit 1; }
trap 'echo "FAIL  line $LINENO in lab shell, $BASH_COMMAND" >&2' ERR

# No network mutation before all isolation checks pass.
parent_net=$1
lab_net=$(readlink /proc/self/ns/net)
lab_mnt=$(readlink /proc/self/ns/mnt)
[[ $$ == 1 && $lab_net != "$1" && $lab_mnt != "$2" ]] || die 'Namespace isolation failed'
links=$(ip -o link show)
[[ $links == '1: lo:'* && $links != *$'\n'* ]] || die 'Expected only loopback'

declare -A pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

in_host() {
    local name=$1
    shift
    nsenter --net="/proc/${pids[$name]}/ns/net" -- "$@"
}

add_host() {
    local name=$1 id=$2 path child_net i
    unshare --net -- sleep infinity &
    pids[$name]=$!
    path=/proc/${pids[$name]}/ns/net
    for ((i=0; i<100; i++)); do
        child_net=$(readlink "$path")
        [[ $child_net == "$lab_net" ]] || break
        sleep 0.02
    done
    [[ $child_net != "$lab_net" && $child_net != "$parent_net" ]] || die "Cannot isolate $name"
    ip link add "$name" type veth peer name edge
    ip link set edge netns "$path"
    ip link set "$name" master br-lab up
    in_host "$name" ip link set lo up
    in_host "$name" ip link set edge address "02:00:00:00:00:$id" up
    in_host "$name" ip addr add "192.0.2.$id/24" dev edge
    in_host "$name" ip -6 addr add "2001:db8:1::$id/64" dev edge nodad
    if [[ $name == wan ]]; then
        in_host wan ip addr add 198.51.100.1/32 dev edge
        in_host wan ip -6 addr add 2001:db8:2::1/128 dev edge nodad
    else
        in_host "$name" ip route add 198.51.100.1/32 via 192.0.2.10 dev edge
        in_host "$name" ip -6 route add 2001:db8:2::1/128 via 2001:db8:1::10 dev edge
    fi
}

ip link add br-lab type bridge
ip link set br-lab up
add_host wan 10
add_host alice 11
add_host bob 12
add_host infra 13

nft -f - <<'RULES'
table bridge lab {
    set members { type ether_addr; }
    set paused { type ether_addr; }
    quota household { until 9000 bytes; }
    counter alice_up {}
    counter alice_down {}
    counter bob_up {}
    counter bob_down {}
    counter unknown_device {}
    counter paused_device {}
    counter exhausted {}
    counter external_v6 {}

    # Only bill accepted packets. The kernel quota itself can also count a denied attempt.
    chain delivered {
        oifname "wan" ether saddr 02:00:00:00:00:11 counter name "alice_up" accept
        iifname "wan" ether daddr 02:00:00:00:00:11 counter name "alice_down" accept
        oifname "wan" ether saddr 02:00:00:00:00:12 counter name "bob_up" accept
        iifname "wan" ether daddr 02:00:00:00:00:12 counter name "bob_down" accept
        drop
    }

    chain charge {
        quota name "household" jump delivered
        counter name "exhausted" drop
    }

    chain gate {
        type filter hook forward priority 0; policy drop;
        ether type arp accept
        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
        oifname "wan" ip daddr 192.0.2.0/24 accept
        iifname "wan" ip saddr 192.0.2.0/24 accept
        oifname "wan" ip6 daddr 2001:db8:1::/64 accept
        iifname "wan" ip6 saddr 2001:db8:1::/64 accept

        oifname "wan" ether type ip ether saddr @paused counter name "paused_device" drop
        iifname "wan" ether type ip ether daddr @paused counter name "paused_device" drop
        oifname "wan" ether type ip ether saddr 02:00:00:00:00:13 accept
        iifname "wan" ether type ip ether daddr 02:00:00:00:00:13 accept
        oifname "wan" ether type ip ether saddr @members jump charge
        iifname "wan" ether type ip ether daddr @members jump charge

        ip daddr 198.51.100.1 counter name "unknown_device"
        ip6 daddr 2001:db8:2::1 counter name "external_v6"
    }
}
RULES

metric() {
    nft -j list "$1" bridge lab "$2" | python3 -c '
import json, sys
kind, field = sys.argv[1:]
obj, = (row[kind] for row in json.load(sys.stdin)["nftables"] if kind in row)
print(obj[field])
' "$1" "$3"
}
probe() { in_host "$1" ping -n -q -c 1 -W 1 -s 1000 "$2" >/dev/null; }
allow() {
    probe "$1" "$2" || die "Expected $1 to reach $2"
    echo "PASS  $1 reached $2"
}
deny() {
    local before after status=0
    before=$(metric counter "$3" packets)
    probe "$1" "$2" || status=$?
    after=$(metric counter "$3" packets)
    (( status == 1 && after == before + 1 )) || die "Expected $3 to block $1 reaching $2 (ping=$status, counter $before -> $after)"
    echo "PASS  $3 blocked $1 reaching $2"
}

local4=192.0.2.10
remote4=198.51.100.1
allow alice "$local4"
deny alice "$remote4" unknown_device
allow infra "$remote4"
nft 'add element bridge lab members { 02:00:00:00:00:11, 02:00:00:00:00:12 }'
allow alice 2001:db8:1::10
deny alice 2001:db8:2::1 external_v6
allow alice "$remote4"
allow bob "$remote4"
nft 'add element bridge lab paused { 02:00:00:00:00:11 }'
deny alice "$remote4" paused_device
allow alice "$local4"
allow bob "$remote4"
nft 'delete element bridge lab paused { 02:00:00:00:00:11 }'
allow alice "$remote4"

# Four request/reply pairs fit. A ninth 1000-byte payload exceeds 9000 with headers.
alice_up=$(metric counter alice_up bytes)
alice_down=$(metric counter alice_down bytes)
bob_up=$(metric counter bob_up bytes)
bob_down=$(metric counter bob_down bytes)
up=$((alice_up+bob_up))
down=$((alice_down+bob_down))
used=$(metric quota household used)
(( up >= 4000 && down >= 4000 && used == up + down && used < 9000 )) || die 'Accounting mismatch'
echo "PASS  Shared quota charged $up bytes up and $down bytes down"
deny bob "$remote4" exhausted
deny alice "$remote4" exhausted
allow alice "$local4"
allow bob "$local4"
allow infra "$remote4"
for field in alice_up alice_down bob_up bob_down; do
    [[ "$(metric counter "$field" bytes)" == "${!field}" ]] || die "Unexpected charge for $field"
    (( ${!field} >= 2000 )) || die "Missing admitted packets for $field"
done
echo "SAMPLES  $alice_up $alice_down $bob_up $bob_down"
echo 'PASS  Bridge smoke test complete'
LAB
