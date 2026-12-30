"""Kernel byte reconciliation on a private bridge created by tools.bridge_lab."""

import sys
import time
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from types import SimpleNamespace
from unittest.mock import patch

from libertybridge import kernel_counters as counters
from libertybridge import traffic_rules as gate
from tools.bridge_lab import Lab, run
from tools.traffic_rules_lab import MAC, TAGS, addr, configure, probe

PRIVATE = ip_network("10.8.0.0/24")
PORTS = SimpleNamespace(
    lan="lan", router="router", address=str(PRIVATE[10]), macs=(), bridge_mac=""
)
DAY = timedelta(days=1)


def _check(condition, message):
    if not condition:
        raise RuntimeError(message)


def _ping(lab, address, size):
    run(*lab.nodes["lan"], "ping", "-q", "-n", "-c1", f"-s{size}", "-W0.25", address)


def _test(lab):
    configure(lab)
    now = datetime.now(UTC).replace(microsecond=0)
    start = now - DAY
    end = now + DAY
    local = tuple(ip_network(addr(tag, version, 2)) for tag in TAGS for version in (4, 6))
    table = ("table", "bridge", counters.TABLE)

    def read(networks=local):
        return counters.sample(PORTS, networks, start, end)

    run("nft", "create", *table)
    try:
        read()
    except RuntimeError as exc:
        _check("ownership" in str(exc), "Expected refusal of foreign table")
    else:
        raise RuntimeError("Foreign table accepted")
    run("nft", "list", *table)
    run("nft", "delete", *table)
    run("nft", "create", "table", "bridge", "other")
    (initial,) = read()
    expected = {}
    for tag in TAGS:
        for version, size in ((4, 84), (6, 104)):
            probe(lab, tag, version, 2, True)
            probe(lab, tag, version, 3, True)
            key = tag, MAC, str(ip_address(addr(tag, version, 1)))
            expected[key] = (size, size)
    (actual,) = read()
    _check(
        actual.generation == initial.generation and actual.readings == expected,
        "Native/tagged measurements disagree with IP totals",
    )
    for node, i in (("lan", 1), ("router", 2)):
        lab.ip(node, "addr", "add", f"{PRIVATE[i]}/24", "dev", "edge")
        lab.ip(node, "addr", "add", f"fd00:1::{i}/64", "dev", "edge", "nodad")
    for address in (str(PRIVATE[2]), "fd00:1::2"):
        _ping(lab, address, 100)
    _check(read() == (actual,), "Private IPv4 or local IPv6 billed")
    print("PASS  Native and tagged IPv4/IPv6 in both directions, local exclusions and ownership")

    gate.apply("block", "lan", "router", local, (), ())
    probe(lab, 2, 4, 3, False)
    gate.apply("quota", "lan", "router", local, (), ())
    probe(lab, 0, 6, 3, False)
    _check(read() == (actual,), "Denied traffic increased counters")
    key = 2, MAC, addr(2, 4, 1)
    for _ in range(2):
        gate.apply("quota", "lan", "router", local, (key,), ())
        probe(lab, 2, 4, 3, True)
    gate.apply("monitor", "lan", "router", (), (), ())
    (updated,) = read((*local, ip_network(addr(2, 4, 3))))
    expected[key] = (252, 252)
    _check(
        updated.generation == initial.generation and updated.readings == expected,
        "Access gate or prefix update lost or duplicated usage",
    )
    probe(lab, 2, 4, 3, True)
    _check(read() == (updated,), "Updated prefix did not stop local billing")
    print("PASS  Only forwarded packets accrue across gate renewals and prefix edits")

    # Change the cutoff, then take no samples while the kernel switches groups.
    end = datetime.now(UTC).replace(microsecond=0) + timedelta(seconds=2)
    read()
    for tag in (0, 2):
        _ping(lab, addr(tag, 4, 3), 0)
    time.sleep(max(0, end.timestamp() + 0.1 - time.time()))
    for tag in (0, 2):
        _ping(lab, addr(tag, 4, 3), 3)
    start, end = end, end + DAY
    snapshots = read()
    original = next(row for row in snapshots if row.generation == initial.generation)
    current = next(row for row in snapshots if row.start == start)
    for tag in (0, 2):
        key = tag, MAC, addr(tag, 4, 1)
        _check(
            original.readings[key] == tuple(x + 28 for x in expected[key]),
            "Cutoff missed old bytes",
        )
        _check(current.readings[key] == (31, 31), "Cutoff missed new bytes")
    with patch.object(counters, "_GRACE", 0):
        _check(read() == (current,), "Retirement disturbed the current generation")
    print("PASS  Kernel clock split 28-byte and 31-byte IP probes across a live cutoff")

    # Simulate loss of the table and force a tiny capacity only in this lab.
    run("nft", "delete", *table)
    with patch.object(counters, "_LIMIT", 1):
        (fresh,) = read()
        _check(
            fresh.generation != current.generation and not fresh.readings, "Generation was reused"
        )
        probe(lab, 2, 4, 3, True)
        probe(lab, 77, 4, 3, True)
        batch = read()
        overflow = [s for s in batch if s.overflow]
        _check(len(batch) == 2 and len(overflow) == 1, "Overflow undetected")
        _check(overflow[0].unattributed == (84, 84), "Unassigned overflow traffic lost")
        probe(lab, 77, 4, 3, True)
        with patch.object(counters, "_GRACE", 0):
            (recovered,) = read()
        _check(
            recovered.readings == {(77, MAC, addr(77, 4, 1)): (84, 84)} and not recovered.overflow,
            "Fresh accounting could not resume",
        )
    run("nft", "list", "table", "bridge", "other")
    print("PASS  Overflow attribution, automatic rotation, generation replacement and recovery")


if __name__ == "__main__":
    lab = Lab(sys.argv[1:])
    try:
        _test(lab)
    finally:
        lab.close()
