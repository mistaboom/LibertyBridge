"""Passive IP byte counters for a commissioned two-port bridge.

Each cycle has a separate group of dynamic counters. The nftables time match
switches groups even if a worker is asleep at the cutoff. Rebuilding the access
gate never resets this table. Only the controller reads or changes kernel objects.
"""

import hashlib
import json
import re
import secrets
import time
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import collapse_addresses, ip_address, ip_network
from types import MappingProxyType

from . import traffic_rules
from .network import canonical_mac, local_prefixes
from .portal_vlan import interface
from .traffic_rules import FRAME_TAGS, attachment_key, frame_match

TABLE = "libertybridge_accounting"
_OWNER = "LibertyBridge accounting v1"
_FAMILY = f"bridge {TABLE}"
_LIMIT = 4096  # per direction, address family and native/tagged group
_GRACE = 300  # seconds for the ledger to collect the final, inactive snapshot
_MAX_GROUPS = 8
_PROTOCOLS = {4: "ip", 6: "ip6"}
_INVALID_SNAPSHOT = (AttributeError, IndexError, KeyError, OverflowError, TypeError, ValueError)
_SKIP = {
    4: ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3"),
    6: ("::/96", "::ffff:0:0/96", "fe80::/10", "ff00::/8"),
}


@dataclass(frozen=True, slots=True)
class Snapshot:
    generation: str
    start: datetime
    readings: Mapping[tuple[int, str, str], tuple[int, int]]
    overflow: bool = False
    unattributed: tuple[int, int] = (0, 0)

    def __post_init__(self):
        object.__setattr__(self, "readings", MappingProxyType(dict(self.readings)))


def _timestamp(stamp):
    if stamp.utcoffset() is None or stamp.microsecond or stamp.timestamp() < 0:
        raise ValueError("Billing cutoffs require timezone-aware whole seconds")
    return int(stamp.timestamp())


def _set_names(generation):
    for direction in ("u", "d"):
        for v in _PROTOCOLS:
            for tagged in (False, True):
                yield direction, v, tagged, f"{direction}{v}{'t' if tagged else 'n'}_{generation}"


def _new(generation, start):
    """A failed dynamic update skips the rest of its rule, including return.

    Only that packet reaches the matching overflow counter. Comparing two
    non-atomic counter dumps would flag healthy traffic under load.
    """
    for direction in ("u", "d"):
        yield f'create chain {_FAMILY} {direction}_{generation} {{ comment "{start}"; }}'
    for direction, v, tagged, name in _set_names(generation):
        chain = f"{direction}_{generation}"
        protocol = _PROTOCOLS[v]
        field = "saddr" if direction == "u" else "daddr"
        key = attachment_key(tagged, protocol, field)
        yield (
            f"create set {_FAMILY} {name} {{ typeof {key}; flags dynamic; "
            f"counter; size {_LIMIT}; }}"
        )
        for tag in FRAME_TAGS[1:] if tagged else FRAME_TAGS[:1]:
            match = f"add rule {_FAMILY} {chain} {frame_match(tag, protocol)}"
            yield f"{match} update @{name} {{ {key} }} return"
            yield f"{match} counter return"


def _discard(generation):
    for direction in ("u", "d", "r"):
        yield f"delete chain {_FAMILY} {direction}_{generation}"
    for _, _, _, name in _set_names(generation):
        yield f"delete set {_FAMILY} {name}"


def _cidrs(addresses):
    return "{ " + ", ".join(map(str, collapse_addresses(addresses))) + " }"


def _filters(ports, networks, current, following, cutoff):
    """Match only forwarded unicast traffic. The access gate runs at priority 0."""
    lan, router = interface(ports.lan), interface(ports.router)
    if lan == router:
        raise ValueError("Two different bridge ports are required")
    zero = bytes(6).hex(":")
    group_bit = (1 << 40).to_bytes(6, "big").hex(":")
    macs = {zero}
    macs.update(canonical_mac(m).lower() for m in (*ports.macs, ports.bridge_mac) if m)
    for field in ("saddr", "daddr"):
        yield f"ether {field} & {group_bit} != {zero} return"
        yield f"ether {field} {{ {', '.join(sorted(macs))} }} return"

    # A two-port verdict map selects the direction and also verifies both
    # bridge ports. Always test the kernel clock before the default bank.
    def directions(bank):
        return (
            f'iifname . oifname vmap {{ "{lan}" . "{router}" : goto u_{bank}, '
            f'"{router}" . "{lan}" : goto d_{bank} }}'
        )

    prefixes = {}
    for v in _PROTOCOLS:
        skip = list(map(ip_network, _SKIP[v]))
        local = skip + list(local_prefixes(v, networks))
        client = skip + ([ip_network(ports.address)] if v == 4 else [])
        prefixes[v] = _cidrs(client), _cidrs(local)
    # Dispatch as soon as the exclusions for this frame have been checked.
    # Native IP no longer traverses either VLAN protocol's address checks.
    for tag in FRAME_TAGS:
        if tag:
            yield f"ether type {tag} vlan id 4095 return"
        for v, protocol in _PROTOCOLS.items():
            frame = frame_match(tag, protocol)
            if v == 6:
                yield (
                    f"{frame} ip6 hoplimit 255 meta l4proto ipv6-icmp "
                    "icmpv6 type { 133, 134, 135, 136, 137 } return"
                )
            client, local = prefixes[v]
            for port, near, far in ((lan, "saddr", "daddr"), (router, "daddr", "saddr")):
                match = f'{frame} iifname "{port}" {protocol}'
                yield f"{match} {near} {client} return"
                yield f"{match} {far} {local} return"
            yield f"{frame} meta time >= {cutoff} {directions(following)}"
            yield f"{frame} {directions(current)}"


def _dispatch(ports, networks, current, following, cutoff):
    filters = list(_filters(ports, networks, current, following, cutoff))
    digest = hashlib.sha256("\n".join(filters).encode()).hexdigest()[:32]
    fingerprint = f"{len(filters)} {digest}"
    return fingerprint, [
        (
            f"create chain {_FAMILY} forward {{ type filter hook forward priority 100; "
            f'policy accept; comment "{fingerprint}"; }}'
        ),
        *(f"add rule {_FAMILY} forward {rule}" for rule in filters),
    ]


def _number(value):
    if type(value) is not int or value < 0:
        raise ValueError
    return value


def _snapshot(generation, chains, sets, rules):
    stamp = int(chains[f"u_{generation}"]["comment"])
    if stamp != int(chains[f"d_{generation}"]["comment"]):
        raise ValueError
    totals = defaultdict(lambda: [0, 0])
    for direction, version, tagged, name in _set_names(generation):
        data = sets[name]
        if "dynamic" not in data["flags"] or data["size"] > _LIMIT:
            raise ValueError
        for element in data.get("elem", ()):
            record = element["elem"]
            values = record["val"]["concat"]
            if tagged:
                vlan, mac, address = values
                if _number(vlan) > 4094:
                    raise ValueError
            else:
                vlan = 0
                mac, address = values
            ip = ip_address(address)
            if ip.version != version:
                raise ValueError
            key = vlan, canonical_mac(mac).lower(), str(ip)
            totals[key][direction == "d"] += _number(record["counter"]["bytes"])
    overflow = False
    unattributed = [0, 0]
    for direction in ("u", "d"):
        checks = rules[f"{direction}_{generation}"]
        if len(checks) != 2 * len(FRAME_TAGS) * len(_PROTOCOLS):
            raise ValueError
        for update, check in zip(checks[::2], checks[1::2]):
            if update[-2]["set"]["op"] != "update" or "return" not in update[-1]:
                raise ValueError
            overflow |= _number(check[-2]["counter"]["packets"]) > 0
            unattributed[direction == "d"] += _number(check[-2]["counter"]["bytes"])
    return Snapshot(
        generation,
        datetime.fromtimestamp(stamp, UTC),
        {key: tuple(pair) for key, pair in totals.items()},
        overflow,
        tuple(unattributed),
    )


def _read():
    """Refuse unknown ownership before inspecting identities or changing rules."""
    inventory = json.loads(traffic_rules._nft("-j", "list", "tables"))["nftables"]
    if not isinstance(inventory, list) or not inventory:
        raise ValueError
    ours = [
        row["table"]
        for row in inventory
        if "table" in row and row["table"]["family"] == "bridge" and row["table"]["name"] == TABLE
    ]
    if not ours:
        return None, {}, {}
    if len(ours) != 1 or ours[0].get("comment") != _OWNER:
        raise RuntimeError("Cannot verify accounting table ownership")
    rows = json.loads(traffic_rules._nft("-j", "list", "table", "bridge", TABLE))["nftables"]
    if [r["table"] for r in rows if "table" in r] != ours:
        raise RuntimeError("Accounting table changed during inspection")
    chains = {r["chain"]["name"]: r["chain"] for r in rows if "chain" in r}
    sets = {r["set"]["name"]: r["set"] for r in rows if "set" in r}
    rules = defaultdict(list)
    for row in rows:
        if "rule" in row:
            rule = row["rule"]
            rules[rule["chain"]].append(rule["expr"])
    forward = chains.pop("forward")
    if (
        forward["hook"] != "forward"
        or forward["prio"] != 100
        or forward["policy"] != "accept"
        or len(rules["forward"]) != int(forward["comment"].split()[0])
    ):
        raise ValueError
    if not all(re.fullmatch("[udr]_[a-f0-9]{32}", name) for name in chains):
        raise ValueError
    generations = {name[2:] for name in chains}
    if not 2 <= len(generations) <= _MAX_GROUPS or len(sets) != len(generations) * 8:
        raise ValueError
    retired = {
        name[2:]: int(row["comment"]) for name, row in chains.items() if name.startswith("r_")
    }
    groups = {key: _snapshot(key, chains, sets, rules) for key in generations}
    return forward["comment"], groups, retired


def _visible(groups, end):
    """Skip only unused future counters. The kernel can cross a cutoff during a read."""
    visible = (g for g in groups.values() if g.start != end or g.readings or g.overflow)
    return tuple(sorted(visible, key=lambda g: (g.start, g.generation)))


def final_sample(end):
    """Read existing banks after isolation. Never install, rotate or retire rules here."""
    try:
        _, groups, _ = _read()
        return _visible(groups, end)
    except _INVALID_SNAPSHOT:
        raise RuntimeError("Invalid accounting counter snapshot") from None


def sample(ports, networks, start, end):
    """Install or refresh passive accounting and return cumulative counters.

    Every generation with traffic remains visible until its final retirement.
    A full or failed dynamic set rotates to a fresh generation. The overflow
    flag stays on the old snapshot for the five-minute drain interval. Missed
    attachments retain aggregate byte counts. A reboot starts fresh generations.
    """
    left, right = _timestamp(start), _timestamp(end)
    if left >= right:
        raise ValueError("Invalid billing window")
    try:
        previous, groups, retired = _read()
        commands = []
        if previous is None:
            commands.append(f'create table {_FAMILY} {{ comment "{_OWNER}"; }}')
        # Kernel tables and the monotonic clock share the host's boot
        # lifetime. NTP adjustments cannot retire a final sample early.
        now = int(time.monotonic())
        active = {
            _timestamp(group.start): key
            for key, group in groups.items()
            if key not in retired and not group.overflow
        }
        selected = []
        for cutoff in (left, right):
            key = active.get(cutoff)
            if key is None:
                key = secrets.token_hex(16)
                commands.extend(_new(key, cutoff))
            selected.append(key)
        fingerprint, dispatch = _dispatch(ports, tuple(networks), *selected, right)
        if fingerprint != previous:
            if previous is not None:
                commands.append(f"delete chain {_FAMILY} forward")
            commands.extend(dispatch)
        # Keep a stable final sample after a rules change. The previous
        # non-atomic dump could have raced with the last forwarded packets.
        retained = 2
        for key in groups.keys() - set(selected):
            if key not in retired:
                commands.append(f'create chain {_FAMILY} r_{key} {{ comment "{now}"; }}')
            elif now - retired[key] >= _GRACE:
                commands.extend(_discard(key))
                continue
            retained += 1
        if retained > _MAX_GROUPS:
            raise RuntimeError("Too many accounting generations pending retirement")
        if commands:
            traffic_rules._nft("-f", "-", data="\n".join(commands) + "\n")
            installed, groups, retired = _read()
            if installed != fingerprint or any(
                key not in groups or key in retired for key in selected
            ):
                raise RuntimeError("Could not verify installed accounting counters")
        return _visible(groups, end)
    except _INVALID_SNAPSHOT:
        raise RuntimeError("Invalid accounting counter snapshot") from None
