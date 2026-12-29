"""Build and decode rules for the fixed virtual bridge ports. No operating system calls."""

import re
from ipaddress import ip_address, ip_network

from libertybridge.engine import Reading
from libertybridge.grants import Policy
from libertybridge.network import canonical_mac, canonical_network

TABLE = "lb_test"
FAMILY = f"bridge {TABLE}"
DIAGNOSTICS = ("blocked", "quota_drop", "v6_drop", "igmp_drop", "held", "local")
DIRECTIONS = ("up", "down")
BATCH = 32


def _name(token):
    if not isinstance(token, str) or not re.fullmatch("[a-f0-9]{32}", token):
        raise ValueError("Invalid rules generation")
    return "generation_" + token


def _member(mac, peers, chain):
    if canonical_mac(mac) != mac or mac not in peers:
        raise ValueError("Unobserved network identity")
    ip = ip_address(peers[mac])
    if ip.version != 4:
        raise ValueError("Only IPv4 is metered in the lab")
    return f"add element {FAMILY} members {{ {mac} . {ip} : goto {chain} }}"


def _admit(chain, quota=""):
    # A common named quota is checked before any per-device delivery counter.
    return [
        f'add rule {FAMILY} {chain} iifname "{port}" {quota}counter name "{chain}_{direction}" accept'
        for port, direction in zip(("lan", "wan"), DIRECTIONS)
    ]


def compile_policy(
    generation: str, policy: Policy, peers: dict[str, str], *, replace: bool
) -> list[str]:
    """Build bounded transactions. The new lease remains empty through every batch."""
    names = [_name(generation), "infra_up", "infra_down", *DIAGNOSTICS]
    lines = [f"delete table {FAMILY}"] if replace else []
    lines.append(f"table {FAMILY} {{")
    lines.extend(f"counter {name} {{}}" for name in names)
    lines += [
        "set lease { type ifname; flags timeout; timeout 15s; }",
        "map members { type ether_addr . ipv4_addr : verdict; }",
        "chain infra {}",
        "chain gate {",
        "type filter hook forward priority 0; policy drop;",
        "ether type arp accept",
        "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept",
    ]
    for value in policy.networks:
        net = ip_network(canonical_network(value))
        family = "ip" if net.version == 4 else "ip6"
        for port, direction in (("lan", "daddr"), ("wan", "saddr")):
            lines.append(f'iifname "{port}" {family} {direction} {net} counter name "local" accept')
    lines += [
        'ether type ip6 counter name "v6_drop" drop',
        'iifname != @lease counter name "held" drop',
        'iifname "lan" oifname "wan" ether saddr . ip saddr vmap @members',
        'iifname "wan" oifname "lan" ether daddr . ip daddr vmap @members',
        # Linux may send unsolicited multicast membership reports as virtual
        # links come up. Keep rejecting unmatched IGMP, with its own diagnostic.
        'ip protocol igmp ip daddr 224.0.0.0/4 counter name "igmp_drop" drop',
        'counter name "blocked" drop',
        "}",
        "}",
        *_admit("infra"),
    ]
    batches = ["\n".join(lines) + "\n"]
    entries = []
    seen = set()
    for mac in policy.infrastructure:
        if mac in seen:
            raise ValueError("Duplicate infrastructure device")
        seen.add(mac)
        entries.append([_member(mac, peers, "infra")])
    devices = set()
    pools = {}
    for d in policy.devices:
        if not all(type(i) is int and 0 < i < 2**63 for i in (d.person, d.device)):
            raise ValueError("Invalid device or person")
        if d.mac in seen or d.device in devices:
            raise ValueError("Ambiguous network device")
        seen.add(d.mac)
        devices.add(d.device)
        if d.remaining is not None and (
            type(d.remaining) is not int or not 0 <= d.remaining < 2**63
        ):
            raise ValueError("Invalid quota")
        chain = f"d{d.device}"
        rules = [f"add chain {FAMILY} {chain}"]
        if d.person not in pools and d.remaining:
            rules.append(f"add quota {FAMILY} p{d.person} {{ until {d.remaining} bytes; }}")
        if pools.setdefault(d.person, d.remaining) != d.remaining:
            raise ValueError("Conflicting remaining bytes for one person")
        rules.extend(f"add counter {FAMILY} {chain}_{direction}" for direction in DIRECTIONS)
        if d.remaining != 0:
            quota = "" if d.remaining is None else f'quota name "p{d.person}" '
            rules.extend(_admit(chain, quota))
        if d.remaining is not None:
            rules.append(f'add rule {FAMILY} {chain} counter name "quota_drop" drop')
        rules.append(_member(d.mac, peers, chain))
        entries.append(rules)
    for start in range(0, len(entries), BATCH):
        batches.append(
            "\n".join(rule for entry in entries[start : start + BATCH] for rule in entry) + "\n"
        )
    return batches


def counters(document):
    """Reject incomplete or mixed named counters in an nft JSON table dump."""
    devices, values, packets = set(), {}, {}
    generation = None
    for entry in document["nftables"]:
        if "counter" not in entry:
            continue
        row = entry["counter"]
        name = row["name"]
        if row["family"] != "bridge" or row["table"] != TABLE or name in values:
            raise ValueError("Unexpected or duplicate counters")
        if any(type(row[k]) is not int or row[k] < 0 for k in ("bytes", "packets")):
            raise ValueError("Invalid counter data")
        values[name], packets[name] = row["bytes"], row["packets"]
        if name.startswith("generation_") and generation is None:
            generation = name.removeprefix("generation_")
            _name(generation)
        elif m := re.fullmatch(r"d([1-9][0-9]*)_(up|down)", name):
            devices.add(int(m[1]))
        elif name not in (*DIAGNOSTICS, "infra_up", "infra_down"):
            raise ValueError("Unknown named counter")
    if not generation or not set(DIAGNOSTICS).issubset(values):
        raise ValueError("Missing generation or diagnostic counters")

    def pair(prefix):
        if not all(f"{prefix}_{d}" in values for d in DIRECTIONS):
            raise ValueError("Missing directional counter")
        return values[prefix + "_up"], values[prefix + "_down"]

    return (
        Reading(generation, {i: pair(f"d{i}") for i in devices}, pair("infra")),
        {name: packets[name] for name in DIAGNOSTICS},
    )
