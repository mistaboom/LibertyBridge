"""An optional bridge forwarding gate, independent of the portal and observer.

Only the privileged controller calls apply(). One controller owns one named
table. A quota grant is a short lease on an observed address, renewed from the
latest balance. Accounting and DPI never require an nftables hook in monitor
mode. A lease limits stale grants, but it is not a byte-exact kernel quota.
"""

import json
import re
import subprocess
from ipaddress import IPv4Network, IPv6Network, collapse_addresses, ip_address, ip_network

from .network import canonical_mac

TABLE = "libertybridge_access"
_OWNER = "LibertyBridge access v1 "
_MODES = ("monitor", "quota", "block")
LEASE_SECONDS = 20


def _nft(*args, data=None):
    # No shell or inherited PATH. Do not copy the policy or identity data into
    # error messages or the journal if the kernel refuses the transaction.
    result = subprocess.run(
        ["/usr/sbin/nft", *args], input=data, text=True, capture_output=True, timeout=5
    )
    if result.returncode:
        raise RuntimeError("Bridge filter operation failed")
    return result.stdout


def _inspect():
    """Use the kernel-issued handle for deletion to avoid a name reuse race."""
    document = json.loads(_nft("-j", "list", "tables"))
    entries = document.get("nftables") if isinstance(document, dict) else None
    if not isinstance(entries, list) or not entries:
        raise RuntimeError("Invalid table inventory")
    for entry in entries:
        if isinstance(entry, dict) and "metainfo" in entry:
            continue
        row = entry.get("table") if isinstance(entry, dict) else None
        if not isinstance(row, dict) or not row.get("name") or not row.get("family"):
            raise RuntimeError("Invalid table entry")
        if row["family"] == "bridge" and row["name"] == TABLE:
            for mode in ("quota", "block"):
                if row.get("comment") == _OWNER + mode and type(row.get("handle")) is int:
                    return mode, row["handle"]
            raise RuntimeError("Bridge table ownership is unknown")
    return "monitor", None


def current():
    """Read the installed mode. Unknown is never treated as monitor."""
    try:
        return _inspect()[0]
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError):
        return "unknown"


def _addresses(networks, version):
    local = [ip_network("169.254.0.0/16" if version == 4 else "fe80::/10")]
    for network in networks:
        if (
            not isinstance(network, (IPv4Network, IPv6Network))
            or not network.prefixlen
            or "%" in str(network)
        ):
            raise ValueError("Invalid local prefix")
        if network.version == version:
            local.append(network)
    return ", ".join(map(str, collapse_addresses(local)))


def _sets(allowed, bypass):
    macs = sorted({canonical_mac(m).lower() for m in bypass})
    lines = [
        f"set lease {{ type ifname; flags timeout; timeout {LEASE_SECONDS}s; }}",
        "set exempt { type ether_addr; }",
    ]
    entries = []
    if macs:
        entries.append(("exempt", macs))
    groups = {}
    for vlan, mac, value in allowed:
        if type(vlan) is not int or not 0 <= vlan <= 4094:
            raise ValueError("Invalid VLAN")
        if not isinstance(value, str) or "%" in value:
            raise ValueError("Invalid device address")
        ip = ip_address(value)
        if ip.is_multicast or ip.is_unspecified or ip.is_loopback:
            raise ValueError("Invalid device address")
        key = (f"{vlan} . " if vlan else "") + f"{canonical_mac(mac).lower()} . {ip}"
        groups.setdefault((bool(vlan), ip.version), set()).add(key)
    for tagged in (False, True):
        for version in (4, 6):
            name = ("tagged" if tagged else "native") + str(version)
            prefix = "vlan id . " if tagged else ""
            field = "ip" if version == 4 else "ip6"
            lines.append(f"set {name} {{ typeof {prefix}ether saddr . {field} saddr; }}")
            if keys := groups.get((tagged, version)):
                entries.append((name, sorted(keys)))
    return lines, entries


def _direction(mode, upload):
    """Compare only the remote endpoint to LAN prefixes. Scope grants to the client."""
    local, remote = ("saddr", "daddr") if upload else ("daddr", "saddr")
    rules = []
    for tag in ("", "vlan", "8021ad"):
        if tag:
            rules.append(f"ether type {tag} vlan type {{ vlan, 8021ad }} drop")
        for version, proto, multicast in (
            (4, "ip", "{ 224.0.0.0/4, 255.255.255.255 }"),
            (6, "ip6", "ff00::/8"),
        ):
            # Explicitly select the inner protocol even when the NIC delivered
            # the 802.1Q header as metadata. Never apply a native grant to a trunk.
            match = (f"ether type {tag} vlan type " if tag else "ether type ") + proto
            rules.append(f"{match} {proto} daddr {multicast} accept")
            rules.append(f"{match} {proto} {remote} @local{version} accept")
            if mode == "quota":
                rules.append(f"{match} iifname != @lease drop")
                rules.append(f"{match} ether {local} @exempt accept")
                name = ("tagged" if tag else "native") + str(version)
                key = ("vlan id . " if tag else "") + f"ether {local} . {proto} {local}"
                rules.append(f"{match} {key} @{name} accept")
            rules.append(f"{match} drop")
    return rules


def _compile(mode, lan, router, networks, allowed, bypass):
    if mode not in ("quota", "block"):
        raise ValueError("Expected a restrictive mode")
    for port in (lan, router):
        if not isinstance(port, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", port):
            raise ValueError("Invalid interface name")
    if lan == router:
        raise ValueError("Two different bridge ports are required")
    networks = tuple(networks)
    lines = [f"create table bridge {TABLE} {{", f'comment "{_OWNER}{mode}"']
    for version in (4, 6):
        keys = _addresses(networks, version)
        lines.append(
            f"set local{version} {{ type ipv{version}_addr; flags interval; "
            f"elements = {{ {keys} }}; }}"
        )
    entries = []
    if mode == "quota":
        sets, entries = _sets(allowed, bypass)
        lines.extend(sets)
        entries.append(("lease", [f'"{lan}"', f'"{router}"']))
    lines.extend(
        [
            "chain uploads {",
            *_direction(mode, True),
            "}",
            "chain downloads {",
            *_direction(mode, False),
            "}",
            "chain forward {",
            "type filter hook forward priority 0; policy accept;",
            f'iifname "{lan}" oifname "{router}" jump uploads',
            f'iifname "{router}" oifname "{lan}" jump downloads',
            "}",
            "}",
        ]
    )
    for name, keys in entries:
        for i in range(0, len(keys), 128):
            elements = ", ".join(keys[i:i + 128])
            lines.append(f"add element bridge {TABLE} {name} {{ {elements} }}")
    return "\n".join(lines) + "\n"


def apply(mode, lan, router, networks, allowed, bypass):
    """Atomically install a requested policy, or remove just our own table.

    Call often enough for a fresh quota snapshot to arrive within LEASE_SECONDS.
    Removing the gate is independent of stale ports, prefixes or grant data.
    """
    if mode not in _MODES:
        raise ValueError("Unknown traffic mode")
    rules = "" if mode == "monitor" else _compile(mode, lan, router, networks, allowed, bypass)
    _, handle = _inspect()
    if handle is not None:
        rules = f"delete table bridge handle {handle}\n" + rules
    if rules:
        _nft("-f", "-", data=rules)
