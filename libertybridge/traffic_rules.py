"""An optional bridge forwarding gate, independent of the portal and observer.

Only the privileged controller calls apply(). It owns the bridge gate and an
optional local HTTP redirect. A quota grant is a short lease renewed from the
latest balance. Accounting and DPI never require an nftables hook in monitor
mode. A lease limits stale grants, but it is not a byte-exact kernel quota.
"""

import json
import re
import subprocess
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, collapse_addresses, ip_address, ip_network

from .network import canonical_mac
from .portal import LAN_NETWORKS, require_address

TABLE = "libertybridge_access"
PORTAL = "libertybridge_captive"
_OWNER = "LibertyBridge access v1 "
_PROMPT_OWNER = "LibertyBridge HTTP v1"
_PROMPT_MARK = "0x4c424350"
_MODES = ("monitor", "quota", "block")
LEASE_SECONDS = 20


@dataclass(frozen=True)
class Prompt:
    bridge: str
    address: str
    bridge_mac: str
    test_mac: str = ""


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
    mode, handles = "monitor", {}
    for entry in entries:
        if isinstance(entry, dict) and "metainfo" in entry:
            continue
        row = entry.get("table") if isinstance(entry, dict) else None
        if not isinstance(row, dict) or not row.get("name") or not row.get("family"):
            raise RuntimeError("Invalid table entry")
        family = row["family"]
        if (family, row["name"]) not in (("bridge", TABLE), ("ip", PORTAL)):
            continue
        if family in handles or type(row.get("handle")) is not int:
            raise RuntimeError("Invalid table handle")
        handles[family] = row["handle"]
        if family == "bridge":
            if row.get("comment") not in (_OWNER + "quota", _OWNER + "block"):
                raise RuntimeError("Bridge table ownership is unknown")
            mode = row["comment"][len(_OWNER):]
        elif row.get("comment") != _PROMPT_OWNER:
            raise RuntimeError("Portal table ownership is unknown")
    if "ip" in handles and mode != "quota":
        raise RuntimeError("Unexpected HTTP redirect without a quota gate")
    return mode, handles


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


def _interface(port):
    if not isinstance(port, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", port):
        raise ValueError("Invalid interface name")
    return port


def _prompts(lan, networks, prompt):
    """Divert only otherwise denied native HTTP to the bridge's port 80.

    Bridge prerouting checks the same expiring lease and grants as forwarding.
    Local delivery lets the kernel handle both directions of the translation.
    A marked packet that cannot reach our listener must never be routed onward.
    """
    bridge = _interface(prompt.bridge)
    address = require_address(prompt.address)
    if not any(ip_address(address) in network for network in networks):
        raise ValueError("Portal outside onboard networks")
    mac = canonical_mac(prompt.bridge_mac).lower()
    scope = f"ether saddr {canonical_mac(prompt.test_mac).lower()} " if prompt.test_mac else ""
    private = ", ".join(map(str, LAN_NETWORKS))
    match = f'iifname "{bridge}" meta mark {_PROMPT_MARK}'
    ingress = [
        "chain prompts {",
        "type filter hook prerouting priority -310; policy accept;",
        f'iifname != "{lan}" return',
        "iifname != @lease return",
        "ether type != ip return",
        "ip daddr @local4 return",
        f"ip daddr {{ {private}, 0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/3 }} return",
        "ether saddr @exempt return",
        "ether saddr . ip saddr @native4 return",
        f"{scope}ip saddr @local4 ip saddr {{ {private} }} tcp dport 80 "
        f"meta mark set {_PROMPT_MARK} ether daddr set {mac} meta pkttype set host",
        "}",
    ]
    translation = [
        f"create table ip {PORTAL} {{",
        f'comment "{_PROMPT_OWNER}"',
        "chain prompt {",
        "type nat hook prerouting priority dstnat; policy accept;",
        f"{match} tcp dport 80 dnat to {address}:80",
        "}",
        "chain guard {",
        "type filter hook prerouting priority -90; policy accept;",
        f"{match} ip daddr != {address} drop",
        "}",
        "}",
    ]
    return ingress, translation


def _compile(mode, lan, router, networks, allowed, bypass, prompt=None):
    if mode not in ("quota", "block"):
        raise ValueError("Expected a restrictive mode")
    if _interface(lan) == _interface(router):
        raise ValueError("Two different bridge ports are required")
    networks = tuple(networks)
    lines = [f"create table bridge {TABLE} {{", f'comment "{_OWNER}{mode}"']
    for version in (4, 6):
        keys = _addresses(networks, version)
        lines.append(
            f"set local{version} {{ type ipv{version}_addr; flags interval; "
            f"elements = {{ {keys} }}; }}"
        )
    entries, translation = [], []
    if mode == "quota":
        sets, entries = _sets(allowed, bypass)
        lines.extend(sets)
        entries.append(("lease", [f'"{lan}"', f'"{router}"']))
        if prompt is not None:
            ingress, translation = _prompts(lan, networks, prompt)
            lines.extend(ingress)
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
    return "\n".join(lines + translation) + "\n"


def apply(mode, lan, router, networks, allowed, bypass, *, prompt=None):
    """Atomically install a requested policy, or remove just our own tables.

    Call often enough for a fresh quota snapshot to arrive within LEASE_SECONDS.
    Removing the gate is independent of stale ports, prefixes or grant data.
    """
    if mode not in _MODES:
        raise ValueError("Unknown traffic mode")
    rules = "" if mode == "monitor" else _compile(mode, lan, router, networks, allowed, bypass, prompt)
    _, handles = _inspect()
    for family, handle in handles.items():
        rules = f"delete table {family} handle {handle}\n" + rules
    if rules:
        _nft("-f", "-", data=rules)
