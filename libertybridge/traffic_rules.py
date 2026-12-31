"""An optional bridge forwarding gate, independent of the portal and observer.

Only the privileged controller calls apply(). It owns the bridge gate and an
optional local HTTP redirect. A quota grant is a short lease renewed from the
latest balance. Passive accounting runs independently of access rules. A lease
limits stale grants but cannot enforce a byte-exact quota.
"""

import json
import subprocess
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, collapse_addresses, ip_address, ip_network

from . import portal_vlan
from .network import canonical_mac
from .portal_vlan import interface as _interface
from .portal import LAN_NETWORKS, require_address

TABLE = "libertybridge_access"
PORTAL = "libertybridge_captive"
_OWNER = "LibertyBridge access v1 "
_PROMPT_OWNER = "LibertyBridge HTTP v1"
_PROMPT_MARK = "0x4c424350"
_MODES = ("monitor", "quota", "block")
# Two missed three-second reconciliations leave no grants in the kernel.
LEASE_SECONDS = 7
FRAME_TAGS = ("", "vlan", "8021ad")


def frame_match(tag, protocol):
    """Select the actual payload, including a tag delivered as NIC metadata."""
    return f"ether type {tag} vlan type {protocol}" if tag else f"ether type {protocol}"


def attachment_key(tagged, protocol, field):
    """Use identical VLAN, client MAC and address keys for grants and counters."""
    return ("vlan id . " if tagged else "") + f"ether {field} . {protocol} {field}"


@dataclass(frozen=True)
class Prompt:
    bridge: str
    address: str
    bridge_mac: str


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
    mode, handles, path = "monitor", {}, None
    for entry in entries:
        if isinstance(entry, dict) and "metainfo" in entry:
            continue
        row = entry.get("table") if isinstance(entry, dict) else None
        if not isinstance(row, dict) or not row.get("name") or not row.get("family"):
            raise RuntimeError("Invalid table entry")
        family = row["family"]
        if (family, row["name"]) not in (
            ("bridge", TABLE),
            ("ip", PORTAL),
            ("netdev", portal_vlan.TABLE),
        ):
            continue
        if family in handles or type(row.get("handle")) is not int:
            raise RuntimeError("Invalid table handle")
        handles[family] = row["handle"]
        if family == "bridge":
            if row.get("comment") not in (_OWNER + "quota", _OWNER + "block", _OWNER + "startup"):
                raise RuntimeError("Bridge table ownership is unknown")
            mode = row["comment"][len(_OWNER) :]
        elif family == "netdev":
            path = portal_vlan.ReturnPath.inspect(row.get("comment"))
        elif row.get("comment") != _PROMPT_OWNER:
            raise RuntimeError("Portal table ownership is unknown")
    if ("ip" in handles or path) and mode != "quota":
        raise RuntimeError("Unexpected HTTP redirect without a quota gate")
    return mode, handles, path


def current():
    """Read the installed mode. Unknown is never treated as monitor."""
    try:
        return _inspect()[0]
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError):
        return "unknown"


def verify_grants(lan, router, allowed, bypass):
    """Verify the kernel's actual grant sets and both leases before publishing counts.

    Read one table snapshot. Never return device addresses to the portal or
    include the raw response in an exception.
    """
    try:
        rows = json.loads(_nft("-j", "list", "table", "bridge", TABLE))["nftables"]
        tables = [r["table"] for r in rows if "table" in r]
        if (
            len(tables) != 1
            or tables[0]["name"] != TABLE
            or tables[0]["family"] != "bridge"
            or tables[0]["comment"] != _OWNER + "quota"
        ):
            raise ValueError
        sets = {r["set"]["name"]: r["set"].get("elem", []) for r in rows if "set" in r}
        leases = {item["elem"]["val"] for item in sets["lease"] if item["elem"]["expires"] > 0}
        if leases != {lan, router} or set(sets["exempt"]) != {m.lower() for m in bypass}:
            raise ValueError
        expected = {f"{scope}{v}": set() for scope in ("native", "tagged") for v in (4, 6)}
        for vlan, mac, value in allowed:
            address = ip_address(value)
            scope = "tagged" if vlan else "native"
            key = (mac.lower(), str(address))
            expected[f"{scope}{address.version}"].add((vlan, *key) if vlan else key)
        for name, keys in expected.items():
            if {tuple(item["concat"]) for item in sets[name]} != keys:
                raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError):
        raise RuntimeError("Cannot verify the installed quota permissions") from None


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
            field = "ip" if version == 4 else "ip6"
            key = attachment_key(tagged, field, "saddr")
            lines.append(f"set {name} {{ typeof {key}; }}")
            if keys := groups.get((tagged, version)):
                entries.append((name, sorted(keys)))
    return lines, entries


def _direction(mode, upload):
    """Compare only the remote endpoint to LAN prefixes. Scope grants to the client."""
    local, remote = ("saddr", "daddr") if upload else ("daddr", "saddr")
    rules = []
    for tag in FRAME_TAGS:
        if tag:
            rules.append(f"ether type {tag} vlan type {{ vlan, 8021ad }} drop")
        for version, proto, multicast in (
            (4, "ip", "{ 224.0.0.0/4, 255.255.255.255 }"),
            (6, "ip6", "ff00::/8"),
        ):
            match = frame_match(tag, proto)
            if mode == "quota":
                # A current grant already permits local and external traffic.
                # Require the same live lease as the infrastructure path.
                name = ("tagged" if tag else "native") + str(version)
                key = attachment_key(bool(tag), proto, local)
                rules.append(f"{match} iifname @lease {key} @{name} accept")
            rules.append(f"{match} {proto} daddr {multicast} accept")
            rules.append(f"{match} {proto} {remote} @local{version} accept")
            if version == 4:
                # Newly added VLANs can get a lease and resolve connectivity
                # checks through their private gateway before enrollment.
                private = f"{match} ip {remote} {portal_vlan.PRIVATE}"
                service, client = ("dport", "sport") if upload else ("sport", "dport")
                rules.append(f"{private} udp {service} 67 udp {client} 68 accept")
                for transport in ("tcp", "udp"):
                    rules.append(f"{private} {transport} {service} 53 accept")
            if mode == "quota":
                rules.append(f"{match} iifname != @lease drop")
                rules.append(f"{match} ether {local} @exempt accept")
            rules.append(f"{match} drop")
    return rules


def _prompts(lan, networks, prompt):
    """Divert only otherwise denied IPv4 HTTP to the bridge's port 80.

    Bridge prerouting checks the same expiring lease and grants as forwarding.
    Local delivery lets the kernel handle both directions of the translation.
    A marked packet that cannot reach our listener must never be routed onward.
    """
    bridge = _interface(prompt.bridge)
    address = require_address(prompt.address)
    if not any(ip_address(address) in network for network in networks):
        raise ValueError("Portal outside onboard networks")
    mac = canonical_mac(prompt.bridge_mac).lower()
    private = ", ".join(map(str, LAN_NETWORKS))
    marks = "{ " + ", ".join([_PROMPT_MARK, *(row[2] for row in portal_vlan.TAGS)]) + " }"
    match = f'iifname "{bridge}" meta mark {marks}'
    ingress = [
        "chain prompts {",
        "type filter hook prerouting priority -310; policy accept;",
        f'iifname != "{lan}" return',
        "iifname != @lease return",
        "ether saddr @exempt return",
    ]
    for tag, mark in [("", _PROMPT_MARK), *((t, m) for t, _, m, _ in portal_vlan.TAGS)]:
        frame = frame_match(tag, "ip")
        key = attachment_key(bool(tag), "ip", "saddr")
        grant = f"{key} @{'tagged' if tag else 'native'}4"
        # Save the original TCI on LAN ingress. Only the copy sent to the
        # local IP stack is converted to a priority frame (VID zero).
        strip = "vlan id set 0 " if tag else ""
        ingress.extend(
            [
                f"{frame} ip daddr @local4 return",
                f"{frame} ip daddr {{ {private}, 0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/3 }} return",
                f"{frame} {grant} return",
                f"{frame} ip saddr {{ {private} }} tcp dport 80 "
                f"meta mark set {mark} ether daddr set {mac} meta pkttype set host {strip}accept",
            ]
        )
    ingress.append("}")
    translation = [
        f"create table ip {PORTAL} {{",
        f'comment "{_PROMPT_OWNER}"',
        "chain prompt {",
        "type nat hook prerouting priority dstnat; policy accept;",
        f"{match} tcp dport 80 ct mark set meta mark dnat to {address}:80",
        "}",
        "chain guard {",
        "type filter hook prerouting priority -90; policy accept;",
        f"{match} ip daddr != {address} drop",
        "}",
        "chain replies {",
        "type filter hook postrouting priority 120; policy accept;",
        f"ct direction reply ct status dnat ct reply ip saddr {address} tcp sport 80 "
        f"ct mark {portal_vlan.MARKS} meta mark set ct mark",
        "}",
        "}",
    ]
    return ingress, translation


def _compile(mode, lan, router, networks, allowed, bypass, prompt=None):
    if mode not in ("quota", "block", "startup"):
        raise ValueError("Expected a restrictive mode")
    if _interface(lan) == _interface(router):
        raise ValueError("Two different bridge ports are required")
    networks = tuple(networks)
    lines = [f"create table bridge {TABLE} {{", f'comment "{_OWNER}{mode}"']
    if mode == "startup":
        # Drop every forwarded frame, including ARP, stacked tags and non-IP
        # protocols. Management traffic terminates on the host, outside forward.
        return "\n".join(
            lines
            + [
                "chain forward {",
                "type filter hook forward priority -310; policy accept;",
                f'iifname {{ "{lan}", "{router}" }} drop',
                "}",
                "}",
                "",
            ]
        )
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
            elements = ", ".join(keys[i : i + 128])
            lines.append(f"add element bridge {TABLE} {name} {{ {elements} }}")
    return "\n".join(lines + translation) + "\n"


def apply(mode, lan, router, networks, allowed, bypass, *, prompt=None, install_only=False):
    """Atomically install a requested policy, or remove just our own tables.

    Call often enough for a fresh quota snapshot to arrive within LEASE_SECONDS.
    Removing the gate is independent of stale ports, prefixes or grant data.
    """
    if mode not in _MODES and not (mode == "startup" and install_only):
        raise ValueError("Unknown traffic mode")
    rules = (
        "" if mode == "monitor" else _compile(mode, lan, router, networks, allowed, bypass, prompt)
    )
    _, handles, path = _inspect()
    if install_only and (mode not in ("startup", "block") or handles):
        raise RuntimeError("Boot protection requires an empty gate")
    tagged = mode == "quota" and prompt is not None
    new_path = None
    if tagged:
        target = portal_vlan.ReturnPath(prompt.bridge, lan, router)
        if path:
            if (path.bridge, path.lan, path.router) != (target.bridge, lan, router):
                raise RuntimeError("Unexpected VLAN return interfaces")
            del handles["netdev"]  # Keep the learned replies across renewals.
        else:
            new_path = target.prepare()
    try:
        for family, handle in handles.items():
            rules = f"delete table {family} handle {handle}\n" + rules
        if new_path:
            rules += new_path.rules()
        if rules:
            _nft("-f", "-", data=rules)
    except Exception:
        if new_path:
            new_path.remove()
        raise
    if path and not tagged:
        path.remove()
