"""Return HTTP redirects directly to the requesting VLAN, without VLAN interfaces.

The kernel routes replies to the bridge. Only translated HTTP replies carry
our marks. A tc filter gives them a blank tag and nft restores its full TCI
on the LAN port. Missing lookups drop the reply rather than changing VLANs.
"""

import json
import re
import subprocess
from dataclasses import dataclass

from .portal import LAN_NETWORKS

TABLE = "libertybridge_return"
_OWNER = "LibertyBridge return v1"
# Wire type, tc protocol, private packet mark, reserved filter preference.
TAGS = (("vlan", "802.1Q", "0x4c424351", 57123), ("8021ad", "802.1ad", "0x4c424352", 57124))
MARKS = "{ " + ", ".join(row[2] for row in TAGS) + " }"
PRIVATE = "{ " + ", ".join(map(str, LAN_NETWORKS)) + " }"


def interface(port):
    if not isinstance(port, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", port):
        raise ValueError("Invalid interface name")
    return port


def _tc(*args):
    result = subprocess.run(
        ["/usr/sbin/tc", "-j", *args], text=True, capture_output=True, timeout=4
    )
    if result.returncode:
        raise RuntimeError("Cannot configure the local VLAN reply path")
    return json.loads(result.stdout) if result.stdout.strip() else []


def _ours(rows, pref, mark, proto):
    selected = [r for r in rows if r.get("pref") == pref and "options" in r]
    if not selected:
        return False
    row = selected[0]
    opts = row["options"]
    actions = opts.get("actions", [])
    if (
        len(selected) != 1
        or row.get("kind") != "fw"
        or row.get("protocol") != "ip"
        or opts.get("fw") != {"mark": mark, "mask": "0xffffffff"}
        or len(actions) != 1
        or actions[0].get("cookie") != mark[2:]
        or actions[0].get("protocol") != proto
        or actions[0].get("vlan_action") != "push"
        or actions[0].get("id") != 0
    ):
        raise RuntimeError("Conflicting VLAN filter")
    return True


@dataclass(frozen=True)
class ReturnPath:
    bridge: str
    lan: str
    router: str
    own_queue: bool = False

    def __post_init__(self):
        for name in (self.bridge, self.lan, self.router):
            interface(name)
        if len({self.bridge, self.lan, self.router}) != 3:
            raise ValueError("Separate bridge and port names required")

    @classmethod
    def inspect(cls, comment):
        fields = (comment or "").split()
        if len(fields) != 7 or " ".join(fields[:3]) != _OWNER or fields[6] not in ("0", "1"):
            raise RuntimeError("Unknown VLAN reply table owner")
        return cls(*fields[3:6], fields[6] == "1")

    def prepare(self):
        """Add only missing, individually identified filters to the bridge."""
        queues = _tc("qdisc", "show", "dev", self.bridge)
        create = not any(q["kind"] == "clsact" for q in queues)
        rows = _tc("filter", "show", "dev", self.bridge, "egress")
        missing = [tag for tag in TAGS if not _ours(rows, tag[3], tag[2], tag[1])]
        if create:
            _tc("qdisc", "add", "dev", self.bridge, "clsact")
        result = ReturnPath(self.bridge, self.lan, self.router, create or self.own_queue)
        try:
            for _, proto, mark, pref in missing:
                _tc(
                    "filter",
                    "add",
                    "dev",
                    self.bridge,
                    "egress",
                    "protocol",
                    "ip",
                    "pref",
                    str(pref),
                    "handle",
                    mark,
                    "fw",
                    "action",
                    "vlan",
                    "push",
                    "protocol",
                    proto,
                    "id",
                    "0",
                    "cookie",
                    mark[2:],
                )
        except Exception:
            result.remove()
            raise
        return result

    def remove(self):
        rows = _tc("filter", "show", "dev", self.bridge, "egress")
        for _, proto, mark, pref in TAGS:
            if _ours(rows, pref, mark, proto):
                _tc(
                    "filter",
                    "del",
                    "dev",
                    self.bridge,
                    "egress",
                    "protocol",
                    "ip",
                    "pref",
                    str(pref),
                    "handle",
                    mark,
                    "fw",
                )
        if self.own_queue and not any(
            _tc("filter", "show", "dev", self.bridge, side) for side in ("ingress", "egress")
        ):
            _tc("qdisc", "del", "dev", self.bridge, "clsact")

    def rules(self):
        # Match both endpoints and the client's TCP port. No contents or
        # URLs are stored. Preserve active connections across gate renewals.
        source = "ip saddr . tcp sport . ip daddr"
        reverse = "ip daddr . tcp dport . ip saddr"
        tci = "@ll,112,16"
        maps, learn, destination, restore = [], [], [], []
        for tag, _, mark, pref in TAGS:
            match = f"ether type {tag} vlan type ip"
            for name, key, value in (
                ("mac", source, "ether saddr"),
                ("tag", source + " . ether saddr", tci),
            ):
                maps.append(
                    f"map {name}{pref} {{ typeof {key} : {value}; "
                    "flags dynamic,timeout; timeout 10s; size 4096; }"
                )
            learn.append(
                f"{match} ip saddr {PRIVATE} tcp dport 80 "
                f"update @mac{pref} {{ {source} : ether saddr }} "
                f"update @tag{pref} {{ {source} . ether saddr : {tci} }}"
            )
            destination.append(
                f"meta mark {mark} ether type ip tcp sport 80 "
                f"ether daddr set {reverse} map @mac{pref} accept"
            )
            restore.append(
                f"meta mark {mark} {match} tcp sport 80 "
                f"{tci} set {reverse} . ether daddr map @tag{pref} accept"
            )
        lines = [
            f"create table netdev {TABLE} {{",
            f'comment "{_OWNER} {self.bridge} {self.lan} {self.router} {int(self.own_queue)}"',
            *maps,
        ]
        for name, hook, device, rules in (
            ("learn", "ingress", self.lan, learn),
            ("destination", "egress", self.bridge, destination),
            ("restore", "egress", self.lan, restore),
            ("guard", "egress", self.router, []),
        ):
            lines.extend(
                [
                    f"chain {name} {{",
                    f'type filter hook {hook} device "{device}" priority 0; policy accept;',
                    *rules,
                ]
            )
            if hook == "egress":
                lines.append(f"meta mark {MARKS} drop")
            lines.append("}")
        return "\n".join([*lines, "}", ""])
