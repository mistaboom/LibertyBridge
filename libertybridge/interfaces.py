"""Schedule verified Ethernet roles. Only the early boot unit changes installed files."""

import fcntl
import hashlib
import json
import os
import stat
import sys
import tempfile
import time
from contextlib import contextmanager

from . import appliance, boot_guard, ethernet
from .appliance import _require
from .network import canonical_mac

ROLE_LABELS = {
    "management": "Management",
    "router": "Router (upstream)",
    "lan": "Crew LAN (downstream)",
}
BRIDGE = "br-lb"
MANAGEMENT = appliance._FILES[0]
PORTAL = "etc/libertybridge-crew/lan.env"
PROFILE = "etc/libertybridge-ports"
ROUTER, LAN, ARMED = (f"{PROFILE}/{part}" for part in ("router", "lan", "lan-enabled"))
NEXT = "interfaces-next.json"
FAILED = "interfaces-failed.json"
_CHANGED = "The ports or saved settings changed. Reload and review the assignments again."
_INVALID = "Check the Ethernet interface assignments."


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def _boot():
    return boot_guard.boot_id(appliance._ROOT)


@contextmanager
def _store():
    directory = appliance._ROOT / "var/lib/libertybridge-network"
    appliance._safe_tree(directory)
    _require(stat.S_IMODE(directory.stat().st_mode) == 0o700)
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield directory
    finally:
        os.close(fd)


def _pending(directory):
    path = directory / NEXT
    if not path.exists(follow_symlinks=False):
        return None
    appliance._check_file(path.lstat(), private=True)
    with path.open("rb") as source:
        data = json.loads(appliance._read(source.fileno()), object_pairs_hook=appliance._object)
    _require(isinstance(data, dict) and data.keys() == {"version", "boot", "profile", "roles"})
    _require(data["version"] == 1 and isinstance(data["roles"], dict))
    _require(data["roles"].keys() in ({"management"}, {"router", "lan"}))
    for pair in data["roles"].values():
        _require(isinstance(pair, dict) and pair.keys() == {"name", "mac"})
        _require(
            ethernet.valid_name(pair["name"]) and canonical_mac(pair["mac"]).lower() == pair["mac"]
        )
    return data


def _save(directory, record):
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as out:
        try:
            out.write(json.dumps(record, sort_keys=True).encode())
            out.flush()
            os.fsync(out.fileno())
            os.replace(out.name, directory / NEXT)
        finally:
            if os.path.exists(out.name):
                os.unlink(out.name)
    appliance._sync_directory(directory)


def _paths():
    root = appliance._ROOT
    names = [MANAGEMENT]
    if (root / PORTAL).exists(follow_symlinks=False):
        names.append(PORTAL)
    if (root / PROFILE).exists(follow_symlinks=False):
        appliance._safe_tree(root / PROFILE)
        names.extend([ROUTER, LAN])
        if (root / ARMED).exists(follow_symlinks=False):
            guard = root / PROFILE / "guard-enabled"
            _require(guard.is_file(follow_symlinks=False), "Check the bridge startup guard first.")
            appliance._check_file(guard.lstat(), private=True)
            names.append(ARMED)
    return names


@contextmanager
def _profile(*, writing=False):
    names = _paths()
    writable = {ROUTER, LAN, ARMED} if ROUTER in names else {MANAGEMENT, PORTAL}
    with appliance._locked(writing, names, writable=writable) as files:
        raw = {name: appliance._read(fd) for name, fd in zip(names, files, strict=True)}
        _require(_paths() == names, _CHANGED)
        interface, config, _ = appliance._parse(raw[MANAGEMENT])
        if PORTAL in raw:
            appliance.rebind_portal(raw[PORTAL], interface, interface)
        if ROUTER in raw:
            _require(interface == BRIDGE, "Check the bridge management interface at the console.")
            roles = {}
            for role, path in (("router", ROUTER), ("lan", LAN)):
                fields = raw[path].decode("ascii").split()
                _require(len(fields) == 2 and ethernet.valid_name(fields[0]))
                name, mac = fields
                _require(
                    canonical_mac(mac).lower() == mac and raw[path] == f"{name} {mac}\n".encode()
                )
                roles[role] = {"name": name, "mac": mac}
            _require(all(len({r[k] for r in roles.values()}) == 2 for k in ("name", "mac")))
            _require(
                ARMED not in raw or raw[ARMED] == raw[ROUTER] + raw[LAN],
                "The armed ports differ from the bridge profile. Check the console.",
            )
        else:
            _require(
                ethernet.valid_name(interface), "Check the management interface at the console."
            )
            roles = {"management": {"name": interface, "mac": ""}}
        fingerprint = _digest(
            {name: hashlib.sha256(data).hexdigest() for name, data in raw.items()}
        )
        yield files, raw, fingerprint, roles, config


def _options(ports, current, *, boot=False):
    choices = {}
    for port in ports:
        pair = {"name": port.name, "mac": port.mac}
        reason = port.unavailable
        if port.master and not (not boot and port.master == BRIDGE and pair in current.values()):
            reason = "In use by another interface"
        if port.addressed and (boot or port.name != current.get("management", {}).get("name")):
            reason = "Already has an IP address"
        choices[port.name] = dict(**pair, link=port.link, reason=reason)
    return choices


def select_ports(choices, roles, form):
    """Resolve the reviewed role names to distinct eligible adapters."""
    _require(isinstance(form, dict) and form.keys() == roles.keys(), _INVALID)
    _require(all(ethernet.valid_name(name) for name in form.values()), _INVALID)
    selected = {}
    for role, name in form.items():
        option = choices.get(name)
        _require(
            option and not option["reason"], "Choose an available Ethernet port for each role."
        )
        selected[role] = {"name": name, "mac": option["mac"]}
    for key in ("name", "mac"):
        _require(
            len({r[key] for r in selected.values()}) == len(roles),
            "Choose different ports for the router and crew LAN.",
        )
    return selected


def request(message):
    """Socket protocol. Resolve browser selections from a fresh, locked inventory."""
    action = message["interfaces"]
    expected = {"interfaces"}
    if action in ("schedule", "cancel"):
        expected.add("revision")
        if action == "schedule":
            expected.add("roles")
    _require(action in ("inspect", "schedule", "cancel") and message.keys() == expected, _INVALID)
    with _store() as directory:
        pending = _pending(directory)
        if pending:
            revision = _digest(pending)
            if action == "cancel":
                _require(message["revision"] == revision, _CHANGED)
                (directory / NEXT).unlink()
                appliance._sync_directory(directory)
                return True
            _require(action == "inspect", _CHANGED)
            return {"pending": pending["roles"], "revision": revision}
        _require(action != "cancel", _CHANGED)
        with _profile() as (files, raw, fingerprint, roles, config):
            choices = _options(ethernet.inventory(), roles)
            if "management" in roles:
                current = roles["management"]
                current["mac"] = choices.get(current["name"], {}).get("mac", "")
            failed = (directory / FAILED).exists()
            # Cable changes alone do not invalidate the hardware the operator reviewed.
            revision = _digest(
                [
                    fingerprint,
                    failed,
                    [(p["name"], p["mac"], p["reason"]) for p in choices.values()],
                ]
            )
            if action == "inspect":
                return dict(
                    pending={},
                    current=roles,
                    ports=list(choices.values()),
                    revision=revision,
                    dhcp=config.mode == "dhcp",
                    armed=ARMED in raw,
                    failed=failed,
                )
            _require(message["revision"] == revision, _CHANGED)
            selected = select_ports(choices, roles, message["roles"])
            _require(selected != roles or failed, "Choose a different interface before saving.")
            appliance._check_current(files, list(raw.values()), list(raw))
            _require(_paths() == list(raw), _CHANGED)
            _save(directory, dict(version=1, boot=_boot(), profile=fingerprint, roles=selected))
            return True


def _render(raw, roles):
    updated = raw.copy()
    if "management" in roles:
        previous, config, _ = appliance._parse(raw[MANAGEMENT])
        target = roles["management"]["name"]
        updated[MANAGEMENT] = appliance.rebind_interface(raw[MANAGEMENT], target)
        _require(appliance._parse(updated[MANAGEMENT])[:2] == (target, config))
        if PORTAL in raw:
            updated[PORTAL] = appliance.rebind_portal(raw[PORTAL], previous, target)
    else:
        for role, name in (("router", ROUTER), ("lan", LAN)):
            port = roles[role]
            updated[name] = f"{port['name']} {port['mac']}\n".encode()
        if ARMED in raw:
            # Last write. The hook rejects a marker that differs from either role.
            updated[ARMED] = updated[ROUTER] + updated[LAN]
    return list(updated.values())


def _wait_for_ports(roles, selected):
    """Allow discovery to settle without substituting an unreviewed adapter."""
    names = {role: port["name"] for role, port in selected.items()}
    deadline = time.monotonic() + 15
    while True:
        try:
            # Netlink and sysfs can briefly disagree while udev renames a NIC.
            choices = _options(ethernet.inventory(), roles, boot=True)
            _require(select_ports(choices, roles, names) == selected, _CHANGED)
            return
        except ValueError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(0.5, remaining))


def activate():
    """One attempt on a later boot, before ifupdown or the TLS service starts."""
    with _store() as directory:
        record = _pending(directory)
        if not record or record["boot"] == _boot():
            return
        # Do not retry a rejected assignment on a later, unattended restart.
        (directory / NEXT).replace(directory / FAILED)
        appliance._sync_directory(directory)
        with _profile(writing=True) as (files, raw, fingerprint, roles, config):
            _require(fingerprint == record["profile"], _CHANGED)
            selected = record["roles"]
            _wait_for_ports(roles, selected)
            before = list(raw.values())
            after = _render(raw, selected)
            appliance._backup(before, list(raw))
            _require(_paths() == list(raw), _CHANGED)
            appliance._commit(files, before, after, list(raw))
        (directory / FAILED).unlink()
        appliance._sync_directory(directory)


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("Interface changes require the privileged boot service.")
    try:
        activate()
    except (OSError, ValueError) as exc:
        sys.exit(f"Check Ethernet port assignments at the console. {exc}")
