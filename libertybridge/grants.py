"""Read-only policy snapshots for an isolated forwarding controller.

Only a trusted observer can associate a network attachment with a registration.
Neither a browser cookie nor a self-reported MAC proves that association.
"""

import sqlite3
from dataclasses import dataclass
from datetime import datetime

from . import state
from .network import canonical_mac, canonical_network


@dataclass(frozen=True, slots=True)
class Device:
    mac: str
    device: int
    person: int
    remaining: int | None  # One shared pool per person. None is unlimited, zero is blocked.


@dataclass(frozen=True, slots=True)
class Policy:
    networks: tuple[str, ...]
    infrastructure: tuple[str, ...]
    devices: tuple[Device, ...]


def _exceptions(db):
    networks, infrastructure = set(), set()
    for category, address in db.execute("SELECT category,address FROM policy"):
        if category == "network":
            networks.add(canonical_network(address))
        elif category == "infrastructure":
            mac = canonical_mac(address)
            if mac in infrastructure:
                raise ValueError("Duplicate infrastructure MAC")
            infrastructure.add(mac)
        else:
            raise ValueError("Invalid network policy category")
    return tuple(sorted(networks)), tuple(sorted(infrastructure))


def _observations(bindings, infrastructure):
    if not isinstance(bindings, dict):
        raise ValueError("Expected a MAC to registration mapping")
    by_device = {}
    seen = set(infrastructure)
    for address, device in bindings.items():
        mac = canonical_mac(address)
        if type(device) is not int or not 0 < device < 2**63:
            raise ValueError("Invalid registration ID")
        if mac in seen or device in by_device:
            raise ValueError("Ambiguous device or infrastructure binding")
        seen.add(mac)
        by_device[device] = mac
    return by_device


def eligible_device(db, device, patrol, version, stamp: datetime):
    """Read an approved registration under the current patrol and terms at stamp."""
    row = db.execute(
        """
        SELECT a.id AS account,a.person,a.quota_mode,a.custom_bytes,a.is_sample,a.approved_at,t.accepted_at
        FROM devices d
        JOIN accounts a ON a.id=d.account
        JOIN people p ON p.id=a.person AND p.is_sample=a.is_sample
        JOIN acceptance t ON t.account=a.id AND t.version=?
        WHERE d.id=? AND d.paused=0 AND d.revoked=0
          AND a.patrol=? AND a.status='active' AND a.approved_at IS NOT NULL
          AND (a.administrator IS NULL OR EXISTS (
              SELECT 1 FROM administrators op JOIN admin_people ap USING(username)
              WHERE op.username=a.administrator AND op.enabled=1 AND ap.person=a.person
          ))
        """,
        (version, device, patrol),
    ).fetchone()
    if row is None:
        return None
    for field in ("approved_at", "accepted_at"):
        instant = datetime.fromisoformat(row[field])
        if instant.tzinfo is None or instant > stamp:
            return None
    return row


def freeze(db: sqlite3.Connection, bindings: dict[str, int], *, cfg=None) -> Policy:
    """Resolve fresh observations inside one state.database() transaction.

    Unrecognized, synthetic or inactive registrations have no grant. Invalid or
    ambiguous inputs invalidate the snapshot. Discard cached grants on any error.
    """
    if not db.in_transaction:
        raise ValueError("An open transaction is required for a consistent snapshot")
    if cfg is None:
        cfg = state.config(db)
    stamp = datetime.fromisoformat(state.now())
    if not datetime.fromisoformat(cfg["start"]) <= stamp < datetime.fromisoformat(cfg["end"]):
        raise ValueError("Billing cycle changed during snapshot")
    networks, infrastructure = _exceptions(db)
    observations = _observations(bindings, infrastructure)
    devices, pools = [], {}
    for device, mac in sorted(observations.items()):
        account = eligible_device(db, device, cfg["patrol"], cfg["terms"]["version"], stamp)
        if account is None or account["is_sample"]:
            continue
        person = account["person"]
        if person not in pools:
            balance = state.balance(db, cfg, account)
            if person <= 0 or (balance["limit"] is None and account["quota_mode"] != "unlimited"):
                raise ValueError("Invalid person or missing quota")
            pools[person] = balance["left"]
        devices.append(Device(mac, device, person, pools[person]))
    return Policy(networks, infrastructure, tuple(devices))
