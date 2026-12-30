"""Transfer observed, unassigned usage after a direct device match.

The source of truth remains traffic_hours. This temporary index covers only
observations collected during the same patrol and billing window. It never
participates in access decisions or adds any bytes to the vessel total.
"""

import hmac
import logging
import secrets
import sqlite3
from collections import defaultdict
from datetime import UTC, timedelta

from . import state, traffic
from .classify import LABELS
from .network import canonical_mac

LOG = logging.getLogger("libertybridge.traffic")

# Exhausting the index must not interrupt collection or change monthly totals.
_MAX_DEVICES = 2048
_MAX_ROWS = 1_000_000


def initialize(db):
    """Run inside the application migration. Do not infer earlier device data."""
    db.execute("""CREATE TABLE IF NOT EXISTS unassigned_scope (
        id INTEGER PRIMARY KEY CHECK(id=1), patrol INTEGER NOT NULL,
        start TEXT NOT NULL, end TEXT NOT NULL, secret BLOB NOT NULL,
        entries INTEGER NOT NULL DEFAULT 0 CHECK(entries>=0)
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS unassigned_devices (
        id INTEGER PRIMARY KEY, tag BLOB NOT NULL UNIQUE, account INTEGER
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS unassigned_hours (
        source INTEGER NOT NULL REFERENCES unassigned_devices ON DELETE CASCADE,
        window TEXT NOT NULL, service TEXT NOT NULL, first TEXT NOT NULL, last TEXT NOT NULL,
        uploaded INTEGER NOT NULL CHECK(uploaded>=0),
        downloaded INTEGER NOT NULL CHECK(downloaded>=0),
        PRIMARY KEY(source,window,service)
    ) WITHOUT ROWID""")


def clear(db):
    """Discard attribution hints, never the underlying aggregate observations."""
    db.execute("DELETE FROM unassigned_hours")
    db.execute("DELETE FROM unassigned_devices")
    db.execute("DELETE FROM unassigned_scope")


def _scope(db, cfg):
    return db.execute(
        "SELECT secret,entries FROM unassigned_scope WHERE patrol=? AND start=? AND end=?",
        (cfg["patrol"], cfg["start"], cfg["end"]),
    ).fetchone()


def _tag(secret, vlan, mac):
    return hmac.digest(secret, f"link/{vlan}/{canonical_mac(mac)}".encode(), "sha256")[:16]


def _pin(db, tag, account):
    # A different account on an observed attachment makes its history ambiguous
    # for the rest of the cycle, even if the original browser later signs in.
    db.execute(
        """UPDATE unassigned_devices SET account=CASE WHEN account IS NULL THEN ? ELSE -1 END
           WHERE tag=? AND account IS NOT ? AND account IS NOT -1""",
        (account, tag, account),
    )


def linked(db, device, vlan, mac):
    """Pin a link immediately, including two logins during one meter interval."""
    row = db.execute(
        """SELECT secret,account FROM unassigned_scope CROSS JOIN devices
           WHERE devices.id=?""",
        (device,),
    ).fetchone()
    if row and not traffic.local_address(mac):
        _pin(db, _tag(row["secret"], vlan, mac), row["account"])


def record(db, cfg, window, stamp, chunks):
    """Index only deltas that the caller put into traffic_hours as unassigned.

    Call once each interval under the meter writer lock, even for empty deltas.
    VLAN and MAC determine the anonymous link. DHCP address changes are harmless.
    """
    if not db.in_transaction or stamp.utcoffset() is None:
        raise ValueError("Expected a meter transaction and aware timestamp")
    stamp = stamp.astimezone(UTC).isoformat()
    if not cfg["start"] <= stamp < cfg["end"]:
        raise ValueError("Observation outside this billing cycle")
    scope = _scope(db, cfg)
    if scope is None:
        clear(db)
        secret, entries = secrets.token_bytes(32), 0
        db.execute(
            "INSERT INTO unassigned_scope VALUES(1,?,?,?,?,0)",
            (cfg["patrol"], cfg["start"], cfg["end"], secret),
        )
    else:
        secret, entries = scope

    # Hide IP addresses and coalesce multiple IPs for one attachment in memory.
    amounts = defaultdict(lambda: [0, 0])
    for (vlan, mac, _address, service), (up, down) in chunks:
        if not (type(vlan) is int and 0 <= vlan <= 4094):
            continue
        if service not in LABELS:
            service = "unknown"
        try:
            if traffic.local_address(mac):
                continue
            tag = _tag(secret, vlan, mac)
        except ValueError:
            # An unusable link identifier cannot invalidate aggregate usage.
            continue
        totals = amounts[tag, service]
        totals[0] += up
        totals[1] += down

    new = 0
    count = db.execute("SELECT count(*) FROM unassigned_devices").fetchone()[0]
    for (tag, service), (up, down) in amounts.items():
        device = db.execute(
            "SELECT id,account FROM unassigned_devices WHERE tag=?", (tag,)
        ).fetchone()
        if device is None:
            if count >= _MAX_DEVICES or entries + new >= _MAX_ROWS:
                continue
            source = db.execute("INSERT INTO unassigned_devices(tag) VALUES(?)", (tag,)).lastrowid
            count += 1
        elif device["account"] == -1:
            continue
        else:
            source = device["id"]
        updated = db.execute(
            """UPDATE unassigned_hours SET last=max(last,?), uploaded=uploaded+?,
                      downloaded=downloaded+? WHERE source=? AND window=? AND service=?""",
            (stamp, up, down, source, window, service),
        )
        if not updated.rowcount and entries + new < _MAX_ROWS:
            db.execute(
                "INSERT INTO unassigned_hours VALUES(?,?,?,?,?,?,?)",
                (source, window, service, stamp, stamp, up, down),
            )
            new += 1
    if new:
        db.execute("UPDATE unassigned_scope SET entries=entries+?", (new,))
    if count:
        # A handoff can precede the first unassigned interval on this link.
        # Remember that conflict for the cycle, even after the inbox expires.
        for vlan, mac, account in db.execute(
            """SELECT l.vlan,l.mac,CASE WHEN c.id IS NULL THEN d.account ELSE -1 END
               FROM traffic_links l JOIN devices d ON d.id=l.device
               LEFT JOIN device_conflicts c ON c.kind='owner' AND c.vlan=l.vlan
                    AND c.mac=l.mac AND c.last_seen>=?""",
            (cfg["start"],),
        ):
            if not traffic.local_address(mac):
                _pin(db, _tag(secret, vlan, mac), account)


def _transfer(db, cfg, source, device, owner):
    rows = db.execute(
        "SELECT window,service,first,uploaded,downloaded FROM unassigned_hours WHERE source=?",
        (source,),
    ).fetchall()
    for window, service, stamp, up, down in rows:
        # Reduce the very same source group. A missing or reduced group means
        # that the auxiliary index is stale and no bytes should move.
        changed = db.execute(
            """UPDATE traffic_hours SET uploaded=uploaded-?,downloaded=downloaded-?
               WHERE patrol=? AND window=? AND category='unassigned' AND service=?
                 AND uploaded>=? AND downloaded>=? AND stamp>=? AND stamp<?""",
            (up, down, cfg["patrol"], window, service, up, down, cfg["start"], cfg["end"]),
        )
        if changed.rowcount != 1:
            raise ValueError("Stale earlier usage")
        db.execute(
            """DELETE FROM traffic_hours WHERE patrol=? AND window=? AND category='unassigned'
               AND service=? AND uploaded=0 AND downloaded=0""",
            (cfg["patrol"], window, service),
        )
        db.execute(
            """INSERT INTO traffic_hours VALUES(?,?,?,'assigned',?,?,?)
               ON CONFLICT(patrol,window,category,service) DO UPDATE SET
               stamp=min(stamp,excluded.stamp), uploaded=uploaded+excluded.uploaded,
               downloaded=downloaded+excluded.downloaded""",
            (cfg["patrol"], window, stamp, service, up, down),
        )
        # This is a reclassification, not a new meter admission. Approval was
        # verified at transfer time, deliberately after the original timestamp.
        key = owner["person"], device, stamp
        db.execute(
            """INSERT INTO usage VALUES(?,?,?,?,?) ON CONFLICT(person,device,stamp)
               DO UPDATE SET uploaded=uploaded+excluded.uploaded,
                             downloaded=downloaded+excluded.downloaded""",
            (*key, up, down),
        )
        if service != "unknown":
            db.execute(
                """INSERT INTO service_usage VALUES(?,?,?,?,?,?)
                   ON CONFLICT(person,device,stamp,service) DO UPDATE SET
                   uploaded=uploaded+excluded.uploaded, downloaded=downloaded+excluded.downloaded""",
                (*key, service, up, down),
            )
    state.totals(db, cfg)  # Abort on signed SQLite overflow, as in the meter.
    db.execute("DELETE FROM unassigned_hours WHERE source=?", (source,))
    db.execute("UPDATE unassigned_scope SET entries=entries-?", (len(rows),))
    uploaded = sum(row["uploaded"] for row in rows)
    downloaded = sum(row["downloaded"] for row in rows)
    state.audit(
        db,
        "bridge",
        f"Automatically assigned earlier usage to account #{owner['account']}, "
        f"device #{device} · {uploaded} bytes up, {downloaded} bytes down",
    )


def assign_hardware(db, cfg, stable):
    """Sweep the active cycle after pinning links, even on idle controller polls.

    The controller supplies eligible owners verified at successive checkpoints
    in this write transaction. The tag requires the same VLAN and canonical MAC.
    """
    if not db.in_transaction:
        raise ValueError("An open write transaction is required")
    scope = _scope(db, cfg)
    if not scope or not scope["entries"]:
        return
    # Batch continuous traffic on a second IP instead of creating a permanent
    # ledger and audit entry every three seconds. Older matches need no delay.
    now = cfg["as_of"].astimezone(UTC)
    quiet = (now - timedelta(seconds=6)).isoformat()
    batch = (now - timedelta(minutes=1)).isoformat()
    for (vlan, mac, _address), (device, owner) in stable.items():
        # Pre-upgrade indexes can include private MACs. Never use those rows,
        # even when the network allows private addresses for live access.
        if traffic.local_address(mac):
            continue
        row = db.execute(
            """SELECT s.id,min(h.first),max(h.last)
               FROM unassigned_devices s JOIN unassigned_hours h ON h.source=s.id
               WHERE s.tag=? AND s.account=? GROUP BY s.id""",
            (_tag(scope["secret"], vlan, mac), owner["account"]),
        ).fetchone()
        if not row:
            continue
        source, first, last = row
        if last > now.isoformat() or (last > quiet and first > batch):
            continue
        db.execute("SAVEPOINT assign_earlier_usage")
        try:
            _transfer(db, cfg, source, device, owner)
        except (ValueError, sqlite3.Error, OverflowError):
            # A stale source cannot interrupt collection or other transfers.
            # If SQLite aborted the main transaction, stop the checkpoint too.
            if not db.in_transaction:
                raise
            db.execute("ROLLBACK TO assign_earlier_usage")
            LOG.warning("Could not assign earlier device usage. Leaving it unassigned.")
        finally:
            if db.in_transaction:
                db.execute("RELEASE assign_earlier_usage")
