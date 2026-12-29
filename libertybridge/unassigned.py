"""Optional transfer of observed, unassigned usage after a direct device match.

The source of truth remains traffic_hours. This temporary index covers only
observations collected during the same patrol and billing window. It never
participates in access decisions or adds any bytes to the vessel total.
"""

import hmac
import json
import secrets
from collections import defaultdict
from datetime import UTC

from . import state, traffic
from .classify import LABELS
from .network import canonical_mac

# Exhausting the index must not interrupt collection or change monthly totals.
_MAX_DEVICES = 2048
_MAX_ROWS = 1_000_000
_CHANGED = "The device, account or earlier usage changed. Refresh and review again."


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
           WHERE devices.id=?""", (device,)
    ).fetchone()
    if row:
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
        db.execute("INSERT INTO unassigned_scope VALUES(1,?,?,?,?,0)",
                   (cfg["patrol"], cfg["start"], cfg["end"], secret))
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
        device = db.execute("SELECT id,account FROM unassigned_devices WHERE tag=?", (tag,)).fetchone()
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
            db.execute("INSERT INTO unassigned_hours VALUES(?,?,?,?,?,?,?)",
                       (source, window, service, stamp, stamp, up, down))
            new += 1
    if new:
        db.execute("UPDATE unassigned_scope SET entries=entries+?", (new,))
    if count:
        for vlan, mac, account in db.execute(
            "SELECT vlan,mac,d.account FROM traffic_links l JOIN devices d ON d.id=l.device"
        ):
            _pin(db, _tag(secret, vlan, mac), account)


def _offers(db, cfg, device_filter=None):
    scope = _scope(db, cfg)
    if not scope or not scope["entries"]:
        return
    secret = scope["secret"]
    eligible = traffic.bindings(db, cfg, *traffic.policy(db))
    for (vlan, mac, address), (device, owner) in eligible.items():
        if device_filter is not None and device != device_filter:
            continue
        tag = _tag(secret, vlan, mac)
        row = db.execute(
            """SELECT s.id,min(h.first),max(h.last),sum(h.uploaded),sum(h.downloaded)
               FROM unassigned_devices s JOIN unassigned_hours h ON h.source=s.id
               WHERE s.tag=? AND (s.account IS NULL OR s.account=?) GROUP BY s.id""",
            (tag, owner["account"]),
        ).fetchone()
        if not row:
            continue
        source, first, last, up, down = row
        profile = db.execute(
            """SELECT a.username,a.full_name,d.name FROM devices d JOIN accounts a ON a.id=d.account
               WHERE d.id=?""", (device,)
        ).fetchone()
        details = dict(device=device, person=owner["person"], account=owner["account"],
                       **profile, first=first, last=last, up=up, down=down, total=up+down)
        # Bind approval to the exact account, observed connection and reviewed counts.
        review = json.dumps([details, tag.hex(), address, cfg["terms"]["version"]], sort_keys=True)
        details["confirmation"] = hmac.digest(secret, review.encode(), "sha256").hex()
        yield source, details


def candidates(db, cfg):
    """Administrator review only. No raw addresses or private matching tags."""
    return sorted((item for _, item in _offers(db, cfg)), key=lambda item: -item["total"])


def _transfer(db, cfg, source, item):
    from .identity import check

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
        check(changed.rowcount == 1, _CHANGED, 409)
        db.execute(
            """DELETE FROM traffic_hours WHERE patrol=? AND window=? AND category='unassigned'
               AND service=? AND uploaded=0 AND downloaded=0""", (cfg["patrol"], window, service)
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
        key = item["person"], item["device"], stamp
        db.execute(
            """INSERT INTO usage VALUES(?,?,?,?,?) ON CONFLICT(person,device,stamp)
               DO UPDATE SET uploaded=uploaded+excluded.uploaded,
                             downloaded=downloaded+excluded.downloaded""", (*key, up, down)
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
    db.execute("UPDATE unassigned_devices SET account=? WHERE id=?", (item["account"], source))


def assign(db, cfg, operator, device, confirmation):
    """Transfer one reviewed device under an authenticated operator write lock."""
    from .identity import check

    if not db.in_transaction:
        raise ValueError("An open write transaction is required")
    if isinstance(device, str) and device.isascii() and device.isdecimal() and len(device) <= 19:
        device = int(device)
    check(type(device) is int and 0 < device < 2**63, "Choose a matching device.")
    fresh = state.config(db)
    check(all(fresh[k] == cfg[k] for k in ("patrol", "start", "end")), _CHANGED, 409)
    offer = next(_offers(db, fresh, device), None)
    check(offer and isinstance(confirmation, str) and confirmation.isascii()
          and hmac.compare_digest(confirmation, offer[1]["confirmation"]), _CHANGED, 409)
    source, item = offer
    db.execute("SAVEPOINT assign_earlier_usage")
    try:
        _transfer(db, fresh, source, item)
        state.audit(db, operator, f"Assigned earlier usage to account #{item['account']}, "
                    f"device #{device} · {item['up']} bytes up, {item['down']} bytes down")
    except BaseException:
        db.execute("ROLLBACK TO assign_earlier_usage")
        raise
    finally:
        db.execute("RELEASE assign_earlier_usage")
    return item["total"]
