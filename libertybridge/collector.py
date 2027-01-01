"""Checkpoint cumulative counters for one bridge in the portal database.

The caller uses state.database(write=True) and supplies all *admitted* device
counters together, including unchanged ones. Start each zeroed counter set with
a fresh opaque generation ID. Drain it with finish() before changing grants,
resetting counters or crossing a billing boundary. The identifier and counters
must survive collector restarts. A lost kernel counter cannot be reconstructed.

Only the latest checkpoint retains device bindings, with account IDs to guard
against device ID reuse. Spent IDs prevent generation reuse. Infrastructure
deltas have their own timeline, separate from all crew allowances.
"""

import re
from contextlib import contextmanager
from datetime import UTC, datetime

from . import grants, meter, state
from .billing import cycle_bounds


def initialize(db):
    """Install inside the application migration without an implicit commit."""
    db.execute("""CREATE TABLE IF NOT EXISTS collector_ids (
        generation TEXT PRIMARY KEY
    ) WITHOUT ROWID""")
    db.execute("""CREATE TABLE IF NOT EXISTS collector_head (
        id INTEGER PRIMARY KEY CHECK(id=1), generation TEXT NOT NULL,
        stamp TEXT NOT NULL, closed INTEGER NOT NULL,
        cycle_start TEXT NOT NULL, cycle_end TEXT NOT NULL,
        patrol INTEGER NOT NULL, terms INTEGER NOT NULL,
        uploaded INTEGER NOT NULL, downloaded INTEGER NOT NULL
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS collector_devices (
        device INTEGER PRIMARY KEY, account INTEGER NOT NULL, person INTEGER NOT NULL,
        uploaded INTEGER NOT NULL, downloaded INTEGER NOT NULL
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS infrastructure_usage (
        stamp TEXT PRIMARY KEY, uploaded INTEGER NOT NULL, downloaded INTEGER NOT NULL
    ) WITHOUT ROWID""")
    _install_patrols(db)


def _install_patrols(db):
    db.execute("""CREATE TABLE IF NOT EXISTS infrastructure_patrols (
        stamp TEXT PRIMARY KEY REFERENCES infrastructure_usage(stamp) ON DELETE CASCADE,
        patrol INTEGER NOT NULL
    ) WITHOUT ROWID""")
    db.execute("""CREATE INDEX IF NOT EXISTS infrastructure_by_patrol
                  ON infrastructure_patrols(patrol)""")


def migrate_patrols(db):
    """Recover only a delta directly supported by the surviving v4 checkpoint.

    Older generations have no durable patrol binding. Their bytes still count
    against the provider cycle even though we cannot safely export them.
    """
    _install_patrols(db)
    # A replacement generation may open at the preceding generation's final
    # timestamp. Its initial zero counters cannot own that positive delta.
    db.execute("""INSERT INTO infrastructure_patrols(stamp,patrol)
                  SELECT u.stamp,h.patrol FROM collector_head AS h
                  JOIN collector_ids USING(generation)
                  JOIN infrastructure_usage AS u USING(stamp)
                  WHERE u.stamp>=h.cycle_start AND u.stamp<h.cycle_end
                    AND u.uploaded BETWEEN 0 AND h.uploaded
                    AND u.downloaded BETWEEN 0 AND h.downloaded
                    AND (u.uploaded>0 OR u.downloaded>0)
                  ON CONFLICT(stamp) DO NOTHING""")


def infrastructure_totals(db, cfg):
    """Return admitted upload and download bytes in the requested billing window."""
    return dict(
        db.execute(
            """SELECT coalesce(sum(uploaded),0) AS up, coalesce(sum(downloaded),0) AS down
             FROM infrastructure_usage WHERE stamp>=? AND stamp<?""",
            (cfg["start"], cfg["end"]),
        ).fetchone()
    )


def current_generation(db):
    """Return the unfinished generation ID for reconciliation after a restart."""
    row = db.execute("SELECT generation FROM collector_head WHERE closed=0").fetchone()
    return row[0] if row else None


@contextmanager
def _checkpoint(db):
    if not db.in_transaction:
        raise ValueError("Open a database write transaction before collecting usage")
    db.execute("SAVEPOINT collector_batch")
    try:
        yield
    except BaseException:
        db.execute("ROLLBACK TO collector_batch")
        raise
    finally:
        db.execute("RELEASE collector_batch")


def _validate(generation, devices, stamp):
    if not isinstance(generation, str) or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,128}", generation):
        raise ValueError("Invalid counter generation ID")
    # A decoder must reject duplicate keys before constructing this mapping.
    if type(devices) is not dict or any(not _valid_id(d) for d in devices):
        raise ValueError("Expected a device mapping with positive integer IDs")
    if not isinstance(stamp, datetime) or stamp.tzinfo is None or stamp.utcoffset() is None:
        raise ValueError("Expected an aware timestamp")
    stamp = stamp.astimezone(UTC)
    if stamp > datetime.now(UTC):
        raise ValueError("Cannot checkpoint future counters")
    return stamp


def _valid_id(value):
    return type(value) is int and 0 < value < 2**63


def _account(db, cfg, person, device, stamp):
    if not _valid_id(person):
        raise ValueError("Invalid person ID")
    row = grants.eligible_device(db, device, cfg["patrol"], cfg["terms"]["version"], stamp)
    if not row or row["person"] != person or row["is_sample"]:
        raise ValueError("Device binding is not eligible for this person")
    return row["account"]


def begin(db, generation: str, bindings: dict[int, int], stamp: datetime):
    """Register zero counters for device -> person bindings. An empty set is valid."""
    stamp = _validate(generation, bindings, stamp)
    with _checkpoint(db):
        old = db.execute("SELECT * FROM collector_head").fetchone()
        if old and (not old["closed"] or stamp < datetime.fromisoformat(old["stamp"])):
            raise ValueError("Finish the prior generation before starting a new one")
        if not db.execute("INSERT OR IGNORE INTO collector_ids VALUES(?)", (generation,)).rowcount:
            raise ValueError("Counter generation ID was already used")
        cfg = state.config(db)
        start, end = cycle_bounds(cfg["plan"], stamp)
        db.execute(
            """INSERT OR REPLACE INTO collector_head
               VALUES(1,?,?,0,?,?,?,?,0,0)""",
            (
                generation,
                stamp.isoformat(),
                start.isoformat(),
                end.isoformat(),
                cfg["patrol"],
                cfg["terms"]["version"],
            ),
        )
        db.execute("DELETE FROM collector_devices")
        db.executemany(
            "INSERT INTO collector_devices VALUES(?,?,?,0,0)",
            (
                (device, _account(db, cfg, person, device, stamp), person)
                for device, person in bindings.items()
            ),
        )


def _delta(row, pair):
    if (
        type(pair) is not tuple
        or len(pair) != 2
        or any(type(v) is not int or not 0 <= v < 2**63 for v in pair)
    ):
        raise ValueError("Expected two nonnegative integer counters")
    up = pair[0] - row["uploaded"]
    down = pair[1] - row["downloaded"]
    if up < 0 or down < 0:
        raise ValueError("Counter regression within a generation")
    return up, down


def _record(db, generation, readings, stamp, infrastructure, close, hourly):
    stamp = _validate(generation, readings, stamp)
    with _checkpoint(db):
        head = db.execute("SELECT * FROM collector_head").fetchone()
        if not head or head["generation"] != generation:
            raise ValueError("Unknown or stale counter generation")
        previous = datetime.fromisoformat(head["stamp"])
        if stamp < previous:
            raise ValueError("Out-of-order checkpoint")
        devices = {r["device"]: r for r in db.execute("SELECT * FROM collector_devices")}
        if devices.keys() != readings.keys():
            raise ValueError("Missing or unexpected device counters")

        up, down = _delta(head, infrastructure)
        samples = []
        for device, row in devices.items():
            delta = _delta(row, readings[device])
            if any(delta):
                samples.append(meter.Sample(row["person"], device, stamp, *delta))

        changed = bool(samples or up or down)
        if head["closed"]:
            if close and not changed and stamp == previous:
                return 0
            raise ValueError("Counter generation is closed")
        if stamp == previous and changed:
            raise ValueError("Conflicting counters at the same timestamp")
        cfg = state.config(db)
        start, end = cycle_bounds(cfg["plan"], stamp)
        bounds = dict(start=start.isoformat(), end=end.isoformat())
        if changed or not close:
            if (bounds["start"], bounds["end"]) != (head["cycle_start"], head["cycle_end"]):
                raise ValueError("Close counters before the billing cycle changes")
            if (cfg["patrol"], cfg["terms"]["version"]) != (head["patrol"], head["terms"]):
                raise ValueError("Patrol or terms changed before counters were closed")
        for sample in samples:
            if (
                _account(db, cfg, sample.person, sample.device, stamp)
                != devices[sample.device]["account"]
            ):
                raise ValueError("Device reassigned before counters were closed")

        # A retry matching the latest checkpoint has zero deltas. A new delta
        # colliding with an existing import must never advance the checkpoint.
        inserts = samples
        if hourly is not None and samples:
            inserts = hourly.merge(db, generation, dict(cfg, **bounds, as_of=stamp), stamp, samples)
        if inserts:
            if meter.import_usage(db, inserts) != len(inserts):
                raise ValueError("Usage already exists at this timestamp")
        elif samples:
            # All rows merged. Run the same cycle-wide overflow check as the meter.
            state.totals(db, bounds)
        if up or down:
            db.execute(
                "INSERT INTO infrastructure_usage VALUES(?,?,?)", (stamp.isoformat(), up, down)
            )
            db.execute(
                "INSERT INTO infrastructure_patrols(stamp,patrol) VALUES(?,?)",
                (stamp.isoformat(), head["patrol"]),
            )
            infrastructure_totals(db, bounds)  # Reject overflow of SQLite's signed sums.
        db.executemany(
            "UPDATE collector_devices SET uploaded=?,downloaded=? WHERE device=?",
            ((*readings[s.device], s.device) for s in samples),
        )
        db.execute(
            "UPDATE collector_head SET stamp=?,closed=?,uploaded=?,downloaded=? WHERE id=1",
            (stamp.isoformat(), int(close), *infrastructure),
        )
        return up + down + sum(s.uploaded + s.downloaded for s in samples)


def ingest(db, generation, readings, stamp, *, infrastructure=(0, 0), hourly=None) -> int:
    """Commit deltas for complete (up, down) readings. Return new bytes including infrastructure."""
    return _record(db, generation, readings, stamp, infrastructure, False, hourly)


def finish(db, generation, readings, stamp, *, infrastructure=(0, 0), hourly=None) -> int:
    """Ingest final cumulative readings and retire the generation in the same transaction."""
    return _record(db, generation, readings, stamp, infrastructure, True, hourly)
