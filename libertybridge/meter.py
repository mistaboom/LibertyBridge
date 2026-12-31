"""Admitted traffic imports from a trusted collector or the isolated lab.

The collector must identify the authenticated device and supply only forwarded,
billable traffic. This module neither observes traffic nor grants access. Portal
sessions are independent of device registration.
"""

import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from . import grants, state
from .billing import cycle_bounds


@dataclass(frozen=True, slots=True)
class Sample:
    """One combined upload/download delta for a device at an aware timestamp.

    Use a stable stamp for retries, distinct stamps for distinct deltas, and
    split intervals at billing boundaries. At least one direction must be
    positive. The counters are bytes since the last sample, never running totals.
    """

    person: int
    device: int
    stamp: datetime
    uploaded: int
    downloaded: int


def _validate(sample: Sample) -> datetime:
    if not isinstance(sample, Sample):
        raise ValueError("Expected a usage sample")
    for field in ("person", "device", "uploaded", "downloaded"):
        value = getattr(sample, field)
        if type(value) is not int or not 0 <= value < 2**63:
            raise ValueError(f"Invalid {field}")
    if not sample.person or not sample.device:
        raise ValueError("A person and a device are required")
    if not sample.uploaded and not sample.downloaded:
        raise ValueError("Empty usage sample")
    if not isinstance(sample.stamp, datetime) or sample.stamp.utcoffset() is None:
        raise ValueError("Usage timestamps must be timezone-aware")
    stamp = sample.stamp.astimezone(UTC)
    if stamp > datetime.now(UTC):
        raise ValueError("Usage cannot be recorded in the future")
    return stamp


def _insert(db: sqlite3.Connection, sample: Sample, stamp: datetime, cfg) -> bool:
    key = (sample.person, sample.device, stamp.isoformat())
    delta = (sample.uploaded, sample.downloaded)
    previous = db.execute(
        "SELECT uploaded, downloaded FROM usage WHERE person=? AND device=? AND stamp=?", key
    ).fetchone()
    if previous is not None:
        if tuple(previous) != delta:
            raise ValueError("Conflicting usage for the same person, device and timestamp")
        return False

    eligible = grants.eligible_device(
        db, sample.device, cfg["patrol"], cfg["terms"]["version"], stamp
    )
    if eligible is None or eligible["person"] != sample.person:
        raise ValueError("No active, approved device with current acceptance for this person")
    db.execute(
        "INSERT INTO usage(person,device,stamp,uploaded,downloaded) VALUES(?,?,?,?,?)",
        (*key, *delta),
    )
    return True


def import_usage(db: sqlite3.Connection, samples: Iterable[Sample]) -> int:
    """Insert an atomic batch and return the number of newly recorded samples.

    Pass a connection from state.database(write=True). The caller commits the
    enclosing transaction. Identical retries are ignored even after revocation.
    A conflict or invalid sample rolls back the whole batch. New samples require
    a current, unpaused registration and approval with current terms.

    Traffic has already passed, so record every byte, even on unlimited accounts
    and when a final sample crosses the limit or arrives after exhaustion.
    """
    db.execute("SAVEPOINT meter_batch")
    try:
        cfg = state.config(db)
        cycles = set()
        window = None
        added = 0
        for sample in samples:
            stamp = _validate(sample)
            if _insert(db, sample, stamp, cfg):
                if window is None or not window[0] <= stamp < window[1]:
                    window = cycle_bounds(cfg["plan"], stamp)
                    cycles.add(window)
                added += 1
        # Protect the dashboard's signed 64-bit SQLite sums from overflow.
        for start, end in cycles:
            state.totals(db, {"start": start.isoformat(), "end": end.isoformat()})
    except BaseException:
        db.execute("ROLLBACK TO meter_batch")
        raise
    finally:
        db.execute("RELEASE meter_batch")
    return added
