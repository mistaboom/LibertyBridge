"""Join short-lived observer estimates to authoritative Linux byte deltas.

The polls are asynchronous. Use each recent estimate at most once and never
carry excess evidence forward to another poll, attachment or billing cycle.
Only the counter reader supplies bytes eligible for the ledger.
"""

import logging
import sqlite3
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from itertools import islice

from . import domain_names
from .billing import cycle_bounds
from .classify import LABELS
from .network import canonical_mac

LOG = logging.getLogger("libertybridge.traffic")
_MAX_ROWS = 32_768  # Per table. Four full observer polls.
_MAX_AGE = 8_000_000  # Microseconds. Two-second observation, three-second counter poll and jitter.
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_OPTIONAL_ERRORS = (sqlite3.Error, ValueError, TypeError, OverflowError, KeyError)


def _micros(stamp):
    return (stamp - _EPOCH) // timedelta(microseconds=1)


def _prune(db, cfg, *, sites=False):
    latest = _micros(cfg["as_of"])
    earliest = latest - _MAX_AGE
    if sites:
        db.execute(
            """DELETE FROM site_estimates WHERE patrol<>? OR cycle<>?
                      OR stamp NOT BETWEEN ? AND ?""",
            (cfg["patrol"], cfg["start"], earliest, latest),
        )
    else:
        db.execute(
            """DELETE FROM service_estimates WHERE patrol<>?
                      OR stamp NOT BETWEEN ? AND ?""",
            (cfg["patrol"], earliest, latest),
        )
    return earliest, latest


def _valid(up, down):
    return (
        type(up) is int
        and type(down) is int
        and 0 <= up < 2**63
        and 0 <= down < 2**63
        and (up > 0 or down > 0)
    )


def _rows(cfg, batches):
    for interval, stamp, cycle in batches:
        for (vlan, mac, address, service), (up, down) in interval.readings.items():
            if _valid(up, down):
                label = service if service in LABELS else "unknown"
                yield (
                    stamp,
                    cfg["patrol"],
                    cycle,
                    vlan,
                    canonical_mac(mac),
                    address,
                    label,
                    up,
                    down,
                )


def _sites(db, cfg, batches, owners, continuous):
    manual = {row[0] for row in db.execute("SELECT device FROM manual_devices")}
    for interval, stamp, cycle in batches:
        if cycle != cfg["start"]:
            continue
        for (attachment, domain), (up, down) in interval.sites.items():
            if interval.prefetched and attachment not in continuous:
                continue
            link = owners.get(attachment)
            if not link or link[0] in manual or not _valid(up, down):
                continue
            if (
                not isinstance(domain, str)
                or not domain
                or domain_names.registrable(domain.encode("ascii")) != domain
            ):
                continue
            vlan, mac, address = attachment
            yield (
                stamp,
                cfg["patrol"],
                cycle,
                link[0],
                vlan,
                canonical_mac(mac),
                address,
                domain,
                up,
                down,
            )


def _stage_rows(db, table, insert, rows):
    room = _MAX_ROWS - db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
    if room > 0:
        db.executemany(insert, islice(rows, room))
    if next(rows, None) is not None:
        LOG.warning("Capacity reached for %s, some estimates were omitted", table)


def stage(db, cfg, intervals, *, owners=None, continuous=()):
    """Store recent bins under the observer's write lock, without updating usage.

    Owners must be stable direct bindings verified at both ends of this poll.
    Manual registrations can receive service categories but no domain history.
    """
    if not db.in_transaction:
        raise ValueError("An open transaction is required")
    try:
        earliest, latest = _prune(db, cfg)
        batches = []
        for interval in intervals:
            stamp = _micros(interval.stamp)
            if earliest <= stamp <= latest:
                cycle = cycle_bounds(cfg["plan"], interval.stamp)[0].isoformat()
                batches.append((interval, stamp, cycle))
        _stage_rows(
            db,
            "service_estimates",
            """INSERT OR IGNORE INTO service_estimates
                   (stamp,patrol,cycle,vlan,mac,address,service,uploaded,downloaded)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
            _rows(cfg, batches),
        )
        _prune(db, cfg, sites=True)
        if owners and any(batch.sites for batch, _, _ in batches):
            _stage_rows(
                db,
                "site_estimates",
                """INSERT OR IGNORE INTO site_estimates
                       (stamp,patrol,cycle,device,vlan,mac,address,domain,uploaded,downloaded)
                       VALUES(?,?,?,?,?,?,?,?,?,?)""",
                _sites(db, cfg, batches, owners, continuous),
            )
    except _OPTIONAL_ERRORS:
        LOG.warning("Service estimates unavailable for this observation")


def _consume(db, cfg, cycle):
    """Drain the whole sample, including estimates for clients with zero bytes."""
    _prune(db, cfg)
    rows = db.execute(
        """SELECT vlan,mac,address,service,uploaded,downloaded
                         FROM service_estimates WHERE cycle=? LIMIT ?""",
        (cycle, _MAX_ROWS),
    ).fetchall()
    db.execute("DELETE FROM service_estimates WHERE cycle=?", (cycle,))
    amounts = defaultdict(lambda: (Counter(), Counter()))
    for vlan, mac, address, service, up, down in rows:
        if not _valid(up, down):
            continue
        label = service if service in LABELS else "unknown"
        sent, received = amounts[vlan, mac, address]
        sent[label] += up
        received[label] += down
    return amounts


def discard(db, start):
    """Drop evidence for a failed classification so a later poll cannot reuse it."""
    cycle = start.astimezone(UTC).isoformat()
    for table in ("service_estimates", "site_estimates"):
        try:
            db.execute(f"DELETE FROM {table} WHERE cycle=?", (cycle,))
        except sqlite3.Error:
            if not db.in_transaction:
                raise
            LOG.warning("Could not discard unavailable service evidence")


def _allocate(limit, estimates):
    """Cap observed shares by direction using integer largest remainders."""
    total = sum(estimates.values())
    if total <= limit:
        result = Counter(estimates)
        result["unknown"] += limit - total
        return result
    result, remainders = {}, []
    for label, amount in estimates.items():
        result[label], remainder = divmod(amount * limit, total)
        remainders.append((-remainder, label))
    for _, label in sorted(remainders)[: limit - sum(result.values())]:
        result[label] += 1
    return result


def _split(limits, estimates):
    # The common case of one label covering both directions needs no sorting
    # or remainder allocation. Both counters collect the same set of keys.
    sent, received = estimates
    if len(sent) == 1 and len(received) == 1:
        name = next(iter(sent))
        if name in received and (sent[name], received[name]) == limits:
            yield name, limits
            return
    uploads, downloads = (_allocate(n, counts) for n, counts in zip(limits, estimates))
    for label in sorted(uploads.keys() | downloads.keys()):
        pair = uploads.get(label, 0), downloads.get(label, 0)
        if any(pair):
            yield label, pair


def _apply_sites(db, cfg, cycle, owners, result):
    from . import live_meter

    _prune(db, cfg, sites=True)
    if cycle != cfg["start"]:
        return
    rows = db.execute(
        """SELECT device,vlan,mac,address,domain,uploaded,downloaded
                         FROM site_estimates LIMIT ?""",
        (_MAX_ROWS,),
    ).fetchall()
    db.execute("DELETE FROM site_estimates")
    if not owners or not rows:
        live_meter.sites(db, cfg, {}, {})
        return

    limits = {
        (vlan, mac.lower(), addr): pair
        for (vlan, mac, addr, label), pair in result.items()
        if label == "site"
    }
    amounts = defaultdict(lambda: (Counter(), Counter()))
    for device, vlan, mac, address, domain, up, down in rows:
        key = vlan, mac.lower(), address
        if (
            key not in limits
            or key not in owners
            or owners[key][0] != device
            or not _valid(up, down)
        ):
            continue
        sent, received = amounts[key]
        sent[domain] += up
        received[domain] += down
    counts = {
        (key, domain): pair
        for key, values in amounts.items()
        for domain, pair in _split(limits[key], values)
        if domain != "unknown"
    }
    # Keep the drain outside the savepoint. Never replay details on a later
    # sample if writing them fails while this counter sample still commits.
    db.execute("SAVEPOINT site_details")
    try:
        live_meter.sites(db, cfg, counts, owners)
    except _OPTIONAL_ERRORS:
        db.execute("ROLLBACK TO site_details")
        raise
    finally:
        db.execute("RELEASE site_details")


def reconcile(db, cfg, start, readings, *, owners=None):
    """Split authoritative deltas by label, retaining the reader's key casing.

    Call even for empty samples, in the ledger transaction. Missing estimates
    leave counter bytes unknown. Only current, confirmed owners get site detail.
    """
    if not db.in_transaction:
        raise ValueError("An open transaction is required")
    cycle = start.astimezone(UTC).isoformat()
    try:
        evidence = _consume(db, cfg, cycle)
    except _OPTIONAL_ERRORS:
        LOG.warning("Service estimates unavailable for this counter sample")
        evidence = {}

    result = {}
    for (vlan, mac, address), pair in readings.items():
        counts = evidence.pop((vlan, mac.upper(), address), None)
        if counts is None:
            if any(pair):
                result[vlan, mac, address, "unknown"] = pair
            continue
        for label, amounts in _split(pair, counts):
            result[vlan, mac, address, label] = amounts
    try:
        _apply_sites(db, cfg, cycle, owners, result)
    except _OPTIONAL_ERRORS:
        LOG.warning("Site details unavailable for this counter sample")
    return result
