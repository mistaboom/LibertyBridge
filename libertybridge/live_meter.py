"""Transactional, hourly storage of observed IP bytes. No packet history."""

import logging
import sqlite3
from collections import defaultdict
from datetime import datetime

from . import (
    attribution,
    daily_budget,
    meter,
    outage_credits,
    policy_events,
    recent_usage,
    service_estimates,
    traffic,
    unassigned,
)
from .billing import cycle_bounds
from .classify import LABELS
from .observe import Interval
from .rollup import calendar_bucket

LOG = logging.getLogger("libertybridge.traffic")


def _window(cfg, stamp):
    """Split at UTC hours, local midnight, plan changes and provider cutoffs."""
    plan = cfg["plan"]
    day, through_cutoff = calendar_bucket(plan, stamp)
    return "|".join(
        (
            stamp.strftime("%Y-%m-%dT%H"),
            day.isoformat(),
            str(int(through_cutoff)),
            cfg["start"],
            plan.zone,
            str(plan.hour),
            str(plan.minute),
        )
    )


def _credit(db, cfg, window, stamp, devices):
    if not devices:
        return {}
    # One anchor per device. Only extend rows opened by this meter in this
    # window, never samples from another importer.
    # A personal reset can fall inside an otherwise reusable UTC hour.
    # Split only that person's ledger rows, keeping fleet totals unchanged.
    schedules = daily_budget.periods(db, cfg)
    # Administrators can move a cycle boundary to any minute, even retroactively.
    # Keep a potentially credited upload in the same minute as its offset.
    split_minute = (
        not any(down for labels in devices.values() for _, down in labels.values())
        and outage_credits.mode(db) == "auto"
    )
    minute = stamp.isoformat()[:16]
    anchors = {
        (person, device): first
        for person, device, first in db.execute(
            "SELECT person,device,stamp FROM traffic_anchors WHERE window=?", (window,)
        )
        if (not split_minute or first[:16] == minute)
        and (person not in schedules or schedules[person].includes(first))
    }
    samples, estimates, updates, services = [], [], [], []
    charged = defaultdict(lambda: [0, 0])
    for (person, device), labels in devices.items():
        up, down = map(sum, zip(*labels.values()))
        charged[person][0] += up
        charged[person][1] += down
        first = anchors.get((person, device))
        if first is None:
            samples.append(meter.Sample(person, device, stamp, up, down))
            estimates.append({k: tuple(pair) for k, pair in labels.items() if k != "unknown"})
            continue
        key = (person, device, first)
        updates.append((up, down, *key))
        services.extend(
            (*key, label, *pair) for label, pair in labels.items() if label != "unknown"
        )
    if updates:
        changed = db.executemany(
            """UPDATE usage SET uploaded=uploaded+?,downloaded=downloaded+?
                      WHERE person=? AND device=? AND stamp=?""",
            updates,
        )
        if changed.rowcount != len(updates):
            raise ValueError("Missing traffic ledger anchor")
    if services:
        db.executemany(
            """INSERT INTO service_usage VALUES(?,?,?,?,?,?)
               ON CONFLICT(person,device,stamp,service) DO UPDATE
               SET uploaded=uploaded+excluded.uploaded,downloaded=downloaded+excluded.downloaded""",
            services,
        )

    if samples and meter.import_usage(db, samples) != len(samples):
        raise ValueError("Traffic ledger timestamp collision")
    for sample, known in zip(samples, estimates):
        if known:
            attribution.attach(db, sample.person, sample.device, stamp, known)
        db.execute(
            "INSERT OR REPLACE INTO traffic_anchors VALUES(?,?,?,?)",
            (sample.device, sample.person, window, stamp.isoformat()),
        )
    return charged


def record_evidence(
    db, cfg, intervals, networks, bypass, owners, *, policy_match, same_patrol, prior_owners=None
):
    """Stage packet-derived labels and events. Only the controller bills bytes."""
    # Only the optional domain rows need this additional eligibility check.
    stable = {}
    if owners and same_patrol and any(batch.sites for batch in intervals):
        stable = traffic.stable_bindings(db, cfg, networks, bypass, owners)
    # A background batch began before the previous database write. Do not
    # attribute its site history or policy alerts to a subsequent owner.
    continuous = {}
    if (
        prior_owners
        and same_patrol
        and any(b.prefetched and (b.events or b.sites) for b in intervals)
    ):
        continuous = traffic.unchanged_bindings(prior_owners, owners)
    service_estimates.stage(
        db, cfg, intervals if same_patrol else (), owners=stable, continuous=continuous
    )
    current_start = datetime.fromisoformat(cfg["start"])
    if not intervals or intervals[-1].stamp < current_start:
        intervals = (*intervals, Interval(cfg["as_of"]))
    for batch in intervals:
        # Never attach future-dated evidence to a personal account.
        stamp = min(batch.stamp, cfg["as_of"])
        verified = continuous if batch.prefetched else owners
        if not same_patrol or stamp != batch.stamp:
            verified = {}
        current = stamp >= current_start
        captured = dict(cfg, as_of=stamp)
        if not current:
            start, end = cycle_bounds(cfg["plan"], stamp)
            captured.update(start=start.isoformat(), end=end.isoformat())
        # Isolate optional evidence between intervals.
        counts = batch.diagnostics.copy()
        db.execute("SAVEPOINT traffic_alerts")
        try:
            events = ((*key, count) for key, count in batch.events.items()) if same_patrol else ()
            policy_events.record(db, captured, events, verified, policy_match=policy_match)
        except (ValueError, OverflowError, sqlite3.Error):
            db.execute("ROLLBACK TO traffic_alerts")
            counts["missed_events"] += len(batch.events)
            LOG.warning("Policy event batch unavailable")
        finally:
            db.execute("RELEASE traffic_alerts")
        diagnostics(db, captured, counts)


def record(
    db, cfg, readings, networks, bypass, owners, *, index_unassigned=True, unattributed=(0, 0)
):
    """Append a single interval once under the worker's exclusive writer lock.

    A new login cannot inherit bytes from earlier in the interval. Revocations
    and other uncertain transitions become unassigned, never another user's bill.
    """
    stable = traffic.stable_bindings(db, cfg, networks, bypass, owners)
    return record_verified(
        db,
        cfg,
        readings,
        bypass,
        stable,
        index_unassigned=index_unassigned,
        unattributed=unattributed,
    )


def record_verified(
    db, cfg, readings, bypass, stable, *, index_unassigned=True, unattributed=(0, 0)
):
    """Write deltas with ownership already verified in this write transaction.

    Only the kernel reader has both a fresh binding snapshot and the previous
    checkpoint's owner tags. Call record() for links from any earlier transaction.
    """
    if not db.in_transaction:
        raise ValueError("An open transaction is required")
    stamp = cfg["as_of"]
    window = _window(cfg, stamp)
    patrol = cfg["patrol"]
    unmatched = []
    groups = defaultdict(lambda: [0, 0])
    if any(unattributed):
        groups["unassigned", "unknown"] = list(unattributed)
    devices = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    for (vlan, mac, address, service), pair in readings.items():
        if not all(type(n) is int and 0 <= n < 2**63 for n in pair) or not any(pair):
            raise ValueError("Invalid traffic delta")
        up, down = pair
        if service not in LABELS:
            service = "unknown"
        key = vlan, mac, address
        category = "unassigned"
        if mac in bypass:
            category = "infrastructure"
        elif key in stable:
            device, account = stable[key]
            category = "assigned"
            totals = devices[account["person"], device][service]
            totals[0] += up
            totals[1] += down
        if category == "unassigned":
            unmatched.append(((*key, service), pair))
        group = groups[category, service]
        group[0] += up
        group[1] += down

    charged = _credit(db, cfg, window, stamp, devices)
    infrastructure = [pair for (group, _), pair in groups.items() if group == "infrastructure"]
    if infrastructure:
        # Read the anchor before inserting labels. Multiple blocks can share
        # a timestamp, especially after a backward clock adjustment.
        anchor = db.execute(
            """SELECT stamp FROM traffic_hours AS h
                               WHERE patrol=? AND window=? AND category='infrastructure'
                                 AND EXISTS (SELECT 1 FROM infrastructure_patrols AS p
                                             WHERE p.stamp=h.stamp AND p.patrol=h.patrol)
                               LIMIT 1""",
            (patrol, window),
        ).fetchone()
        up, down = map(sum, zip(*infrastructure))
        if anchor is None:
            db.execute(
                "INSERT INTO infrastructure_usage VALUES(?,?,?)", (stamp.isoformat(), up, down)
            )
            db.execute(
                "INSERT INTO infrastructure_patrols VALUES(?,?)", (stamp.isoformat(), patrol)
            )
        else:
            db.execute(
                """UPDATE infrastructure_usage SET uploaded=uploaded+?,downloaded=downloaded+?
                          WHERE stamp=?""",
                (up, down, anchor[0]),
            )
    for (category, service), pair in groups.items():
        db.execute(
            """INSERT INTO traffic_hours VALUES(?,?,?,?,?,?,?)
               ON CONFLICT(patrol,window,category,service) DO UPDATE
               SET uploaded=uploaded+excluded.uploaded,downloaded=downloaded+excluded.downloaded""",
            (patrol, window, stamp.isoformat(), category, service, *pair),
        )
    if index_unassigned:
        # Only the active cycle updates short-lived indexes. Late increments
        # from a retired kernel bank still reach the main ledger above.
        unassigned.record(db, cfg, window, stamp, unmatched)
        recent_usage.record(db, cfg, charged)
    return charged


def diagnostics(db, cfg, counts):
    """Only aggregate how much evidence is visible to the collector."""
    stamp = cfg["as_of"]
    window = _window(cfg, stamp)
    db.execute(
        """INSERT INTO detection_hours VALUES(?,?,?,?,?,?,?,?)
           ON CONFLICT(patrol,window) DO UPDATE SET queries=queries+excluded.queries,
               replies=replies+excluded.replies, matches=matches+excluded.matches,
               dns_bytes=dns_bytes+excluded.dns_bytes,
               missed_events=missed_events+excluded.missed_events""",
        (
            cfg["patrol"],
            window,
            stamp.isoformat(),
            counts["queries"],
            counts["replies"],
            counts["matches"],
            counts["dns_bytes"],
            counts["missed_events"],
        ),
    )


def sites(db, cfg, counts, owners):
    """Store compact per-person totals only after an eligible match at both ends."""
    # Seek past the current cycle by primary key, including on an idle poll.
    # A full scan here can revisit 2,048 domains per person every three seconds.
    scope = cfg["patrol"], cfg["start"]
    db.execute("DELETE FROM personal_sites WHERE (patrol,cycle)<(?,?)", scope)
    db.execute("DELETE FROM personal_sites WHERE (patrol,cycle)>(?,?)", scope)
    if not counts or not owners:
        return
    stable = traffic.stable_bindings(db, cfg, *traffic.policy(db), owners)
    # Entering a MAC cannot prove ownership. Keep its bytes and broad service
    # estimates, but never disclose individual domains based on that claim.
    manual = {row[0] for row in db.execute("SELECT device FROM manual_devices")}
    values = defaultdict(lambda: [0, 0])
    for (attachment, domain), (up, down) in counts.items():
        if attachment not in stable:
            continue
        device, owner = stable[attachment]
        if device in manual:
            continue
        row = values[owner["person"], domain]
        row[0] += up
        row[1] += down
    for (person, domain), pair in values.items():
        key = cfg["patrol"], cfg["start"], person
        # Bound domain churn without ever truncating the main meter.
        db.execute(
            """INSERT INTO personal_sites
                      (patrol,cycle,person,domain,uploaded,downloaded,site_up,site_down)
                      SELECT ?1,?2,?3,?4,0,0,?5,?6 WHERE
                      EXISTS(SELECT 1 FROM personal_sites WHERE patrol=?1 AND cycle=?2 AND person=?3 AND domain=?4)
                      OR NOT EXISTS(SELECT 1 FROM personal_sites WHERE patrol=?1 AND cycle=?2 AND person=?3 LIMIT 1 OFFSET 2047)
                      ON CONFLICT(patrol,cycle,person,domain) DO UPDATE SET
                      site_up=site_up+excluded.site_up,site_down=site_down+excluded.site_down""",
            (*key, domain, *pair),
        )


def site_report(db, cfg, person, *, legacy=False):
    """Only the largest domains need to be named. Keep the rest in their bucket."""
    up, down = ("uploaded", "downloaded") if legacy else ("site_up", "site_down")
    return [
        attribution.Entry("site", name, sent, received)
        for name, sent, received in db.execute(
            f"""SELECT domain,{up},{down} FROM personal_sites
            WHERE patrol=? AND cycle=? AND person=? AND ({up}>0 OR {down}>0)
            ORDER BY {up}+{down} DESC,domain LIMIT 50""",
            (cfg["patrol"], cfg["start"], person),
        )
    ]
