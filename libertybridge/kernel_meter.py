"""Commit forwarded bytes and their kernel checkpoints as one operation."""

import hmac
import json
import logging
import secrets
import sqlite3
from datetime import datetime, timedelta
from itertools import chain
from types import MappingProxyType

from . import (
    boot_guard,
    live_meter,
    outage_credits,
    outage_usage,
    service_estimates,
    state,
    traffic,
    unassigned,
    usage_events,
)
from .billing import cycle_bounds

LOG = logging.getLogger("libertybridge.traffic")


def clear(db):
    """Forget ephemeral labels and baseline the next poll after a reset or restore."""
    for table in ("site_estimates", "service_estimates", "kernel_checkpoints", "kernel_meter"):
        db.execute(f"DELETE FROM {table}")


def _token(secret, *fields):
    return hmac.digest(secret, "/".join(map(str, fields)).encode(), "sha256")[:16]


def _deltas(db, secret, snapshot):
    """A live bank never reuses a key or removes an individual counter."""
    gen = snapshot.generation
    prior = {
        key: (up, down)
        for key, up, down in db.execute(
            "SELECT attachment,uploaded,downloaded FROM kernel_checkpoints WHERE generation=?",
            (gen,),
        )
    }
    changed = []
    values = {}
    # An empty attachment denotes the dedicated overflow counters. They
    # contribute to the vessel but never to a crew or infrastructure device.
    for attachment, (up, down) in chain(snapshot.readings.items(), [((), snapshot.unattributed)]):
        key = _token(secret, gen, *attachment)
        before_up, before_down = prior.pop(key, (0, 0))
        if not (0 <= before_up <= up < 2**63 and 0 <= before_down <= down < 2**63):
            raise ValueError("Kernel counter moved backwards or exceeded the ledger limit")
        if (up, down) != (before_up, before_down):
            values[attachment] = (up - before_up, down - before_down)
            changed.append((gen, key, up, down))
    if prior:
        raise ValueError("Kernel counter disappeared within a live generation")
    db.executemany("INSERT OR REPLACE INTO kernel_checkpoints VALUES(?,?,?,?)", changed)
    return values


def _record_window(db, cfg, start, window, readings, bypass, owners):
    """Only accept labels that preserve every attachment's directional byte counts.

    Include writing service details in the savepoint. A failed detail insert
    can happen after updating a usage row or writing sites. Roll both back
    before recording the same kernel deltas as unknown. A failed ledger write
    or loss of the outer transaction must still stop checkpoint advancement.
    """
    overflow = readings.pop((), (0, 0))

    def write(labels):
        return live_meter.record_verified(
            db,
            window,
            labels,
            bypass,
            owners,
            index_unassigned=window["start"] == cfg["start"],
            unattributed=overflow,
        )

    db.execute("SAVEPOINT classify")
    try:
        labels = service_estimates.reconcile(
            db, cfg, start, MappingProxyType(readings), owners=MappingProxyType(owners)
        )
        totals = {}
        for (vlan, mac, address, _), (up, down) in labels.items():
            key = vlan, mac, address
            sent, received = totals.get(key, (0, 0))
            totals[key] = sent + up, received + down
        if totals != readings:
            raise ValueError("Service totals disagree with forwarding counters")
        return write(labels)
    except (
        ArithmeticError,
        AttributeError,
        LookupError,
        RuntimeError,
        TypeError,
        ValueError,
        sqlite3.Error,
    ):
        if not db.in_transaction:
            raise
        db.execute("ROLLBACK TO classify")
        service_estimates.discard(db, start)
        LOG.warning("Service estimates unavailable. Recording unclassified traffic.")
        return write({(*key, "unknown"): pair for key, pair in readings.items()})
    finally:
        if db.in_transaction:
            db.execute("RELEASE classify")


def _clean_restart(db):
    """A same-boot table replacement always needs investigation."""
    last = db.execute("SELECT boot FROM kernel_shutdown WHERE id=1").fetchone()
    if last is None:
        return False
    try:
        return last[0] != boot_guard.boot_id()
    except (OSError, ValueError):
        return False


def commit(db, cfg, snapshots, networks, bypass, *, sampled=None):
    """Apply each increment once, including a previous cycle's final increment.

    Only a link eligible at both successive checkpoints may receive personal
    charges. A new or restored database first establishes a baseline, avoiding
    a replay of pre-existing kernel totals. Ordinary process restarts retain it.
    """
    if not db.in_transaction or not snapshots:
        raise ValueError("Expected a writer and a nonempty set of kernel snapshots")
    stamp = cfg["as_of"]
    current = datetime.fromisoformat(cfg["start"])
    previous = db.execute("SELECT * FROM kernel_meter WHERE id=1").fetchone()
    baseline = previous is None
    if baseline:
        clear(db)
    secret = secrets.token_bytes(32) if baseline else previous["secret"]
    prior = {} if baseline else json.loads(previous["generations"])
    stable = (
        not baseline
        and previous["patrol"] == cfg["patrol"]
        and stamp >= datetime.fromisoformat(previous["stamp"])
    )
    prior_links = set(json.loads(previous["owners"])) if stable else set()
    links = traffic.bindings(db, cfg, networks, bypass)
    tags = {
        key: _token(secret, "owner", *key, device, user["account"]).hex()
        for key, (device, user) in links.items()
    }
    owners = {key: links[key] for key, tag in tags.items() if tag in prior_links}

    generations = {}
    cycles = {current: {}}
    gap = False
    for snapshot in snapshots:
        gen = snapshot.generation
        if gen in generations:
            raise ValueError("Duplicate kernel counter generation")
        generations[gen] = snapshot.overflow
        gap |= snapshot.overflow and not prior.get(gen, False)
        readings = _deltas(db, secret, snapshot)
        if baseline or not readings:
            continue
        # A bank belongs to the actual rollover, even if the SQL writer
        # was delayed. After a schedule edit use the new plan's boundaries.
        start = snapshot.start
        if start > current or cycle_bounds(cfg["plan"], start)[0] != start:
            start = current
            owners = {}
        combined = cycles.setdefault(start, {})
        for key, (up, down) in readings.items():
            old_up, old_down = combined.get(key, (0, 0))
            combined[key] = (old_up + up, old_down + down)

    for gen in prior.keys() - generations.keys():
        db.execute("DELETE FROM kernel_checkpoints WHERE generation=?", (gen,))
    replaced = bool(prior) and prior.keys().isdisjoint(generations)
    if replaced and not _clean_restart(db):
        # An external table flush or reboot may have discarded the unpolled tail.
        gap = True
    for start, readings in sorted(cycles.items()):
        window = cfg
        stable_owners = owners
        if start != current:
            _, end = cycle_bounds(cfg["plan"], start)
            window = dict(
                cfg,
                start=start.isoformat(),
                end=end.isoformat(),
                as_of=end - timedelta(microseconds=1),
            )
            # A late bank also requires eligibility at that cycle's closing instant.
            stable_owners = traffic.stable_bindings(db, window, networks, bypass, owners)
        else:
            # A reply to any device contradicts a quiet interval. Store only
            # presence for traffic outside crew accounts, never identifiers.
            unassigned_down = infrastructure_down = False
            for key, (_, down) in readings.items():
                if not down:
                    continue
                if key and key[1] in bypass:
                    infrastructure_down = True
                elif key not in stable_owners:
                    unassigned_down = True
        charged = _record_window(db, cfg, start, window, readings, bypass, stable_owners)
    # Sweep earlier matches even on idle polls, including after approval or an
    # upgrade. Defer if policy changed while the kernel snapshot was being read.
    if owners and (networks, bypass) == traffic.policy(db):
        unassigned.assign_hardware(db, cfg, owners)
    # Only current-cycle deltas, before any reassignment, are time-local.
    # A missing or overflowing counter bank cannot prove zero return traffic.
    outage_usage.record(
        db,
        cfg,
        sampled or stamp,
        datetime.fromisoformat(previous["stamp"])
        if stable and not replaced and not gap and not any(generations.values())
        else None,
        charged,
        owners,
        unassigned_down=unassigned_down,
        infrastructure_down=infrastructure_down,
    )
    outage_credits.reconcile(db, cfg)
    # The active cycle always runs last. Sweep once a minute for idle accounts,
    # expired windows and earlier usage matches. Otherwise only check new charges.
    same_minute = stable and previous["stamp"][:16] == stamp.isoformat()[:16]
    usage_events.observe(db, cfg, charged.keys() if same_minute else None)
    db.execute(
        "INSERT OR REPLACE INTO kernel_meter VALUES(1,?,?,?,?,?)",
        (
            cfg["patrol"],
            stamp.isoformat(),
            secret,
            json.dumps(sorted(tags.values())),
            json.dumps(generations),
        ),
    )
    if gap:
        db.execute("UPDATE traffic_state SET counter_gaps=counter_gaps+1 WHERE id=1")
        state.audit(
            db,
            "bridge",
            "Forwarding counters replaced or full. Check provider usage for a possible gap.",
        )
    return not gap


def _policy(ports):
    with state.database() as db:
        cfg = state.config(db)
        networks, bypass = traffic.policy(db)
        ports.validate(networks)
    return cfg, networks, bypass


def drain(ports):
    """Checkpoint an isolated bridge without changing the kernel or granting access."""
    from . import kernel_counters

    if not boot_guard.detached(ports):
        return
    cfg, networks, bypass = _policy(ports)
    snapshots = kernel_counters.final_sample(datetime.fromisoformat(cfg["end"]))
    if not snapshots:
        raise RuntimeError("No accounting counters available at shutdown")
    # Failure to confirm isolation must not discard bytes we already read.
    try:
        boot = boot_guard.boot_id() if boot_guard.detached(ports) else None
    except (OSError, ValueError):
        boot = None
    with state.database(write=True) as db:
        if not db.execute("SELECT 1 FROM kernel_meter").fetchone():
            return
        ok = commit(db, state.config(db), snapshots, networks, bypass, sampled=cfg["as_of"])
        if ok and boot and not any(s.overflow for s in snapshots):
            db.execute("INSERT INTO kernel_shutdown VALUES(1,?)", (boot,))


def poll(ports):
    """Only the controller reads nftables. Do not hold SQLite while it runs."""
    from . import kernel_counters

    cfg, networks, bypass = _policy(ports)
    snapshots = kernel_counters.sample(
        ports, networks, datetime.fromisoformat(cfg["start"]), datetime.fromisoformat(cfg["end"])
    )
    with state.database(write=True) as db:
        return commit(db, state.config(db), snapshots, networks, bypass, sampled=cfg["as_of"])
