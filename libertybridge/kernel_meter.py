"""Commit forwarded bytes and their kernel checkpoints as one operation."""

import hmac
import json
import logging
import secrets
import sqlite3
from datetime import datetime, timedelta
from itertools import chain

from . import live_meter, service_estimates, state, traffic, unassigned, usage_events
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


def _attribution(db, cfg, start, readings, owners):
    """Isolate classifier and site failures from the ledger."""
    db.execute("SAVEPOINT classify")
    try:
        return service_estimates.reconcile(db, cfg, start, readings, owners=owners)
    except (ValueError, TypeError, ArithmeticError, sqlite3.Error):
        db.execute("ROLLBACK TO classify")
        LOG.warning("Service estimates unavailable. Recording unclassified traffic.")
        return {(*key, "unknown"): pair for key, pair in readings.items()}
    finally:
        db.execute("RELEASE classify")


def commit(db, cfg, snapshots, networks, bypass):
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
    if prior and prior.keys().isdisjoint(generations):
        # An external table flush or reboot may have discarded the unpolled tail.
        gap = True
    for start, readings in sorted(cycles.items()):
        active = start == current
        window = cfg
        if not active:
            _, end = cycle_bounds(cfg["plan"], start)
            window = dict(
                cfg,
                start=start.isoformat(),
                end=end.isoformat(),
                as_of=end - timedelta(microseconds=1),
            )
        overflow = readings.pop((), (0, 0))
        labels = _attribution(db, cfg, start, readings, owners)
        charged = live_meter.record(
            db,
            window,
            labels,
            networks,
            bypass,
            owners,
            index_unassigned=active,
            unattributed=overflow,
        )
    # Sweep earlier matches even on idle polls, including after approval or an
    # upgrade. Defer if policy changed while the kernel snapshot was being read.
    if owners and (networks, bypass) == traffic.policy(db):
        unassigned.assign_hardware(db, cfg, owners)
    # The active cycle always runs last. Sweep once a minute for idle accounts,
    # expired windows and earlier usage matches. Otherwise only check new charges.
    same_minute = stable and previous["stamp"][:16] == stamp.isoformat()[:16]
    usage_events.observe(db, cfg, charged if same_minute else None)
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


def poll(ports):
    """Only the controller reads nftables. Do not hold SQLite while it runs."""
    from . import kernel_counters

    with state.database() as db:
        cfg = state.config(db)
        networks, bypass = traffic.policy(db)
        ports.validate(networks)
    snapshots = kernel_counters.sample(
        ports, networks, datetime.fromisoformat(cfg["start"]), datetime.fromisoformat(cfg["end"])
    )
    with state.database(write=True) as db:
        return commit(db, state.config(db), snapshots, networks, bypass)
