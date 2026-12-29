"""Transactional, hourly storage of observed IP bytes. No packet history."""

from collections import defaultdict
from datetime import UTC
from zoneinfo import ZoneInfo

from . import attribution, meter, traffic, unassigned
from .classify import LABELS


def _window(cfg, stamp):
    """Split at UTC hours, local midnight, plan changes and provider cutoffs."""
    plan = cfg["plan"]
    local = stamp.astimezone(ZoneInfo(plan.zone))
    cutoff = local.replace(hour=plan.hour, minute=plan.minute, second=0, microsecond=0, fold=0)
    return "|".join((stamp.strftime("%Y-%m-%dT%H"), local.date().isoformat(),
                     str(int(stamp <= cutoff.astimezone(UTC))), cfg["start"], plan.zone,
                     str(plan.hour), str(plan.minute)))


def _credit(db, window, stamp, devices):
    samples, estimates = [], []
    for (person, device), labels in devices.items():
        up, down = (sum(pair[index] for pair in labels.values()) for index in (0, 1))
        known = {key: tuple(pair) for key, pair in labels.items() if key != "unknown"}
        row = db.execute(
            "SELECT stamp FROM traffic_anchors WHERE device=? AND person=? AND window=?",
            (device, person, window),
        ).fetchone()
        if row is None:
            samples.append(meter.Sample(person, device, stamp, up, down))
            estimates.append(known)
            continue

        # Only merge our own deltas, never samples from another importer.
        key = (person, device, row[0])
        db.execute("""UPDATE usage SET uploaded=uploaded+?,downloaded=downloaded+?
                      WHERE person=? AND device=? AND stamp=?""", (up, down, *key))
        db.executemany(
            """INSERT INTO service_usage VALUES(?,?,?,?,?,?)
               ON CONFLICT(person,device,stamp,service) DO UPDATE
               SET uploaded=uploaded+excluded.uploaded,downloaded=downloaded+excluded.downloaded""",
            ((*key, label, *pair) for label, pair in known.items()),
        )

    if samples and meter.import_usage(db, samples) != len(samples):
        raise ValueError("Traffic ledger timestamp collision")
    for sample, known in zip(samples, estimates):
        if known:
            attribution.attach(db, sample.person, sample.device, stamp, known)
        db.execute("INSERT OR REPLACE INTO traffic_anchors VALUES(?,?,?,?)",
                   (sample.device, sample.person, window, stamp.isoformat()))


def record(db, cfg, readings, networks, bypass, owners):
    """Append a single interval once under the worker's exclusive writer lock.

    A new login cannot inherit bytes from earlier in the interval. Revocations
    and other uncertain transitions become unassigned, never another user's bill.
    """
    if not db.in_transaction:
        raise ValueError("An open transaction is required")
    stamp = cfg["as_of"]
    window = _window(cfg, stamp)
    patrol = cfg["patrol"]
    verified = traffic.bindings(db, cfg, networks, bypass) if owners else {}
    unmatched = []
    groups = defaultdict(lambda: [0, 0])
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
        elif key in verified and key in owners:
            device, account = verified[key]
            old_device, old_account = owners[key]
            if (device, account["account"]) == (old_device, old_account["account"]):
                category = "assigned"
                totals = devices[account["person"], device][service]
                totals[0] += up
                totals[1] += down
        if category == "unassigned":
            unmatched.append(((*key, service), pair))
        group = groups[category, service]
        group[0] += up
        group[1] += down

    _credit(db, window, stamp, devices)
    for (category, service), pair in groups.items():
        db.execute(
            """INSERT INTO traffic_hours VALUES(?,?,?,?,?,?,?)
               ON CONFLICT(patrol,window,category,service) DO UPDATE
               SET uploaded=uploaded+excluded.uploaded,downloaded=downloaded+excluded.downloaded""",
            (patrol, window, stamp.isoformat(), category, service, *pair),
        )
    unassigned.record(db, cfg, window, stamp, unmatched)
    infrastructure = [pair for (group, _), pair in groups.items() if group == "infrastructure"]
    if infrastructure:
        # All labels combined have one hourly anchor in the provider ledger.
        first = db.execute("""SELECT min(stamp) FROM traffic_hours
                              WHERE patrol=? AND window=? AND category='infrastructure'""",
                           (patrol, window)).fetchone()[0]
        up, down = map(sum, zip(*infrastructure))
        if first == stamp.isoformat():
            db.execute("INSERT INTO infrastructure_usage VALUES(?,?,?)", (first, up, down))
            db.execute("INSERT INTO infrastructure_patrols VALUES(?,?)", (first, patrol))
        else:
            db.execute("""UPDATE infrastructure_usage SET uploaded=uploaded+?,downloaded=downloaded+?
                          WHERE stamp=?""", (up, down, first))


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
        (cfg["patrol"], window, stamp.isoformat(), counts["queries"], counts["replies"],
         counts["matches"], counts["dns_bytes"], counts["missed_events"]),
    )


def sites(db, cfg, counts, owners):
    """Store compact per-person totals only after an eligible match at both ends."""
    db.execute("DELETE FROM personal_sites WHERE patrol<>? OR cycle<>?", (cfg["patrol"], cfg["start"]))
    if not counts or not owners:
        return
    current = traffic.bindings(db, cfg, *traffic.policy(db))
    # Entering a MAC cannot prove ownership. Keep its bytes and broad service
    # estimates, but never disclose individual domains based on that claim.
    manual = {row[0] for row in db.execute("SELECT device FROM manual_devices")}
    values = defaultdict(lambda: [0, 0])
    for (attachment, domain), (up, down) in counts.items():
        if attachment not in owners or attachment not in current:
            continue
        prior_device, prior = owners[attachment]
        device, owner = current[attachment]
        if device in manual or (prior_device, prior["account"]) != (device, owner["account"]):
            continue
        row = values[owner["person"], domain]
        row[0] += up
        row[1] += down
    for (person, domain), pair in values.items():
        key = cfg["patrol"], cfg["start"], person
        # Bound domain churn without ever truncating the main meter.
        db.execute("""INSERT INTO personal_sites
                      (patrol,cycle,person,domain,uploaded,downloaded,site_up,site_down)
                      SELECT ?1,?2,?3,?4,0,0,?5,?6 WHERE
                      EXISTS(SELECT 1 FROM personal_sites WHERE patrol=?1 AND cycle=?2 AND person=?3 AND domain=?4)
                      OR NOT EXISTS(SELECT 1 FROM personal_sites WHERE patrol=?1 AND cycle=?2 AND person=?3 LIMIT 1 OFFSET 2047)
                      ON CONFLICT(patrol,cycle,person,domain) DO UPDATE SET
                      site_up=site_up+excluded.site_up,site_down=site_down+excluded.site_down""",
                   (*key, domain, *pair))


def site_report(db, cfg, person, *, legacy=False):
    """Only the largest domains need to be named. Keep the rest in their bucket."""
    up, down = ("uploaded", "downloaded") if legacy else ("site_up", "site_down")
    return [attribution.Entry("site", name, sent, received) for name, sent, received in db.execute(
        f"""SELECT domain,{up},{down} FROM personal_sites
            WHERE patrol=? AND cycle=? AND person=? AND ({up}>0 OR {down}>0)
            ORDER BY {up}+{down} DESC,domain LIMIT 50""",
        (cfg["patrol"], cfg["start"], person))]
