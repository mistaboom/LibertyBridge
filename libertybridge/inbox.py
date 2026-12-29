"""Shared administrator inbox. Current work is derived from its source of truth.

Observing or reviewing an event cannot change a grant, bypass, registration,
balance or account status.
"""

import logging
import sqlite3
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from . import state, traffic, usage_warnings
from .identity import check

LOG = logging.getLogger("libertybridge.inbox")
MAX_CONFLICTS = 512
RETENTION = timedelta(days=7)
QUIET = timedelta(minutes=15)
REASONS = {
    "addresses": "One MAC used multiple IPv4 addresses on this network.",
    "networks": "One MAC was active on multiple networks.",
    "shared": "Multiple watched MACs used the same IPv4 address.",
    "owner": "A portal sign-in matched a MAC registered to another account.",
    "bypass": "A personal sign-in matched an infrastructure bypass.",
}


def watch_macs(db, manual, bypass):
    """Observe only the addresses we already manage, including server exceptions."""
    return frozenset(manual).union(bypass, (r[0] for r in db.execute("SELECT mac FROM traffic_links")))


def _record(db, conflicts):
    stamp = state.now()
    now = datetime.fromisoformat(stamp)
    try:
        db.execute("SAVEPOINT conflict_log")
        try:
            db.execute("DELETE FROM device_conflicts WHERE last_seen < ?", ((now - RETENTION).isoformat(),))
            if conflicts:
                # Keep a continuous incident together. Acknowledging it clears
                # the shared queue until the same condition returns after a gap.
                db.executemany(
                    """INSERT INTO device_conflicts(kind,vlan,mac,first_seen,last_seen,occurrences)
                       VALUES(?1,?2,?3,?4,?4,1)
                       ON CONFLICT(kind,vlan,mac) DO UPDATE SET last_seen=?4,
                           first_seen=CASE WHEN last_seen<?5 THEN ?4 ELSE first_seen END,
                           occurrences=CASE WHEN last_seen<?5 THEN 1 ELSE occurrences+1 END,
                           reviewed=CASE WHEN last_seen<?5 THEN 0 ELSE reviewed END""",
                    ((kind, vlan, mac, stamp, (now - QUIET).isoformat())
                     for kind, vlan, mac in sorted(conflicts)[:MAX_CONFLICTS]),
                )
                db.execute("""DELETE FROM device_conflicts WHERE id IN
                              (SELECT id FROM device_conflicts ORDER BY last_seen DESC,id DESC
                               LIMIT -1 OFFSET ?)""", (MAX_CONFLICTS,))
        except sqlite3.Error:
            db.execute("ROLLBACK TO conflict_log")
            raise
        finally:
            db.execute("RELEASE conflict_log")
    except sqlite3.Error:
        LOG.warning("Device conflict recording unavailable")


def observe(db, attachments, watched, networks):
    """Look for simultaneous private IPv4 observations, never ordinary DHCP churn."""
    by_mac, by_address, by_network = defaultdict(set), defaultdict(set), defaultdict(set)
    for vlan, mac, address in attachments:
        if mac in watched and traffic.client_address(address, networks):
            by_mac[vlan, mac].add(address)
            by_address[vlan, address].add(mac)
            by_network[mac].add(vlan)
    conflicts = {("addresses", vlan, mac) for (vlan, mac), ips in by_mac.items() if len(ips) > 1}
    conflicts.update(("shared", vlan, mac) for (vlan, _), macs in by_address.items()
                     if len(macs) > 1 for mac in macs)
    conflicts.update(("networks", vlan, mac) for mac, vlans in by_network.items()
                     if len(vlans) > 1 for vlan in vlans)
    _record(db, conflicts)


def check_owner(db, device, vlan, mac, bypass):
    """Call before a direct authenticated observation supersedes any earlier link."""
    if mac in bypass:
        _record(db, {("bypass", vlan, mac)})
        return
    previous = db.execute(
        """SELECT 1 FROM devices old JOIN devices new ON new.id=?
           WHERE old.account<>new.account AND old.revoked=0 AND old.id IN (
             SELECT device FROM traffic_links WHERE mac=? AND vlan=?
             UNION ALL SELECT device FROM manual_devices WHERE mac=?) LIMIT 1""",
        (device, mac, vlan, mac),
    ).fetchone()
    if previous:
        _record(db, {("owner", vlan, mac)})


def review(db, operator, form):
    changed = db.execute(
        """UPDATE device_conflicts SET reviewed=1
           WHERE id=? AND first_seen=? AND reviewed=0""", (form.get("id"), form.get("first_seen"))
    )
    check(changed.rowcount == 1, "This conflict changed or was already reviewed. Refresh the inbox.", 409)
    state.audit(db, operator, "Reviewed a device conflict")


@dataclass(frozen=True, slots=True)
class Notice:
    title: str
    message: str
    link: str = ""
    action: str = ""
    details: tuple = ()
    conflicts: tuple = ()


def _health(db, cfg, info, pending, members):
    if info["enabled"] and not info["healthy"]:
        target = "traffic-error" if info["error"] else "traffic-control"
        return Notice("Check internet controls", info["error"] or info["grant_message"]
                      or "Verify both workers and the requested mode.", f"/admin#{target}", "Check bridge")


def _requests(db, cfg, info, pending, members):
    if pending:
        return Notice(f"{pending} account{'s' if pending != 1 else ''} pending approval",
                      "Check each applicant’s ID and request number before approving.",
                      "/admin/people?status=pending", "Review requests")


def _conflicts(db, cfg, info, pending, members):
    rows = db.execute(
        """SELECT c.*, p.label FROM device_conflicts c LEFT JOIN policy p
           ON p.category='infrastructure' AND p.address=upper(c.mac)
           WHERE c.reviewed=0 AND c.last_seen>=? ORDER BY c.last_seen DESC, c.id DESC""",
        ((cfg["as_of"] - RETENTION).isoformat(),),
    )
    issues = tuple(dict(row, reason=REASONS[row["kind"]]) for row in rows)
    if issues:
        return Notice(f"{len(issues)} device conflict{'s' if len(issues) != 1 else ''}",
                      "Check the network and registration before acting. Shared adapters, servers and "
                      "address changes can produce these warnings. Review leaves access unchanged.",
                      "/admin/network", "Review network", conflicts=issues)


def _usage(db, cfg, members):
    settings = usage_warnings.read(db)
    groups = defaultdict(list)
    for warning in usage_warnings.pending(db, cfg, members, settings):
        groups[warning.kind].append(warning)
    for kind in ("over", "rapid", "near"):
        rows = groups[kind]
        if not rows:
            continue
        count = f"{len(rows)} account{'s' if len(rows) != 1 else ''}"
        if kind == "rapid":
            interval = f"{settings.minutes} minute{'s' if settings.minutes != 1 else ''}"
            title = f"Rapid use · {count}"
            message = (f"Uploads and downloads across all devices in the last {interval}. "
                       f"Review clears this warning for all administrators for {interval}.")
            rows.sort(key=lambda w: -w.used)
        elif kind == "near":
            title = f"{count} nearing allowance"
            message = (f"At least {settings.percent}% used this cycle. Review clears this warning for everyone. "
                       "Reaching the allowance triggers a separate warning.")
            rows.sort(key=lambda w: w.limit - w.used)
        else:
            label = "at or over allowance" if any(w.used == w.limit for w in rows) else "over allowance"
            title = f"{count} {label}"
            message = ("Current cycle, including uploads and downloads. Monitor only allows continued use. "
                       "Review clears this warning for everyone for the current allowance and cycle.")
            rows.sort(key=lambda w: w.limit - w.used)
        yield Notice(title, message, details=tuple(rows))


SOURCES = (_health, _requests, _conflicts)


def notices(db, cfg, info, pending, members):
    items = [notice for source in SOURCES if (notice := source(db, cfg, info, pending, members))]
    items.extend(_usage(db, cfg, members))
    return items
