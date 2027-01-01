"""Shared administrator inbox. Current work is derived from its source of truth.

Observation and acknowledgment leave access unchanged. An explicit removal
can revoke current registrations, never historical usage or network policy.
"""

import logging
import sqlite3
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from . import device_ownership, policy_events, reset_requests, state, traffic, usage_warnings
from .data_amounts import gb_input
from .identity import check

LOG = logging.getLogger("libertybridge.inbox")
MAX_CONFLICTS = 512
POLICY_BATCH = 25
REQUEST_PREVIEW = 5
RETENTION = timedelta(days=7)
QUIET = timedelta(minutes=15)
REASONS = {
    "addresses": "One MAC used multiple IPv4 addresses on this network.",
    "networks": "One MAC was active on multiple networks.",
    "shared": "Multiple watched MACs used the same IPv4 address.",
    "owner": "This MAC address appeared on more than one account.",
    "bypass": "A personal sign-in matched an infrastructure bypass.",
}


def watch_macs(db, manual, bypass):
    """Observe only the addresses we already manage, including server exceptions."""
    return frozenset(manual).union(
        bypass, (r[0] for r in db.execute("SELECT mac FROM traffic_links"))
    )


def _record(db, conflicts, *, owners=(None, None)):
    stamp = state.now()
    now = datetime.fromisoformat(stamp)
    try:
        db.execute("SAVEPOINT conflict_log")
        try:
            db.execute(
                "DELETE FROM device_conflicts WHERE last_seen < ?", ((now - RETENTION).isoformat(),)
            )
            if conflicts:
                # Keep a continuous observation together. Each ownership change
                # reopens the warning with a fresh review ID, even within the
                # same second, so a stale form cannot hide another handoff.
                db.executemany(
                    """INSERT INTO device_conflicts(kind,vlan,mac,first_seen,last_seen,occurrences,
                                                   previous_account,new_account)
                       VALUES(?1,?2,?3,?4,?4,1,?6,?7)
                       ON CONFLICT(kind,vlan,mac) DO UPDATE SET last_seen=?4,
                           id=CASE WHEN kind='owner' THEN excluded.id ELSE id END,
                           previous_account=excluded.previous_account,new_account=excluded.new_account,
                           first_seen=CASE WHEN last_seen<?5 THEN ?4 ELSE first_seen END,
                           occurrences=CASE WHEN last_seen<?5 THEN 1 ELSE occurrences+1 END,
                           reviewed=CASE WHEN kind='owner' OR last_seen<?5 THEN 0 ELSE reviewed END""",
                    (
                        (kind, vlan, mac, stamp, (now - QUIET).isoformat(), *owners)
                        for kind, vlan, mac in sorted(conflicts)[:MAX_CONFLICTS]
                    ),
                )
                db.execute(
                    """DELETE FROM device_conflicts WHERE id IN
                              (SELECT id FROM device_conflicts ORDER BY last_seen DESC,id DESC
                               LIMIT -1 OFFSET ?)""",
                    (MAX_CONFLICTS,),
                )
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
    conflicts.update(
        ("shared", vlan, mac)
        for (vlan, _), macs in by_address.items()
        if len(macs) > 1
        for mac in macs
    )
    conflicts.update(
        ("networks", vlan, mac)
        for mac, vlans in by_network.items()
        if len(vlans) > 1
        for vlan in vlans
    )
    _record(db, conflicts)


def check_owner(db, device, vlan, mac, bypass):
    """Compare a verified attachment with its previous owner before replacing it."""
    if mac in bypass:
        _record(db, {("bypass", vlan, mac)})
        return
    # A sign-out releases the active link. The last verified owner still
    # identifies a handoff, even when the prior registration is revoked.
    change = db.execute(
        """WITH matches(device,priority) AS (
               SELECT device,1 FROM traffic_links WHERE mac=?1 AND vlan=?2
               UNION ALL SELECT device,2 FROM manual_devices WHERE mac=?1
               UNION ALL SELECT device,3 FROM device_owners WHERE mac=?1 AND vlan=?2)
           SELECT old.account,new.account FROM matches m
           JOIN devices old ON old.id=m.device JOIN devices new ON new.id=?3
           WHERE old.account<>new.account AND (old.revoked=0 OR m.priority=3)
           ORDER BY m.priority LIMIT 1""",
        (mac, vlan, device),
    ).fetchone()
    if change:
        owner_change(db, vlan, mac, *change)


def owner_change(db, vlan, mac, previous, current, *, late=False):
    """A late observation can reveal sharing without changing the current owner."""
    _record(db, {("owner", vlan, mac)}, owners=(previous, current))
    event = "Late device match, sign-in changed" if late else "Device ownership changed"
    state.audit(db, "bridge", f"{event} from account #{previous} to account #{current}")


def _registrations(db):
    """Group current registrations by MAC, including other VLANs and manual entries.

    An IP change can displace a traffic link while the registration still
    exists. A released owner is historical and cannot be selected for removal.
    """
    grouped = defaultdict(list)
    for row in db.execute(
        """WITH registrations AS (
              SELECT device,vlan,mac FROM device_owners WHERE released<seq
              UNION SELECT device,vlan,mac FROM traffic_links
              UNION SELECT device,vlan,mac FROM manual_devices)
           SELECT r.mac,r.vlan,r.device,d.account,d.name,d.paused,s.seq,
                  a.full_name,a.username,l.device IS NOT NULL AS linked
           FROM registrations r JOIN devices d ON d.id=r.device
           JOIN accounts a ON a.id=d.account
           LEFT JOIN device_signins s ON s.device=r.device
           LEFT JOIN traffic_links l USING(device,vlan,mac)
           WHERE d.revoked=0 AND a.status='active' AND a.patrol=(SELECT patrol FROM settings)
           ORDER BY r.mac,r.vlan,r.device"""
    ):
        grouped[row["mac"]].append(row)
    return grouped


def _snapshot(conflict, registrations):
    # A re-login, replacement or move to another VLAN invalidates the whole
    # choice, including "all". Never use the form to choose a MAC or network.
    return state.digest(
        str(
            (
                conflict["id"],
                conflict["first_seen"],
                conflict["mac"],
                [tuple(row) for row in registrations],
            )
        )
    )


def review(db, operator, form):
    """Recheck the event and any removal targets under the caller's write lock."""
    stale = "This conflict changed or was already reviewed. Refresh the inbox."
    action = form.get("action", "review")
    check(action in ("review", "keep", "remove"), "Choose a conflict action.")
    targets = []
    if action != "review":
        event = db.execute(
            """SELECT * FROM device_conflicts WHERE id=? AND first_seen=? AND reviewed=0
               AND kind='owner' AND last_seen>=?""",
            (
                form.get("id"),
                form.get("first_seen"),
                (datetime.fromisoformat(state.now()) - RETENTION).isoformat(),
            ),
        ).fetchone()
        check(event, stale, 409)
        registrations = _registrations(db)[event["mac"]]
        check(registrations and form.get("snapshot") == _snapshot(event, registrations), stale, 409)
        if action == "remove":
            target = form.get("target")
            targets = [r for r in registrations if target in ("all", str(r["device"]))]
            check(targets, "Choose a current registration or all accounts.")
            check(
                form.get("confirm") == "yes",
                "Confirm removal of the selected device registrations.",
            )
    changed = db.execute(
        """UPDATE device_conflicts SET reviewed=1
           WHERE id=? AND first_seen=? AND reviewed=0""",
        (form.get("id"), form.get("first_seen")),
    )
    check(changed.rowcount == 1, stale, 409)
    for target in targets:
        device_ownership.remove(db, target["device"])
        state.audit(
            db,
            operator,
            f"Removed device #{target['device']} from account #{target['account']} "
            "after a device conflict",
        )
    if not targets:
        state.audit(db, operator, "Reviewed a device conflict")


@dataclass(frozen=True, slots=True)
class ReviewLink:
    sections: tuple[str, ...]
    title: str
    label: str
    url: str


def account_review(count):
    if count:
        return ReviewLink(
            ("overview", "people"),
            f"{count} account{'s' if count != 1 else ''} pending approval",
            "Review requests",
            "/admin/people?status=pending",
        )


def policy_review(size):
    if size:
        count = f"{POLICY_BATCH}+" if size > POLICY_BATCH else str(size)
        return ReviewLink(
            ("alerts",),
            f"{count} policy alert{'s' if size != 1 else ''}",
            "Review in Inbox",
            "/admin/inbox#policy-reviews",
        )


def _pending_requests(db, cfg):
    return db.execute(
        "SELECT count(*) FROM crew_accounts WHERE patrol=? AND status='pending'",
        (cfg["patrol"],),
    ).fetchone()[0]


def pending_review(db, cfg, section):
    """Return only the link for a polling page, never its full directory or history."""
    if section == "overview":
        return account_review(_pending_requests(db, cfg))
    check(section == "alerts", "Unknown review section.", 404)
    return policy_review(policy_events.pending_count(db, cfg, POLICY_BATCH + 1))


@dataclass(frozen=True, slots=True)
class Notice:
    """One Inbox group. The count includes pending items beyond any preview."""

    key: str
    title: str
    count: int
    summary: str
    message: str
    link: str = ""
    action: str = ""
    details: tuple = ()
    conflicts: tuple = ()
    resets: tuple = ()
    policy: tuple = ()
    review: ReviewLink | None = None
    applicants: tuple = ()
    worker_issue: bool = False


def _health(info):
    if info["enabled"] and not info["healthy"]:
        target = "traffic-error" if info["error"] else "traffic-control"
        return Notice(
            key="internet-controls",
            title="Check internet controls",
            count=1,
            summary=info["error"] or info["grant_message"] or "Internet mode unconfirmed",
            message="Verify both workers and the requested mode.",
            link=f"/admin#{target}",
            action="Check bridge",
            worker_issue=True,
        )


def _resets(db, cfg, *, details):
    requests = reset_requests.pending(db, cfg) if details else ()
    count = len(requests) if details else reset_requests.pending_count(db, cfg)
    if count:
        return Notice(
            key="password-resets",
            title="Password reset requests",
            count=count,
            summary="Verify identity in person",
            message="Anyone can enter a username. Check ID in person before giving out a one-time code.",
            resets=requests,
        )


def _requests(pending, members):
    link = account_review(pending)
    if link:
        applicants = sorted(
            (member for member in members if member["status"] == "pending"),
            key=lambda member: member["id"],
        )
        message = f"Showing the oldest {REQUEST_PREVIEW}. " if pending > REQUEST_PREVIEW else ""
        return Notice(
            key="account-approvals",
            title="Account approvals",
            count=pending,
            summary="Check IDs and request numbers",
            message=message + "Check each applicant’s ID and request number before approving.",
            link=link.url,
            action=link.label,
            review=link,
            applicants=tuple(applicants[:REQUEST_PREVIEW]),
        )


_OPEN_CONFLICTS = "WHERE c.reviewed=0 AND c.last_seen>=?"


def _conflicts(db, cfg, members, *, details):
    args = ((cfg["as_of"] - RETENTION).isoformat(),)
    if details:
        issues = _conflict_details(db, args, members)
        count = len(issues)
    else:
        issues = ()
        count = db.execute(
            f"SELECT count(*) FROM device_conflicts c {_OPEN_CONFLICTS}", args
        ).fetchone()[0]
    if count:
        return Notice(
            key="device-conflicts",
            title="Device conflicts",
            count=count,
            summary="Check device registrations",
            message="Shared adapters and address changes can trigger warnings. Check the current "
            "registrations before removing a device.",
            link="/admin/network",
            action="Review network",
            conflicts=issues,
        )


def _conflict_details(db, args, members):
    rows = db.execute(
        f"""SELECT c.*, p.label FROM device_conflicts c LEFT JOIN policy p
            ON p.category='infrastructure' AND p.address=upper(c.mac)
            {_OPEN_CONFLICTS} ORDER BY c.last_seen DESC, c.id DESC""",
        args,
    ).fetchall()
    if not rows:
        return ()
    people = {member["id"]: member for member in members}
    active = _registrations(db)
    issues = []
    for row in rows:
        registrations = active[row["mac"]]
        current = next((r for r in registrations if r["vlan"] == row["vlan"]), None)
        issues.append(
            dict(
                row,
                reason=REASONS[row["kind"]],
                private=traffic.local_address(row["mac"]),
                previous=people.get(row["previous_account"]),
                latest=people.get(row["new_account"]),
                current=current,
                registrations=registrations,
                snapshot=_snapshot(row, registrations),
            )
        )
    return tuple(issues)


def _policy(db, cfg, *, details):
    count = policy_events.pending_count(db, cfg)
    if not count:
        return
    events = policy_events.recent(db, cfg, POLICY_BATCH, pending=True) if details else ()
    message = f"Showing the latest {POLICY_BATCH}. " if count > POLICY_BATCH else ""
    message += (
        "Downloads are grouped in 15-minute windows. Background apps and embedded content "
        "can trigger alerts. A match cannot establish what someone viewed. "
        "Marking it reviewed clears the alert for all administrators. New activity reopens it."
    )
    return Notice(
        key="policy-reviews",
        title="Domain alerts",
        count=count,
        summary="Downloads grouped in 15-minute windows",
        message=message,
        link="/admin/alerts/history",
        action="View alert history",
        policy=tuple(events),
        review=policy_review(count),
    )


def _usage(db, cfg, members):
    settings = usage_warnings.read(db)
    groups = defaultdict(list)
    for warning in usage_warnings.pending(db, cfg, members, settings):
        groups[warning.kind].append(warning)
    for kind in ("over", "rapid", "near"):
        rows = groups[kind]
        if not rows:
            continue
        if kind == "rapid":
            interval = f"{settings.minutes} minute{'s' if settings.minutes != 1 else ''}"
            key = "rapid-use"
            title = "Rapid use"
            summary = f"{gb_input(settings.rapid_bytes)} GB in {interval}"
            message = (
                f"Current bursts show uploads and downloads across all devices in the last {interval}. "
                "Ended bursts show the total when the alert first appeared. "
                f"Review clears this warning for all administrators for {interval}."
            )
            rows.sort(key=lambda w: -w.used)
        elif kind == "near":
            key = "near-limit"
            title = "Near limit"
            summary = f"At least {settings.percent}% of allowance used"
            message = (
                f"At least {settings.percent}% used this cycle. Review clears this warning for everyone. "
                "Reaching the allowance triggers a separate warning."
            )
            rows.sort(key=lambda w: w.limit - w.used)
        else:
            key = "allowance-reached"
            title = "Allowance reached"
            summary = "At or over the cycle allowance"
            message = (
                "Current cycle, including uploads and downloads. Monitor only allows continued use. "
                "Review clears this warning for everyone for the current allowance and cycle."
            )
            rows.sort(key=lambda w: w.limit - w.used)
        yield Notice(
            key=key,
            title=title,
            count=len(rows),
            summary=summary,
            message=message,
            link="/admin/alerts/usage#" + ("rapid-use" if kind == "rapid" else "allowance"),
            action="Usage alert settings",
            details=tuple(rows),
        )


def notices(db, cfg, info, pending, members, *, details=True):
    """Keep all counts live. Load evidence and action targets only for an open Inbox."""
    groups = (
        _health(info),
        _requests(pending, members if details else ()),
        _resets(db, cfg, details=details),
        _conflicts(db, cfg, members, details=details),
        _policy(db, cfg, details=details),
        *_usage(db, cfg, members),
    )
    return [notice for notice in groups if notice]


def summary(db, cfg, info):
    """Resolve navigation from the same sources without loading the full directory."""
    return notices(
        db,
        cfg,
        info,
        _pending_requests(db, cfg),
        usage_warnings.active_members(db, cfg),
        details=False,
    )


def count(groups):
    """Each actionable item counts once, even when a preview is truncated."""
    return sum(group.count for group in groups)
