"""Short-lived administrator evidence for catalog matches, independent of billing.

Only confirmed download deltas from the transfer observer are accepted.
Discard DNS questions and attempts. A transfer cannot establish intent.
"""

import hmac
import re
import secrets
from collections import defaultdict
from datetime import UTC, timedelta
from ipaddress import ip_address
from itertools import chain, islice

from . import policy_domains, state, traffic
from .identity import check
from .network import canonical_mac

_WINDOW = 15 * 60
_RETENTION = timedelta(days=30)
_MAX_GROUPS = 20_000
_MAX_INTERVAL = 4096
_SITE = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")


def initialize(db):
    """Install during state migration. The patrol secret never goes to the UI."""
    db.execute("""CREATE TABLE IF NOT EXISTS policy_event_scope (
        id INTEGER PRIMARY KEY CHECK(id=1), patrol INTEGER NOT NULL, secret BLOB NOT NULL
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS policy_events (
        id INTEGER PRIMARY KEY, fingerprint BLOB UNIQUE NOT NULL,
        first TEXT NOT NULL, last TEXT NOT NULL, count INTEGER NOT NULL CHECK(count>0),
        category TEXT NOT NULL CHECK(category IN ('adult','gambling')),
        evidence TEXT NOT NULL CHECK(evidence IN ('tls','http','udp')),
        downloaded INTEGER NOT NULL CHECK(typeof(downloaded)='integer' AND downloaded>0),
        site TEXT NOT NULL, vlan INTEGER NOT NULL CHECK(vlan BETWEEN 0 AND 4094), address TEXT,
        account INTEGER REFERENCES accounts ON DELETE CASCADE,
        device INTEGER REFERENCES devices ON DELETE CASCADE,
        CHECK((account IS NULL AND device IS NULL AND address IS NOT NULL) OR
              (account IS NOT NULL AND device IS NOT NULL AND address IS NULL))
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS policy_first ON policy_events(first)")
    db.execute("CREATE INDEX IF NOT EXISTS policy_latest ON policy_events(last)")
    if not any(row[1] == "reviewed_count" for row in db.execute("PRAGMA table_info(policy_events)")):
        # The count advances even when multiple intervals share a timestamp.
        # Keeping the review on the group gives it exactly the same lifetime.
        db.execute("""ALTER TABLE policy_events ADD COLUMN reviewed_count INTEGER NOT NULL
                      DEFAULT 0 CHECK(reviewed_count BETWEEN 0 AND count)""")
    db.execute("""CREATE INDEX IF NOT EXISTS policy_pending ON policy_events(last)
                  WHERE reviewed_count<count""")


def clear(db):
    """Discard all observations and the short-lived grouping key together."""
    db.execute("DELETE FROM policy_events")
    db.execute("DELETE FROM policy_event_scope")


def _validated(event, networks, match):
    """Keep only exact catalog entries. Discard invalid observations before SQL."""
    if not isinstance(event, (tuple, list)) or len(event) != 5:
        return
    attachment, category, evidence, site, downloaded = event
    if (not isinstance(attachment, (tuple, list)) or len(attachment) != 3
            or type(downloaded) is not int or not 0 < downloaded < 2**63
            or category not in ("adult", "gambling") or evidence not in ("tls", "http", "udp")
            or not isinstance(site, str) or len(site) > 253 or not _SITE.fullmatch(site)):
        return
    vlan, mac, address = attachment
    if (type(vlan) is not int or not 0 <= vlan <= 4094 or not isinstance(address, str)
            or not isinstance(mac, str) or len(mac) > 17
            or len(address) > 45 or "%" in address):
        return
    try:
        mac = canonical_mac(mac).lower()
        ip = ip_address(address)
        if not any(ip in net for net in networks):
            return
        if match(site.encode("ascii")) != (category, site):
            return
    except (ValueError, ImportError, IndexError):
        # The optional catalog may be missing or invalid after an interrupted
        # upgrade. No match is safer than blocking a meter commit.
        return
    return ((vlan, mac, str(ip)), category, evidence, site), downloaded


def _owner(key, before, after):
    """Both ends of the interval must independently agree on the registration."""
    if key in after and key in before:
        prior_device, prior = before[key]
        device, owner = after[key]
        if (prior_device, prior["account"], prior["person"]) == (
            device, owner["account"], owner["person"]
        ):
            return owner["account"], device
    return None, None


def record(db, cfg, events, owners, *, policy_match=None):
    """Return the number of accepted transfer deltas, never a visit count."""
    if not db.in_transaction:
        raise ValueError("An open transaction is required")
    now = cfg["as_of"].astimezone(UTC)
    stamp = now.isoformat()
    scope = db.execute("SELECT patrol,secret FROM policy_event_scope").fetchone()
    if scope and scope["patrol"] != cfg["patrol"]:
        clear(db)
        scope = None
    if scope:
        db.execute("DELETE FROM policy_events WHERE first<?", ((now - _RETENTION).isoformat(),))
    try:
        batch = islice(events, _MAX_INTERVAL)
        initial = next(batch)
    except (TypeError, StopIteration):
        return 0

    networks, bypass = traffic.policy(db)
    match = policy_domains.match if policy_match is None else policy_match
    groups = defaultdict(lambda: [0, 0])
    for event in chain((initial,), batch):
        result = _validated(event, networks, match)
        if result is not None:
            key, downloaded = result
            totals = groups[key]
            if totals[1] + downloaded < 2**63:
                totals[0] += 1
                totals[1] += downloaded
    if not groups:
        return 0
    if scope is None:
        secret = secrets.token_bytes(32)
        db.execute("INSERT INTO policy_event_scope VALUES(1,?,?)", (cfg["patrol"], secret))
    else:
        secret = scope["secret"]
    verified = traffic.bindings(db, cfg, networks, bypass) if owners else {}
    bucket = int(now.timestamp()) // _WINDOW
    accepted = 0
    for (link, category, evidence, site), (count, downloaded) in groups.items():
        vlan, mac, address = link
        account, device = _owner(link, owners, verified)
        # The grouping digest includes the evidence and time slot. No MAC or
        # reusable identifier for an unresolved device leaves this transaction.
        key = f"{bucket}/{vlan}/{mac}/{address}/{account}/{device}/{category}/{evidence}/{site}"
        fingerprint = hmac.digest(secret, key.encode("ascii"), "sha256")[:16]
        changed = db.execute(
            """INSERT INTO policy_events(fingerprint,first,last,count,category,evidence,
                                        downloaded,site,vlan,address,account,device)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(fingerprint) DO UPDATE SET first=min(first,excluded.first),
               last=max(last,excluded.last),count=count+excluded.count,
               downloaded=downloaded+excluded.downloaded
               WHERE downloaded<=9223372036854775807-excluded.downloaded""",
            (fingerprint, stamp, stamp, count, category, evidence, downloaded, site,
             vlan, address if device is None else None, account, device),
        )
        if changed.rowcount:
            accepted += count
    # Drop oldest groups at capacity, even under a burst of distinct attachments.
    excess = db.execute("SELECT count(*) FROM policy_events").fetchone()[0] - _MAX_GROUPS
    if excess > 0:
        db.execute("""DELETE FROM policy_events WHERE id IN (
                   SELECT id FROM policy_events ORDER BY last,id LIMIT ?)""", (excess,))
    return accepted


def _lower(cfg):
    return (cfg["as_of"].astimezone(UTC) - _RETENTION).isoformat()


def _token(row, count):
    # A cleared patrol or a usage reset can reuse a row ID. Bind reviews to
    # the specific group and number of observations shown, without publishing
    # the internal device fingerprint.
    return f"{count}." + state.digest(f"{row['fingerprint'].hex()}:{count}")


def recent(db, cfg, limit=100, *, pending=False):
    """Administrator-only rows. Never resolve an old address against current links."""
    if type(limit) is not int or limit <= 0:
        return []
    unreviewed = "AND e.reviewed_count<e.count" if pending else ""
    rows = db.execute(
        f"""SELECT e.id,e.fingerprint,e.first,e.last,e.count,e.category,e.evidence,e.downloaded,e.site,e.vlan,e.address,
                  e.account,e.device,a.record_username AS username,a.full_name,d.name
           FROM policy_events e
           LEFT JOIN account_records a ON a.id=e.account AND a.patrol=?1
           LEFT JOIN devices d ON d.id=e.device AND d.account=a.id
           WHERE e.first>=?2 AND EXISTS (SELECT 1 FROM policy_event_scope WHERE patrol=?1) {unreviewed}
           ORDER BY e.last DESC,e.id DESC LIMIT ?3""",
        (cfg["patrol"], _lower(cfg), min(limit, _MAX_GROUPS)),
    )
    events = []
    for row in rows:
        event = dict(row)
        del event["fingerprint"]
        if pending:
            event["token"] = _token(row, row["count"])
        events.append(event)
    return events


def review(db, cfg, operator, form):
    """Acknowledge only observations the administrator saw, even on an active download."""
    row = db.execute(
        """SELECT id,fingerprint,reviewed_count,count FROM policy_events
           WHERE id=? AND first>=? AND EXISTS (SELECT 1 FROM policy_event_scope WHERE patrol=?)""",
        (form.get("id"), _lower(cfg), cfg["patrol"]),
    ).fetchone()
    stale = "This policy alert changed or was already reviewed. Refresh the inbox."
    token = form.get("token", "")
    seen = token.partition(".")[0]
    check(row and re.fullmatch(r"[1-9][0-9]{0,18}", seen), stale, 409)
    count = int(seen)
    check(row["reviewed_count"] < count <= row["count"] and token == _token(row, count), stale, 409)
    db.execute("UPDATE policy_events SET reviewed_count=? WHERE id=?", (count, row["id"]))
    # The audit trail outlives the evidence. Do not copy identifying details.
    state.audit(db, operator, "Reviewed a policy alert")
