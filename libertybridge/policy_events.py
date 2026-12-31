"""Short-lived administrator evidence for catalog matches, independent of billing.

Only confirmed download deltas from the transfer observer are accepted.
Discard DNS questions and attempts. A transfer cannot establish intent.
"""

import hmac
import json
import re
import secrets
from collections import defaultdict
from datetime import UTC, timedelta
from ipaddress import ip_address
from itertools import chain, islice

from . import policy_domains, policy_thresholds, state, traffic
from .identity import check, text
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
    # SQLite cannot drop the old two-category check in place. Preserve the
    # original row IDs, fingerprints and review progress through the rebuild.
    columns = {row[1] for row in db.execute("PRAGMA table_info(policy_events)")}
    rebuild = bool(columns) and not {"reviewed_count", "reviews"} <= columns
    if rebuild:
        db.execute("ALTER TABLE policy_events RENAME TO previous_policy_events")
    db.execute("""CREATE TABLE IF NOT EXISTS policy_events (
        id INTEGER PRIMARY KEY, fingerprint BLOB UNIQUE NOT NULL,
        first TEXT NOT NULL, last TEXT NOT NULL, count INTEGER NOT NULL CHECK(count>0),
        category TEXT NOT NULL CHECK(length(category)>0),
        evidence TEXT NOT NULL CHECK(evidence IN ('tls','http','udp')),
        downloaded INTEGER NOT NULL CHECK(typeof(downloaded)='integer' AND downloaded>0),
        site TEXT NOT NULL, vlan INTEGER NOT NULL CHECK(vlan BETWEEN 0 AND 4094), address TEXT,
        account INTEGER REFERENCES accounts ON DELETE CASCADE,
        device INTEGER REFERENCES devices ON DELETE CASCADE,
        reviewed_count INTEGER NOT NULL DEFAULT 0 CHECK(reviewed_count BETWEEN 0 AND count),
        reviews TEXT NOT NULL DEFAULT '[]',
        CHECK((account IS NULL AND device IS NULL AND address IS NOT NULL) OR
              (account IS NOT NULL AND device IS NOT NULL AND address IS NULL))
    )""")
    if rebuild:
        fields = "id,fingerprint,first,last,count,category,evidence,downloaded,site,vlan,address,account,device"
        for name in ("reviewed_count", "reviews"):
            if name in columns:
                fields += "," + name
        db.execute(
            f"INSERT INTO policy_events({fields}) SELECT {fields} FROM previous_policy_events"
        )
        db.execute("DROP TABLE previous_policy_events")
    db.execute("CREATE INDEX IF NOT EXISTS policy_first ON policy_events(first)")
    db.execute("CREATE INDEX IF NOT EXISTS policy_latest ON policy_events(last)")
    db.execute("""CREATE INDEX IF NOT EXISTS policy_pending ON policy_events(last)
                  WHERE reviewed_count<count""")


def clear(db):
    """Discard all observations and the short-lived grouping key together."""
    db.execute("DELETE FROM policy_events")
    db.execute("DELETE FROM policy_event_scope")


def matches(category):
    """Decode the policy names and matched list labels seen at transfer time."""
    if category in ("adult", "gambling"):
        return [dict(name=category.title(), lists=[], total=0)]
    from .policies import MAX_LISTS, MAX_NAME, MAX_POLICIES, MAX_SOURCE_NAME

    def label(value, limit):
        return (
            isinstance(value, str)
            and 0 < len(value) <= limit
            and value.isprintable()
            and bool(value.strip())
        )

    if not isinstance(category, str) or not category.startswith("["):
        return []
    try:
        items = json.loads(category)
    except (ValueError, RecursionError):
        return []
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_POLICIES:
        return []
    required = {"name", "lists", "total"}
    for item in items:
        if not isinstance(item, dict) or item.keys() - {"threshold_kib"} != required:
            return []
        sources, total = item["lists"], item["total"]
        threshold = item.get("threshold_kib", policy_thresholds.DEFAULT_THRESHOLD_KIB)
        if (
            not label(item["name"], MAX_NAME)
            or not isinstance(sources, list)
            or type(threshold) is not int
            or not 1 <= threshold <= policy_thresholds.MAX_THRESHOLD_KIB
            or type(total) is not int
            or not 1 <= len(sources) <= total <= MAX_LISTS
            or not all(label(source, MAX_SOURCE_NAME) for source in sources)
        ):
            return []
    return items


def _validated(event, networks, match):
    """Keep only exact catalog entries. Discard invalid observations before SQL."""
    if not isinstance(event, (tuple, list)) or len(event) not in (5, 6):
        return
    attachment, category, evidence, site, *original, downloaded = event
    snapshot = original[0] if original else category
    if (
        not isinstance(attachment, (tuple, list))
        or len(attachment) != 3
        or type(downloaded) is not int
        or not 0 < downloaded < 2**63
        or not isinstance(category, str)
        or evidence not in ("tls", "http", "udp")
        or not isinstance(site, str)
        or len(site) > 253
        or not _SITE.fullmatch(site)
    ):
        return
    vlan, mac, address = attachment
    if (
        type(vlan) is not int
        or not 0 <= vlan <= 4094
        or not isinstance(address, str)
        or not isinstance(mac, str)
        or len(mac) > 17
        or len(address) > 45
        or "%" in address
    ):
        return
    try:
        mac = canonical_mac(mac).lower()
        ip = ip_address(address)
        if not any(ip in net for net in networks):
            return
        if match(site.encode("ascii")) != (snapshot, site):
            return
        items = matches(category)
        if not items:
            return
        if original:
            # Deltas alone do not indicate the connection total. Only accept an
            # exact threshold group from the original, still-current snapshot.
            complete = matches(snapshot)
            limit = max(policy_thresholds.required_bytes(item) for item in items)
            if (
                len(items) >= len(complete)
                or policy_thresholds.qualified(complete, limit) != category
            ):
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
            device,
            owner["account"],
            owner["person"],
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
        fingerprint = hmac.digest(secret, key.encode("utf-8"), "sha256")[:16]
        changed = db.execute(
            """INSERT INTO policy_events(fingerprint,first,last,count,category,evidence,
                                        downloaded,site,vlan,address,account,device)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(fingerprint) DO UPDATE SET first=min(first,excluded.first),
               last=max(last,excluded.last),count=count+excluded.count,
               downloaded=downloaded+excluded.downloaded
               WHERE downloaded<=9223372036854775807-excluded.downloaded""",
            (
                fingerprint,
                stamp,
                stamp,
                count,
                category,
                evidence,
                downloaded,
                site,
                vlan,
                address if device is None else None,
                account,
                device,
            ),
        )
        if changed.rowcount:
            accepted += count
    # Drop oldest groups at capacity, even under a burst of distinct attachments.
    excess = db.execute("SELECT count(*) FROM policy_events").fetchone()[0] - _MAX_GROUPS
    if excess > 0:
        db.execute(
            """DELETE FROM policy_events WHERE id IN (
                   SELECT id FROM policy_events ORDER BY last,id LIMIT ?)""",
            (excess,),
        )
    return accepted


def _lower(cfg):
    return (cfg["as_of"].astimezone(UTC) - _RETENTION).isoformat()


def _token(row, count):
    # A cleared patrol or a usage reset can reuse a row ID. Bind reviews to
    # the specific group and number of observations shown, without publishing
    # the internal device fingerprint.
    return f"{count}." + state.digest(f"{row['fingerprint'].hex()}:{count}")


# Both the lightweight banner and Inbox use the same patrol, retention and
# review boundary. A new observation in a reviewed group reopens that group.
_VISIBLE = "e.first>=?2 AND EXISTS (SELECT 1 FROM policy_event_scope WHERE patrol=?1)"
_PENDING = "AND e.reviewed_count<e.count"


def pending_count(db, cfg, limit=-1):
    """Count pending groups without loading evidence. Banners may limit the scan."""
    return db.execute(
        f"""SELECT count(*) FROM (
                SELECT 1 FROM policy_events e WHERE {_VISIBLE} {_PENDING} LIMIT ?3
            )""",
        (cfg["patrol"], _lower(cfg), limit),
    ).fetchone()[0]


def recent(db, cfg, limit=100, *, pending=False):
    """Administrator-only rows. Never resolve an old address against current links."""
    if type(limit) is not int or limit <= 0:
        return []
    unreviewed = _PENDING if pending else ""
    rows = db.execute(
        f"""SELECT e.id,e.fingerprint,e.first,e.last,e.count,e.category,e.evidence,e.downloaded,e.site,e.vlan,e.address,
                  e.account,e.device,a.record_username AS username,a.full_name,d.name,e.reviewed_count,e.reviews
           FROM policy_events e
           LEFT JOIN account_records a ON a.id=e.account AND a.patrol=?1
           LEFT JOIN devices d ON d.id=e.device AND d.account=a.id
           WHERE {_VISIBLE} {unreviewed}
           ORDER BY e.last DESC,e.id DESC LIMIT ?3""",
        (cfg["patrol"], _lower(cfg), min(limit, _MAX_GROUPS)),
    )
    events = []
    for row in rows:
        event = dict(row)
        del event["fingerprint"]
        event["matches"] = matches(row["category"])
        event["reviews"] = json.loads(row["reviews"])
        if pending:
            event["token"] = _token(row, row["count"])
        events.append(event)
    return events


def review(db, cfg, operator, form):
    """Acknowledge only observations the administrator saw, even on an active download."""
    row = db.execute(
        """SELECT id,fingerprint,reviewed_count,count,reviews FROM policy_events
           WHERE id=? AND first>=? AND EXISTS (SELECT 1 FROM policy_event_scope WHERE patrol=?)""",
        (form.get("id"), _lower(cfg), cfg["patrol"]),
    ).fetchone()
    stale = "This policy alert changed or was already reviewed. Refresh the inbox."
    token = form.get("token", "")
    seen = token.partition(".")[0]
    check(row and re.fullmatch(r"[1-9][0-9]{0,18}", seen), stale, 409)
    count = int(seen)
    check(row["reviewed_count"] < count <= row["count"] and token == _token(row, count), stale, 409)
    check(form.get("confirm") == "yes", "Confirm the review for all administrators.")
    note = text(form.get("note"), "review note", 500, optional=True)
    # Review details expire with the evidence, including when a backup clears
    # the group. Later activity can reopen it without replacing earlier notes.
    reviews = json.loads(row["reviews"])
    reviews.append(
        dict(operator=operator, at=cfg["as_of"].astimezone(UTC).isoformat(), note=note, count=count)
    )
    db.execute(
        "UPDATE policy_events SET reviewed_count=?,reviews=? WHERE id=?",
        (count, json.dumps(reviews, ensure_ascii=False), row["id"]),
    )
    # The audit trail outlives the evidence. Do not copy identifying details.
    state.audit(db, operator, "Reviewed a policy alert")
