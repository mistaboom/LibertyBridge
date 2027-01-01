"""Read exact advisory totals from the ledger's transactional daily cache.

Cache only the expensive historical byte sums. Membership, limits, review
state and expiring Inbox items are always evaluated in the caller's snapshot.
Meter admission and enforcement continue to read the original ledger.
"""

from datetime import date, timedelta

from . import state


def rebuild(db):
    """Backfill existing installations without changing any ledger rows."""
    db.execute("DELETE FROM usage_days")
    # Add as in the insert trigger. Unlike SUM(), this cannot abort a migration
    # if two separately valid billing cycles share an exceptionally large day.
    db.execute("""INSERT INTO usage_days
                  SELECT person,substr(stamp,1,10),1,uploaded,downloaded FROM usage WHERE true
                  ON CONFLICT(person,day) DO UPDATE SET readings=readings+1,
                     uploaded=uploaded+excluded.uploaded,downloaded=downloaded+excluded.downloaded""")


def _ranges(start, end):
    """Return disjoint index ranges for [start,end) in the ledger's UTC format."""
    first, stop = start[:10], end[:10]
    if start != first + "T00:00:00+00:00":
        first = (date.fromisoformat(first) + timedelta(days=1)).isoformat()
    if first >= stop:
        yield "usage", "stamp", start, end
        return
    if start < first:
        yield "usage", "stamp", start, first
    yield "usage_days", "day", first, stop
    if end != stop + "T00:00:00+00:00":
        yield "usage", "stamp", stop, end


def by_account(db, cfg, *, capped_only=False, people=None):
    """Sum current accounts' cycles, including earlier patrols, in bounded batches."""
    if people is None:
        return _batch(db, cfg, capped_only, ())
    # Up to three usage ranges and one credit range under SQLite's 999-bind limit.
    people = tuple(people)
    used = {}
    for index in range(0, len(people), 240):
        used.update(_batch(db, cfg, capped_only, people[index : index + 240]))
    return used


def _batch(db, cfg, capped_only, people):
    selected = f"AND a.person IN ({','.join('?' * len(people))})" if people else ""
    parts, params = [], []
    ranges = list(_ranges(cfg["start"], cfg["end"]))
    ranges.append(("outage_credits", "stamp", cfg["start"], cfg["end"]))
    for table, key, lower, upper in ranges:
        # Drive each covering range from the patrol's unique person index.
        # The table and key are constants from _ranges, never request data.
        # Only a credit has no download direction. Group credits by person
        # across patrols, matching the usage a returning account inherits.
        downloads = "NULL" if table == "outage_credits" else "sum(u.downloaded)"
        parts.append(f"""SELECT a.id,a.person,sum(u.uploaded),{downloads}
            FROM crew_accounts a CROSS JOIN {table} u
            WHERE a.patrol=? AND u.person=a.person AND u.{key}>=? AND u.{key}<?
              AND (NOT ? OR (a.status='active' AND a.is_sample=0 AND a.quota_mode!='unlimited'))
            {selected} GROUP BY a.person""")
        params.extend((cfg["patrol"], lower, upper, capped_only, *people))

    amounts, credits, overflow = {}, {}, {}
    for uid, person, up, down in db.execute(" UNION ALL ".join(parts), params):
        if down is None:
            credits[uid] = up
        elif type(up) is int and type(down) is int:
            sent, received = amounts.get(uid, (0, 0))
            amounts[uid] = (sent + up, received + down)
        else:
            # SQLite promotes an overflowing daily counter to REAL. Never
            # approximate: a later edit can bring it back into valid range.
            overflow[uid] = person
    for uid, person in overflow.items():
        raw = state.totals(db, cfg, person)
        amounts[uid] = raw["up"], raw["down"]
    return {
        uid: state.charged_bytes(up, down, credits.get(uid, 0))
        for uid, (up, down) in amounts.items()
    }
