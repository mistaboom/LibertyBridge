"""Atomic patrol closure and ZIP storage within the caller's transaction."""

import hashlib
import secrets
import sqlite3
import tempfile
import zipfile
from datetime import datetime
from zoneinfo import ZoneInfo

from . import archive, state
from .identity import Problem, check, text

CHUNK = 256 * 1024


def catalog(db):
    return db.execute("""SELECT label,closed_at,closed_by,accounts,agreements,size,sha256
                        FROM patrol_archives ORDER BY closed_at DESC,patrol DESC""").fetchall()


def receipts(db, patrol):
    return db.execute(
        """SELECT a.id,a.record_username AS username,a.record_status,s.signed_name AS full_name,a.is_sample,s.version,s.accepted_at
         FROM account_records a JOIN signed_agreements s ON s.account=a.id
         WHERE a.patrol=? AND a.record_status!='archived'
         ORDER BY a.last_name,a.first_name,a.id,s.version DESC""",
        (patrol,),
    ).fetchall()


def _copy(blob, out=None):
    sha = hashlib.sha256()
    while block := blob.read(CHUNK):
        sha.update(block)
        if out is not None:
            out.write(block)
    return sha.hexdigest()


def _seal(db, patrol, label, closed, operator):
    count = db.execute("SELECT count(*) FROM accounts WHERE patrol=?", (patrol,)).fetchone()[0]
    check(count, "There are no crew accounts to archive.", 409)
    with tempfile.TemporaryFile() as bundle:
        signed = archive.build_patrol(db, bundle, patrol, label, closed, operator)
        bundle.seek(0)
        checksum = _copy(bundle)
        size = bundle.tell()
        db.execute(
            """INSERT INTO patrol_archives
            (patrol,label,closed_at,closed_by,accounts,agreements,size,sha256,content)
            VALUES(?,?,?,?,?,?,?,?,zeroblob(?))""",
            (patrol, label, closed, operator, count, signed, size, checksum, size),
        )
        bundle.seek(0)
        with db.blobopen("patrol_archives", "content", patrol) as blob:
            _copy(bundle, blob)
            blob.seek(0)
            if _copy(blob) != checksum:
                raise RuntimeError("Stored ZIP checksum failed")
    # The ZIP and removal of per-account signatures must commit together.
    removed = db.execute(
        """DELETE FROM acceptance WHERE account IN
                        (SELECT id FROM accounts WHERE patrol=?)""",
        (patrol,),
    ).rowcount
    if removed != signed:
        raise RuntimeError("Agreement count mismatch")


def migrate_archives(db):
    """Preserve legacy signed records without inventing empty patrols."""
    for row in db.execute("""SELECT a.patrol,max(s.accepted_at) AS last_signature
          FROM accounts a JOIN acceptance s ON s.account=a.id
          WHERE a.patrol<>(SELECT patrol FROM settings) GROUP BY a.patrol""").fetchall():
        patrol = row["patrol"]
        event = db.execute(
            "SELECT stamp,actor FROM audit WHERE patrol=? AND event LIKE 'Ended patrol %' ORDER BY id DESC LIMIT 1",
            (patrol,),
        ).fetchone()
        closed = event["stamp"] if event else row["last_signature"]
        _seal(
            db,
            patrol,
            "Imported patrol · " + closed[:10],
            closed,
            event["actor"] if event else "Legacy import",
        )


def close(db, cfg, operator, form):
    from . import samples

    patrol = cfg["patrol"]
    check(form.get("confirm") == "END PATROL", "Type END PATROL to confirm.")
    check(
        form.get("current") == str(patrol)
        and db.execute("SELECT patrol FROM settings").fetchone()[0] == patrol,
        "The patrol changed. Refresh the page.",
        409,
    )
    closed = state.now()
    label = text(form.get("label", ""), "archive name", 80, optional=True)
    if not label:
        label = (
            datetime.fromisoformat(closed)
            .astimezone(ZoneInfo(cfg["plan"].zone))
            .strftime("Patrol ending %b %-d, %Y · %H:%M %Z")
        )
    try:
        state.audit(db, operator, f"Closed patrol · {label}")
        _seal(db, patrol, label, closed, operator)
        samples.clear(db, cfg, operator)
        db.execute("DELETE FROM password_setup")
        db.execute("DELETE FROM sessions WHERE account IS NOT NULL")
        db.execute("UPDATE sessions SET device=NULL WHERE operator IS NOT NULL")
        from . import policy_events, unassigned

        unassigned.clear(db)
        policy_events.clear(db)
        db.execute("DELETE FROM device_conflicts")
        db.execute("DELETE FROM device_signouts")
        db.execute("DELETE FROM device_owners")
        db.execute("DELETE FROM device_signins")
        db.execute("DELETE FROM recent_usage")
        db.execute("DELETE FROM outage_polls")
        db.execute("DELETE FROM usage_reviews")
        db.execute("DELETE FROM usage_events")
        # Preserve only the anonymous counter positions across a patrol
        # transition. The next interval cannot carry an owner forward.
        db.execute("UPDATE kernel_meter SET owners='[]'")
        db.execute("DELETE FROM site_estimates")
        db.execute("DELETE FROM service_estimates")
        db.execute("DELETE FROM personal_sites")
        db.execute("DELETE FROM traffic_requests")
        db.execute("DELETE FROM portal_peers")
        db.execute("DELETE FROM traffic_links")
        db.execute("DELETE FROM traffic_anchors")
        db.execute("UPDATE devices SET revoked=1 WHERE revoked=0")
        db.execute(
            "UPDATE accounts SET status='archived',password_hash=NULL WHERE patrol=?", (patrol,)
        )
        key = secrets.randbits(52) + 1
        while db.execute(
            "SELECT patrol FROM accounts WHERE patrol=? UNION SELECT patrol FROM patrol_archives WHERE patrol=?",
            (key, key),
        ).fetchone():
            key = secrets.randbits(52) + 1
        db.execute("UPDATE settings SET patrol=?,patrol_started=?", (key, closed))
    except (sqlite3.Error, OSError, ValueError, RuntimeError, zipfile.BadZipFile) as exc:
        raise Problem(
            "The patrol archive could not be verified. The patrol remains open. Check storage and retry.",
            503,
        ) from exc


def download(db, checksum):
    row = db.execute(
        "SELECT patrol,closed_at,size FROM patrol_archives WHERE sha256=?", (checksum,)
    ).fetchone()
    check(row, "Archive not found.", 404)
    # Release the live database lock before serving slow clients.
    out = tempfile.TemporaryFile()
    try:
        with db.blobopen("patrol_archives", "content", row["patrol"], readonly=True) as blob:
            check(
                _copy(blob, out) == checksum and out.tell() == row["size"],
                "Archive integrity check failed.",
                503,
            )
        out.seek(0)
        return out, row["size"], f"patrol-{row['closed_at'][:10]}-{checksum[:10]}.zip"
    except Exception:
        out.close()
        raise


def delete(db, operator, form):
    check(form.get("confirm") == "DELETE", "Type DELETE to confirm.")
    record = db.execute(
        "DELETE FROM patrol_archives WHERE sha256=? RETURNING label", (form.get("archive"),)
    ).fetchone()
    check(record, "Archive not found.", 404)
    state.audit(db, operator, f"Deleted patrol ZIP · {record['label']}")
