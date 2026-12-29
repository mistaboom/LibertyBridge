"""Registration, written acceptance and patrol access."""

import re
import secrets
import sqlite3
import time
from dataclasses import dataclass
from decimal import Decimal

from .agreements import render_pdf, validate_signature
from .billing import GB, TB
from .identity import (
    Problem,
    check,
    login_name,
    password_hash,
    registration,
    verify_password,
)
from .identity import text as text
from .state import allowance, audit, digest, now


def capacity(value, unit):
    check(
        unit in ("GB", "TB") and re.fullmatch(r"[0-9]{1,7}([.][0-9]{1,6})?", value),
        "Enter a positive data amount in GB or TB.",
    )
    n = int(Decimal(value) * (GB if unit == "GB" else TB))
    check(0 < n <= 1_000_000 * TB, "Data amount is out of range.")
    return n


def signed(db, account, version):
    return (
        db.execute(
            "SELECT 1 FROM acceptance WHERE account=? AND version=?", (account, version)
        ).fetchone()
        is not None
    )


def document(db, account, version):
    row = db.execute(
        """SELECT t.vessel, t.version, t.body, a.record_username AS username, a.full_name,a.is_sample,
        a.approved_at,a.approved_by,s.accepted_at,s.method,s.signature,s.document
        FROM acceptance s JOIN terms t USING(version)
        JOIN account_records a ON a.id=s.account WHERE a.id=? AND t.version=?
        AND a.patrol=(SELECT patrol FROM settings) AND a.record_status!='archived'""",
        (account, version),
    ).fetchone()
    check(row, "This agreement could not be found.", 404)
    if row["document"]:
        return row["document"]
    content = render_pdf(row["vessel"], version, row["body"], dict(row))
    db.execute(
        "UPDATE acceptance SET document=? WHERE account=? AND version=?",
        (content, account, version),
    )
    return content


class TypedSignatureError(Problem):
    """Return the user to the signing form after a typed name mismatch."""


def accept(db, account, terms, form):
    check(form.get("agree") == "yes", "Confirm you have read and accept the agreement.")
    check(
        form.get("version") == str(terms["version"]),
        "The agreement changed. Reload and read the latest version.",
        409,
    )
    check(
        not signed(db, account["id"], terms["version"]), "You already accepted this version.", 409
    )
    method = form.get("method", "")
    try:
        raw = form.get(method, "")
        signature = validate_signature(
            method, " ".join(raw.split()) if method == "typed" else raw, account["full_name"]
        )
    except ValueError as exc:
        if method == "typed":
            raise TypedSignatureError(str(exc)) from exc
        raise Problem(str(exc)) from exc
    db.execute(
        "INSERT INTO acceptance(account,version,accepted_at,method,signature) VALUES(?,?,?,?,?)",
        (account["id"], terms["version"], now(), method, signature),
    )
    document(db, account["id"], terms["version"])


def insert_pending(db, cfg, f, credential, *, administrator=None):
    # An administrator opening a new patrol uses their already stored identity.
    profile = registration(f, existing_identity=administrator is not None)
    if administrator is None:
        check(
            not db.execute(
                "SELECT 1 FROM administrators WHERE username=?", (profile["username"],)
            ).fetchone(),
            "This username is already in use.",
            409,
        )
    else:
        check(
            profile["username"] == administrator and credential is None,
            "Invalid administrator linkage.",
        )
    # Never recycle a request number after clearing synthetic accounts.
    uid = db.execute("""UPDATE settings SET last_account=max(last_account,(SELECT coalesce(max(id),0) FROM accounts))+1
                        RETURNING last_account""").fetchone()[0]
    try:
        uid = db.execute(
            """INSERT INTO accounts(id,administrator,patrol,username,first_name,middle_name,last_name,
                                    full_name,name_key,password_hash,created,status)
               VALUES(:uid,:administrator,:patrol,:username,:first_name,:middle_name,:last_name,
                      :full_name,:name_key,:credential,:created,'pending')""",
            dict(
                profile,
                uid=uid,
                administrator=administrator,
                patrol=cfg["patrol"],
                credential=credential,
                created=now(),
            ),
        ).lastrowid
    except sqlite3.IntegrityError as exc:
        raise Problem(
            "That username is in use for this patrol. Sign in or contact the administrator.", 409
        ) from exc
    return db.execute("SELECT * FROM accounts WHERE id=?", (uid,)).fetchone()


def register(db, cfg, f, *, sample=False):
    return register_hashed(db, cfg, f, password_hash(f), sample=sample)


def register_hashed(db, cfg, f, credential, *, sample=False):
    """Complete a registration with the hash produced by identity.password_hash."""
    check(credential, "A password is required.")
    account = insert_pending(db, cfg, f, credential)
    if sample:
        db.execute("UPDATE accounts SET is_sample=1 WHERE id=?", (account["id"],))
    accept(db, account, cfg["terms"], f)
    audit(db, account["username"], f"Requested access, account #{account['id']}")
    return account


def login_record(db, cfg, form):
    return db.execute(
        "SELECT * FROM crew_accounts WHERE username=? AND patrol=? AND administrator IS NULL",
        (login_name(form), cfg["patrol"]),
    ).fetchone()


def authenticate(db, cfg, form):
    user = login_record(db, cfg, form)
    verify_password(user["password_hash"] if user else None, form.get("password", ""))
    return require_available(user)


def require_available(user):
    check(
        user["status"] in ("active", "pending"),
        "Account unavailable. Contact the administrator.",
        403,
    )
    return user


def bind_browser(db, uid, browser, name, *, verify_attachment=False):
    if verify_attachment:
        # The same cookie can return after expiry while a handoff is pending.
        # Keep this new session separate until the observer verifies its owner.
        db.execute("""UPDATE devices SET browser_key='verified:'||id
                      WHERE account=? AND browser_key=? AND id IN
                      (SELECT device FROM device_owners WHERE released<seq)""", (uid, browser))
    db.execute(
        """INSERT INTO devices(account,browser_key,name,last_login) VALUES(?,?,?,?)
            ON CONFLICT(account,browser_key) DO UPDATE SET last_login=excluded.last_login, revoked=0""",
        (uid, browser, name, now()),
    )
    return db.execute(
        "SELECT id FROM devices WHERE account=? AND browser_key=?", (uid, browser)
    ).fetchone()[0]


def create_person(db, uid):
    return db.execute(
        """INSERT INTO people(first_name,middle_name,last_name,full_name,name_key,is_sample)
           SELECT first_name,middle_name,last_name,full_name,name_key,is_sample
           FROM accounts WHERE id=?""",
        (uid,),
    ).lastrowid


def _identity_options(db, cfg, applicant=None):
    """Share review options between the whole queue and a single approval."""
    patrol = cfg["patrol"]
    if applicant is None:
        condition = """(p.name_key, p.is_sample) IN
            (SELECT name_key, is_sample FROM accounts WHERE patrol=? AND status='pending')"""
        params = (patrol, patrol)
    else:
        condition = "p.name_key=? AND p.is_sample=?"
        params = (patrol, applicant["name_key"], applicant["is_sample"])
    return db.execute(
        f"""SELECT p.id,p.full_name,a.username,a.status,p.name_key,p.is_sample
            FROM people p LEFT JOIN crew_accounts a ON a.person=p.id AND a.patrol=?
            WHERE {condition} AND p.id NOT IN (SELECT person FROM admin_people)
            ORDER BY p.id""",
        params,
    )


def matching_people(db, cfg, applicant):
    return _identity_options(db, cfg, applicant).fetchall()


def cycle_usage(db, cfg):
    # Aggregate over the person, preserving earlier patrol traffic in this cycle.
    # The two signed 64-bit direction sums can jointly exceed SQLite's
    # integer range. Add them in Python, as on the individual dashboard.
    totals = db.execute(
        """SELECT a.id, sum(u.uploaded), sum(u.downloaded)
           FROM crew_accounts a CROSS JOIN usage u
           WHERE a.patrol=? AND u.person=a.person AND u.stamp>=? AND u.stamp<?
           GROUP BY a.id""",
        (cfg["patrol"], cfg["start"], cfg["end"]),
    )
    return {uid: up + down for uid, up, down in totals}


def populate_balances(db, cfg, members):
    """Share the same per-person cycle totals across the directory, ranking and inbox."""
    used = cycle_usage(db, cfg)
    for member in members:
        member["balance"] = {"used": used.get(member["id"], 0), "limit": allowance(cfg, member)}


def directory_details(db, cfg, members):
    """Populate the current patrol directory with a bounded number of queries."""
    versions = {}
    for uid, version in db.execute(
        """SELECT account,version FROM acceptance JOIN accounts ON accounts.id=account
           WHERE patrol=? ORDER BY version DESC""",
        (cfg["patrol"],),
    ):
        versions.setdefault(uid, []).append(version)
    populate_balances(db, cfg, members)
    prior = {}
    if any(a["status"] == "pending" for a in members):
        for option in _identity_options(db, cfg):
            prior.setdefault((option["name_key"], option["is_sample"]), []).append(option)
    for a in members:
        a["versions"] = versions.get(a["id"], [])
        a["signed"] = cfg["terms"]["version"] in a["versions"]
        if a["status"] == "pending":
            a["prior"] = prior.get((a["name_key"], a["is_sample"]), [])
    return request_matches(members)


@dataclass(frozen=True)
class _Matches:
    """Share the candidate lists. A summary needs only the first match and count."""

    applicant: dict
    group: tuple[list, list]
    exact: tuple[list, list]

    def __len__(self):
        return len(self.group[0]) + len(self.group[1]) - 1

    def __iter__(self):
        # Existing identities precede other requests. Within each group give
        # exact matches priority and never compare a request against itself.
        name = self.applicant["full_name"].casefold()
        for group, exact in zip(self.group, self.exact, strict=True):
            for other in exact:
                if other["id"] != self.applicant["id"]:
                    yield dict(other, exact=True)
            for other in group:
                if other["full_name"].casefold() != name:
                    yield dict(other, exact=False)

    def __getitem__(self, index):
        return next(iter(self)) if index == 0 else list(self)[index]


def request_matches(members):
    """Keep advisory flags separate from the identities used by matching_people."""
    groups, names = {}, {}
    for account in sorted(members, key=lambda item: item["id"]):
        if account["status"] not in ("active", "suspended", "pending"):
            continue
        group = account["is_sample"], account["name_key"]
        exact = group, account["full_name"].casefold()
        pending = account["status"] == "pending"
        row = {key: account[key] for key in ("id", "full_name", "username", "status")}
        groups.setdefault(group, ([], []))[pending].append(row)
        names.setdefault(exact, ([], []))[pending].append(row)
    result = {}
    for group, candidates in groups.items():
        for applicant in candidates[1]:
            if len(candidates[0]) + len(candidates[1]) > 1:
                exact = group, applicant["full_name"].casefold()
                result[applicant["id"]] = _Matches(applicant, candidates, names[exact])
    return result


def _revoke_access(db, uid):
    """Sign out all clients and release pending and confirmed network registrations."""
    db.execute("DELETE FROM password_setup WHERE account=?", (uid,))
    db.execute("DELETE FROM sessions WHERE account=?", (uid,))
    db.execute("UPDATE sessions SET device=NULL WHERE device IN (SELECT id FROM devices WHERE account=?)", (uid,))
    db.execute("DELETE FROM traffic_requests WHERE device IN (SELECT id FROM devices WHERE account=?)", (uid,))
    # The revocation trigger also releases manual devices and traffic links.
    db.execute("UPDATE devices SET revoked=1 WHERE account=?", (uid,))


def _remove(db, uid, reason, stamp):
    """Delete the login while preserving immutable receipt and ledger references."""
    _revoke_access(db, uid)
    db.execute("DELETE FROM usage_reviews WHERE account=?", (uid,))
    db.execute("""INSERT INTO account_removals(account,username,person,reason,removed_at)
                  SELECT id,username,person,?,? FROM accounts WHERE id=?""", (reason, stamp, uid))
    # ':' is outside the registration alphabet. No future account can match
    # these historical keys or inherit access through an old browser cookie.
    db.execute("UPDATE devices SET browser_key='removed:'||id WHERE account=?", (uid,))
    db.execute("""UPDATE accounts SET status='archived',username='removed:'||id,
                  person=NULL,password_hash=NULL WHERE id=?""", (uid,))


def migrate_denials(db):
    """Release names held by old denials without inventing a date or changing closed patrols."""
    denied = db.execute("""SELECT id FROM accounts WHERE patrol=(SELECT patrol FROM settings)
                           AND administrator IS NULL AND status='denied'""").fetchall()
    for row in denied:
        _remove(db, row["id"], "denied", None)


def review(db, cfg, operator, f):
    a = db.execute(
        "SELECT * FROM accounts WHERE id=? AND patrol=?", (f.get("id"), cfg["patrol"])
    ).fetchone()
    check(a, "No such account in this patrol.", 404)
    uid = a["id"]
    action = f.get("action")
    state = a["status"]
    if action == "approve":
        check(state == "pending", "This application has already been reviewed.", 409)
        check(f.get("verified") == "yes", "Verify the applicant in person first.")
        check(
            signed(db, uid, cfg["terms"]["version"]),
            "The applicant must sign the latest agreement first.",
            409,
        )
        existing = matching_people(db, cfg, a)
        selected = f.get("person")
        if existing and selected != "new":
            match = next((p for p in existing if str(p["id"]) == selected), None)
            check(
                match and not match["username"],
                "Review the existing identity. One account is allowed per person each patrol.",
                409,
            )
            person = match["id"]
        else:
            person = create_person(db, uid)
        db.execute(
            """UPDATE accounts SET status='active',person=?,approved_by=?,approved_at=? WHERE id=?""",
            (person, operator, now(), uid),
        )
        # Replace the pending receipt with the approved copy of the same signature.
        db.execute(
            "UPDATE acceptance SET document=NULL WHERE account=? AND version=?",
            (uid, cfg["terms"]["version"]),
        )
        document(db, uid, cfg["terms"]["version"])
    elif action in ("deny", "delete"):
        check(not a["administrator"], "Manage administrator access under Administrators.", 409)
        if action == "deny":
            check(state == "pending", "This request has already been reviewed.", 409)
        else:
            check(state in ("active", "suspended") and state == f.get("previous"),
                  "Account state changed. Refresh this page.", 409)
            check(f.get("confirm") == a["username"], "Type the exact username to confirm deletion.")
        _remove(db, uid, "denied" if action == "deny" else "deleted", now())
    elif action in ("suspend", "restore"):
        previous, after = {
            "suspend": ("active", "suspended"),
            "restore": ("suspended", "active"),
        }[action]
        check(state == previous, "Account state changed. Refresh this page.", 409)
        db.execute("UPDATE accounts SET status=? WHERE id=?", (after, uid))
        if action == "suspend":
            _revoke_access(db, uid)
    elif action == "quota":
        check(state in ("active", "suspended"), "Select an approved account.")
        mode = f.get("mode")
        check(mode in ("standard", "custom", "unlimited"), "Select a valid allowance.")
        value = capacity(f.get("amount", ""), "GB") if mode == "custom" else None
        db.execute("UPDATE accounts SET quota_mode=?,custom_bytes=? WHERE id=?", (mode, value, uid))
        action = f"quota {mode}" + (f" {value} bytes" if value else "")
    else:
        raise Problem("Unknown account action.")
    audit(db, operator, f"{action.capitalize()} · {a['username']} · account #{uid}")


def issue_setup(db, cfg, operator, f):
    """Manual enrollment or in-person recovery. Regular signup never requires a code."""
    check(f.get("verified") == "yes", "Verify the applicant’s ID in person first.")
    if f.get("action") == "add":
        account = insert_pending(db, cfg, f, None)
        audit(db, operator, f"Created pending account #{account['id']}")
    else:
        check(f.get("action") == "recover", "Select an account.")
        account = db.execute(
            """SELECT * FROM accounts WHERE id=? AND patrol=?
                               AND administrator IS NULL AND status IN ('pending','active')""",
            (f.get("id"), cfg["patrol"]),
        ).fetchone()
        check(account, "This account is unavailable.", 409)
    uid = account["id"]
    code = "-".join(secrets.token_hex(2).upper() for _ in range(4))
    db.execute("DELETE FROM password_setup WHERE account=? OR expires<=?", (uid, time.time()))
    db.execute(
        "INSERT INTO password_setup VALUES(?,?,?)", (uid, digest(code), int(time.time()) + 600)
    )
    audit(db, operator, f"Issued one-time password setup for account #{uid}")
    return account, code


def complete_setup(db, cfg, f):
    code = f.get("code", "").strip().upper()
    name = login_name(f)
    account = db.execute(
        """SELECT a.* FROM accounts a JOIN password_setup s ON a.id=s.account
        WHERE a.patrol=? AND a.username=? AND a.administrator IS NULL AND a.status IN ('pending','active')
        AND s.token_hash=? AND s.expires>?""",
        (cfg["patrol"], name, digest(code), time.time()),
    ).fetchone()
    check(account, "Check your username and code. Ask for a new code if it expired.", 403)
    uid = account["id"]
    db.execute("UPDATE accounts SET password_hash=? WHERE id=?", (password_hash(f), uid))
    db.execute("DELETE FROM password_setup WHERE account=?", (uid,))
    db.execute("DELETE FROM sessions WHERE account=?", (uid,))
    db.execute("UPDATE devices SET revoked=1 WHERE account=?", (uid,))
    audit(db, name, f"Set password and revoked previous devices for account #{uid}")
    return account
