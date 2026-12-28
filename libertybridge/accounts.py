"""Registration, written acceptance and patrol access."""

import re
import secrets
import sqlite3
import time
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
from .state import audit, digest, now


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
        """SELECT t.vessel, t.version, t.body, a.username, a.full_name,a.is_sample,
        a.approved_at,a.approved_by,s.accepted_at,s.method,s.signature,s.document
        FROM acceptance s JOIN terms t USING(version)
        JOIN accounts a ON a.id=s.account WHERE a.id=? AND t.version=?
        AND a.patrol=(SELECT patrol FROM settings) AND a.status!='archived'""",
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
    profile = registration(f)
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
    account = insert_pending(db, cfg, f, password_hash(f))
    if sample:
        db.execute("UPDATE accounts SET is_sample=1 WHERE id=?", (account["id"],))
    accept(db, account, cfg["terms"], f)
    audit(db, account["username"], f"Requested access, account #{account['id']}")
    return account


def authenticate(db, cfg, form):
    user = db.execute(
        "SELECT * FROM accounts WHERE username=? AND patrol=? AND administrator IS NULL",
        (login_name(form), cfg["patrol"]),
    ).fetchone()
    verify_password(user["password_hash"] if user else None, form.get("password", ""))
    check(
        user["status"] in ("active", "pending"),
        "Account unavailable. Contact the administrator.",
        403,
    )
    return user


def bind_browser(db, uid, browser, name):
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


def matching_people(db, cfg, applicant):
    """The same identity options must be used for the review form and its submission."""
    return db.execute(
        """SELECT p.id,p.full_name,a.username,a.status
           FROM people p LEFT JOIN accounts a ON a.person=p.id AND a.patrol=?
           WHERE p.name_key=? AND p.is_sample=?
             AND p.id NOT IN (SELECT person FROM admin_people)
           ORDER BY p.id""",
        (cfg["patrol"], applicant["name_key"], applicant["is_sample"]),
    ).fetchall()


def request_matches(members):
    """Flag open requests against other current accounts, keeping synthetic data separate.

    This is an advisory comparison. Only matching_people supplies identities to link.
    A match from an earlier patrol alone may indicate a returning member.
    """
    groups = {}
    for account in members:
        if account["status"] in ("active", "suspended", "pending"):
            key = account["is_sample"], account["name_key"]
            groups.setdefault(key, []).append(account)
    result = {}
    for group in groups.values():
        for applicant in group:
            if applicant["status"] != "pending":
                continue
            matches = []
            for other in group:
                if other["id"] == applicant["id"]:
                    continue
                match = {key: other[key] for key in ("id", "full_name", "username", "status")}
                match["exact"] = other["full_name"].casefold() == applicant["full_name"].casefold()
                matches.append(match)
            if matches:
                # Lead with an existing account before other applications.
                result[applicant["id"]] = sorted(
                    matches, key=lambda m: (m["status"] == "pending", not m["exact"], m["id"])
                )
    return result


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
    elif action in ("deny", "suspend", "restore"):
        previous, after = {
            "deny": ("pending", "denied"),
            "suspend": ("active", "suspended"),
            "restore": ("suspended", "active"),
        }[action]
        check(state == previous, "Account state changed. Refresh this page.", 409)
        db.execute("UPDATE accounts SET status=? WHERE id=?", (after, uid))
        if action == "deny":
            db.execute("UPDATE accounts SET password_hash=NULL WHERE id=?", (uid,))
        if action != "restore":
            db.execute("DELETE FROM password_setup WHERE account=?", (uid,))
            db.execute("DELETE FROM sessions WHERE account=?", (uid,))
            db.execute(
                "UPDATE sessions SET device=NULL WHERE device IN (SELECT id FROM devices WHERE account=?)",
                (uid,),
            )
            db.execute("UPDATE devices SET revoked=1 WHERE account=?", (uid,))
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
