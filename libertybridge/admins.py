"""Persistent administrative identities. Crew membership grants no privileges."""

from . import accounts, identity
from .identity import check
from .state import audit, now


def directory(db):
    return db.execute(
        "SELECT username, full_name, enabled, created FROM administrators ORDER BY username"
    ).fetchall()


def approvers(db):
    """Crew-facing contacts expose only the names of enabled administrators."""
    return [
        row["full_name"]
        for row in db.execute(
            "SELECT full_name FROM administrators WHERE enabled=1 ORDER BY full_name COLLATE NOCASE"
        )
    ]


def verify(db, username, password):
    row = db.execute(
        "SELECT password_hash FROM administrators WHERE username=? AND enabled=1",
        (username,),
    ).fetchone()
    identity.verify_password(row["password_hash"] if row else None, password)


def authenticate(db, form):
    username = identity.login_name(form)
    verify(db, username, form.get("password", ""))
    audit(db, username, "Signed in with administrator access")
    return username


def registered(db, form):
    return (
        db.execute(
            "SELECT 1 FROM administrators WHERE username=?", (identity.login_name(form),)
        ).fetchone()
        is not None
    )


def crew_login(db, cfg, form):
    """Authenticate an administrator for crew use only. Ordinary users use their own login."""
    username = identity.login_name(form)
    if not registered(db, form):
        return None
    verify(db, username, form.get("password", ""))
    return crew_account(db, cfg, username)


def crew_account(db, cfg, operator):
    """Resolve an authenticated operator's crew record, creating it once per patrol.

    The identity persists across patrols for billing. Each new account still needs
    its own signature. Linking by a name or an old crew username is never safe.
    """
    admin = db.execute(
        """SELECT username,first_name,middle_name,last_name FROM administrators
           WHERE username=? AND enabled=1""",
        (operator,),
    ).fetchone()
    check(admin, "Administrator access is disabled.", 403)
    username = admin["username"]
    patrol = cfg["patrol"]
    account = db.execute(
        "SELECT * FROM accounts WHERE patrol=? AND username=? COLLATE NOCASE",
        (patrol, username),
    ).fetchone()
    if account:
        check(
            account["administrator"] == username,
            "A separate crew account already uses this username. Contact the administrator.",
            409,
        )
        check(account["status"] == "active", "Crew access is suspended.", 403)
        return account

    link = db.execute("SELECT person FROM admin_people WHERE username=?", (username,)).fetchone()
    if link:
        person = link["person"]
        check(
            not db.execute(
                "SELECT 1 FROM accounts WHERE patrol=? AND person=?", (patrol, person)
            ).fetchone(),
            "The linked identity already has a crew account in this patrol.",
            409,
        )
    account = accounts.insert_pending(db, cfg, dict(admin), None, administrator=username)
    if not link:
        person = accounts.create_person(db, account["id"])
        db.execute("INSERT INTO admin_people(username,person) VALUES(?,?)", (username, person))
    db.execute(
        """UPDATE accounts SET status='active',person=?,approved_by=?,approved_at=?,
           quota_mode='unlimited' WHERE id=?""",
        (person, f"Administrator access ({username})", now(), account["id"]),
    )
    audit(db, username, f"Opened administrator crew account #{account['id']}")
    return db.execute("SELECT * FROM accounts WHERE id=?", (account["id"],)).fetchone()


def _create(db, actor, form):
    profile = identity.registration(form)
    username = profile["username"]
    check(
        not db.execute("SELECT 1 FROM administrators WHERE username=?", (username,)).fetchone(),
        "This administrator username is already in use.",
        409,
    )
    check(
        not db.execute(
            """SELECT 1 FROM accounts
               WHERE patrol=(SELECT patrol FROM settings) AND username=? COLLATE NOCASE""",
            (username,),
        ).fetchone(),
        "This username belongs to a current crew account. Choose a different username.",
        409,
    )
    db.execute(
        """INSERT INTO administrators
       (username,first_name,middle_name,last_name,full_name,password_hash,created)
       VALUES (:username,:first_name,:middle_name,:last_name,:full_name,:hash,:created)""",
        dict(profile, hash=identity.password_hash(form), created=now()),
    )
    audit(db, actor, f"Created administrator {username}")
    return username


def bootstrap(db, form):
    check(
        not db.execute("SELECT 1 FROM administrators").fetchone(),
        "An administrator already exists. Use the Administrators page.",
        409,
    )
    return _create(db, "local setup", form)


def _sign_out(db, username, *, revoke_devices=False):
    db.execute(
        """DELETE FROM sessions WHERE operator=? COLLATE NOCASE OR
           account IN (SELECT id FROM accounts WHERE administrator=?)""",
        (username, username),
    )
    if revoke_devices:
        db.execute(
            """UPDATE devices SET revoked=1 WHERE revoked=0 AND
               account IN (SELECT id FROM accounts WHERE administrator=?)""",
            (username,),
        )


def manage(db, operator, form):
    verify(db, operator, form.get("current_password", ""))
    action = form.get("action")
    if action == "create":
        _create(db, operator, form)
        return
    if action == "password":
        updated = identity.password_hash(form)
        db.execute(
            "UPDATE administrators SET password_hash=? WHERE username=?", (updated, operator)
        )
        _sign_out(db, operator)
        audit(db, operator, "Changed administrator password and signed out all sessions")
        return
    check(action in ("disable", "enable"), "Unknown administrator action.")
    target = identity.login_name(form)
    check(target != operator, "You cannot disable your own administrator account.", 409)
    enabled = int(action == "enable")
    result = db.execute(
        "UPDATE administrators SET enabled=? WHERE username=? AND enabled<>?",
        (enabled, target, enabled),
    )
    check(result.rowcount == 1, "The administrator list changed. Refresh and try again.", 409)
    _sign_out(db, target, revoke_devices=not enabled)
    audit(db, operator, f"{'Enabled' if enabled else 'Disabled'} administrator {target}")
