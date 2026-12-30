"""Persistent administrative identities. Crew membership grants no privileges."""

from . import account_removal, accounts, identity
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
    account = _patrol_account(db, cfg, admin)
    check(account["status"] == "active", "Crew access is suspended.", 403)
    return account


def missing_members(db, patrol):
    """Find operators without a row in this patrol, even before their first sign-in."""
    return db.execute(
        """SELECT o.username,o.first_name,o.middle_name,o.last_name,o.enabled,
                  EXISTS (SELECT 1 FROM accounts a WHERE a.patrol=?1 AND
                          (a.username=o.username COLLATE NOCASE OR a.person=link.person)) AS conflict
           FROM administrators o LEFT JOIN admin_people link ON link.username=o.username
           WHERE NOT EXISTS (
              SELECT 1 FROM accounts a WHERE a.patrol=?1 AND a.administrator=o.username)
           ORDER BY o.username""",
        (patrol,),
    ).fetchall()


def complete_directory(db, cfg, missing):
    for admin in missing:
        if not admin["conflict"]:
            _patrol_account(db, cfg, admin, enabled=admin["enabled"])


def _patrol_account(db, cfg, admin, *, enabled=True):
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
        """UPDATE accounts SET status=?,person=?,approved_by=?,approved_at=?,
           quota_mode='unlimited' WHERE id=?""",
        (
            "active" if enabled else "suspended",
            person,
            f"Administrator access ({username})",
            now(),
            account["id"],
        ),
    )
    audit(db, "bridge", f"Opened administrator crew account #{account['id']}")
    return db.execute("SELECT * FROM accounts WHERE id=?", (account["id"],)).fetchone()


def _insert(db, profile, credential, *, enabled=True):
    db.execute(
        """INSERT INTO administrators
                  (username,first_name,middle_name,last_name,full_name,password_hash,created,enabled)
                  VALUES(:username,:first_name,:middle_name,:last_name,:full_name,:hash,:created,:enabled)""",
        dict(profile, hash=credential, created=now(), enabled=enabled),
    )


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
    _insert(db, profile, identity.password_hash(form))
    audit(db, actor, f"Created administrator {username}")
    return username


def bootstrap(db, form):
    check(
        not db.execute("SELECT 1 FROM administrators").fetchone(),
        "An administrator already exists. Use the Accounts page.",
        409,
    )
    return _create(db, "local setup", form)


def _sign_out(db, username):
    db.execute(
        """DELETE FROM sessions WHERE operator=? COLLATE NOCASE OR
           account IN (SELECT id FROM accounts WHERE administrator=?)""",
        (username, username),
    )


def set_access(db, operator, target, enabled):
    """Change both kinds of access after the acting administrator authenticates."""
    check(target != operator or enabled, "You cannot suspend your own administrator account.", 409)
    row = db.execute(
        """SELECT a.id,a.status,o.enabled FROM administrators o LEFT JOIN accounts a
                        ON a.administrator=o.username AND a.patrol=(SELECT patrol FROM settings)
                        WHERE o.username=?""",
        (target,),
    ).fetchone()
    status = "active" if enabled else "suspended"
    check(
        row and (row["enabled"] != enabled or row["id"] and row["status"] != status),
        "The account changed. Refresh Accounts and try again.",
        409,
    )
    db.execute("UPDATE administrators SET enabled=? WHERE username=?", (enabled, target))
    if row["id"]:
        db.execute("UPDATE accounts SET status=? WHERE id=?", (status, row["id"]))
        if not enabled:
            account_removal.revoke_access(db, row["id"])
    if not enabled:
        _sign_out(db, target)
    audit(db, operator, f"{'Restored' if enabled else 'Suspended'} administrator {target}")


def manage(db, operator, form):
    verify(db, operator, form.get("current_password", ""))
    action = form.get("action")
    if action == "create":
        return _create(db, operator, form)
    if action == "password":
        updated = identity.password_hash(form)
        db.execute(
            "UPDATE administrators SET password_hash=? WHERE username=?", (updated, operator)
        )
        _sign_out(db, operator)
        audit(db, operator, "Changed administrator password and signed out all sessions")
        return
    check(action in ("disable", "enable"), "Unknown administrator action.")
    set_access(db, operator, identity.login_name(form), action == "enable")


def change_role(db, account, profile, promote):
    """Transfer the existing credential between the two authentication paths."""
    username, uid = account["username"], account["id"]
    check(not account["is_sample"], "Simulated accounts cannot be administrators.", 409)
    if promote:
        check(
            account["password_hash"],
            "Finish password setup before granting administrator access.",
            409,
        )
        check(
            not db.execute(
                "SELECT 1 FROM administrators WHERE username=? UNION ALL SELECT 1 FROM admin_people WHERE person=?",
                (username, account["person"]),
            ).fetchone(),
            "This login or identity is already linked to an administrator.",
            409,
        )
        _insert(db, profile, account["password_hash"], enabled=account["status"] == "active")
        db.execute("INSERT INTO admin_people VALUES(?,?)", (username, account["person"]))
        db.execute("DELETE FROM password_setup WHERE account=?", (uid,))
        db.execute("DELETE FROM sessions WHERE account=?", (uid,))
        db.execute(
            "UPDATE accounts SET administrator=username,password_hash=NULL WHERE id=?", (uid,)
        )
    else:
        _sign_out(db, username)
        db.execute(
            """UPDATE accounts SET password_hash=(
                      SELECT password_hash FROM administrators WHERE username=?) WHERE id=?""",
            (username, uid),
        )
        # Sealed ZIPs and old usage survive. No former link may refer to a
        # future administrator who happens to register under the same name.
        db.execute("UPDATE accounts SET administrator=NULL WHERE administrator=?", (username,))
        db.execute("DELETE FROM admin_people WHERE username=?", (username,))
        db.execute("DELETE FROM administrators WHERE username=?", (username,))
