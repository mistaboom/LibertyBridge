"""Remove crew registrations without deleting measurements or reusing request IDs."""

from . import state


def revoke_access(db, uid):
    """Sign out all clients and release pending and confirmed network registrations."""
    db.execute("DELETE FROM password_setup WHERE account=?", (uid,))
    db.execute("DELETE FROM sessions WHERE account=?", (uid,))
    db.execute(
        "UPDATE sessions SET device=NULL WHERE device IN (SELECT id FROM devices WHERE account=?)",
        (uid,),
    )
    db.execute(
        "DELETE FROM traffic_requests WHERE device IN (SELECT id FROM devices WHERE account=?)",
        (uid,),
    )
    # The revocation trigger also releases manual devices and traffic links.
    db.execute("UPDATE devices SET revoked=1 WHERE account=?", (uid,))


def _forget_ownership(db, uid):
    """An erased or provisional registration cannot be the last verified owner."""
    db.execute("UPDATE unassigned_devices SET account=NULL WHERE account=?", (uid,))
    db.execute("DELETE FROM device_conflicts WHERE previous_account=? OR new_account=?", (uid, uid))
    for table in (
        "device_owners",
        "device_signouts",
        "traffic_requests",
        "traffic_links",
        "manual_devices",
    ):
        db.execute(
            f"DELETE FROM {table} WHERE device IN (SELECT id FROM devices WHERE account=?)", (uid,)
        )


def _anonymize_audit(db, account):
    # Scope by patrol and exact request/device number. A username may already
    # belong to a replacement account, and #1 must never match #10.
    uid, patrol, name = account["id"], account["patrol"], account["record_username"]
    db.execute(
        """UPDATE audit SET actor='Former member'
                  WHERE patrol=? AND actor=? AND (
                    event IN (SELECT 'Added device #'||id||' by MAC address' FROM devices WHERE account=?)
                    OR event IN (?,?))""",
        (
            patrol,
            name,
            uid,
            f"Requested access, account #{uid}",
            f"Set password and revoked previous devices for account #{uid}",
        ),
    )
    suffix = f" · {name} · account #{uid}"
    db.execute(
        """UPDATE audit SET event=substr(event,1,length(event)-length(?))||' · Former member'
                  WHERE patrol=? AND substr(event,-length(?))=?""",
        (suffix, patrol, suffix, suffix),
    )


def erase(db, uid):
    """Erase an open-patrol crew account inside its review or upgrade transaction."""
    account = db.execute(
        """SELECT * FROM account_records WHERE id=? AND administrator IS NULL
                            AND patrol=(SELECT patrol FROM settings)""",
        (uid,),
    ).fetchone()
    if account is None or not db.in_transaction:
        raise ValueError("Expected a current crew account and a write transaction")
    person = account["record_person"]
    _anonymize_audit(db, account)
    revoke_access(db, uid)
    _forget_ownership(db, uid)
    db.execute("DELETE FROM acceptance WHERE account=?", (uid,))
    db.execute("DELETE FROM usage_reviews WHERE account=?", (uid,))
    db.execute("DELETE FROM account_removals WHERE account=?", (uid,))
    for table in ("device_signins", "traffic_anchors", "site_estimates"):
        db.execute(
            f"DELETE FROM {table} WHERE device IN (SELECT id FROM devices WHERE account=?)", (uid,)
        )

    # Keep only anonymous foreign keys needed by existing measurements. In
    # particular, deleting the parent of a policy event would cascade to it.
    db.execute(
        """DELETE FROM devices WHERE account=?
                  AND NOT EXISTS (SELECT 1 FROM usage WHERE device=devices.id)
                  AND NOT EXISTS (SELECT 1 FROM policy_events WHERE device=devices.id)""",
        (uid,),
    )
    if db.execute("SELECT 1 FROM devices WHERE account=?", (uid,)).fetchone():
        db.execute(
            """UPDATE devices SET browser_key='removed:'||id,name='',last_login='',paused=0
                      WHERE account=?""",
            (uid,),
        )
        db.execute(
            """UPDATE accounts SET status='archived',username='removed:'||id,
                      first_name='',middle_name='',last_name='',full_name='',name_key='',created='',
                      person=NULL,password_hash=NULL,approved_at=NULL,approved_by=NULL,
                      quota_mode='standard',custom_bytes=NULL WHERE id=?""",
            (uid,),
        )
        db.execute(
            """INSERT INTO account_removals(account,username,person,reason,removed_at)
                      VALUES(?,'',?,'deleted',?)""",
            (uid, person, state.now()),
        )
    else:
        db.execute("DELETE FROM accounts WHERE id=?", (uid,))

    # A person can also be referenced by other patrols or administrators.
    if (
        person is not None
        and not db.execute(
            """SELECT 1 FROM account_records WHERE record_person=? AND id<>? AND record_username<>''
           UNION ALL SELECT 1 FROM admin_people WHERE person=?""",
            (person, uid, person),
        ).fetchone()
    ):
        db.execute(
            """DELETE FROM people WHERE id=? AND NOT EXISTS (
                      SELECT 1 FROM account_records WHERE record_person=people.id)
                      AND NOT EXISTS (SELECT 1 FROM usage WHERE person=people.id)
                      AND NOT EXISTS (SELECT 1 FROM recent_usage WHERE person=people.id)
                      AND NOT EXISTS (SELECT 1 FROM personal_sites WHERE person=people.id)""",
            (person,),
        )
        db.execute(
            """UPDATE people SET first_name='',middle_name='',last_name='',full_name='',name_key=''
                      WHERE id=?""",
            (person,),
        )


def migrate(db):
    """Apply the same removal rules to the open patrol, leaving sealed archives alone."""
    db.execute("""UPDATE settings SET last_account=max(last_account,
                  (SELECT coalesce(max(id),0) FROM accounts))""")
    rows = db.execute("""SELECT id,record_status FROM account_records
                         WHERE patrol=(SELECT patrol FROM settings) AND administrator IS NULL
                         AND record_status IN ('denied','pending','deleted')""").fetchall()
    for uid, status in rows:
        if status == "pending":
            _forget_ownership(db, uid)
        else:
            erase(db, uid)
