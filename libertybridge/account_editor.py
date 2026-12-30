"""Atomic edits for an approved patrol member and any linked administrator."""

from . import accounts, admins, identity, state
from .identity import check

_NAMES = ("first_name", "middle_name", "last_name")
_FIELDS = (
    "id",
    "status",
    "person",
    "username",
    "administrator",
    "quota_mode",
    "custom_bytes",
    *_NAMES,
)
_STALE = "The account changed. Refresh Accounts and review it again."


def revision(member):
    """Ignore balance changes while rejecting edits to stale names, roles or allowances."""
    return state.digest(repr(tuple(member[key] for key in _FIELDS)))


def _rename(db, account, profile):
    uid = account["id"]
    # Save each original signing name once. The same name is used for the PDF,
    # the agreement register and the export even for uncached legacy receipts.
    db.execute(
        """INSERT OR IGNORE INTO agreement_names
                  SELECT account,version,? FROM acceptance WHERE account=?""",
        (account["full_name"], uid),
    )
    names = (
        "first_name=:first_name,middle_name=:middle_name,last_name=:last_name,full_name=:full_name"
    )
    params = dict(profile, uid=uid, person=account["person"])
    db.execute(f"UPDATE accounts SET {names},name_key=:name_key WHERE id=:uid", params)
    db.execute(f"UPDATE people SET {names},name_key=:name_key WHERE id=:person", params)
    if account["administrator"]:
        db.execute(f"UPDATE administrators SET {names} WHERE username=:username", params)


def _edit(db, account, operator, form, confirm):
    check(form.get("revision") == revision(account), _STALE, 409)
    username = account["username"]
    renamed = any(form.get(key, "") != account[key] for key in _NAMES)
    # A quota-only edit must still work for names saved before stricter validation.
    profile = identity.registration(dict(form, username=username), existing_identity=not renamed)
    mode, value = accounts.quota(form)
    check(form.get("administrator") in (None, "yes"), "Choose a valid role.")
    admin = form.get("administrator") == "yes"
    changed_role = admin != bool(account["administrator"])
    changes = []
    if changed_role:
        check(operator != username, "You cannot remove your own administrator access.", 409)
        confirm(form.get("current_password", ""))
        admins.change_role(db, account, profile, admin)
        changes.append("Granted administrator access" if admin else "Removed administrator access")
    if renamed:
        _rename(db, account, profile)
        changes.append("Updated name")
    if (mode, value) != (account["quota_mode"], account["custom_bytes"]):
        db.execute(
            "UPDATE accounts SET quota_mode=?,custom_bytes=? WHERE id=?",
            (mode, value, account["id"]),
        )
        changes.append(f"Quota {mode}" + (f" {value} bytes" if value else ""))
    if changes:
        state.audit(db, operator, ", ".join(changes) + f" · {username} · account #{account['id']}")


def manage(db, cfg, operator, form, confirm):
    """Confirm only privileged changes. The web layer rate-limits password attempts."""
    account = db.execute(
        "SELECT * FROM crew_accounts WHERE id=? AND patrol=?", (form.get("id"), cfg["patrol"])
    ).fetchone()
    check(account, "No such account in this patrol.", 404)
    check(account["status"] in ("active", "suspended"), "Approve the account first.", 409)
    action = form.get("action")
    if action == "edit":
        return _edit(db, account, operator, form, confirm)
    check(action in ("suspend", "restore", "delete"), "Unknown account action.")
    admin = account["administrator"]
    if admin or "revision" in form:
        check(form.get("revision") == revision(account), _STALE, 409)
    if admin:
        check(
            admin != operator or action == "restore",
            "You cannot suspend or delete your own administrator account.",
            409,
        )
    if action == "delete":
        confirm(form.get("password", ""))
        if admin:
            check(account["status"] == form.get("previous"), _STALE, 409)
            check(form.get("confirm") == admin, "Type the exact username to confirm deletion.")
            admins.change_role(db, account, None, False)
    elif admin:
        confirm(form.get("current_password", ""))
        admins.set_access(db, operator, admin, action == "restore")
        return
    accounts.review(db, cfg, operator, form)
