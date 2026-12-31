"""Allowlisted draft fields for server-rendered form retries."""

from . import accounts, identity, site
from .settings import agreement_body


def _fields(form, keys, limit):
    return {key: form.get(key, "")[:limit] for key in keys}


def profile(form):
    fields = _fields(form, identity.NAME_FIELDS, identity.MAX_NAME)
    fields["username"] = form.get("username", "")[:32]
    return fields


def _profile_error(form, error, field, *, operator=False):
    draft = profile(form)
    if operator:
        draft["administrator"] = "yes" if form.get("administrator") == "yes" else ""
    if isinstance(error, identity.InvalidName):
        return dict(profile=draft, name_error=error)
    return {"profile": draft, field: error.message}


def enrollment(form, error):
    return _profile_error(form, error, "add_error", operator=True)


def account_review(form, error):
    """Allow editing names and quotas, never echo administrator credentials."""
    if form.get("action") == "edit":
        fields = _fields(form, identity.NAME_FIELDS, identity.MAX_NAME)
        fields.update(_fields(form, ("mode", "amount", "administrator", "revision"), 80))
        return dict(edit_error=error.message, edit_id=form.get("id", ""), edit_form=fields)
    if form.get("action") == "delete":
        return dict(
            delete_error=error.message,
            delete_id=form.get("id", ""),
            delete_stale=error.status == 409,
            delete_confirm=form.get("confirm", "")[:32],
        )
    raise error


def registration(form, error, version):
    if isinstance(error, accounts.TypedSignatureError):
        # Never carry consent over if another operator published new terms
        # between the failed write and the read that renders the retry.
        if form.get("version") != str(version):
            return dict(
                profile=profile(form),
                join_error="The agreement changed. Review the latest version.",
            )
        return dict(
            profile=identity.registration(form),
            typed=form.get("typed", "")[: identity.MAX_NAME],
            signature_error=error.message,
        )
    return _profile_error(form, error, "join_error")


def _service(cfg, form):
    operation = form.get("operation")
    index = site.service_index(cfg["services"], form) if operation == "edit" else None
    if operation != "add" and index is None:
        # Never put a stale edit into a different service at the same index.
        return {}
    draft = dict(
        operation=operation,
        index=index,
        title=form.get("title", "")[:60],
        icon=form.get("icon", "")[:8],
        url="",
    )
    # An invalid address may contain credentials. Never copy them into a response.
    raw = form.get("url", "")
    if "?" not in raw and "#" not in raw:
        try:
            draft["url"] = site.service_url(raw, allow_http=True)["url"]
        except ValueError:
            pass
    return draft


def settings(cfg, form, error):
    """Keep the saved configuration and any rejected draft separate."""
    action = form.get("action")
    if action in ("edit", "remove", "network", "infrastructure"):
        return "network", dict(
            rule_error=error.message,
            rule_category=form.get("category", action),
            rule_id=form.get("id", ""),
            # A 409 may also protect management access. Compare the original
            # row before deciding whether its editor can safely be restored.
            rule_previous=(
                form.get("previous_label"),
                form.get("previous_address" if action == "edit" else "address"),
            )
            if action in ("edit", "remove") and error.status == 409
            else None,
            rule_fields=_fields(form, ("label", "address"), 60) if action != "remove" else {},
        )
    if action == "plan":
        section = "plan"
        fields = ("total", "unit", "reserve", "reserve_unit", "users", "day", "clock", "zone")
        draft = _fields(form, fields, 128)
    elif action == "ipconfig":
        section = "network"
        fields = ("mode", "address", "prefix", "gateway", "dns1", "dns2")
        draft = _fields(form, fields, 45)
    elif action == "service":
        section = "site"
        draft = _service(cfg, form)
    elif action == "publish":
        section = "agreement"
        draft = {"vessel": form.get("vessel", "")[:50], "body": agreement_body(cfg, form)[:12000]}
    elif action == "retire" and error.status == 400 and form.get("current") == str(cfg["patrol"]):
        # Only retry input errors. Archive failures must roll back the transaction.
        section = "patrol"
        draft = {"label": form.get("label", "")[:80]}
    else:
        raise error
    return section, dict(
        settings_form=draft, settings_error=error.message, settings_stale=error.status == 409
    )
