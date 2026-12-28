"""Identity fields and password handling shared by all account types."""

import re
import unicodedata

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError

_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
_MAX_NAME = 80  # Also the maximum length of a typed signature.


class Problem(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status, self.message = status, message


def check(condition, message, status=400):
    if not condition:
        raise Problem(message, status)


def text(value, label, limit, *, optional=False):
    value = " ".join(value.split()) if isinstance(value, str) else ""
    if optional and not value:
        return ""
    check(
        value and value.isprintable() and len(value) <= limit,
        f"Enter a {label} of up to {limit} characters.",
    )
    return value


def name_key(value):
    """Find candidates for in-person review, including reordered and accented names."""
    unaccented = "".join(
        c for c in unicodedata.normalize("NFKD", value.casefold()) if not unicodedata.combining(c)
    )
    return " ".join(sorted(re.findall(r"[a-z0-9]+|[^\W\d_]+", unaccented)))


def login_name(form):
    username = form.get("username", "")
    return username.strip().lower() if isinstance(username, str) else ""


def registration(form):
    """Derive both the signature text and review key from the individual name fields."""
    first = text(form.get("first_name", ""), "first name", _MAX_NAME)
    last = text(form.get("last_name", ""), "last name", _MAX_NAME)
    middle = text(form.get("middle_name"), "middle name", _MAX_NAME, optional=True)
    check(name_key(first) and name_key(last), "Enter a first and last name.")
    full = " ".join(part for part in (first, middle, last) if part)
    check(len(full) <= _MAX_NAME, f"Use up to {_MAX_NAME} characters for the full name.")
    username = login_name(form)
    check(
        re.fullmatch(r"[a-z0-9][a-z0-9_.-]{2,31}", username),
        "Choose a username of 3–32 letters, numbers, dots, underscores or hyphens. "
        "Start with a letter or number.",
    )
    return {
        "first_name": first,
        "middle_name": middle,
        "last_name": last,
        "full_name": full,
        # Omitting a middle name should still surface an existing identity for review.
        "name_key": name_key(f"{first} {last}"),
        "username": username,
    }


def password_hash(form):
    password = form.get("password", "")
    check(
        isinstance(password, str) and 12 <= len(password) <= 128 and password.strip(),
        "Use a password of 12–128 characters.",
    )
    check(password == form.get("confirm"), "Passwords must match.")
    return _hasher.hash(password)


def verify_password(stored_hash, password):
    """Reject missing accounts and passwords with the same response as a mismatch."""
    message = "Sign-in failed. Check your credentials or contact an administrator."
    check(isinstance(password, str) and len(password) <= 128, message, 401)
    if not stored_hash:
        # Use comparable Argon2 work even when no credential is registered.
        _hasher.hash(password)
        raise Problem(message, 401)
    try:
        _hasher.verify(stored_hash, password)
    except (VerificationError, ValueError) as exc:
        raise Problem(message, 401) from exc
