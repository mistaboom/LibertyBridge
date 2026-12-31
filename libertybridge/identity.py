"""Identity fields and password handling shared by all account types."""

import re
import unicodedata

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError

_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
NAME_FIELDS = ("first_name", "middle_name", "last_name")
MAX_NAME = 80  # Also the maximum length of a typed signature.
_HYPHENS = "-‐‑"
_NAME_PUNCTUATION = _HYPHENS + "'‘’ʻʼ.,·・"


class Problem(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status, self.message = status, message


class InvalidName(Problem):
    """Return to the identity fields without echoing credentials."""

    def __init__(self, message, field=None):
        super().__init__(message)
        self.field = field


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


def _check_name(value, label):
    """Check a nonempty name field without changing the spelling used for signing."""
    has_letter = after_letter = False
    punctuation = ""
    for char in value:
        if char == " ":
            after_letter = False  # Spaces do not break up repeated punctuation.
        elif char in _NAME_PUNCTUATION:
            # A hyphen can follow an initial, as in J.-P.
            check(
                not punctuation or (punctuation == "." and char in _HYPHENS),
                f"Remove repeated punctuation from the {label}.",
            )
            punctuation = char
            after_letter = False
        elif char.isalpha():
            has_letter = after_letter = True
            punctuation = ""
        elif char.isdecimal():
            after_letter = False
            punctuation = ""
        else:
            # Retain combining accents and vowel marks in the original script.
            check(
                after_letter
                and unicodedata.category(char) in ("Mn", "Mc")
                and char not in "\ufe0e\ufe0f",
                f"Remove emoji and unsupported symbols from the {label}.",
            )
    check(has_letter, f"Include at least one letter in the {label}.")


def registration(form, *, existing_identity=False):
    """Derive both the signature text and review key from the individual name fields."""

    def name_part(field, *, optional=False):
        label = field.replace("_", " ")
        try:
            value = text(form.get(field), label, MAX_NAME, optional=optional)
            if value and not existing_identity:
                _check_name(value, label)
            return value
        except Problem as exc:
            raise InvalidName(exc.message, field) from exc

    first = name_part("first_name")
    last = name_part("last_name")
    middle = name_part("middle_name", optional=True)
    if not (name_key(first) and name_key(last)):
        raise InvalidName("Enter a first and last name.")
    full = " ".join(part for part in (first, middle, last) if part)
    if len(full) > MAX_NAME:
        raise InvalidName(f"Use up to {MAX_NAME} characters for the full name.")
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
