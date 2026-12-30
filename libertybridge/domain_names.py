"""Reduce host hints to registrable domains without a DNS request or subdomain log."""

import io
from functools import lru_cache
from pathlib import Path

from .classify import _LABEL


def parse_suffixes(blob):
    public, wild, private = set(), set(), set()
    section = public
    for line in io.BytesIO(blob):
        if line.startswith(b"// ===BEGIN PRIVATE DOMAINS==="):
            section = private
        rule = line.strip().lower()
        if not rule or rule.startswith((b"//", b"!")):
            continue
        destination = wild if section is public and rule.startswith(b"*.") else section
        destination.add(rule.removeprefix(b"*.").decode("utf-8").encode("idna"))
    if len(public) < 3000 or len(private) < 1000:
        raise ValueError("Incomplete Public Suffix List")
    return public, wild, private


@lru_cache(maxsize=1)
def _public():
    try:
        return parse_suffixes(Path("/usr/share/publicsuffix/public_suffix_list.dat").read_bytes())
    except (OSError, ValueError, UnicodeError):
        return set(), set(), set()


def registrable(host):
    if not host or len(host) > 253:
        return ""
    labels = host.lower().split(b".")
    if len(labels) < 2 or not all(_LABEL.fullmatch(part) for part in labels):
        return ""
    public, wild, _ = _public()
    # Use ICANN boundaries only. Never retain a user-specific subdomain of
    # a private hosting service. Unknown or wildcard registries stay hidden.
    if labels[-1] not in public:
        return ""
    longest = 1
    for count in range(1, min(8, len(labels)) + 1):
        suffix = b".".join(labels[-count:])
        if suffix in wild:
            return ""
        if suffix in public:
            longest = count
    if len(labels) <= longest:
        return ""
    return b".".join(labels[-longest - 1 :]).decode("ascii")
