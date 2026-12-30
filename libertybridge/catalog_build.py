"""Build compact two-list policy indexes from domain-only feeds."""

import io

from . import policy_domains as domains

_BASE = "https://raw.githubusercontent.com/"
PRIMARY = {
    "sw_a": _BASE + "ShadowWhisperer/BlockLists/master/Lists/Adult",
    "sw_g": _BASE + "ShadowWhisperer/BlockLists/master/Lists/Gambling",
    "psl": "https://publicsuffix.org/list/public_suffix_list.dat",
}
LIVE = {
    **PRIMARY,
    "hz_a": _BASE + "hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt",
    "hz_g": _BASE + "hagezi/dns-blocklists/main/wildcard/gambling-onlydomains.txt",
}


def _eligible(name, suffixes):
    public, wild, private = suffixes
    labels = name.split(b".")
    if not 2 <= len(labels) <= domains._MAX_LABELS or labels[-1] not in public:
        return False
    family = domains._suffixes(name)
    if not private.isdisjoint(family) or not domains._SHARED.isdisjoint(family):
        return False
    # Accept exactly one registrable label before a known ICANN suffix.
    # Discard wildcard registries and exceptions rather than infer ownership.
    return (
        name not in public
        and b".".join(labels[1:]) in public
        and wild.isdisjoint([*family, labels[-1]])
    )


def _feed(blob):
    for line in io.BytesIO(blob):
        if 3 <= len(line) <= 256 and not line.startswith((b"#", b"!", b"/")):
            yield line.strip().lower()


def _agreement(primary, secondary, suffixes):
    names = {
        name
        for line in _feed(primary)
        if (name := domains._name(line)) and _eligible(name, suffixes)
    }
    return names.intersection(_feed(secondary))


def _pack(groups):
    # A conflicting classification is less useful than no classification.
    conflict = groups[0] & groups[1]
    rows = sorted(
        domains._digest(name) + bytes([i])
        for i, group in enumerate(groups)
        for name in group
        if name not in conflict
    )
    if any(a[:-1] == b[:-1] for a, b in zip(rows, rows[1:])):
        raise ValueError("Ambiguous policy catalog entry")
    counts = {key: len(group - conflict) for key, group in zip(domains._CATEGORIES, groups)}
    return b"".join(rows), counts
