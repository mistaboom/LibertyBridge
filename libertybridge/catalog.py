"""Validated on-disk policy snapshots, shared by the meter and admin view."""

import hashlib
import json
import logging
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path

from . import policy_domains as domains

DIRECTORY = Path("/var/lib/libertybridge-catalog")
INDEX = "catalog.bin"
FAILURE = "failed"
MAX_BYTES = 16 * 1024**2
_INTERVAL = timedelta(days=7)
_CATEGORIES = domains._CATEGORIES


def validate_counts(counts, previous=None):
    from .policy_data import COUNTS

    if not isinstance(counts, dict) or counts.keys() != COUNTS.keys():
        raise ValueError("Unexpected policy categories")
    for key, base in COUNTS.items():
        n = counts[key]
        # The two active feeds have different coverage from the bundled pair.
        if type(n) is not int or not base * 0.70 <= n <= base * 4:
            raise ValueError("Catalog size outside expected range")
        if previous and not previous[key] * 0.85 <= n <= previous[key] * 1.5:
            raise ValueError("Unexpected catalog size change")


def decode(blob):
    header, sep, data = blob.partition(b"\n")
    if not sep or len(header) > 1024 or len(blob) > MAX_BYTES:
        raise ValueError("Bad catalog header")
    info = json.loads(header)
    if (
        not isinstance(info, dict)
        or info.get("format") != 1
        or info.get("source") not in ("online", "seed")
    ):
        raise ValueError("Unknown catalog version")
    stamp = info.get("updated")
    if not isinstance(stamp, str) or datetime.fromisoformat(stamp).tzinfo != UTC:
        raise ValueError("Invalid update timestamp")
    counts = info.get("counts")
    validate_counts(counts)
    if len(data) != sum(counts.values()) * domains._WIDTH or hashlib.sha256(
        data
    ).hexdigest() != info.get("sha256"):
        raise ValueError("Incomplete catalog")
    tags = data[domains._WIDTH - 1 :: domains._WIDTH]
    if any(tags.count(i) != counts[key] for i, key in enumerate(_CATEGORIES)):
        raise ValueError("Invalid category data")
    return info, data


@lru_cache(maxsize=1)
def _read(path, inode, modified):
    with path.open("rb") as stream:
        return decode(stream.read(MAX_BYTES + 1))


def read(directory):
    path = directory / INDEX
    st = path.stat()
    return _read(path, st.st_ino, st.st_mtime_ns)


def due(info, now):
    if not info or info["source"] == "seed":
        return True
    age = now - datetime.fromisoformat(info["updated"])
    # Allow for the daily timer's randomized schedule.
    return age < timedelta(0) or age >= _INTERVAL - timedelta(hours=1)


def status(directory=DIRECTORY):
    from .policy_data import BUILT, COUNTS

    failed = False
    try:
        info, _ = read(directory)
    except (OSError, ValueError, RecursionError) as err:
        failed = not isinstance(err, FileNotFoundError)
        info = dict(source="bundled", counts=COUNTS, updated=BUILT + "T00:00:00+00:00")
    try:
        failed = failed or (directory / FAILURE).is_file()
    except OSError:
        failed = True
    return dict(
        info,
        failed=failed,
        overdue=datetime.now(UTC) - datetime.fromisoformat(info["updated"])
        > _INTERVAL + timedelta(days=1),
    )


class Index:
    """Reload after an atomic rename, with no disk access on the packet path."""

    def __init__(self, directory=DIRECTORY):
        self.directory = directory
        self.data = None
        self._error = False
        self.refresh()

    def refresh(self):
        try:
            info, data = read(self.directory)
        except FileNotFoundError:
            return
        except (OSError, ValueError, RecursionError):
            if not self._error:
                logging.warning("Catalog unavailable. Keeping previous policy index.")
            self._error = True
            return
        self._error = False
        if self.data is not data:
            self.data = data
            logging.info("Using %s policy catalog from %s", info["source"], info["updated"])

    def match(self, name):
        return domains.match(name, self.data)
