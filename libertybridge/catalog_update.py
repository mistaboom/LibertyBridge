"""Unprivileged scheduled feed refresh. Only fixed HTTPS URLs, no device data."""

import gzip
import hashlib
import io
import json
import os
import tempfile
import urllib.request
import zlib
from datetime import UTC, datetime
from http.client import HTTPException

from . import catalog
from .catalog_build import LIVE, _agreement, _pack
from .domain_names import parse_suffixes

_MAX_FEED = 32 * 1024**2


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("Unexpected feed redirect")


def download(key):
    url = LIVE[key]
    request = urllib.request.Request(url, headers={"Accept-Encoding": "gzip"})
    with urllib.request.build_opener(_NoRedirect).open(request, timeout=90) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("Unexpected response")
        raw = response.read(_MAX_FEED + 1)
        if len(raw) > _MAX_FEED or int(response.headers.get("Content-Length", len(raw))) != len(raw):
            raise ValueError("Unexpected feed length")
        encoding = response.headers.get("Content-Encoding", "identity")
    if encoding == "gzip":
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            raw = stream.read(_MAX_FEED + 1)
    elif encoding != "identity":
        raise ValueError("Unexpected feed encoding")
    if not raw or len(raw) > _MAX_FEED or b"\0" in raw:
        raise ValueError("Invalid domain feed")
    return raw


def build(fetch, source, now, previous=None):
    suffixes = parse_suffixes(fetch("psl"))
    groups = [_agreement(fetch("sw_" + k), fetch("hz_" + k), suffixes) for k in ("a", "g")]
    data, counts = _pack(groups)
    catalog.validate_counts(counts, previous)
    info = dict(format=1, source=source, updated=now.isoformat(), counts=counts,
                sha256=hashlib.sha256(data).hexdigest())
    return json.dumps(info, sort_keys=True).encode("ascii") + b"\n" + data


def _write(path, blob):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(blob)
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o640)
            os.fsync(tmp.fileno())
            tmp.close()
            os.replace(tmp.name, path)
        finally:
            if os.path.exists(tmp.name):
                os.unlink(tmp.name)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def update(directory=catalog.DIRECTORY, fetch=download, now=None):
    now = now or datetime.now(UTC)
    try:
        info, _ = catalog.read(directory)
    except (OSError, ValueError, RecursionError):
        info = None
    if not catalog.due(info, now):
        return True
    try:
        blob = build(fetch, "online", now, info and info["counts"])
        updated, _ = catalog.decode(blob)
        _write(directory / catalog.INDEX, blob)
        (directory / catalog.FAILURE).unlink(missing_ok=True)
    except (OSError, ValueError, EOFError, HTTPException, zlib.error) as exc:
        _write(directory / catalog.FAILURE, now.isoformat().encode("ascii"))
        # Never log arbitrary remote content, URLs or domain entries.
        print(f"Policy refresh failed ({type(exc).__name__}). Keeping prior catalog for daily retry.")
        return False
    print("Policy catalog updated", updated["counts"])
    return True


if __name__ == "__main__":
    raise SystemExit(0 if update() else 1)
