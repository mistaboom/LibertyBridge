"""The only information passed to the catalog worker is a list of public URLs.

The portal writes the request file. Only the isolated catalog account downloads
sources and writes indexes. Readers never contact a source or resolve a name.
"""

import hashlib
import io
import json
import mmap
import os
import re
import stat
import tempfile
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from . import catalog, policy_domains
from .catalog_build import _eligible

REQUEST = Path("/var/lib/libertybridge-policy-requests/feeds.json")
# Existing deployments may have 16 entered URLs plus four former checkboxes.
MAX_URLS = 20
MAX_PREVIEW = 8
MAX_DOMAINS = 1_250_000
MAX_TOTAL_DOMAINS = 9_000_000
WIDTH = policy_domains._WIDTH - 1
# All saved and preview addresses may each require 2 KiB after JSON escaping.
_MAX_REQUEST = 64 * 1024


def validate_url(url):
    """Canonicalize public HTTPS feed URLs without a DNS lookup."""
    if (
        not isinstance(url, str)
        or not re.fullmatch(r"[!-~]{1,1024}", url)
        or any(c in url for c in "\\?#@")
        or re.search(r"%(?![A-Fa-f0-9]{2})", url)
    ):
        raise ValueError("Use a public HTTPS list URL without credentials, query or fragment.")
    parts = urlsplit(url)
    host = parts.hostname or ""
    if (
        parts.scheme != "https"
        or parts.netloc.lower() not in (host, host + ":443")
        or policy_domains._name(host.encode()) != host.encode()
        or not host
        or not host.split(".")[-1][0].isalpha()
        or host.endswith(
            (".local", ".localhost", ".localdomain", ".lan", ".home.arpa", ".internal", ".onion")
        )
    ):
        raise ValueError("Use a public HTTPS list URL with a DNS name on port 443.")
    return "https://" + host + (parts.path or "/")


def _write(path, blob):
    """Publish a complete, read-only-to-group replacement on the same filesystem."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(blob)
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o640)
            os.fsync(tmp.fileno())
            tmp.close()
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _manifest():
    # Treat even a locally written file as untrusted across the service boundary.
    fd = os.open(REQUEST, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Expected regular request file.")
        data = stream.read(_MAX_REQUEST + 1)
    if len(data) > _MAX_REQUEST:
        raise ValueError("Too many feed requests.")
    return json.loads(data)


def _urls(urls, limit):
    addresses = sorted({validate_url(url) for url in urls})
    if len(addresses) > limit:
        raise ValueError(f"Use at most {limit} blocklist URLs.")
    return addresses


def request(urls, preview=()):
    """Queue all saved sources, plus short-lived previews, only on change."""
    saved = _urls(urls, MAX_URLS)
    extra = sorted(set(_urls(preview, MAX_PREVIEW)) - set(saved))
    now = int(datetime.now(UTC).timestamp())
    try:
        prior = _manifest()
    except (FileNotFoundError, ValueError, RecursionError):
        prior = None
    if (
        isinstance(prior, dict)
        and prior.get("saved") == saved
        and prior.get("preview") == extra
        and type(prior.get("expires")) is int
        and (not extra or now < prior["expires"] <= now + 86400)
    ):
        return
    data = {"saved": saved, "preview": extra, "expires": now + 86400 if extra else 0}
    _write(REQUEST, json.dumps(data, sort_keys=True).encode("ascii"))


def requested(now):
    """None means no manifest. An explicit empty list releases all feed caches."""
    try:
        data = _manifest()
    except FileNotFoundError:
        return None
    if (
        not isinstance(data, dict)
        or type(data.get("expires")) is not int
        or not all(isinstance(data.get(k), list) for k in ("saved", "preview"))
    ):
        raise ValueError("Invalid feed request.")
    saved = _urls(data["saved"], MAX_URLS)
    preview = _urls(data["preview"], MAX_PREVIEW)
    if now.timestamp() < data["expires"] <= (now + timedelta(days=1, minutes=5)).timestamp():
        saved.extend(url for url in preview if url not in saved)
    return saved


def _first_refresh_late(now):
    # Give a newly queued URL one scheduled run, including the timer's jitter.
    try:
        requested_at = datetime.fromtimestamp(REQUEST.stat().st_mtime, UTC)
    except OSError:
        return True
    return now - requested_at > timedelta(hours=25)


def list_health(items, *, monitoring, now):
    """Report failed or overdue downloads only for configured, enabled policies."""
    affected = []
    late = None
    if monitoring:
        for item in items:
            if not item["enabled"]:
                continue
            for source in item["coverage"]["sources"]:
                if source.get("manual"):
                    continue
                updated = source["updated"]
                if source["failed"] or (updated and catalog.overdue(updated, now)):
                    affected.append(source)
                elif not updated:
                    if late is None:
                        late = _first_refresh_late(now)
                    if late:
                        affected.append(source)
    return dict(
        issue=bool(affected),
        failed=any(s["failed"] for s in affected),
        last_success=min((s["updated"] or "" for s in affected), default="") or None,
    )


def _names(raw, suffixes):
    for line in io.BytesIO(raw):
        if len(line) > 1024:
            continue
        name = line.partition(b"#")[0].strip()
        if name.startswith(b"||") and name.endswith(b"^"):
            name = name[2:-1]
        else:
            fields = name.split()
            if len(fields) == 2 and fields[0] in (b"127.0.0.1", b"0.0.0.0", b"::", b"::1"):
                name = fields[1]
        if (domain := policy_domains._name(name)) and _eligible(domain, suffixes):
            yield domain


def compile_feed(raw, suffixes):
    """One bounded, sorted index of unique registrable domain digests per source."""
    values = set()
    for name in _names(raw, suffixes):
        values.add(policy_domains._digest(name))
        if len(values) > MAX_DOMAINS:
            raise ValueError("Too many domains in one feed.")
    if not values:
        raise ValueError("No supported domains.")
    # Avoid a temporary join buffer proportional to the number of entries.
    stream = io.BytesIO()
    stream.writelines(sorted(values))
    return stream.getvalue()


def _path(url, directory):
    return directory / ("feed-" + hashlib.sha256(url.encode("ascii")).hexdigest() + ".bin")


def publish(url, data, directory, now):
    header = {"updated": now.isoformat(), "sha256": hashlib.sha256(data).hexdigest()}
    path = _path(url, directory)
    _write(path, json.dumps(header).encode("ascii") + b"\n" + data)
    path.with_suffix(".failed").unlink(missing_ok=True)


def mark_failed(url, directory, now):
    _write(_path(url, directory).with_suffix(".failed"), now.isoformat().encode("ascii"))


def prune(urls, directory):
    wanted = {_path(url, directory).stem for url in urls}
    for path in directory.glob("feed-*"):
        if re.fullmatch(r"feed-[0-9a-f]{64}\.(bin|failed)", path.name) and path.stem not in wanted:
            path.unlink(missing_ok=True)


@lru_cache(maxsize=MAX_URLS + MAX_PREVIEW)
def _load(path, inode, mtime):
    # The worker publishes by rename. Readers keep the previous mapping alive
    # until their current index goes away, without copying huge lists into RAM.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= MAX_DOMAINS * WIDTH + 256:
            raise ValueError("Invalid feed cache file.")
        header = stream.readline(256)
        data = memoryview(mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ))[len(header) :]
    info = json.loads(header)
    revision = hashlib.sha256(data).hexdigest()
    if (
        not data
        or len(data) % WIDTH
        or len(data) > MAX_DOMAINS * WIDTH
        or not isinstance(info, dict)
        or info.get("sha256") != revision
        or not isinstance(info.get("updated"), str)
        or datetime.fromisoformat(info["updated"]).tzinfo != UTC
    ):
        raise ValueError("Invalid feed cache.")
    return data, revision, info["updated"]


def read(url, directory=catalog.DIRECTORY):
    path = _path(url, directory)
    data, revision, updated = b"", None, None
    try:
        failed = path.with_suffix(".failed").is_file()
        st = path.stat()
        data, revision, updated = _load(path, st.st_ino, st.st_mtime_ns)
    except FileNotFoundError:
        pass
    except (OSError, ValueError, RecursionError):
        failed = True
    return {"data": data, "revision": revision, "updated": updated, "failed": failed}
