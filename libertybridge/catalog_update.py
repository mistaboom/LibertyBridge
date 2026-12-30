"""Unprivileged scheduled and on-demand list updates. No device data."""

import gzip
import hashlib
import io
import ipaddress
import json
import socket
import ssl
import time
import urllib.request
import zlib
from datetime import UTC, datetime
from http.client import HTTPException, HTTPSConnection
from urllib.parse import urlsplit

from . import catalog, domain_names, policy_feeds
from .catalog_build import LIVE, _agreement, _pack
from .domain_names import parse_suffixes
from .policy_feeds import _write

_MAX_FEED = 32 * 1024**2
_ERRORS = (OSError, ValueError, EOFError, HTTPException, zlib.error, RecursionError)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("Unexpected feed redirect")


def _body(response):
    if response.status != 200:
        raise ValueError("Unexpected response")
    deadline = time.monotonic() + 90
    raw = io.BytesIO()
    while chunk := response.read1(min(65536, _MAX_FEED + 1 - raw.tell())):
        raw.write(chunk)
        if raw.tell() > _MAX_FEED or time.monotonic() > deadline:
            raise ValueError("Feed exceeded download limits")
    if int(response.headers.get("Content-Length", raw.tell())) != raw.tell():
        raise ValueError("Unexpected feed length")
    encoding = response.headers.get("Content-Encoding", "identity")
    if encoding == "gzip":
        raw.seek(0)
        with gzip.GzipFile(fileobj=raw) as stream:
            data = stream.read(_MAX_FEED + 1)
    elif encoding == "identity":
        data = raw.getvalue()
    else:
        raise ValueError("Unexpected feed encoding")
    if not data or len(data) > _MAX_FEED or b"\0" in data:
        raise ValueError("Invalid domain feed")
    return data


def download(key):
    url = LIVE[key]
    request = urllib.request.Request(url, headers={"Accept-Encoding": "gzip"})
    with urllib.request.build_opener(_NoRedirect).open(request, timeout=90) as response:
        if response.geturl() != url:
            raise ValueError("Unexpected response")
        return _body(response)


def _public(address):
    ip = ipaddress.ip_address(address)
    if ip.version == 6 and (
        ip not in ipaddress.ip_network("2000::/3") or ip.sixtofour or ip.teredo
    ):
        return False
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


class _PublicHTTPS(HTTPSConnection):
    """Connect to an approved numeric endpoint, verifying TLS against its DNS name."""

    def connect(self):
        endpoints = socket.getaddrinfo(self.host + ".", 443, type=socket.SOCK_STREAM)
        if not endpoints or not all(_public(item[4][0]) for item in endpoints):
            raise ValueError("Feed destination must be public")
        for family, kind, proto, _, address in endpoints[:4]:
            with socket.socket(family, kind, proto) as sock:
                sock.settimeout(self.timeout)
                try:
                    sock.connect(address)
                except OSError:
                    continue
                self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
                return
        raise OSError("Unable to connect to feed")


def download_url(url):
    # No environment proxies, redirects, cookies or credentials.
    parts = urlsplit(policy_feeds.validate_url(url))
    conn = _PublicHTTPS(parts.hostname, timeout=15, context=ssl.create_default_context())
    try:
        conn.request("GET", parts.path, headers={"Accept-Encoding": "gzip"})
        with conn.getresponse() as response:
            return _body(response)
    finally:
        conn.close()


def build(fetch, source, now, previous=None, *, indexes=None):
    suffixes = parse_suffixes(fetch("psl"))

    def feed(key):
        raw = fetch(key)
        if indexes is not None:
            indexes[LIVE[key]] = policy_feeds.compile_feed(raw, suffixes, plain=True)
        return raw

    groups = [_agreement(feed("sw_" + k), feed("hz_" + k), suffixes) for k in ("a", "g")]
    data, counts = _pack(groups)
    catalog.validate_counts(counts, previous)
    info = {
        "format": 1,
        "source": source,
        "updated": now.isoformat(),
        "counts": counts,
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    return json.dumps(info, sort_keys=True).encode("ascii") + b"\n" + data


def _builtin(directory, fetch, now):
    try:
        info, _ = catalog.read(directory)
    except (OSError, ValueError, RecursionError):
        info = None
    if not catalog.due(info, now) and all(
        policy_feeds.read(url, directory)["updated"] == info["updated"]
        for url in policy_feeds.KNOWN
    ):
        return True
    try:
        indexes = {}
        blob = build(fetch, "online", now, info and info["counts"], indexes=indexes)
        updated, _ = catalog.decode(blob)
        for url, data in indexes.items():
            policy_feeds.publish(url, data, directory, now)
        _write(directory / catalog.INDEX, blob)
        (directory / catalog.FAILURE).unlink(missing_ok=True)
    except _ERRORS as exc:
        _write(directory / catalog.FAILURE, now.isoformat().encode("ascii"))
        # Never log arbitrary remote content, URLs or domain entries.
        print(
            f"Policy refresh failed ({type(exc).__name__}). Keeping prior catalog for daily retry."
        )
        return False
    print("Policy catalog updated", updated["counts"])
    return True


def _custom(directory, urls, fetch, now):
    # Use the operating system's installed PSL, including during a default source
    # outage. Custom sources can update independently of one another.
    current = {url: policy_feeds.read(url, directory) for url in urls}
    total = sum(len(item["data"]) // policy_feeds.WIDTH for item in current.values())
    ok = True
    for url, item in current.items():
        if item["updated"] and not catalog.due(
            {"source": "online", "updated": item["updated"]}, now
        ):
            continue
        try:
            data = policy_feeds.compile_feed(fetch(url), domain_names._public())
            previous = len(item["data"]) // policy_feeds.WIDTH
            count = len(data) // policy_feeds.WIDTH
            if total - previous + count > policy_feeds.MAX_CUSTOM:
                raise ValueError("Custom source limit exceeded")
            if previous and not previous * 0.70 <= count <= max(previous * 2, previous + 100):
                raise ValueError("Unexpected feed size change")
            policy_feeds.publish(url, data, directory, now)
            total += count - previous
        except _ERRORS as exc:
            policy_feeds.mark_failed(url, directory, now)
            print(
                f"Custom feed refresh failed ({type(exc).__name__}). Keeping prior copy for daily retry."
            )
            ok = False
    return ok


def update(directory=catalog.DIRECTORY, fetch=download, now=None, *, custom_fetch=download_url):
    now = now or datetime.now(UTC)
    defaults_ok = _builtin(directory, fetch, now)
    try:
        urls = policy_feeds.requested(now)
        policy_feeds.prune(urls, directory)
        return _custom(directory, urls, custom_fetch, now) and defaults_ok
    except _ERRORS as exc:
        print(f"Unable to refresh custom feeds ({type(exc).__name__}).")
        return False


if __name__ == "__main__":
    raise SystemExit(0 if update() else 1)
