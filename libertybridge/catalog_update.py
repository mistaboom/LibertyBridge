"""Refresh only the HTTPS lists requested by the portal, independently per URL."""

import gzip
import io
import ipaddress
import socket
import ssl
import time
import zlib
from datetime import UTC, datetime
from http.client import HTTPException, HTTPSConnection
from urllib.parse import urlsplit

from . import catalog, domain_names, policy_feeds

_MAX_FEED = 32 * 1024**2
_ERRORS = (OSError, ValueError, EOFError, HTTPException, zlib.error, RecursionError)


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


def _refresh(directory, urls, fetch, now):
    current = {url: policy_feeds.read(url, directory) for url in urls}
    total = sum(len(item["data"]) // policy_feeds.WIDTH for item in current.values())
    ok = True
    for url, item in current.items():
        if item["updated"] and not catalog.due(item["updated"], now):
            continue
        try:
            # Use installed suffix data. A refresh never requests a separate suffix list.
            data = policy_feeds.compile_feed(fetch(url), domain_names._public())
            previous = len(item["data"]) // policy_feeds.WIDTH
            count = len(data) // policy_feeds.WIDTH
            if total - previous + count > policy_feeds.MAX_TOTAL_DOMAINS:
                raise ValueError("Combined list limit exceeded")
            if previous and not previous * 0.70 <= count <= max(previous * 2, previous + 100):
                raise ValueError("Unexpected feed size change")
            policy_feeds.publish(url, data, directory, now)
            total += count - previous
        except _ERRORS as exc:
            # A failed edition never replaces a working copy or advances its
            # timestamp. The next daily run retries only sources still due.
            ok = False
            try:
                policy_feeds.mark_failed(url, directory, now)
            except OSError:
                print("Unable to record list failure.")
            print(
                f"List refresh failed ({type(exc).__name__}). Keeping prior copy for daily retry."
            )
    return ok


def update(directory=catalog.DIRECTORY, fetch=None, now=None):
    now = now or datetime.now(UTC)
    try:
        urls = policy_feeds.requested(now)
        if urls is None:
            # During installation or an upgrade the portal may not have
            # synchronized its saved URLs yet. Only a manifest authorizes pruning.
            return True
        policy_feeds.prune(urls, directory)
        return _refresh(directory, urls, download_url if fetch is None else fetch, now)
    except _ERRORS as exc:
        print(f"Unable to refresh lists ({type(exc).__name__}).")
        return False


if __name__ == "__main__":
    raise SystemExit(0 if update() else 1)
