"""Estimate a service from an initial client stream supplied by the offline lab.

Only a coarse service key leaves this module. A client-supplied hostname can be
misleading, and a single connection can carry traffic for multiple services.
Never use this hint for access control, quota accounting or policy enforcement.
"""

import re

LABELS = {
    "instagram": "Instagram",
    "facebook": "Facebook",
    "whatsapp": "WhatsApp",
    "youtube": "YouTube",
    "netflix": "Netflix",
    "unknown": "Unclassified",
}

# Deliberately exclude shared media, hosting and CDN domains.
_DOMAINS = {
    b"instagram.com": "instagram",
    b"facebook.com": "facebook",
    b"whatsapp.com": "whatsapp",
    b"whatsapp.net": "whatsapp",
    b"youtube.com": "youtube",
    b"netflix.com": "netflix",
}
_LABEL = re.compile(rb"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_REQUEST = re.compile(rb"(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) /[!-~]* HTTP/1\.[01]")
_HEADER = re.compile(rb"([!#$%&'*+.^_`|~a-zA-Z0-9-]+):[\t -~]*")


def _http_host(data: bytes) -> bytes:
    """Accept one Host in a complete, bounded, origin-form HTTP/1 request."""
    end = data.find(b"\r\n\r\n", 0, 8192)
    if end == -1:
        return b""
    lines = data[:end].split(b"\r\n")
    if not _REQUEST.fullmatch(lines[0]):
        return b""
    host = None
    for line in lines[1:]:
        field = _HEADER.fullmatch(line)
        if not field:
            return b""
        if field[1].lower() == b"host":
            if host is not None:
                return b""
            host, sep, port = line[field.end(1) + 1 :].strip().partition(b":")
            if sep and not (1 <= len(port) <= 5 and port.isdigit() and 1 <= int(port) <= 65535):
                return b""
    return (host or b"").removesuffix(b".")


class _Reader:
    """Consume length-prefixed TLS fields without reading beyond their parent."""

    def __init__(self, data):
        self.rest = memoryview(data)

    def take(self, count):
        if count > len(self.rest):
            raise ValueError
        value, self.rest = self.rest[:count], self.rest[count:]
        return value

    def vector(self, width):
        return self.take(int.from_bytes(self.take(width), "big"))


def _tls_host(data: bytes) -> bytes:
    """Read one complete TLS ClientHello record with a single visible SNI."""
    stream = _Reader(data)
    if stream.take(3) not in (b"\x16\x03\x01", b"\x16\x03\x03"):
        return b""
    record = _Reader(stream.vector(2))
    if len(record.rest) > 16384 or record.take(1) != b"\x01":
        return b""
    hello = _Reader(record.vector(3))
    if record.rest or hello.take(2) != b"\x03\x03":
        return b""
    hello.take(32)  # random
    if len(hello.vector(1)) > 32:  # session ID
        return b""
    suites = hello.vector(2)
    if not suites or len(suites) % 2 or hello.vector(1) != b"\x00":
        return b""
    extensions = _Reader(hello.vector(2))
    if hello.rest:
        return b""
    host = b""
    seen = set()
    while extensions.rest:
        kind = bytes(extensions.take(2))
        body = extensions.vector(2)
        # ECH (including GREASE) could make the outer name misleading.
        if kind == b"\xfe\x0d" or kind in seen or len(seen) >= 128:
            return b""
        seen.add(kind)
        if kind == b"\x00\x00":
            names = _Reader(body)
            entry = _Reader(names.vector(2))
            if names.rest or entry.take(1) != b"\x00":
                return b""
            host = bytes(entry.vector(2))
            if entry.rest:
                return b""
    return host


def service(payload: bytes) -> str:
    """Return a LABELS key. Incomplete, opaque and ambiguous hints stay unknown.

    The caller provides the start of an ordered client byte stream. There is
    no packet capture, stream reassembly, decryption, lookup or persistence.
    """
    if not isinstance(payload, bytes):
        return "unknown"
    try:
        host = _tls_host(payload) if payload.startswith(b"\x16") else _http_host(payload)
    except ValueError:
        return "unknown"
    if not 1 <= len(host) <= 253:
        return "unknown"
    name = host.lower()
    if not all(_LABEL.fullmatch(part) for part in name.split(b".")):
        return "unknown"
    for domain, key in _DOMAINS.items():
        if name == domain or name.endswith(b"." + domain):
            return key
    return "unknown"
