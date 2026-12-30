"""HTTP entry point for direct and diverted LAN requests. No sessions or forms."""

import socket
import struct
from functools import partial
from ipaddress import IPv4Address

from . import site
from .portal import is_lan, portal_address

_SO_ORIGINAL_DST = 80  # Linux <linux/netfilter_ipv4.h>


def _diverted(sock):
    """Recognize external HTTP diverted to this listener using only kernel state."""
    if sock is None:
        return False
    try:
        if sock.getsockname() != (portal_address(), 80):
            return False
        # sockaddr_in has a native family and network-order port and address.
        original = sock.getsockopt(socket.SOL_IP, _SO_ORIGINAL_DST, 16)
        family, port, address = struct.unpack("=HH4s8x", original)
    except (OSError, ValueError, struct.error):
        # Direct connections often have no conntrack entry at all.
        return False
    destination = IPv4Address(address)
    return (
        family == socket.AF_INET
        and port == socket.htons(80)
        and 0 < address[0] < 224
        and not destination.is_loopback
        and not destination.is_link_local
        and not is_lan(str(destination))
    )


def _valid_host(value):
    """Allow a single bounded HTTP host. Never resolve it or use it in a URL."""
    name = value.removesuffix(b":80").removesuffix(b".")
    return (
        0 < len(name) <= 253
        and name.isascii()
        and all(site._LABEL.fullmatch(label) for label in name.decode("ascii").lower().split("."))
    )


def _redirect(scope, captive):
    client = scope.get("client")
    if not client or not is_lan(client[0]):
        return 403, []
    try:
        host = portal_address().encode("ascii")
    except ValueError:
        return 503, []

    headers = [(name.lower(), value) for name, value in scope["headers"]]
    hosts = [value for name, value in headers if name == b"host"]
    if len(hosts) != 1:
        return 400, []
    if captive:
        if not _valid_host(hosts[0]):
            return 400, []
    elif hosts[0] not in (host, host + b":80"):
        return 400, []
    if scope["method"] not in ("GET", "HEAD"):
        return 405, [(b"allow", b"GET, HEAD")]
    if any(
        name == b"transfer-encoding" or (name == b"content-length" and value != b"0")
        for name, value in headers
    ):
        return 400, []

    path = scope["path"]
    admin = not captive and (path in ("/operator", "/admin") or path.startswith("/admin/"))
    destination = b"https://" + host + (b"/admin" if admin else b"/")
    return 302, [(b"location", destination)]


async def app(scope, receive, send, *, captive=False):
    """Serve empty responses and route only to two configured HTTPS destinations."""
    if scope["type"] == "lifespan":
        await receive()
        await send({"type": "lifespan.startup.complete"})
        await receive()
        await send({"type": "lifespan.shutdown.complete"})
        return
    if scope["type"] == "websocket":
        await send({"type": "websocket.close", "code": 1008})
        return

    status, headers = _redirect(scope, captive)
    if captive:
        headers.append((b"connection", b"close"))
    headers.extend([(b"cache-control", b"no-store"), (b"content-length", b"0")])
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": b""})


def main():
    import uvicorn
    from uvicorn.protocols.http.h11_impl import H11Protocol

    class RedirectProtocol(H11Protocol):
        def connection_made(self, transport):
            super().connection_made(transport)
            # The ASGI scope has no original destination. Select the handler on
            # this connection only, before Uvicorn processes any request headers.
            if _diverted(transport.get_extra_info("socket")):
                self.app = partial(app, captive=True)

    uvicorn.run(
        app,
        host=portal_address(),
        port=80,
        loop="asyncio",
        http=RedirectProtocol,
        ws="none",
        proxy_headers=False,
        access_log=False,
        server_header=False,
        log_level="error",
    )


if __name__ == "__main__":
    main()
