"""LAN entry redirects and the HTTP listener for direct and diverted requests."""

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


def entry_redirect(scope, address, *, captive=False):
    """Redirect only empty requests to a fixed entry point on the configured IP."""
    if scope["method"] not in ("GET", "HEAD"):
        return 405, {"allow": "GET, HEAD"}
    for name, value in scope["headers"]:
        name = name.lower()
        if name == b"transfer-encoding" or (name == b"content-length" and value != b"0"):
            return 400, {}

    path = scope["path"]
    admin = not captive and (path in ("/operator", "/admin") or path.startswith("/admin/"))
    return 302, {"location": f"https://{address}/" + ("admin" if admin else "")}


def _redirect(scope, captive):
    client = scope.get("client")
    if not client or not is_lan(client[0]):
        return 403, {}
    try:
        address = portal_address()
    except ValueError:
        return 503, {}

    hosts = [value for name, value in scope["headers"] if name.lower() == b"host"]
    if len(hosts) != 1:
        return 400, {}
    host = hosts[0].removesuffix(b":80").decode("latin-1")
    if captive:
        # Diverted connectivity checks can also target an external IP.
        if not site.valid_host_labels(host.removesuffix(".")):
            return 400, {}
    elif host != address and not site.valid_dns_name(host):
        return 400, {}
    return entry_redirect(scope, address, captive=captive)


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

    status, fields = _redirect(scope, captive)
    headers = [(name.encode("ascii"), value.encode("ascii")) for name, value in fields.items()]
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
