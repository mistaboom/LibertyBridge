"""HTTP entry point for the direct LAN portal. No sessions, forms or cookies."""

from .portal import is_lan, portal_address


def _redirect(scope):
    client = scope.get("client")
    if not client or not is_lan(client[0]):
        return 403, []
    try:
        host = portal_address().encode("ascii")
    except ValueError:
        return 503, []

    headers = [(name.lower(), value) for name, value in scope["headers"]]
    hosts = [value for name, value in headers if name == b"host"]
    if len(hosts) != 1 or hosts[0] not in (host, host + b":80"):
        return 400, []
    if scope["method"] not in ("GET", "HEAD"):
        return 405, [(b"allow", b"GET, HEAD")]
    if any(
        name == b"transfer-encoding" or (name == b"content-length" and value != b"0")
        for name, value in headers
    ):
        return 400, []

    path = scope["path"]
    admin = path in ("/operator", "/admin") or path.startswith("/admin/")
    destination = b"https://" + host + (b"/admin" if admin else b"/")
    return 302, [(b"location", destination)]


async def app(scope, receive, send):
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

    status, headers = _redirect(scope)
    headers.extend([(b"cache-control", b"no-store"), (b"content-length", b"0")])
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": b""})
