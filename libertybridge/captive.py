"""Read-only RFC 8908 responses for the direct LAN listener and isolated lab."""

import asyncio
import sqlite3
from contextlib import nullcontext
from dataclasses import dataclass
from ipaddress import ip_address

from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse, Response

from . import portal_peers, portal_settings, site, state, traffic
from .grants import Policy
from .network import canonical_mac

MEDIA_TYPE = "application/captive+json"
API_PATH = "captive-portal/api"
RETRY_SECONDS = 0.8


@dataclass(frozen=True, slots=True)
class Attachment:
    """Observed network attachment and its independently verified registration."""

    mac: str
    device: int | None  # Infrastructure and guests have no crew registration.


def _remaining(policy: Policy | None, attachment: Attachment | None, healthy: bool) -> int | None:
    """Return zero for captivity, None for unlimited, or a shared byte balance."""
    if (
        healthy is not True
        or not isinstance(policy, Policy)
        or not isinstance(attachment, Attachment)
    ):
        return 0
    try:
        mac = canonical_mac(attachment.mac)
    except ValueError:
        return 0
    device = attachment.device
    matches = [d for d in policy.devices if d.mac == mac or d.device == device]
    if mac in policy.infrastructure:
        if device is None and not matches and policy.infrastructure.count(mac) == 1:
            return None
        return 0
    if type(device) is not int or not 0 < device < 2**63 or len(matches) != 1:
        return 0
    grant = matches[0]
    if (
        grant.mac != mac
        or type(grant.device) is not int
        or grant.device != device
        or type(grant.person) is not int
        or not 0 < grant.person < 2**63
    ):
        return 0
    remaining = grant.remaining
    if remaining is None or (type(remaining) is int and 0 < remaining < 2**63):
        return remaining
    return 0


def response(
    policy: Policy | None,
    attachment: Attachment | None,
    *,
    healthy: bool,
    portal_url: str,
) -> JSONResponse:
    """Build the private API response using a configured HTTPS link and no client input."""
    remaining = _remaining(policy, attachment, healthy)
    return _document(remaining == 0, portal_url, remaining)


def _document(captive, portal_url, remaining=None):
    if not isinstance(portal_url, str) or "?" in portal_url or "#" in portal_url:
        raise ValueError("Configure a fixed HTTPS portal URL without a query or fragment.")
    link = site.service_url(portal_url)
    body = {"captive": captive, "user-portal-url": link["url"]}
    if remaining:
        body["bytes-remaining"] = remaining
    return JSONResponse(body, media_type=MEDIA_TYPE, headers={"Cache-Control": "no-store"})


def _unavailable():
    return Response(status_code=503, headers={"Retry-After": "3"})


def _probe(client, host, last):
    """One query-only snapshot. Reuse exactly the controller's grant decision."""
    with state.database() as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA busy_timeout=100")
        settings = portal_settings.read(db)
        if settings.mode == "off":
            return Response(status_code=404)
        cfg = state.config(db)
        status = traffic.status(db, cfg)
        if not settings.active(status):
            if status["mode"] == status["requested"] == "quota":
                return _unavailable()
            return Response(status_code=404)
        peer = portal_peers.lookup(db, client)
        if not peer:
            if not last:
                return None
            return Response(status_code=404) if settings.mode == "test" else _unavailable()
        vlan, mac, address = peer
        if not settings.includes(mac):
            return Response(status_code=404)
        networks, bypass = traffic.policy(db)
        if not 0 <= vlan <= 4094 or not any(ip_address(address) in net for net in networks):
            return _unavailable()
        allowed = mac in bypass or peer in traffic.allowed(db, cfg, networks, bypass, attachment=peer)
        return _document(not allowed, f"https://{host}/")


async def api(request, host):
    """The crew middleware checks the TLS scheme, LAN peer and configured host."""
    if not host or len(request.headers.getlist("host")) != 1 or any(
        name in request.headers for name in ("forwarded", "x-forwarded-for", "x-forwarded-proto", "x-real-ip")
    ):
        return Response(status_code=404)
    if request.method != "GET":
        return Response(status_code=405, headers={"Allow": "GET"})
    slots = request.scope.get("state", {})
    probes = slots.get("probes")
    if probes and probes.locked():
        return _unavailable()
    # A first request often arrives before the meter's two-second flush.
    # Keep no database connection, reader slot or thread while waiting.
    async with probes or nullcontext():
        for attempt in range(4):
            if attempt:
                await asyncio.sleep(RETRY_SECONDS)
            try:
                async with slots.get("readers", nullcontext()):
                    result = await run_in_threadpool(_probe, request.client, host, attempt == 3)
            except (sqlite3.Error, ValueError, OverflowError):
                return _unavailable()
            if result is not None:
                return result
