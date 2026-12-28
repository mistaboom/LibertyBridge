"""RFC 8908 state for a trusted, current forwarding snapshot.

The caller must verify the attachment independently of the HTTP request and
invalidate the snapshot on any policy, counter, billing or health change.
This module registers no routes, discovers no devices and grants no access.
"""

from dataclasses import dataclass

from starlette.responses import JSONResponse

from . import site
from .grants import Policy
from .network import canonical_mac

MEDIA_TYPE = "application/captive+json"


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
    if not isinstance(portal_url, str) or "?" in portal_url or "#" in portal_url:
        raise ValueError("Configure a fixed HTTPS portal URL without a query or fragment.")
    link = site.service_url(portal_url)
    remaining = _remaining(policy, attachment, healthy)
    body = {"captive": remaining == 0, "user-portal-url": link["url"]}
    if remaining:
        body["bytes-remaining"] = remaining
    return JSONResponse(body, media_type=MEDIA_TYPE, headers={"Cache-Control": "no-store"})
