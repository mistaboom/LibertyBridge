"""Storage and editing for the ordered public directory on a cutter's portal."""

import json
import re
from ipaddress import ip_address, ip_network
from urllib.parse import urlsplit, urlunsplit

DEFAULT_VESSEL = "Cutter Harbor Star"

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_LAN_RANGES = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
_FIELDS = ("title", "url", "icon")


def valid_host_labels(name: str) -> bool:
    """Check the ASCII labels of a host without its port or final root dot."""
    return (
        0 < len(name) <= 253
        and name.isascii()
        and all(_LABEL.fullmatch(label) for label in name.lower().split("."))
    )


def valid_dns_name(host: str) -> bool:
    """Exclude loopback names and IPs, including abbreviated and hexadecimal forms."""
    name = host.removesuffix(".")
    last = name.rpartition(".")[2].lower()
    return (
        valid_host_labels(name)
        and last != "localhost"
        and not re.fullmatch(r"[0-9]+|0x[0-9a-f]*", last)
    )


def _authority(parts):
    """Use the same normalized host for the destination and its visible caption."""
    host = parts.hostname
    if not host or parts.username is not None or "%" in host or parts.netloc.endswith(":"):
        raise ValueError
    try:
        address = ip_address(host)
    except ValueError:
        if "[" in parts.netloc or len(host) > 253 or not valid_dns_name(host):
            raise ValueError from None
    else:
        if address.version == 6 and (
            address.ipv4_mapped or parts.netloc.split("]", 1)[-1] not in ("", f":{parts.port}")
        ):
            raise ValueError
        if (
            address.is_loopback
            or address.is_unspecified
            or address.is_multicast
            or address.is_link_local
            or (parts.scheme == "http" and not any(address in net for net in _LAN_RANGES))
        ):
            raise ValueError
        host = f"[{address}]" if address.version == 6 else str(address)
    port = parts.port
    if port == 0:
        raise ValueError
    return host if port in (None, 443 if parts.scheme == "https" else 80) else f"{host}:{port}"


def _service(fields, *, allow_http):
    title = " ".join(fields.get("title", "").split())
    if not title or not title.isprintable() or len(title) > 60:
        raise ValueError("Enter a service name of up to 60 characters.")
    icon = fields.get("icon", "link")
    if icon not in ("play", "info", "link"):
        raise ValueError("Choose a service icon.")
    return {
        "title": title,
        "icon": icon,
        **service_url(fields.get("url", ""), allow_http=allow_http),
    }


def service_url(raw, *, allow_http=False):
    """Validate and normalize a configured portal or onboard service address."""
    raw = raw.strip()
    try:
        if len(raw) > 2048 or not raw.isprintable() or re.search(r"[\s\\]", raw):
            raise ValueError
        parts = urlsplit(raw)
        if parts.scheme not in ("http", "https"):
            raise ValueError
        domain = _authority(parts)
    except ValueError as exc:
        raise ValueError("Enter a full service URL with a valid host and no credentials.") from exc
    if parts.scheme == "http" and not allow_http:
        raise ValueError("Use HTTPS or explicitly approve HTTP for this onboard service.")
    url = urlunsplit((parts.scheme, domain, parts.path or "/", parts.query, parts.fragment))
    if len(url) > 2048:
        raise ValueError("Use a service URL of up to 2,048 characters.")
    return {"url": url, "domain": domain}


def load_services(encoded):
    """Read previously approved links and derive their display domains."""
    return [_service(item, allow_http=True) for item in json.loads(encoded)]


def service_index(items, form):
    """Return an editable destination only while the reviewed row still matches."""
    index = next((i for i in range(len(items)) if str(i) == form.get("index")), None)
    if index is not None and all(
        items[index][field] == form.get("previous_" + field) for field in _FIELDS
    ):
        return index
    return None


def edit_services(current, form):
    """Apply one edit without changing the original list. Return storage-ready JSON."""
    items = list(current)
    op = form.get("operation")
    if op not in ("add", "edit", "remove", "up", "down"):
        raise ValueError("Choose a service action.")
    if op != "add":
        index = service_index(items, form)
        if index is None:
            raise ValueError("The service list changed. Reload it before trying again.")
    if op in ("add", "edit"):
        entry = _service(form, allow_http=form.get("allow_http") == "yes")
        if op == "add":
            items.append(entry)
        else:
            items[index] = entry
        if sum(item["url"] == entry["url"] for item in items) > 1:
            raise ValueError("That URL is already listed.")
    elif op == "remove":
        items.pop(index)
    else:
        target = index + (1 if op == "down" else -1)
        if not 0 <= target < len(items):
            raise ValueError("That service cannot move any farther.")
        items[index], items[target] = items[target], items[index]
    return json.dumps([{field: item[field] for field in _FIELDS} for item in items])
