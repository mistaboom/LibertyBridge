"""Pinned public HTTPS destinations for isolated outbound workers."""

import ipaddress
import re
import socket
from http.client import HTTPSConnection
from urllib.parse import urlsplit

from . import policy_domains


def validate_url(url):
    """Canonicalize public HTTPS URLs without a DNS lookup."""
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


def _public(address):
    ip = ipaddress.ip_address(address)
    if ip.version == 6 and (
        ip not in ipaddress.ip_network("2000::/3") or ip.sixtofour or ip.teredo
    ):
        return False
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


class InterfaceUnavailable(OSError):
    """Never retry an appliance check over a different path."""


class PublicHTTPS(HTTPSConnection):
    """Connect to an approved numeric endpoint, verifying TLS against its DNS name."""

    def __init__(self, host, *, interface=None, resolver=None, **options):
        super().__init__(host, **options)
        self.interface = interface
        self.resolver = resolver
        self.endpoint = None
        self.peer_replied = False

    def connect(self):
        self.endpoint = None
        self.peer_replied = False
        resolve = self.resolver or socket.getaddrinfo
        endpoints = resolve(self.host + ".", 443, type=socket.SOCK_STREAM)
        if not endpoints or not all(_public(item[4][0]) for item in endpoints):
            raise ValueError("HTTPS destination must be public")
        for endpoint in endpoints[:4]:
            family, kind, proto, _, address = endpoint
            with socket.socket(family, kind, proto) as sock:
                if self.interface:
                    try:
                        sock.setsockopt(
                            socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.interface.encode()
                        )
                    except OSError as error:
                        raise InterfaceUnavailable from error
                sock.settimeout(self.timeout)
                try:
                    sock.connect(address)
                except ConnectionError:
                    # A refusal or reset on any address rules out total silence.
                    # Still try the other addresses within the caller's deadline.
                    self.peer_replied = True
                    continue
                except OSError:
                    continue
                self.peer_replied = True
                self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
                # Retain the one endpoint that actually completed verified TLS.
                self.endpoint = endpoint
                return
        raise OSError("Unable to connect to destination")
