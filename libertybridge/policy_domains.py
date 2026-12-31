"""Offline, two-list policy estimates for visible hostnames only.

No request history, IP inference, substring matching or network calls. A
category describes a listed domain, not the content or intent of a request.
"""

import base64
import hashlib
import re
from functools import lru_cache
from struct import Struct

_UNKNOWN = ("unknown", "")
_LABEL = re.compile(rb"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_CATEGORIES = ("adult", "gambling")
_WIDTH = 13  # 96-bit SHA-256 prefix followed by one category byte.
_KEY = Struct(f"{_WIDTH - 1}s")
_MAX_LABELS = 6

# Conservatively exclude both shared platforms and their hosted subdomains.
# The generator also excludes every private suffix from the Public Suffix List.
_SHARED = frozenset(
    b"""
google.com googleapis.com gstatic.com googleusercontent.com googledrive.com
googlesyndication.com doubleclick.net youtube.com youtu.be ytimg.com googlevideo.com
googleadservices.com bing.com yahoo.com duckduckgo.com yandex.com yandex.ru baidu.com
reddit.com redditmedia.com redditstatic.com redd.it twitter.com x.com twimg.com t.co
facebook.com fb.me fbcdn.net instagram.com cdninstagram.com threads.net threads.com
whatsapp.com whatsapp.net linkedin.com pinterest.com pinimg.com snapchat.com tiktok.com
tiktokcdn.com discord.com discord.gg discordapp.com discordapp.net telegram.org t.me
bluesky.social bsky.app bsky.social mastodon.social twitch.tv tumblr.com wordpress.com
wixsite.com blogger.com blogspot.com medium.com substack.com patreon.com weebly.com
github.com github.io githubusercontent.com gitlab.com cloudflare.com cloudflare.net
pages.dev workers.dev vercel.app netlify.app amazonaws.com cloudfront.net akamai.net
akamaized.net azureedge.net fastly.net digitaloceanspaces.com squarespace.com
apple.com icloud.com microsoft.com live.com office.com windows.net outlook.com zoom.us
wikipedia.org wikimedia.org archive.org amazon.com paypal.com stripe.com imgur.com
vimeo.com dailymotion.com giphy.com tenor.com flickr.com soundcloud.com spotify.com
steamcommunity.com steampowered.com roblox.com epicgames.com xbox.com playstation.com
mega.nz dropbox.com dropboxusercontent.com box.com mediafire.com bit.ly tinyurl.com
one.one.one.one dns.google quad9.net nextdns.io opendns.com adguard.com adguard-dns.com
""".split()
)


def _name(host):
    if not isinstance(host, bytes) or len(host) > 254:
        return b""
    name = host.lower().removesuffix(b".")
    parts = name.split(b".")
    if len(parts) < 2 or len(name) > 253 or parts[-1].isdigit():
        return b""
    if not all(_LABEL.fullmatch(part) for part in parts):
        return b""
    return name


def _suffixes(name):
    # Keep whole labels even on excessively deep names.
    parts = name.rsplit(b".", _MAX_LABELS)[-_MAX_LABELS:]
    return [b".".join(parts[i:]) for i in range(len(parts) - 1)]


def _digest(name):
    return hashlib.sha256(name).digest()[: _WIDTH - 1]


@lru_cache(maxsize=1)
def _snapshot():
    # Cache the fixed catalog only. Never retain queried names.
    from .policy_data import ENCODED

    return base64.b64decode(ENCODED)


def find_digest(data, key, stride=_KEY.size):
    """Return the exact byte offset in a sorted plain or category-tagged index."""
    begin, end = 0, len(data) // stride
    while begin < end:
        mid = (begin + end) // 2
        offset = mid * stride
        candidate = _KEY.unpack_from(data, offset)[0]
        if candidate == key:
            return offset
        if candidate < key:
            begin = mid + 1
        else:
            end = mid
    return None


def category(data, key):
    offset = find_digest(data, key, _WIDTH)
    return "" if offset is None else _CATEGORIES[data[offset + _KEY.size]]


def _find(data, name):
    return category(data, _digest(name))


def match(host: bytes, data: bytes | None = None) -> tuple[str, str]:
    """Return the category and only the explicitly listed suffix, or no match."""
    name = _name(host)
    if not name:
        return _UNKNOWN
    suffixes = _suffixes(name)
    if not _SHARED.isdisjoint(suffixes):
        return _UNKNOWN
    catalog = _snapshot() if data is None else data
    for suffix in suffixes:
        category = _find(catalog, suffix)
        if category:
            return category, suffix.decode("ascii")
    return _UNKNOWN


def lookup(host: bytes) -> str:
    return match(host)[0]
