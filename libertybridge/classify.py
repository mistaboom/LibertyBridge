"""Estimate a service from an initial client stream supplied by the meter or lab.

Only a coarse service key leaves this module. A client-supplied hostname can be
misleading, and a single connection can carry traffic for multiple services.
Never use this hint for access control, quota accounting or policy enforcement.
"""

import re

from . import providers

# Keep display labels with their high-confidence domain suffixes. Shared
# hosting and shared media domains are intentionally absent.
_CATALOG = {
    "instagram": ("Instagram", ("instagram.com", "cdninstagram.com")),
    "facebook": ("Facebook", ("facebook.com",)),
    "whatsapp": ("WhatsApp", ("whatsapp.com", "whatsapp.net")),
    "youtube": ("YouTube", ("youtube.com", "youtube-nocookie.com")),
    "netflix": ("Netflix", ("netflix.com", "nflxvideo.net")),
    "icloud": ("iCloud", ("icloud.com", "icloud-content.com")),
    "windows_update": ("Windows Update", ("windowsupdate.com", "windowsupdate.microsoft.com")),
    "steam": ("Steam", ("steampowered.com", "steamcontent.com", "steamcommunity.com")),
    "epic": ("Epic Games", ("epicgames.com",)),
    "xbox": ("Xbox", ("xboxlive.com", "xbox.com")),
    "playstation": ("PlayStation", ("playstation.net", "playstation.com")),
    "discord": ("Discord", ("discord.com", "discordapp.com", "discordapp.net")),
    "spotify": ("Spotify", ("spotify.com", "scdn.co")),
    "reddit": ("Reddit", ("reddit.com", "redd.it", "redditmedia.com")),
    "twitch": ("Twitch", ("twitch.tv", "ttvnw.net")),
    "tiktok": ("TikTok", ("tiktok.com", "tiktokcdn.com")),
    "snapchat": ("Snapchat", ("snapchat.com",)),
    "primevideo": ("Prime Video", ("primevideo.com",)),
    "hulu": ("Hulu", ("hulu.com",)),
    "disneyplus": ("Disney+", ("disneyplus.com",)),
    "apple_updates": ("Apple updates", ("mesu.apple.com","swcdn.apple.com","swscan.apple.com","updates.cdn-apple.com")),
    "apple_music": ("Apple Music", ("music.apple.com","audio-ssl.itunes.apple.com")),
    "appstore": ("Apple App Store", ("apps.apple.com","apps.itunes.apple.com")),
    "playstore": ("Google Play", ("play.google.com","play.googleapis.com","play-fe.googleapis.com")),
    "photos": ("Google Photos", ("photos.google.com","photoslibrary.googleapis.com")),
    "drive": ("Google Drive", ("drive.google.com","drive.usercontent.google.com","drive.googleapis.com")),
    "onedrive": ("OneDrive", ("onedrive.com","onedrive.live.com","1drv.com")),
    "dropbox": ("Dropbox", ("dropbox.com","dropboxusercontent.com")),
    "github": ("GitHub", ("github.com","githubusercontent.com")),
    "battlenet": ("Battle.net", ("battle.net","blizzard.com")),
    "riot": ("Riot Games", ("riotgames.com","leagueoflegends.com")),
    "roblox": ("Roblox", ("roblox.com","rbxcdn.com")),
    "ea": ("EA", ("ea.com","origin.com")),
    "nintendo": ("Nintendo", ("nintendo.net","nintendo.com")),
    "teams": ("Teams", ("teams.microsoft.com","teams.live.com")),
    "zoom": ("Zoom", ("zoom.us","zoom.com")),
    "signal": ("Signal", ("signal.org","signal.art")),
    "messenger": ("Messenger", ("messenger.com",)),
    "telegram": ("Telegram", ("telegram.org","t.me")),
    "x": ("X", ("x.com","twitter.com","twimg.com")),
    "pinterest": ("Pinterest", ("pinterest.com","pinimg.com")),
    "tubi": ("Tubi", ("tubitv.com",)),
    "peacock": ("Peacock", ("peacocktv.com",)),
    "paramount": ("Paramount+", ("paramountplus.com",)),
    "soundcloud": ("SoundCloud", ("soundcloud.com","sndcdn.com")),
    "pandora": ("Pandora", ("pandora.com",)),
    "crunchyroll": ("Crunchyroll", ("crunchyroll.com",)),
    "max": ("HBO Max", ("hbomax.com","max.com")),
    "chatgpt": ("ChatGPT", ("chatgpt.com","chat.openai.com")),
    "gmail": ("Gmail", ("gmail.com","mail.google.com","gmail.googleapis.com")),
    "speedtest": ("Speedtest", ("speedtest.net","ooklaserver.net")),
}
LABELS = {key: name for key, (name, _) in _CATALOG.items()}
LABELS.update({"adult": "Adult-domain estimate", "gambling": "Gambling-domain estimate"})
LABELS.update(providers.LABELS)
LABELS["unknown"] = "Unclassified"
_DOMAINS = {host.encode("ascii"): key for key, (_, hosts) in _CATALOG.items() for host in hosts}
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
    return domain_service(visible_host(payload))


def visible_host(payload):
    """Never use ambiguous outer names, paths, certificates or packet text."""
    if not isinstance(payload, bytes):
        return b""
    try:
        host = _tls_host(payload) if payload.startswith(b"\x16") else _http_host(payload)
    except ValueError:
        return b""
    if not 1 <= len(host) <= 253 or not all(_LABEL.fullmatch(label) for label in host.lower().split(b".")):
        return b""
    return host.lower()


def domain_service(host: bytes) -> str:
    """One conservative name catalog for DNS, TLS and HTTP. Most specific suffix wins."""
    if not isinstance(host, bytes) or not 1 <= len(host) <= 253:
        return "unknown"
    name = host.lower()
    if not all(_LABEL.fullmatch(part) for part in name.split(b".")):
        return "unknown"
    while name:
        if name in _DOMAINS:
            return _DOMAINS[name]
        name = name.partition(b".")[2]
    return "unknown"
