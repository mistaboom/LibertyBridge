"""Estimate a service from an initial client stream supplied by the meter or lab.

The observer can use a validated hostname for site estimates. A client-supplied
name can be misleading, and one connection can carry multiple services.
Never use this hint for access control, quota accounting or policy enforcement.
"""

import re

from . import protocols, providers

# Each suffix identifies one service, even when the rest of the hosting
# domain is shared. Keep stored keys stable. See docs/service-catalog.md.
_CATALOG = {
    # Streaming video, audio and downloads
    "youtube": (
        "YouTube",
        (
            "youtube.com",
            "youtube-nocookie.com",
            "youtu.be",
            "ytimg.com",
            "youtube.googleapis.com",
            "youtubei.googleapis.com",
        ),
    ),
    "netflix": (
        "Netflix",
        (
            "netflix.com",
            "netflix.net",
            "nflxvideo.net",
            "nflxext.com",
            "nflximg.com",
            "nflximg.net",
            "nflxso.net",
        ),
    ),
    "primevideo": ("Prime Video", ("primevideo.com", "aiv-cdn.net", "aiv-delivery.net")),
    "hulu": ("Hulu", ("hulu.com", "hulustream.com", "huluim.com")),
    "disneyplus": ("Disney+", ("disneyplus.com",)),
    "tubi": ("Tubi", ("tubitv.com",)),
    "peacock": ("Peacock", ("peacocktv.com",)),
    "paramount": ("Paramount+", ("paramountplus.com",)),
    "crunchyroll": ("Crunchyroll", ("crunchyroll.com", "crunchyrollcdn.com")),
    "max": ("HBO Max", ("hbomax.com", "max.com")),
    "twitch": ("Twitch", ("twitch.tv", "ttvnw.net", "twitchcdn.net", "jtvnw.net")),
    "vimeo": ("Vimeo", ("vimeo.com", "vimeocdn.com")),
    "plex": ("Plex", ("plex.tv",)),
    "apple_tv": ("Apple TV", ("tv.apple.com",)),
    "apple_music": ("Apple Music", ("music.apple.com", "audio-ssl.itunes.apple.com")),
    "spotify": ("Spotify", ("spotify.com", "scdn.co", "spotifycdn.com", "spotifycdn.net")),
    "soundcloud": ("SoundCloud", ("soundcloud.com", "sndcdn.com")),
    "pandora": ("Pandora", ("pandora.com",)),
    "audible": ("Audible", ("audible.com",)),
    "tidal": ("TIDAL", ("tidal.com",)),
    # Updates, stores and package distribution
    "apple_updates": (
        "Apple updates",
        (
            "mesu.apple.com",
            "swcdn.apple.com",
            "swscan.apple.com",
            "swdist.apple.com",
            "swdownload.apple.com",
            "appldnld.apple.com",
            "updates.cdn-apple.com",
            "updates-http.cdn-apple.com",
            "gdmf.apple.com",
        ),
    ),
    "appstore": ("Apple App Store", ("apps.apple.com", "apps.itunes.apple.com")),
    "playstore": (
        "Google Play",
        (
            "play.google.com",
            "play.googleapis.com",
            "play-fe.googleapis.com",
            "play-lh.googleusercontent.com",
        ),
    ),
    "google_downloads": ("Google downloads", ("dl.google.com", "dl-ssl.google.com")),
    "windows_update": ("Windows Update", ("windowsupdate.com", "windowsupdate.microsoft.com")),
    "microsoft_downloads": (
        "Microsoft downloads",
        (
            "delivery.mp.microsoft.com",
            "do.dsp.mp.microsoft.com",
            "download.microsoft.com",
        ),
    ),
    "office_updates": ("Microsoft Office downloads", ("officecdn.microsoft.com",)),
    "debian": ("Debian packages", ("deb.debian.org", "security.debian.org", "ftp.debian.org")),
    "ubuntu": ("Ubuntu packages", ("archive.ubuntu.com", "security.ubuntu.com")),
    "docker": ("Docker", ("docker.com", "docker.io")),
    "npm": ("npm", ("npmjs.org", "npmjs.com")),
    "pypi": ("PyPI", ("pypi.org", "files.pythonhosted.org")),
    "github": ("GitHub", ("github.com", "githubusercontent.com", "githubassets.com", "ghcr.io")),
    "gitlab": ("GitLab", ("gitlab.com",)),
    # File sync, backup and sharing
    "icloud": ("iCloud", ("icloud.com", "icloud-content.com")),
    "private_relay": (
        "iCloud Private Relay",
        (
            "mask.icloud.com",
            "mask-h2.icloud.com",
            "mask-api.icloud.com",
        ),
    ),
    "photos": ("Google Photos", ("photos.google.com", "photoslibrary.googleapis.com")),
    "drive": (
        "Google Drive",
        ("drive.google.com", "drive.usercontent.google.com", "drive.googleapis.com"),
    ),
    "onedrive": (
        "OneDrive",
        (
            "onedrive.com",
            "onedrive.live.com",
            "1drv.com",
            "1drv.ms",
            "storage.live.com",
            "livefilestore.com",
        ),
    ),
    "dropbox": (
        "Dropbox",
        (
            "dropbox.com",
            "dropboxusercontent.com",
            "dropboxapi.com",
            "dropboxstatic.com",
        ),
    ),
    "box": ("Box", ("box.com", "boxcdn.net", "boxcloud.com")),
    "mega": ("MEGA", ("mega.nz", "mega.co.nz")),
    "wetransfer": ("WeTransfer", ("wetransfer.com", "we.tl")),
    "mediafire": ("MediaFire", ("mediafire.com",)),
    # Games, launchers and consoles
    "steam": (
        "Steam",
        (
            "steampowered.com",
            "steamcontent.com",
            "steamcommunity.com",
            "steamstatic.com",
            "steamusercontent.com",
        ),
    ),
    "epic": ("Epic Games", ("epicgames.com", "epicgames-download1.akamaized.net", "fortnite.com")),
    "xbox": ("Xbox", ("xboxlive.com", "xbox.com")),
    "playstation": ("PlayStation", ("playstation.net", "playstation.com")),
    "battlenet": ("Battle.net", ("battle.net", "blizzard.com", "blz-contentstack.com")),
    "riot": ("Riot Games", ("riotgames.com", "leagueoflegends.com", "playvalorant.com")),
    "roblox": ("Roblox", ("roblox.com", "rbxcdn.com")),
    "ea": ("EA", ("ea.com", "origin.com")),
    "nintendo": ("Nintendo", ("nintendo.net", "nintendo.com")),
    "minecraft": ("Minecraft", ("minecraft.net", "minecraftservices.com")),
    "gog": ("GOG", ("gog.com", "gog-statics.com")),
    "ubisoft": ("Ubisoft", ("ubisoft.com", "ubisoftconnect.com")),
    "rockstar": ("Rockstar Games", ("rockstargames.com",)),
    "nexusmods": ("Nexus Mods", ("nexusmods.com",)),
    # Social media, messaging and calls
    "instagram": ("Instagram", ("instagram.com", "cdninstagram.com")),
    "facebook": ("Facebook", ("facebook.com",)),
    "whatsapp": ("WhatsApp", ("whatsapp.com", "whatsapp.net")),
    "discord": (
        "Discord",
        (
            "discord.com",
            "discordapp.com",
            "discordapp.net",
            "discord.gg",
            "discord.media",
        ),
    ),
    "reddit": ("Reddit", ("reddit.com", "redd.it", "redditmedia.com", "redditstatic.com")),
    "tiktok": (
        "TikTok",
        (
            "tiktok.com",
            "tiktokcdn.com",
            "tiktokcdn-us.com",
            "tiktokcdn-eu.com",
            "tiktokv.com",
            "tiktokv.us",
        ),
    ),
    "snapchat": ("Snapchat", ("snapchat.com", "sc-cdn.net", "sc-gw.com")),
    "teams": ("Teams", ("teams.microsoft.com", "teams.live.com", "teams.cloud.microsoft")),
    "meet": ("Google Meet", ("meet.google.com", "meet.googleapis.com")),
    "zoom": ("Zoom", ("zoom.us", "zoom.com")),
    "signal": ("Signal", ("signal.org", "signal.art", "signal.group", "signal.link", "signal.me")),
    "messenger": ("Messenger", ("messenger.com",)),
    "telegram": ("Telegram", ("telegram.org", "t.me")),
    "x": ("X", ("x.com", "twitter.com", "twimg.com")),
    "pinterest": ("Pinterest", ("pinterest.com", "pinimg.com")),
    "threads": ("Threads", ("threads.net", "threads.com")),
    "bluesky": ("Bluesky", ("bsky.app", "bsky.social")),
    "linkedin": ("LinkedIn", ("linkedin.com", "licdn.com")),
    "imgur": ("Imgur", ("imgur.com",)),
    "slack": ("Slack", ("slack.com", "slack-edge.com", "slack-files.com")),
    # Mail, productivity and other services
    "gmail": (
        "Gmail",
        (
            "gmail.com",
            "mail.google.com",
            "gmail.googleapis.com",
            "googlemail.com",
            "mail-attachment.googleusercontent.com",
        ),
    ),
    "outlook": (
        "Outlook",
        ("outlook.com", "outlook.live.com", "outlook.office.com", "outlook.office365.com"),
    ),
    "google_docs": ("Google Docs", ("docs.google.com", "sheets.google.com", "slides.google.com")),
    "google_maps": ("Google Maps", ("maps.google.com", "maps.googleapis.com")),
    "chatgpt": ("ChatGPT", ("chatgpt.com", "chat.openai.com")),
    "openai": ("OpenAI", ("api.openai.com", "oaistatic.com", "oaiusercontent.com")),
    "claude": ("Claude", ("claude.ai", "api.anthropic.com")),
    "gemini": ("Gemini", ("gemini.google.com",)),
    "wikipedia": ("Wikipedia", ("wikipedia.org",)),
    "archive": ("Internet Archive", ("archive.org",)),
    "speedtest": ("Speedtest", ("speedtest.net", "ooklaserver.net")),
    "fast": ("Fast.com speed test", ("fast.com",)),
}
LABELS = {key: name for key, (name, _) in _CATALOG.items()}
LABELS.update({"adult": "Adult-domain estimate", "gambling": "Gambling-domain estimate"})
# Shared delivery hosts identify infrastructure, never a particular app.
_DELIVERY = {
    b"gvt1.com": ("net_google_download", "Google download delivery"),
    b"mzstatic.com": ("net_apple_store", "Apple store content"),
    b"itunes.apple.com": ("net_apple_store", "Apple store content"),
    b"googlevideo.com": ("net_google_video", "Google video delivery"),
    b"googleusercontent.com": ("net_google_content", "Google hosted content"),
    b"gstatic.com": ("net_google_static", "Google static content"),
    b"fbcdn.net": ("net_meta_content", "Meta media delivery"),
    b"cdn-apple.com": ("net_apple_content", "Apple content delivery"),
    b"cloudfront.net": ("net_cloudfront", "CloudFront delivery"),
    b"akamaized.net": ("net_akamai", "Akamai network"),
    b"akamaihd.net": ("net_akamai", "Akamai network"),
    b"azureedge.net": ("net_azure_edge", "Azure content delivery"),
}
_NETWORKS = dict(_DELIVERY.values()) | providers.LABELS
LABELS.update(_NETWORKS)
LABELS.update(protocols.LABELS)
LABELS["policy"] = "Policy-domain estimate"
LABELS["site"] = "Other identified sites"
LABELS["unknown"] = "Unclassified"

# Build fixed ledger keys once. No packet-derived strings, addresses or ports
# can grow the catalog. A combined label still represents one byte bucket.
_TRANSPORTS = frozenset(protocols.TRANSPORT.values())
_COMBINED = {}
_PROTOCOLS = {key: key for key in protocols.LABELS}
for _detail in (*protocols.LABELS, *_TRANSPORTS):
    _suffix = _detail.split("_", 1)[1]
    _short = protocols.SHORT.get(_detail, _suffix.upper())
    if _detail in _TRANSPORTS:
        LABELS[_detail] = f"Unclassified · {_short}"
    for _key, _network in _NETWORKS.items():
        _combined = f"{_key}__{_suffix}"
        _COMBINED[_key, _detail] = _combined
        LABELS[_combined] = f"{_network} · {_short}"
        if _detail in protocols.LABELS:
            _PROTOCOLS[_combined] = _detail


def protocol_detail(key: str) -> str | None:
    """Return a recorded protocol, excluding bare TCP/UDP and unrecognized keys."""
    return _PROTOCOLS.get(key)


def with_protocol(service: str, detail: str) -> str:
    """Keep a specific service intact, or pair known infrastructure with a protocol."""
    if service == "unknown":
        return detail
    return _COMBINED.get((service, detail), service)


def estimate(label: str, peer, ip_protocol: int) -> str:
    """Fill missing evidence without overriding a more specific name or protocol."""
    if label == "unknown" or label in protocols.LABELS:
        owner = providers.lookup(peer)
        if label == "unknown":
            label = protocols.TRANSPORT.get(ip_protocol, "unknown")
        return with_protocol(owner, label)
    if label in _NETWORKS:
        return with_protocol(label, protocols.TRANSPORT.get(ip_protocol, "unknown"))
    return label


_DOMAINS = {host.encode("ascii"): key for key, (_, hosts) in _CATALOG.items() for host in hosts}
_LABEL = re.compile(rb"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_REQUEST = re.compile(rb"(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) /[!-~]* HTTP/1\.[01]")
_HEADER = re.compile(rb"([!#$%&'*+.^_`|~a-zA-Z0-9-]+):[\t -~]*")


CLIENT_PREFIX_BYTES = 8192
_MAX_RECORDS = 16
_HANDSHAKE = (b"\x16\x03\x01", b"\x16\x03\x03")


def _http_host(data: bytes) -> bytes:
    """Accept one Host in a complete, bounded, origin-form HTTP/1 request."""
    end = data.find(b"\r\n\r\n", 0, CLIENT_PREFIX_BYTES)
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


def _hostname(host: bytes) -> bytes:
    if not isinstance(host, bytes) or not 1 <= len(host) <= 253:
        return b""
    name = host.lower()
    return name if all(_LABEL.fullmatch(part) for part in name.split(b".")) else b""


def _hello_host(message: bytearray) -> bytes:
    """Return visible SNI or b'' on a hidden/absent name. Reject malformed framing."""
    record = _Reader(message)
    if record.take(1) != b"\x01":
        raise ValueError
    hello = _Reader(record.vector(3))
    if record.rest or hello.take(2) != b"\x03\x03":
        raise ValueError
    hello.take(32)  # random
    if len(hello.vector(1)) > 32:  # session ID
        raise ValueError
    suites = hello.vector(2)
    if not suites or len(suites) % 2 or hello.vector(1) != b"\x00":
        raise ValueError
    if not hello.rest:  # TLS 1.2 without extensions
        return b""
    extensions = _Reader(hello.vector(2))
    if hello.rest:
        raise ValueError
    host = b""
    seen = set()
    while extensions.rest:
        kind = bytes(extensions.take(2))
        body = extensions.vector(2)
        if kind in seen or len(seen) >= 128:
            raise ValueError
        seen.add(kind)
        if kind == b"\x00\x00":
            names = _Reader(body)
            entry = _Reader(names.vector(2))
            if names.rest or entry.take(1) != b"\x00":
                raise ValueError
            host = _hostname(bytes(entry.vector(2)))
            if not host or entry.rest:
                raise ValueError
    # ECH (including GREASE) could make the outer name misleading.
    return b"" if b"\xfe\x0d" in seen else host


class ClientPrefix:
    """Inspect only the start of a TCP stream, from the client's SYN + 1.

    The caller limits the number and lifetime of pending prefixes. Only an
    incomplete TLS handshake survives a call. HTTP must fit in one segment.
    """

    __slots__ = ("_base", "_need", "_wire", "evidence")

    def __init__(self, sequence: int):
        self._base = sequence
        self._wire = bytearray()
        self._need = 0
        self.evidence = ""

    @property
    def valid_hello(self) -> bool:
        """True for a well-framed TLS ClientHello, even without visible SNI."""
        return self.evidence == "tls"

    def feed(self, sequence: int, payload: bytes) -> bytes | None:
        """Return None while pending, a lowercase name on success, else b''."""
        wire = self._wire
        if wire is None:
            return b""
        if not payload:
            return None
        # Offsets are relative to the SYN, even across sequence wrap. Allow
        # retransmissions only when all overlapping bytes agree.
        offset = (sequence - self._base) & 0xFFFFFFFF
        overlap = len(wire) - offset
        if overlap < 0 or (overlap and wire[offset : offset + len(payload)] != payload[:overlap]):
            host = b""
        elif not wire and not payload.startswith(b"\x16"):
            host = _hostname(_http_host(payload))
            if host:
                self.evidence = "http"
        else:
            wire.extend(payload[overlap : CLIENT_PREFIX_BYTES - offset])
            if len(wire) < self._need:
                return None
            try:
                host = self._tls_host()
            except ValueError:
                host = b""
            if host is None:
                return None
        self._wire = None
        return host

    def _tls_host(self) -> bytes | None:
        """Join handshake records only when TCP has delivered the next boundary."""
        data = self._wire
        message = bytearray()
        start = 0
        for _ in range(_MAX_RECORDS):
            prefix = data[start : start + 3]
            if not any(version.startswith(prefix) for version in _HANDSHAKE):
                return b""
            if start + 5 > CLIENT_PREFIX_BYTES:
                return b""
            if len(data) < start + 5:
                return None
            size = int.from_bytes(data[start + 3 : start + 5], "big")
            end = start + 5 + size
            if not size or end > CLIENT_PREFIX_BYTES:
                return b""
            if not start and len(data) > 5 and data[5] != 1:
                return b""
            if len(data) < end:
                # Check the first handshake type as soon as it arrives.
                self._need = 6 if len(data) == 5 else end
                return None
            message.extend(data[start + 5 : end])
            if len(message) >= 4:
                total = 4 + int.from_bytes(message[1:4], "big")
                if total > CLIENT_PREFIX_BYTES - 5 or len(message) > total:
                    return b""
                if len(message) == total:
                    host = _hello_host(message)
                    self.evidence = "tls"
                    return host
            start = end
        return b""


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
    return ClientPrefix(0).feed(0, payload) or b""


def identification(key: str) -> str:
    """Shared confidence groups for saved estimates and live traffic."""
    if key == "unknown" or key in _TRANSPORTS:
        return "unidentified"
    if key.startswith("net_"):
        return "network"
    if key.startswith("proto_"):
        return "protocol"
    return "classified"


def domain_service(host: bytes, *, shared=False) -> str:
    """One conservative name catalog for DNS, TLS and HTTP. Most specific suffix wins."""
    name = _hostname(host)
    while name:
        if name in _DOMAINS:
            return _DOMAINS[name]
        if shared and name in _DELIVERY:
            return _DELIVERY[name][0]
        name = name.partition(b".")[2]
    return "unknown"
