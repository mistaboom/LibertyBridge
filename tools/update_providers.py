"""Build the offline network-owner snapshot on a development machine.

Run python3 -B -m tools.update_providers to refresh from the fixed HTTPS feed.
Pass --source ip2asn-combined.tsv.gz for a reproducible offline rebuild.
The bridge never invokes this tool. The feed is IPtoASN (PDDL 1.0).
"""

import argparse
import base64
import gzip
import hashlib
import io
import struct
import tempfile
import urllib.request
import zlib
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path

SOURCE = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
TARGET = Path(__file__).resolve().parents[1] / "libertybridge" / "provider_data.py"
MAX_DOWNLOAD = 32 * 1024**2
MAX_UNPACKED = 256 * 1024**2

# Only include specifically reviewed network origins. Validate each origin's
# organization string during refresh to catch ASN reassignments and feed drift.
# These are network names. Shared hosting and third-party customers are common.
_ORIGINS = {
    "google": ("Google", "google", (15169, 19527, 36040, 36384, 43515, 36383, 36411, 395973)),
    "google_cloud": ("Google Cloud", "google llc", (396982, 394089, 16550, 396178)),
    "apple": ("Apple", "apple inc", (714, 6185)),
    "microsoft": (
        "Microsoft",
        "microsoft corporation",
        (8075, 8068, 8069, 8070, 3598, 8071, 12076, 63314),
    ),
    "aws": ("Amazon AWS", "amazon.com", (16509, 14618, 7224, 21664)),
    "meta": ("Meta", "meta platforms", (32934, 63293)),
    "yahoo": ("Yahoo", "yahoo holdings", (10310, 36647, 26101, 36646, 14778, 7280, 10880)),
    # Delivery, edge and shared hosting
    "cloudflare": (
        "Cloudflare",
        "cloudflare",
        (
            13335,
            209242,
            14789,
            395747,
            132892,
            202623,
            203898,
            402542,
            400095,
            22061,
            139242,
            394536,
        ),
    ),
    "akamai": (
        "Akamai",
        "akamai",
        (
            20940,
            16625,
            63949,
            36183,
            35994,
            24319,
            32787,
            34164,
            12222,
            21342,
            33905,
            213120,
            31108,
        ),
    ),
    "fastly": ("Fastly", "fastly", (54113, 394192)),
    "cdn77": ("CDN77", "datacamp limited", (60068,)),
    "datacamp": ("Datacamp", "datacamp limited", (212238, 211612)),
    "bunny": ("Bunny CDN", "bunnyway", (200325,)),
    "gcore": ("Gcore", "g-core labs", (199524, 202422, 59245, 210559)),
    "cachefly": ("CacheFly", "cachefly", (30081,)),
    "cdnetworks": ("CDNetworks", "cdnetworks", (38107, 36408)),
    "incapsula": ("Incapsula", "incapsula", (19551,)),
    "vercel": ("Vercel", "vercel", (922,)),
    "automattic": ("Automattic", "automattic", (2635,)),
    "digitalocean": ("DigitalOcean", "digitalocean", (14061, 393406, 46652)),
    "hetzner": ("Hetzner", "hetzner", (24940, 213230, 215859, 212317)),
    "ovh": ("OVH", "ovh sas", (16276, 35540)),
    "oracle": ("Oracle", "oracle corporation", (31898, 54253)),
    "vultr": ("Vultr", "the constant company", (20473, 46407)),
    "leaseweb": (
        "Leaseweb",
        "leaseweb",
        (
            60781,
            395954,
            28753,
            30633,
            7203,
            27411,
            396190,
            205544,
            396362,
            394380,
            59253,
            19148,
            32613,
            134351,
            393886,
            133752,
            136988,
        ),
    ),
    "contabo": ("Contabo", "contabo", (51167, 40021, 141995)),
    "scaleway": ("Scaleway", "scaleway", (12876, 29447, 202023)),
    "tencent": ("Tencent", "tencent", (132203, 45090, 133478)),
    "alibaba": ("Alibaba", "alibaba", (45102, 37963, 134963)),
    "zenlayer": ("Zenlayer", "zenlayer", (21859, 62610, 29752, 4229, 38854)),
    # Media and games
    "netflix": ("Netflix", "netflix", (2906, 40027, 55095)),
    "bytedance": ("ByteDance", "bytedance", (396986,)),
    "tiktok": ("TikTok", "tiktok", (11983, 138699)),
    "disney": ("Disney", "disney", (23344, 11251, 22604)),
    "hulu": ("Hulu", "hulu, llc", (23286,)),
    "pandora": ("Pandora", "pandora media", (40428,)),
    "soundcloud": ("SoundCloud", "soundcloud", (197157,)),
    "valve": ("Valve", "valve corporation", (32590,)),
    "blizzard": ("Blizzard", "blizzard", (57976,)),
    "riot": ("Riot Games", "riot games", (6507,)),
    "roblox": ("Roblox", "roblox", (22697, 11281)),
    "nintendo": ("Nintendo", "nintendo", (11278, 152877)),
    "sony_interactive": (
        "Sony Interactive",
        "sony interactive entertainment",
        (33353, 25562, 11795, 397077),
    ),
    "epic": ("Epic Games", "epic games", (397645, 395701, 207845, 207870, 393326, 200126)),
    "ea": (
        "Electronic Arts",
        "electronic arts",
        (22220, 393349, 57052, 393342, 399707, 31223, 151980, 19541),
    ),
    "take_two": ("Take-Two", "take-two interactive", (394977,)),
    "activision": ("Activision", "activision publishing", (40551,)),
    "bungie": ("Bungie", "bungie inc", (394073,)),
    "unity": ("Unity", "unity technologies", (35028,)),
    "i3d": ("i3D.net", "i3d.net", (49544,)),
    "nvidia": ("NVIDIA", "nvidia", (11414, 50889, 20347, 398037)),
    # Software, backups and collaboration
    "github": ("GitHub", "github", (36459,)),
    "dropbox": ("Dropbox", "dropbox", (19679,)),
    "box": ("Box", "box.com", (394265,)),
    "backblaze": ("Backblaze", "backblaze", (40401, 396865)),
    "wasabi": ("Wasabi", "wasabi technologies", (395717,)),
    "mega": ("MEGA", "mega limited", (152880, 150723)),
    "canonical": ("Canonical", "canonical group", (41231,)),
    "mozilla": ("Mozilla", "mozilla corporation", (36856, 395642, 42037)),
    "adobe": ("Adobe", "adobe", (15224, 44786, 14365, 1313)),
    "archive": ("Internet Archive", "internet archive", (7941, 207315, 399784)),
    "wikimedia": ("Wikimedia", "wikimedia foundation", (14907,)),
    "openai": ("OpenAI", "openai opco", (232, 401518)),
    "anthropic": ("Anthropic", "anthropic, pbc", (399358, 60808)),
    "zoom": ("Zoom", "zoom video communications", (30103,)),
    "webex": ("Webex", "webex", (13445, 9450, 26152, 399937)),
    "linkedin": ("LinkedIn", "linkedin", (13443, 14413, 55163, 40793, 202745)),
    "telegram": ("Telegram", "telegram", (62041, 59930, 211157, 62014, 44907)),
    "whatsapp": ("WhatsApp", "whatsapp", (11917,)),
    "twitter": ("X / Twitter", "twitter", (13414, 35995)),
    "snapchat": ("Snapchat", "snapchat", (395291,)),
    "pinterest": ("Pinterest", "pinterest", (53620,)),
    # Resolvers and other infrastructure
    "opendns": ("Cisco OpenDNS", "cisco opendns", (36692, 25605)),
    "nextdns": ("NextDNS", "nextdns", (34939,)),
    "quad9": ("Quad9", "quad9", (19281, 398891)),
    "adguard": ("AdGuard", "adguard software", (212772,)),
    "proton": ("Proton", "proton ag", (208172, 62371, 209103, 199218)),
    "starlink": ("Starlink", "space exploration technologies", (14593,)),
}


def _ranges(blob):
    """Validate disjoint origin intervals from the IPtoASN combined TSV."""
    expected = {asn: holder for _, holder, asns in _ORIGINS.values() for asn in asns}
    if len(expected) != sum(len(asns) for _, _, asns in _ORIGINS.values()):
        raise ValueError("An origin cannot belong to two networks")
    seen = set()
    previous = {4: -1, 6: -1}
    packed = {4: bytearray(), 6: bytearray()}
    with gzip.GzipFile(fileobj=io.BytesIO(blob)) as data:
        while line := data.readline(4096):
            if len(line) >= 4096 or data.tell() > MAX_UNPACKED:
                raise ValueError("Oversized origin feed")
            low, high, number, _, name = line.split(b"\t", 4)
            asn = int(number)
            if asn not in expected:
                continue
            # A routing mnemonic can survive a change of owner. Use only
            # the organization portion where the source separates them.
            organization = name.split(b" - ", 1)[-1].lower()
            if expected[asn].encode() not in organization:
                raise ValueError(f"Organization changed for AS{asn}. Review this feed.")
            start, end = ip_address(low.decode("ascii")), ip_address(high.decode("ascii"))
            version = start.version
            if (
                end.version != version
                or not start.is_global
                or not end.is_global
                or start.is_multicast
                or end.is_multicast
                or not previous[version] < int(start) <= int(end)
                or int(end) - int(start) >= 1 << (24 if version == 4 else 108)
            ):
                raise ValueError("Invalid, too broad or overlapping origin ranges")
            packed[version] += start.packed + end.packed + struct.pack("!I", asn)
            seen.add(asn)
            previous[version] = int(end)
    if seen != expected.keys() or not all(packed.values()):
        raise ValueError(
            f"Incomplete origin feed. Review missing ASNs {sorted(expected.keys() - seen)}."
        )
    return packed, datetime.fromtimestamp(data.mtime, UTC)


def render(blob):
    ranges, stamp = _ranges(blob)
    lines = [
        '"""IPtoASN public routing snapshot, PDDL 1.0 (https://iptoasn.com/).',
        "",
        "Generated by tools.update_providers. Disjoint big-endian start, end, ASN",
        "records are compressed with zlib and encoded as Base64 for packaging.",
        '"""',
        "",
        f'SOURCE = "{SOURCE}"',
        f'SOURCE_DATE = "{stamp.isoformat()}"',
        f'SOURCE_SHA256 = "{hashlib.sha256(blob).hexdigest()}"',
        "ORIGINS = {",
    ]
    for key, (label, _, asns) in _ORIGINS.items():
        lines.append(f'    "net_{key}": ("{label} network", {asns}),')
    lines.append("}")
    for version, raw in ranges.items():
        encoded = base64.b64encode(zlib.compress(raw, 9)).decode("ascii")
        lines.append(f"\nIPV{version} = (")
        lines.extend(f'    b"{encoded[i : i + 92]}"' for i in range(0, len(encoded), 92))
        lines.append(")")
    return "\n".join(lines) + "\n", stamp


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="Previously saved IPtoASN combined gzip file")
    args = parser.parse_args()
    with (
        args.source.open("rb") if args.source else urllib.request.urlopen(SOURCE, timeout=45)
    ) as source:
        if not args.source and source.geturl() != SOURCE:
            raise ValueError("Unexpected source redirect")
        blob = source.read(MAX_DOWNLOAD + 1)
    if len(blob) > MAX_DOWNLOAD:
        raise ValueError("Oversized origin feed")
    text, stamp = render(blob)
    age = datetime.now(UTC) - stamp
    if not args.source and not timedelta(0) <= age <= timedelta(days=14):
        raise ValueError("Origin source is stale or has a future timestamp")
    with tempfile.TemporaryDirectory(dir=TARGET.parent) as work:
        output = Path(work) / TARGET.name
        output.write_text(text, encoding="ascii")
        output.replace(TARGET)
    print(f"Wrote {TARGET.name} using the IPtoASN snapshot from {stamp.isoformat()}")


if __name__ == "__main__":
    main()
