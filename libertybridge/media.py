"""Real-time datagram estimates from framing and public sequence fields only.

RTP and SRTP share a visible header. Neither the application nor the media
format can be inferred from this evidence. TURN channels scope each stream.
"""

import struct

from .datagram_evidence import turn_channel

# DTLS, TURN ChannelData and RTP / RTCP version 2.
FIRST_BYTES = {*range(20, 24), *range(64, 80), *range(128, 192)}

LABELS = {
    "proto_rtp": "Real-time media (RTP/SRTP)",
    "proto_rtcp": "Media control (RTCP)",
    "proto_srtcp": "Secure media control (SRTCP)",
    "proto_dtls": "Datagram TLS (DTLS)",
}
SHORT = {"proto_rtp": "RTP/SRTP", "proto_rtcp": "RTCP", "proto_dtls": "DTLS"}
_MAX_RECORDS = 16
_RTP_IDS = struct.Struct("!H4xI").unpack_from
# Initial ChangeCipherSpec, Alert and Handshake record sizes.
_INITIAL_SIZES = {20: (1,), 21: (2,), 22: range(12, 16385)}


def _report(kind, count, size):
    if kind in (200, 201):  # Sender and receiver reports
        return size == (28 if kind == 200 else 8) + 24 * count
    if kind == 205:  # Transport feedback
        return count != 0 and size >= 16
    if kind == 206:  # Payload feedback, including picture loss indications
        return count != 0 and (size == 12 if count == 1 else size >= 12)
    return False


def _rtcp(frame, start, end):
    """Validate reports and feedback, including compound framing (RFC 3550, 5506)."""
    for index in range(_MAX_RECORDS):
        if start + 8 > end:
            return False
        flags, kind, words = struct.unpack_from("!BBH", frame, start)
        size = 4 * (words + 1)
        start += size
        if flags >> 6 != 2 or start > end or size < 8:
            return False
        if flags & 0x20:
            padding = frame[start - 1]
            if start != end or not padding or padding % 4:
                return False
            size -= padding
        count = flags & 31
        if index and kind in (202, 203):  # Source descriptions and BYE
            if not count or size < 4 + (8 if kind == 202 else 4) * count:
                return False
        elif not _report(kind, count, size):
            return False
        if start == end:
            return True
    return False


def _srtcp(flow, frame, start, end, channel):
    """Require a report header and advancing public E/index words from one source."""
    flags, kind, words, source = struct.unpack_from("!BBHI", frame, start)
    size = 4 * (words + 1)
    # Any padding count is protected too. Use only the visible report bounds.
    if not _report(kind, flags & 31, size):
        return False
    # The first length excludes any further reports in a compound packet.
    # RFC 7714 §9.2 puts the index last. RFC 3711 §3.4 puts it before the
    # default ten-byte tag. Skip protected contents and unknown layouts.
    trailer = end - start - size
    if trailer >= 20 and trailer % 4 == 0:
        offset = 4
    elif trailer >= 14 and (trailer - 14) % 4 == 0:
        offset = 14
    else:
        return False
    index = struct.unpack_from("!I", frame, end - offset)[0]
    return index >> 31 and flow.advance(
        "proto_srtcp", (channel, source, offset), index & 0x7FFFFFFF, bits=31, gap=16
    )


def _dtls(frame, start, end):
    """Check complete DTLS 1.0/1.2 record envelopes only (RFC 6347 §4.1)."""
    for _ in range(_MAX_RECORDS):
        if start + 13 > end:
            return False
        kind, version, epoch, size = struct.unpack_from("!BHH6xH", frame, start)
        if kind not in (20, 21, 22, 23) or version not in (0xFEFF, 0xFEFD):
            return False
        if epoch == 0 and size not in _INITIAL_SIZES.get(kind, ()):
            return False
        if not 0 < size <= 18432:
            return False
        start += 13 + size
        if start == end:
            return True
    return False


def detect(flow, frame, start, end, server, down, now):
    """Recognize direct or TURN-relayed packets without relying on a port."""
    if not 0 <= start <= end - 8 or end > len(frame):
        return None
    channel = 0
    flags = frame[start]
    if 64 <= flags <= 79:  # RFC 7983 and RFC 8656 §12.4–5
        envelope = turn_channel(frame, start, end)
        if not envelope or envelope[1] < 8:
            return None
        channel, size = envelope
        start += 4
        end = start + size
        flags = frame[start]

    if flags >> 6 != 2:
        if 20 <= flags <= 23:
            return "proto_dtls" if _dtls(frame, start, end) else None
        return None
    kind = frame[start + 1]
    if 192 <= kind <= 223:
        if _rtcp(frame, start, end):
            return "proto_rtcp"
        return "proto_srtcp" if _srtcp(flow, frame, start, end, channel) else None
    if 64 <= kind <= 95:  # Avoid the RTP/RTCP overlap even without a marker (RFC 5761).
        return None

    # RFC 3550 §§5.1, 5.3.1 and Appendix A.1. Require data beyond all headers.
    payload = start + 12
    if flags != 0x80:  # CSRC list, extension or padding present.
        payload += 4 * (flags & 15)
        if flags & 0x10:
            if payload + 4 > end:
                return None
            words = struct.unpack_from("!H", frame, payload + 2)[0]
            payload += 4 + 4 * words
        if flags & 0x20 and not 0 < frame[end - 1] < end - payload:
            return None
    if payload >= end:
        return None
    sequence, source = _RTP_IDS(frame, start + 2)
    stream = (channel, source) if channel else source
    if flow.advance("proto_rtp", stream, sequence, bits=16, gap=16):
        return "proto_rtp"
    return None
