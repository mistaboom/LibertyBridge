"""Passive tunnel estimates from public UDP headers only.

Data packets need advancing counters for the same stream and direction.
No packet contents or inner application names are recovered or retained.
"""

import struct

from .datagram_evidence import turn_channel

# WireGuard and OpenVPN data opcodes. IKE and NAT-T admit any first byte.
FIRST_BYTES = {1, 2, 3, 4, *range(72, 80)}
ANY_HEADER_PORTS = {500, 4500}

LABELS = {
    "proto_wireguard": "WireGuard VPN",
    "proto_ipsec": "IPsec (IKE / UDP ESP)",
    "proto_openvpn": "OpenVPN",
}
SHORT = {"proto_wireguard": "WireGuard", "proto_ipsec": "IPsec", "proto_openvpn": "OpenVPN"}

_IKE = struct.Struct("!QQBBBBII")


def _ike(frame, start, end):
    """Check the fixed IKE header (RFC 2408 §3.1, RFC 7296 §3.1)."""
    if end - start < _IKE.size + 4:
        return False
    initiator, responder, payload, version, exchange, flags, mid, length = _IKE.unpack_from(
        frame, start
    )
    if not initiator or length != end - start:
        return False
    if version == 0x10:
        return 1 <= payload <= 13 and exchange in (2, 4, 5, 32) and not flags & 0xF8
    if version != 0x20 or flags & ~0x28:
        return False
    if exchange == 34:  # IKE_SA_INIT request or response
        return (
            mid == 0
            and payload in (33, 41)
            and (
                (flags == 0x08 and not responder)
                or (flags == 0x20 and (responder != 0 or payload == 41))
            )
        )
    return responder != 0 and exchange in (35, 36, 37) and payload in (46, 53)


def detect(flow, frame, start, end, server, down, now):
    """Check WireGuard on all ports. Reserve 500 and 4500 for IKE and NAT-T before OpenVPN."""
    size = end - start
    if start < 0 or end > len(frame):
        return None
    if size < 8:
        # RFC 3948 §2.3. A keepalive cannot create or renew the evidence.
        if (
            size == 1
            and server == 4500
            and frame[start] == 255
            and "natt" in flow.state
            and now - flow.state["natt"] <= 60
        ):
            return "proto_ipsec"
        return None
    first = frame[start]
    # WireGuard has a one-byte type followed by three reserved zero bytes.
    # https://www.wireguard.com/protocol/
    # Match a response against a recent opposite-direction initiation.
    if 1 <= first <= 4 and frame[start + 1 : start + 4] == b"\0\0\0":
        index = struct.unpack_from("<I", frame, start + 4)[0]
        if not index:
            return None
        if first == 1 and size == 148:
            flow.state["wg_init"] = (down, index, now)
        elif (first == 2 and size == 92) or (first == 3 and size == 64):
            receiver = struct.unpack_from("<I", frame, start + 8)[0] if first == 2 else index
            pending = flow.state.get("wg_init")
            if pending and pending[0] != down and pending[1] == receiver and now - pending[2] <= 10:
                del flow.state["wg_init"]
                return "proto_wireguard"
        elif first == 4 and (size == 32 or size >= 52):
            # Keepalives are empty. Data padding can stop at a non-aligned MTU.
            sequence = struct.unpack_from("<Q", frame, start + 8)[0]
            if flow.advance("proto_wireguard", index, sequence, bits=64):
                return "proto_wireguard"
        return None

    if server == 500:
        return "proto_ipsec" if _ike(frame, start, end) else None
    if server == 4500:
        # RFC 3948 §2 distinguishes IKE with a four-zero marker. ESP SPIs
        # 1–255 are reserved (RFC 4303 §2.1).
        spi, sequence = struct.unpack_from("!II", frame, start)
        if (not spi and _ike(frame, start + 4, end)) or (
            spi > 255
            and sequence
            and size >= 32
            and size % 4 == 0
            and flow.advance("proto_ipsec", spi, sequence)
        ):
            flow.state["natt"] = now
            return "proto_ipsec"
        return None

    # OpenVPN P_DATA_V2 with a visible 32-bit packet ID. Require a stable
    # opcode + key slot + 24-bit peer ID, never classify by opcode alone.
    # https://build.openvpn.net/doxygen/group__data__crypto.html
    if first >> 3 == 9 and size > 24 and not turn_channel(frame, start, end):
        header, sequence = struct.unpack_from("!II", frame, start)
        if (
            header & 0xFFFFFF != 0xFFFFFF
            and sequence
            and flow.advance("proto_openvpn", header, sequence)
        ):
            return "proto_openvpn"
    return None
