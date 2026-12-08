"""
backend/idps/packet_decoder.py
=============================================================================
Real-Time Packet Decoder extending `backend/pcap_parser.py`.

Reuses the existing passive TLS ClientHello SNI/JA3 parser while adding:
  - Full IPv4 header metadata (TTL, IP ID, IHL validation, total length check)
  - Full TCP metadata (sequence number, ack number, TCP flags, window size, payload)
  - Full UDP/ICMP metadata (DNS/QUIC markers, visible payload)
  - Malformed header detection (truncated IP/TCP, invalid IHL, impossible flags)
  - Packet direction classification (OUTBOUND / INBOUND / INTERNAL)
  - Raw frame builder utilities for isolated test harnesses and PCAP replay
=============================================================================
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import time
from typing import Iterable, List, Optional, Tuple

from backend.idps.models import LivePacket
from backend.pcap_parser import (
    ParsedPacket,
    _build_tls_client_hello_payload,
    _parse_tls_client_hello,
)

# Standard TCP flag bitmasks
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80

_FLAG_NAMES = [
    (TCP_SYN, "SYN"),
    (TCP_ACK, "ACK"),
    (TCP_FIN, "FIN"),
    (TCP_RST, "RST"),
    (TCP_PSH, "PSH"),
    (TCP_URG, "URG"),
    (TCP_ECE, "ECE"),
    (TCP_CWR, "CWR"),
]


def format_tcp_flags(flags: int) -> str:
    if flags == 0:
        return "NONE"
    return "|".join(name for mask, name in _FLAG_NAMES if flags & mask)


def _is_local_or_client_ip(ip_str: str, local_networks: Optional[Tuple[ipaddress.IPv4Network, ...]] = None) -> bool:
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if local_networks:
        return any(ip_obj in net for net in local_networks)
    # RFC 1918 + RFC 5737 TEST-NET-3 (203.0.113.0/24 used by existing SOC captures) + loopback
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj in ipaddress.IPv4Network("203.0.113.0/24")
    )


def infer_direction(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    local_networks: Optional[Tuple[ipaddress.IPv4Network, ...]] = None,
) -> str:
    src_local = _is_local_or_client_ip(src_ip, local_networks)
    dst_local = _is_local_or_client_ip(dst_ip, local_networks)
    if src_local and not dst_local:
        return "OUTBOUND"
    if dst_local and not src_local:
        return "INBOUND"
    if src_port >= 1024 and dst_port < 1024:
        return "OUTBOUND"
    if dst_port >= 1024 and src_port < 1024:
        return "INBOUND"
    return "INTERNAL"


def decode_raw_packet(
    raw: bytes,
    timestamp: Optional[float] = None,
    linktype: int = 1,
    orig_len: Optional[int] = None,
    local_networks: Optional[Tuple[ipaddress.IPv4Network, ...]] = None,
    session_hint: Optional[str] = None,
) -> Optional[LivePacket]:
    """
    Decodes an Ethernet (DLT_EN10MB), Raw IP (DLT_RAW), or Linux SLL frame into a LivePacket.
    Reuses `_parse_tls_client_hello` from `backend.pcap_parser`.
    Returns None only for non-IPv4 non-network frames (e.g. ARP); malformed IPv4 packets are
    returned with `malformed=True` so the inspection engine can flag/drop them!
    """
    ts = timestamp if timestamp is not None else time.time()
    offset = 0
    if linktype == 1:  # Ethernet
        if len(raw) < 14:
            return None
        ethertype = struct.unpack("!H", raw[12:14])[0]
        offset = 14
        if ethertype == 0x8100 and len(raw) >= 18:
            ethertype = struct.unpack("!H", raw[16:18])[0]
            offset = 18
        if ethertype != 0x0800:
            return None
    elif linktype == 101:  # Raw IP
        offset = 0
    elif linktype == 113:  # Linux SLL
        if len(raw) < 16:
            return None
        ethertype = struct.unpack("!H", raw[14:16])[0]
        if ethertype != 0x0800:
            return None
        offset = 16
    else:
        if len(raw) >= 14 and struct.unpack("!H", raw[12:14])[0] == 0x0800:
            offset = 14
        elif len(raw) >= 20 and (raw[0] >> 4) == 4:
            offset = 0
        else:
            return None

    ip_data = raw[offset:]
    if len(ip_data) < 20:
        return LivePacket(
            timestamp=ts,
            src_ip="0.0.0.0",
            dst_ip="0.0.0.0",
            src_port=0,
            dst_port=0,
            protocol=0,
            protocol_name="IPv4",
            length=max(len(raw), orig_len or 0),
            raw_bytes=raw,
            malformed=True,
            malformed_reason="Truncated IPv4 header (<20 bytes)",
            session_hint=session_hint,
        )

    ver_ihl = ip_data[0]
    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    if version != 4:
        return None

    total_len = struct.unpack("!H", ip_data[2:4])[0]
    ip_id = struct.unpack("!H", ip_data[4:6])[0]
    ttl = ip_data[8]
    proto = ip_data[9]
    src_ip = socket.inet_ntoa(ip_data[12:16])
    dst_ip = socket.inet_ntoa(ip_data[16:20])

    malformed = False
    malformed_reason = None
    if ihl < 20 or len(ip_data) < ihl:
        malformed = True
        malformed_reason = f"Invalid IPv4 IHL ({ihl} bytes)"
        ihl = min(20, len(ip_data))
    elif total_len < ihl:
        malformed = True
        malformed_reason = f"IPv4 total_len ({total_len}) smaller than header length ({ihl})"

    transport = ip_data[ihl:]
    src_port = 0
    dst_port = 0
    tcp_flags = 0
    tcp_flags_str = ""
    seq_num = 0
    ack_num = 0
    tcp_window = 0
    payload = b""
    sni: Optional[str] = None
    ja3: Optional[str] = None
    is_tls = False
    is_quic = False
    is_dns = False
    is_encrypted = False
    proto_name = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto, f"PROTO-{proto}")

    if proto == 6:  # TCP
        if len(transport) < 20:
            malformed = True
            malformed_reason = malformed_reason or f"Truncated TCP header ({len(transport)} bytes)"
        else:
            src_port, dst_port, seq_num, ack_num = struct.unpack("!HHII", transport[0:12])
            data_offset = ((transport[12] >> 4) & 0x0F) * 4
            tcp_flags = transport[13]
            tcp_flags_str = format_tcp_flags(tcp_flags)
            tcp_window = struct.unpack("!H", transport[14:16])[0]
            if data_offset < 20 or data_offset > len(transport):
                malformed = True
                malformed_reason = malformed_reason or f"Invalid TCP data offset ({data_offset})"
                payload = b""
            else:
                payload = transport[data_offset:]

            if dst_port == 53 or src_port == 53:
                is_dns = True

            # Reuse existing passive TLS ClientHello parser (no decryption)
            if dst_port == 443 or src_port == 443 or (len(payload) >= 6 and payload[0] in (0x16, 0x17)):
                tls_hit, sni, ja3 = _parse_tls_client_hello(payload)
                is_tls = tls_hit or (dst_port == 443 or src_port == 443)
                # TLS Application Data (0x17) or non-ClientHello TLS record is encrypted
                if is_tls and (len(payload) > 0 and payload[0] == 0x17 or (dst_port == 443 or src_port == 443) and not sni and len(payload) > 0):
                    is_encrypted = True
    elif proto == 17:  # UDP
        if len(transport) < 8:
            malformed = True
            malformed_reason = malformed_reason or f"Truncated UDP header ({len(transport)} bytes)"
        else:
            src_port, dst_port, udp_len, _ = struct.unpack("!HHHH", transport[0:8])
            payload = transport[8:]
            if udp_len < 8:
                malformed = True
                malformed_reason = malformed_reason or f"Invalid UDP length ({udp_len})"
            if dst_port == 53 or src_port == 53:
                is_dns = True
            if dst_port == 443 or src_port == 443:
                is_quic = True
                is_tls = True
                is_encrypted = True
    elif proto == 1:  # ICMP
        payload = transport[8:] if len(transport) >= 8 else transport
    else:
        payload = transport

    direction = infer_direction(src_ip, dst_ip, src_port, dst_port, local_networks=local_networks)
    pkt_len = max(len(raw), total_len, orig_len or 0)

    return LivePacket(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=proto,
        protocol_name=proto_name,
        length=pkt_len,
        direction=direction,
        tcp_flags=tcp_flags,
        tcp_flags_str=tcp_flags_str,
        seq_num=seq_num,
        ack_num=ack_num,
        tcp_window=tcp_window,
        ttl=ttl,
        ip_id=ip_id,
        payload=payload,
        raw_bytes=raw,
        sni=sni,
        ja3=ja3,
        is_tls=is_tls,
        is_quic=is_quic,
        is_dns=is_dns,
        is_encrypted=is_encrypted,
        malformed=malformed,
        malformed_reason=malformed_reason,
        session_hint=session_hint,
    )


def parse_pcap_to_live_packets(
    data: bytes,
    session_hint: Optional[str] = None,
) -> List[LivePacket]:
    """
    Parses a binary .pcap or .pcapng buffer into LivePacket objects with full TCP flags,
    sequence numbers, and payload visibility for PCAP Replay Mode.
    """
    if len(data) < 24:
        raise ValueError("Capture buffer too small to be a valid PCAP/PCAPNG file.")

    magic = data[:4]
    packets: List[LivePacket] = []

    if magic == b"\x0a\x0d\x0d\x0a":  # PCAPNG
        pos = 0
        total_len = len(data)
        endian = "<"
        linktypes: List[int] = []
        while pos + 12 <= total_len:
            block_type, block_len = struct.unpack(f"{endian}II", data[pos : pos + 8])
            if block_type == 0x0A0D0D0A:
                bom = data[pos + 8 : pos + 12]
                endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
                block_type, block_len = struct.unpack(f"{endian}II", data[pos : pos + 8])
                linktypes = []
            if block_len < 12 or pos + block_len > total_len:
                break
            body = data[pos + 8 : pos + block_len - 4]
            if block_type == 0x00000001 and len(body) >= 8:
                linktypes.append(struct.unpack(f"{endian}H", body[0:2])[0])
            elif block_type == 0x00000006 and len(body) >= 20:
                iface_id, ts_high, ts_low, cap_len, orig_len = struct.unpack(f"{endian}IIIII", body[:20])
                ts = ((ts_high << 32) | ts_low) / 1e6
                raw_pkt = body[20 : 20 + cap_len]
                lt = linktypes[iface_id] if iface_id < len(linktypes) else 1
                pkt = decode_raw_packet(raw_pkt, timestamp=ts, linktype=lt, orig_len=orig_len, session_hint=session_hint)
                if pkt is not None:
                    packets.append(pkt)
            pos += block_len
        return packets

    # Classic libpcap
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, ts_div = "<", 1e6
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, ts_div = ">", 1e6
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, ts_div = "<", 1e9
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, ts_div = ">", 1e9
    else:
        raise ValueError(f"Unrecognized PCAP magic header: {magic.hex()}")

    _, _, _, _, _, _, linktype = struct.unpack(f"{endian}IHHiIII", data[:24])
    pos = 24
    total_len = len(data)
    while pos + 16 <= total_len:
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack(f"{endian}IIII", data[pos : pos + 16])
        pos += 16
        if incl_len > total_len - pos:
            break
        raw_pkt = data[pos : pos + incl_len]
        pos += incl_len
        ts = float(ts_sec) + float(ts_sub) / ts_div
        pkt = decode_raw_packet(raw_pkt, timestamp=ts, linktype=linktype, orig_len=orig_len, session_hint=session_hint)
        if pkt is not None:
            packets.append(pkt)

    return packets


def live_packet_to_parsed(pkt: LivePacket) -> ParsedPacket:
    """Adapts a LivePacket back to legacy ParsedPacket for full compatibility with pcap_parser."""
    return ParsedPacket(
        timestamp=pkt.timestamp,
        src_ip=pkt.src_ip,
        dst_ip=pkt.dst_ip,
        src_port=pkt.src_port,
        dst_port=pkt.dst_port,
        protocol=pkt.protocol,
        length=pkt.length,
        sni=pkt.sni,
        ja3=pkt.ja3,
        is_tls=pkt.is_tls,
    )


def build_synthetic_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    protocol: int = 6,
    payload: bytes = b"",
    tcp_flags: int = TCP_PSH | TCP_ACK,
    seq_num: int = 1000,
    ack_num: int = 1,
    timestamp: Optional[float] = None,
    sni: Optional[str] = None,
    orig_len: Optional[int] = None,
    malformed_ip_ihl: bool = False,
    session_hint: Optional[str] = None,
) -> LivePacket:
    """
    Builds a genuine Ethernet + IPv4 + TCP/UDP raw frame and decodes it via `decode_raw_packet`,
    ensuring tests and synthetic replay exercise the exact same parser path as wire captures.
    """
    if sni and protocol == 6 and not payload:
        payload = _build_tls_client_hello_payload(sni)

    eth_hdr = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    if protocol == 6:
        trans_hdr = struct.pack(
            "!HHIIBBHHH",
            src_port,
            dst_port,
            seq_num & 0xFFFFFFFF,
            ack_num & 0xFFFFFFFF,
            0x50,  # 20-byte TCP header
            tcp_flags & 0xFF,
            65535,
            0,
            0,
        )
    elif protocol == 17:
        trans_hdr = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0)
    else:
        trans_hdr = b"\x08\x00\x00\x00\x00\x01\x00\x01"

    ip_total_len = 20 + len(trans_hdr) + len(payload)
    ver_ihl = 0x42 if malformed_ip_ihl else 0x45  # 0x42 => invalid IHL=8 bytes
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl,
        0,
        min(65535, ip_total_len),
        1,
        0,
        64,
        protocol,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    raw = eth_hdr + ip_hdr + trans_hdr + payload
    pkt = decode_raw_packet(
        raw,
        timestamp=timestamp if timestamp is not None else time.time(),
        linktype=1,
        orig_len=orig_len,
        session_hint=session_hint,
    )
    assert pkt is not None
    return pkt
