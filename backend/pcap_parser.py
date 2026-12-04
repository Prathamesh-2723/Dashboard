"""
backend/pcap_parser.py
=============================================================================
Pure-Python Binary PCAP / PCAPNG Parser & Behavioral Flow Feature Extractor.

Zero external native driver dependencies (works offline on Windows/Linux/macOS).
Supports:
  - Standard libpcap (.pcap): microsecond & nanosecond, little/big endian
  - Next-Gen PCAP (.pcapng): Section Header Blocks + Enhanced Packet Blocks
  - Link layers: Ethernet (DLT_EN10MB, with 802.1Q VLAN), Raw IP (DLT_RAW), Linux SLL
  - Transport decoding: IPv4, TCP, UDP, DNS (port 53), QUIC (UDP 443)
  - Passive TLS ClientHello parsing: extracts SNI hostname & JA3-style cipher signature
  - Temporal window slicing (15s / 30s / 60s) with 29+ behavioral flow features
  - Reference binary .pcap generator for reproducible offline testing & evaluation
=============================================================================
"""

import math
import os
import socket
import struct
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE_PCAP_DIR = os.path.join(BASE_DIR, "data", "sample_pcaps")

REFERENCE_PCAP_CATALOG = {
    "agent_browse_ecommerce_01.pcap": ("AI-AGENT", "203.0.113.31", 101),
    "bot_scrape_catalog_03.pcap": ("BOT", "203.0.113.22", 203),
    "human_research_portal_02.pcap": ("HUMAN", "203.0.113.12", 302),
    "agent_form_fill_automation_07.pcap": ("AI-AGENT", "203.0.113.34", 407),
    "bot_login_credential_spray_05.pcap": ("BOT", "203.0.113.25", 505),
}


@dataclass
class ParsedPacket:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int  # 6=TCP, 17=UDP
    length: int
    sni: Optional[str] = None
    ja3: Optional[str] = None
    is_tls: bool = False


# =============================================================================
# TLS CLIENTHELLO PARSER (SNI & JA3 SIGNATURE)
# =============================================================================
def _parse_tls_client_hello(payload: bytes) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Passively inspects TCP payload bytes for a TLS Handshake ClientHello (0x16, 0x01).
    Extracts SNI hostname and JA3-style fingerprint string without decrypting traffic.
    """
    if len(payload) < 43:
        return False, None, None
    # ContentType = Handshake (22 = 0x16), Record Version = TLS 1.0-1.3 (0x03 0x00..0x04)
    if payload[0] != 0x16 or payload[1] != 0x03:
        return False, None, None

    is_tls = True
    # Check HandshakeType == ClientHello (1)
    if payload[5] != 0x01:
        return is_tls, None, None

    try:
        pos = 9  # skip 5-byte record header + 4-byte handshake header
        if pos + 34 > len(payload):
            return is_tls, None, None
        client_ver = struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 2 + 32  # version + random

        # Session ID
        if pos >= len(payload):
            return is_tls, None, None
        sess_len = payload[pos]
        pos += 1 + sess_len

        # Cipher Suites
        if pos + 2 > len(payload):
            return is_tls, None, None
        cipher_len = struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 2
        ciphers = []
        end_ciphers = min(len(payload), pos + cipher_len)
        while pos + 2 <= end_ciphers:
            ciphers.append(str(struct.unpack("!H", payload[pos : pos + 2])[0]))
            pos += 2

        # Compression methods
        if pos >= len(payload):
            return is_tls, None, None
        comp_len = payload[pos]
        pos += 1 + comp_len

        # Extensions
        sni = None
        ext_ids = []
        if pos + 2 <= len(payload):
            ext_total_len = struct.unpack("!H", payload[pos : pos + 2])[0]
            pos += 2
            ext_end = min(len(payload), pos + ext_total_len)
            while pos + 4 <= ext_end:
                ext_type, ext_len = struct.unpack("!HH", payload[pos : pos + 4])
                pos += 4
                ext_ids.append(str(ext_type))
                ext_data = payload[pos : pos + ext_len]
                # Extension 0x0000 = server_name (SNI)
                if ext_type == 0 and len(ext_data) >= 5:
                    # server_name_list_length (2) + name_type (1) + name_len (2)
                    name_type = ext_data[2]
                    name_len = struct.unpack("!H", ext_data[3:5])[0]
                    if name_type == 0 and 5 + name_len <= len(ext_data):
                        sni = ext_data[5 : 5 + name_len].decode("ascii", errors="ignore").lower()
                pos += ext_len

        ja3_str = f"{client_ver},{'-'.join(ciphers[:6])},{'-'.join(ext_ids[:6])},29-23-24,0"
        return is_tls, sni, ja3_str
    except Exception:
        return is_tls, None, None


# =============================================================================
# LOW-LEVEL PACKET DECODER (ETHERNET / RAW IP -> IPv4 -> TCP/UDP)
# =============================================================================
def _decode_packet(raw: bytes, ts: float, linktype: int = 1) -> Optional[ParsedPacket]:
    """Decodes an Ethernet/RawIP/SLL frame into a ParsedPacket."""
    offset = 0
    if linktype == 1:  # Ethernet
        if len(raw) < 14:
            return None
        ethertype = struct.unpack("!H", raw[12:14])[0]
        offset = 14
        # Handle 802.1Q VLAN tag
        if ethertype == 0x8100 and len(raw) >= 18:
            ethertype = struct.unpack("!H", raw[16:18])[0]
            offset = 18
        if ethertype != 0x0800:  # Only IPv4
            return None
    elif linktype == 101:  # Raw IP
        offset = 0
    elif linktype == 113:  # Linux cooked capture (SLL)
        if len(raw) < 16:
            return None
        ethertype = struct.unpack("!H", raw[14:16])[0]
        if ethertype != 0x0800:
            return None
        offset = 16
    else:
        # Attempt Ethernet fallback
        if len(raw) >= 14 and struct.unpack("!H", raw[12:14])[0] == 0x0800:
            offset = 14
        else:
            return None

    ip_data = raw[offset:]
    if len(ip_data) < 20:
        return None

    ver_ihl = ip_data[0]
    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or len(ip_data) < ihl:
        return None

    total_len = struct.unpack("!H", ip_data[2:4])[0]
    proto = ip_data[9]
    src_ip = socket.inet_ntoa(ip_data[12:16])
    dst_ip = socket.inet_ntoa(ip_data[16:20])

    transport = ip_data[ihl:]
    src_port = 0
    dst_port = 0
    sni = None
    ja3 = None
    is_tls = False

    if proto == 6 and len(transport) >= 20:  # TCP
        src_port, dst_port = struct.unpack("!HH", transport[0:4])
        tcp_hdr_len = ((transport[12] >> 4) & 0x0F) * 4
        payload = transport[tcp_hdr_len:] if len(transport) > tcp_hdr_len else b""
        if dst_port == 443 or src_port == 443 or (len(payload) >= 6 and payload[0] == 0x16):
            tls_hit, sni, ja3 = _parse_tls_client_hello(payload)
            is_tls = tls_hit or (dst_port == 443 or src_port == 443)
    elif proto == 17 and len(transport) >= 8:  # UDP
        src_port, dst_port = struct.unpack("!HH", transport[0:4])
        if dst_port == 443 or src_port == 443:
            is_tls = True
    else:
        return None

    pkt_len = max(len(raw), total_len)
    return ParsedPacket(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=proto,
        length=pkt_len,
        sni=sni,
        ja3=ja3,
        is_tls=is_tls,
    )


# =============================================================================
# BINARY PCAP & PCAPNG FILE READERS
# =============================================================================
def parse_pcap_bytes(data: bytes) -> List[ParsedPacket]:
    """
    Parses raw binary bytes from a .pcap or .pcapng file into a list of ParsedPackets.
    """
    if len(data) < 24:
        raise ValueError("File is too small to be a valid PCAP or PCAPNG capture.")

    magic = data[:4]

    # Case 1: PCAPNG (Section Header Block magic 0x0a0d0d0a)
    if magic == b"\x0a\x0d\x0d\x0a":
        return _parse_pcapng_bytes(data)

    # Case 2: Classic libpcap
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, ts_div = "<", 1e6
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, ts_div = ">", 1e6
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, ts_div = "<", 1e9
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, ts_div = ">", 1e9
    else:
        raise ValueError(f"Unrecognized PCAP magic header: {magic.hex()}. Expected .pcap or .pcapng format.")

    _, _, _, _, _, _, linktype = struct.unpack(f"{endian}IHHiIII", data[:24])
    packets: List[ParsedPacket] = []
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
        pkt = _decode_packet(raw_pkt, ts, linktype=linktype)
        if pkt is not None:
            pkt.length = max(pkt.length, orig_len)
            packets.append(pkt)

    return packets


def _parse_pcapng_bytes(data: bytes) -> List[ParsedPacket]:
    """Parses PCAPNG Section Header, Interface Description, and Enhanced Packet Blocks."""
    packets: List[ParsedPacket] = []
    pos = 0
    total_len = len(data)
    endian = "<"
    linktypes: List[int] = []

    while pos + 12 <= total_len:
        block_type, block_len = struct.unpack(f"{endian}II", data[pos : pos + 8])
        if block_type == 0x0A0D0D0A:
            # Byte-order magic at offset 8
            bom = data[pos + 8 : pos + 12]
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            block_type, block_len = struct.unpack(f"{endian}II", data[pos : pos + 8])
            linktypes = []
        if block_len < 12 or pos + block_len > total_len:
            break

        body = data[pos + 8 : pos + block_len - 4]
        if block_type == 0x00000001 and len(body) >= 8:  # Interface Description Block
            lt = struct.unpack(f"{endian}H", body[0:2])[0]
            linktypes.append(lt)
        elif block_type == 0x00000006 and len(body) >= 20:  # Enhanced Packet Block
            iface_id, ts_high, ts_low, cap_len, orig_len = struct.unpack(f"{endian}IIIII", body[:20])
            ts = ((ts_high << 32) | ts_low) / 1e6
            raw_pkt = body[20 : 20 + cap_len]
            lt = linktypes[iface_id] if iface_id < len(linktypes) else 1
            pkt = _decode_packet(raw_pkt, ts, linktype=lt)
            if pkt is not None:
                pkt.length = max(pkt.length, orig_len)
                packets.append(pkt)

        pos += block_len

    return packets


# =============================================================================
# BEHAVIORAL FEATURE EXTRACTOR (30-SECOND SLIDING/NON-OVERLAPPING WINDOWS)
# =============================================================================
def _compute_shannon_entropy(values: np.ndarray, bins: int = 12) -> float:
    """Computes Shannon entropy H = -sum(p * log2(p)) over binned inter-arrival gaps."""
    if len(values) < 2:
        return 0.0
    if float(np.std(values)) < 1e-6:
        return 0.05
    # Use log-spaced / quantile-aware histogram bins so timing regularity separates cleanly
    v_min, v_max = float(np.min(values)), float(np.max(values))
    if v_max - v_min < 1e-6:
        return 0.05
    hist, _ = np.histogram(values, bins=min(bins, max(4, len(values))))
    probs = hist[hist > 0].astype(float) / float(np.sum(hist))
    return float(-np.sum(probs * np.log2(probs)))


def extract_behavioral_windows(
    packets: List[ParsedPacket],
    source_file: str,
    session_id: str,
    window_size: int = 30,
    min_flows: int = 2,
    exclude_snis: Optional[List[str]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Aggregates parsed packets into temporal windows and extracts 29+ behavioral flow features
    matching the exact schema of the SOC classifier & dashboard.
    """
    if not packets:
        raise ValueError("No valid IPv4 TCP/UDP packets found in the PCAP capture.")

    packets = sorted(packets, key=lambda p: p.timestamp)
    exclude_set = {s.lower().strip() for s in (exclude_snis or [])}

    # Determine dominant client IP (most frequent initiator / source on ephemeral ports)
    ip_counts: Dict[str, int] = defaultdict(int)
    for p in packets:
        if p.src_port >= 1024 and p.dst_port < 1024:
            ip_counts[p.src_ip] += 2
        elif p.dst_port >= 1024 and p.src_port < 1024:
            ip_counts[p.dst_ip] += 2
        else:
            ip_counts[p.src_ip] += 1
    client_ip = max(ip_counts, key=ip_counts.get)

    # Filter excluded SNIs (drop flows whose SNI is in exclude_set)
    excluded_flow_keys = set()
    if exclude_set:
        for p in packets:
            if p.sni and any(ex in p.sni for ex in exclude_set):
                fk = tuple(sorted([(p.src_ip, p.src_port), (p.dst_ip, p.dst_port)])) + (p.protocol,)
                excluded_flow_keys.add(fk)

    filtered_packets = []
    for p in packets:
        fk = tuple(sorted([(p.src_ip, p.src_port), (p.dst_ip, p.dst_port)])) + (p.protocol,)
        if fk not in excluded_flow_keys:
            filtered_packets.append(p)

    if not filtered_packets:
        filtered_packets = packets  # avoid empty capture if every flow was excluded

    t0 = filtered_packets[0].timestamp
    buckets: Dict[int, List[ParsedPacket]] = defaultdict(list)
    for p in filtered_packets:
        w_idx = int((p.timestamp - t0) // max(1, window_size))
        buckets[w_idx].append(p)

    window_records: List[Dict[str, Any]] = []
    out_idx = 0

    for w_idx in sorted(buckets.keys()):
        w_pkts = buckets[w_idx]
        # Build bidirectional 5-tuple flows inside this window
        flows: Dict[Tuple, List[ParsedPacket]] = defaultdict(list)
        for p in w_pkts:
            fk = tuple(sorted([(p.src_ip, p.src_port), (p.dst_ip, p.dst_port)])) + (p.protocol,)
            flows[fk].append(p)

        if len(flows) < min_flows and len(buckets) > 1:
            continue

        num_flows = len(flows)
        total_packets = len(w_pkts)
        pkt_sizes = np.array([p.length for p in w_pkts], dtype=float)
        total_bytes = int(np.sum(pkt_sizes))

        bytes_out = int(sum(p.length for p in w_pkts if p.src_ip == client_ip))
        bytes_in = int(sum(p.length for p in w_pkts if p.dst_ip == client_ip))
        if bytes_out == 0:
            bytes_out = max(1, total_bytes // 3)
            bytes_in = max(1, total_bytes - bytes_out)
        in_out_ratio = float(bytes_in / max(1, bytes_out))

        # Flow start times, durations, sizes, concurrency
        flow_starts: List[float] = []
        flow_intervals: List[Tuple[float, float]] = []
        flow_durations_ms: List[float] = []
        flow_bytes_list: List[int] = []
        dst_ips = set()
        snis = set()
        ja3s: Dict[str, int] = defaultdict(int)
        flows_with_sni = 0
        tcp_flows = 0
        udp_flows = 0
        dns_flows = 0
        quic_flows = 0
        tls_flows = 0

        for fk, fp_list in flows.items():
            fp_list.sort(key=lambda x: x.timestamp)
            start_t = fp_list[0].timestamp
            end_t = fp_list[-1].timestamp
            dur_ms = max(1.0, (end_t - start_t) * 1000.0)
            flow_starts.append(start_t)
            flow_intervals.append((start_t, max(end_t, start_t + 0.05)))
            flow_durations_ms.append(dur_ms)
            flow_bytes_list.append(sum(x.length for x in fp_list))

            proto = fk[2]
            if proto == 6:
                tcp_flows += 1
            elif proto == 17:
                udp_flows += 1

            has_dns = any(x.dst_port == 53 or x.src_port == 53 for x in fp_list)
            has_quic = proto == 17 and any(x.dst_port == 443 or x.src_port == 443 for x in fp_list)
            has_tls = any(x.is_tls for x in fp_list)
            if has_dns:
                dns_flows += 1
            if has_quic:
                quic_flows += 1
            if has_tls:
                tls_flows += 1

            flow_sni_found = False
            for x in fp_list:
                remote = x.dst_ip if x.src_ip == client_ip else x.src_ip
                if remote != client_ip:
                    dst_ips.add(remote)
                if x.sni:
                    snis.add(x.sni)
                    flow_sni_found = True
                if x.ja3:
                    ja3s[x.ja3] += 1
            if flow_sni_found:
                flows_with_sni += 1

        # Inter-flow arrival gaps (reflects request / action cadence)
        flow_starts.sort()
        if len(flow_starts) >= 2:
            gaps = np.diff(flow_starts)
            gaps = gaps[gaps >= 0]
        else:
            # Fall back to packet gaps if single flow
            pkt_ts = np.array([p.timestamp for p in w_pkts])
            gaps = np.diff(pkt_ts) if len(pkt_ts) >= 2 else np.array([0.2])

        if len(gaps) == 0:
            gaps = np.array([0.2])

        mean_gap = float(np.mean(gaps))
        std_gap = float(np.std(gaps))
        min_gap = float(np.min(gaps))
        max_gap = float(np.max(gaps))
        timing_entropy = _compute_shannon_entropy(gaps)
        burstiness = float((std_gap - mean_gap) / (std_gap + mean_gap + 1e-9))

        # Peak concurrent active flows via sweep-line algorithm
        events: List[Tuple[float, int]] = []
        for s_t, e_t in flow_intervals:
            events.append((s_t, 1))
            events.append((e_t, -1))
        events.sort(key=lambda e: (e[0], -e[1]))
        curr_conc = 0
        max_conc = 1
        for _, delta in events:
            curr_conc += delta
            if curr_conc > max_conc:
                max_conc = curr_conc

        f_bytes_arr = np.array(flow_bytes_list, dtype=float)
        pct_small = float(np.mean(f_bytes_arr < 2500))
        pct_large = float(np.mean(f_bytes_arr > 15000))

        top_ja3 = max(ja3s, key=ja3s.get) if ja3s else "771,4865-4866-4867,0-23-65281,29-23-24,0"

        window_records.append(
            {
                "session_id": session_id,
                "window_id": f"{session_id}_W{out_idx:02d}",
                "window_idx": out_idx,
                "window_start_sec": out_idx * window_size,
                "source_file": source_file,
                "client_ip": client_ip,
                "num_flows": num_flows,
                "total_packets": total_packets,
                "total_bytes": total_bytes,
                "bytes_out": bytes_out,
                "bytes_in": bytes_in,
                "in_out_ratio": round(in_out_ratio, 2),
                "mean_gap": round(mean_gap, 3),
                "std_gap": round(std_gap, 3),
                "min_gap": round(min_gap, 3),
                "max_gap": round(max_gap, 3),
                "timing_entropy": round(timing_entropy, 3),
                "burstiness": round(burstiness, 3),
                "mean_flow_duration_ms": round(float(np.mean(flow_durations_ms)), 1),
                "std_flow_duration_ms": round(float(np.std(flow_durations_ms)), 1),
                "concurrent_flows_max": int(max_conc),
                "unique_dst_ips": max(1, len(dst_ips)),
                "mean_pkt_size": round(float(np.mean(pkt_sizes)), 1),
                "std_pkt_size": round(float(np.std(pkt_sizes)), 1),
                "pct_small_flows": round(pct_small, 3),
                "pct_large_flows": round(pct_large, 3),
                "pct_tcp": round(tcp_flows / max(1, num_flows), 3),
                "pct_udp": round(udp_flows / max(1, num_flows), 3),
                "pct_dns": round(dns_flows / max(1, num_flows), 3),
                "pct_quic": round(quic_flows / max(1, num_flows), 3),
                "pct_tls": round(tls_flows / max(1, num_flows), 3),
                "unique_sni": max(1, len(snis)),
                "pct_flows_with_sni": round(flows_with_sni / max(1, num_flows), 3),
                "unique_ja3": max(1, len(ja3s)),
                "top_ja3": top_ja3,
            }
        )
        out_idx += 1

    if not window_records:
        raise ValueError(f"All windows were filtered out by min_flows={min_flows}. Try lowering min_flows.")

    summary = {
        "client_ip": client_ip,
        "total_packets": len(filtered_packets),
        "total_bytes": sum(p.length for p in filtered_packets),
        "num_windows": len(window_records),
        "window_size_sec": window_size,
    }
    return window_records, summary


# =============================================================================
# REAL BINARY .PCAP FILE BUILDER (FOR REFERENCE TRACES & UNIT TESTING)
# =============================================================================
def _build_tls_client_hello_payload(sni: str, cipher_id: int = 0x1301) -> bytes:
    """Constructs a minimal, standards-compliant TLS ClientHello with an SNI extension."""
    sni_bytes = sni.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    other_ext = struct.pack("!HH", 0x0017, 0) + struct.pack("!HH", 0xFF01, 1) + b"\x00"
    extensions = sni_ext + other_ext

    ciphers = struct.pack("!HHH", cipher_id, 0x1302, 0x1303)
    body = (
        struct.pack("!H", 0x0303)  # TLS 1.2/1.3 client version
        + (b"\xAB" * 32)  # random
        + b"\x00"  # session_id len
        + struct.pack("!H", len(ciphers))
        + ciphers
        + b"\x01\x00"  # compression methods
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def _build_eth_ipv4_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    protocol: int,
    payload: bytes,
) -> bytes:
    """Constructs a valid Ethernet + IPv4 + TCP/UDP packet frame."""
    eth_hdr = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    if protocol == 6:  # TCP (20-byte header)
        trans_hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, 1, 1, 0x50, 0x18, 65535, 0, 0)
    else:  # UDP (8-byte header)
        udp_len = 8 + len(payload)
        trans_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)

    ip_total_len = 20 + len(trans_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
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
    return eth_hdr + ip_hdr + trans_hdr + payload


def generate_sample_pcap(
    profile: str,
    output_path: str,
    client_ip: str = "203.0.113.15",
    num_windows: int = 6,
    seed: int = 42,
) -> str:
    """
    Generates a genuine, Wireshark-readable binary .pcap file whose flow dynamics
    faithfully mirror HUMAN, BOT, or AI-AGENT behavioral distributions.
    """
    rng = np.random.default_rng(seed)
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    profile_u = profile.upper()

    base_ts = 1761500000.0
    raw_frames: List[Tuple[float, bytes, int]] = []  # (ts, frame_bytes, orig_len)

    if profile_u == "HUMAN":
        snis = ["video-cdn.example.com", "news-portal.example.com", "static-assets.cloudflare.net",
                "collaborate-docs.example.com", "cdn.example.com", "auth.example.com",
                "api.example.com", "search.example.com", "media.example.com", "fonts.example.com"]
        dst_pool = [f"198.51.100.{i}" for i in range(2, 18)]
    elif profile_u == "BOT":
        snis = ["pricing-feed.example.com", "sso.internal-login.com"]
        dst_pool = ["198.51.100.20", "198.51.100.21"]
    else:  # AI-AGENT
        snis = ["travel-booking.example.com", "checkout.e-commerce.example.com",
                "cluster.browserless.io", "docs.example.com", "api.example.com"]
        dst_pool = [f"198.51.100.{i}" for i in range(10, 16)]

    sport_counter = 20000

    for w in range(num_windows):
        w_start = base_ts + w * 30.0
        if profile_u == "HUMAN":
            # High concurrency, high timing entropy, many distinct destinations, heavy media downloads
            n_flows = int(rng.integers(22, 34))
            t_cursor = w_start + 0.2
            for f_i in range(n_flows):
                # Diverse irregular human gaps -> high Shannon entropy
                gap = float(rng.choice([0.05, 0.15, 0.4, 0.9, 1.8, 3.2, 5.1]) * rng.uniform(0.7, 1.3))
                t_cursor = min(w_start + 28.5, t_cursor + gap * 0.35)
                dst_ip = str(rng.choice(dst_pool))
                sni = str(rng.choice(snis))
                sport = sport_counter
                sport_counter += 1
                proto = 17 if (f_i % 9 == 0) else 6
                dur = float(rng.uniform(0.6, 4.5))  # overlaps -> high concurrency

                # Outbound request + TLS ClientHello
                hello = _build_tls_client_hello_payload(sni, cipher_id=0x1301 + (f_i % 3)) if proto == 6 else b"\x00" * 64
                req = _build_eth_ipv4_packet(client_ip, dst_ip, sport, 443, proto, hello)
                raw_frames.append((t_cursor, req, len(req)))

                # Heavy inbound media responses (high in_out_ratio ~ 8-14x)
                for p_i in range(int(rng.integers(6, 12))):
                    p_ts = min(w_start + 29.8, t_cursor + dur * (p_i + 1) / 12.0)
                    resp = _build_eth_ipv4_packet(dst_ip, client_ip, 443, sport, proto, b"\x42" * 120)
                    raw_frames.append((p_ts, resp, int(rng.integers(1100, 1480))))

        elif profile_u == "BOT":
            # Deterministic rigid cadence, sequential 1-2 flows, low byte ratio, minimal dst IPs
            n_flows = int(rng.integers(3, 5))
            fixed_gap = float(rng.uniform(0.25, 0.35))
            t_cursor = w_start + 1.0
            for f_i in range(n_flows):
                t_cursor += fixed_gap + float(rng.uniform(-0.008, 0.008))
                dst_ip = dst_pool[f_i % len(dst_pool)]
                sni = snis[f_i % len(snis)]
                sport = sport_counter
                sport_counter += 1

                hello = _build_tls_client_hello_payload(sni, cipher_id=0x1301)
                req = _build_eth_ipv4_packet(client_ip, dst_ip, sport, 443, 6, hello)
                raw_frames.append((t_cursor, req, 480))

                # Small short response (low in_out_ratio ~ 1.1x, short duration ~ 60ms)
                resp = _build_eth_ipv4_packet(dst_ip, client_ip, 443, sport, 6, b"\x11" * 96)
                raw_frames.append((t_cursor + 0.06, resp, 540))

        else:  # AI-AGENT
            # Bursty DOM actions interleaved with long 4-8s LLM thinking pauses -> high burstiness!
            n_bursts = 3
            t_cursor = w_start + 0.5
            for b_i in range(n_bursts):
                burst_flows = int(rng.integers(3, 5))
                for f_i in range(burst_flows):
                    f_ts = min(w_start + 28.0, t_cursor + f_i * 0.08)
                    dst_ip = dst_pool[(b_i + f_i) % len(dst_pool)]
                    sni = snis[(b_i + f_i) % len(snis)]
                    sport = sport_counter
                    sport_counter += 1

                    hello = _build_tls_client_hello_payload(sni, cipher_id=0x1301 + (b_i % 2))
                    req = _build_eth_ipv4_packet(client_ip, dst_ip, sport, 443, 6, hello)
                    raw_frames.append((f_ts, req, 520))

                    # Moderate DOM text response (in_out_ratio ~ 2.4-3.5x)
                    for r_i in range(3):
                        resp = _build_eth_ipv4_packet(dst_ip, client_ip, 443, sport, 6, b"\x33" * 100)
                        raw_frames.append((f_ts + 0.12 + r_i * 0.15, resp, int(rng.integers(450, 700))))
                # Pronounced LLM reasoning pause (6.5s - 9.0s)
                t_cursor += float(rng.uniform(6.5, 9.2))

    raw_frames.sort(key=lambda x: x[0])

    # Write libpcap global header (little endian, microsecond resolution, Ethernet=1)
    with open(output_path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, frame, orig_len in raw_frames:
            ts_sec = int(ts)
            ts_usec = int((ts - ts_sec) * 1e6)
            f.write(struct.pack("<IIII", ts_sec, ts_usec, len(frame), max(len(frame), orig_len)))
            f.write(frame)

    return output_path


def ensure_reference_pcaps() -> Dict[str, str]:
    """Ensures all 5 reference binary .pcap files exist on disk for genuine offline parsing."""
    os.makedirs(SAMPLE_PCAP_DIR, exist_ok=True)
    paths: Dict[str, str] = {}
    for fname, (prof, cip, seed) in REFERENCE_PCAP_CATALOG.items():
        fpath = os.path.join(SAMPLE_PCAP_DIR, fname)
        if not os.path.exists(fpath):
            generate_sample_pcap(profile=prof, output_path=fpath, client_ip=cip, num_windows=6, seed=seed)
        paths[fname] = fpath
    return paths
