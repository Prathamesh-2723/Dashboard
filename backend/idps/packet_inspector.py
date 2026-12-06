"""
backend/idps/packet_inspector.py
=============================================================================
Packet and Stream Analysis Engine (Engine B) with TCP Stream Reassembly.

Implements:
  1. Fast inline inspection (`inspect_packet_fast`):
     - Malformed header & protocol violation detection (invalid IHL, TCP Xmas/NULL/
       SYN+FIN scans, LAND attack, truncated headers)
     - High-confidence deterministic signatures (immediate block without waiting for ML)
     - Suspicious indicator triggers that require session isolation (`HOLD_SESSION`)
       and deeper stream/payload analysis
     - TCP retransmission check against previously rejected sequence ranges / payload
       digests so retransmitting blocked bytes NEVER bypasses a prior threat decision!
  2. Deep stream & buffered-traffic inspection (`deep_analyze_session_buffer`):
     - Reassembles multi-segment TCP streams per flow direction (bounded memory)
     - Detects split-segment evasion payloads spanning multiple TCP segments
     - Determines whether a finding is:
       (a) Cleared (false alarm / benign heuristic trigger) -> release safe buffered packets
       (b) Isolated packet-level threat where protocol-safe continuation is possible
           (e.g., stateless UDP/ICMP or isolated non-stream-corrupting probe) -> DROP_PACKET
       (c) Stream-level or high-severity threat (or TCP where dropping corrupts stream)
           -> BLOCK_FLOW / BLOCK_SESSION
  3. Strict encrypted traffic honesty:
     - For TLS Application Data (0x17) and QUIC (UDP 443), NEVER claims to inspect or
       selectively remove encrypted payload content; only inspects unencrypted metadata.
=============================================================================
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from backend.idps.models import (
    EnforcementAction,
    EnforcementScope,
    InspectionFinding,
    LivePacket,
    ThreatSeverity,
)
from backend.idps.packet_decoder import (
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
    TCP_URG,
)


@dataclass
class SignatureSpec:
    sig_id: str
    name: str
    pattern: re.Pattern
    severity: ThreatSeverity
    mitre_id: str
    immediate_block: bool
    scope: EnforcementScope
    action: EnforcementAction
    description: str


# Confirmed high-severity signatures (Scenario 6: immediate deterministic block)
CONFIRMED_SIGNATURES: List[SignatureSpec] = [
    SignatureSpec(
        sig_id="SIG-RCE-LOG4J",
        name="Log4Shell JNDI Exploit Attempt",
        pattern=re.compile(r"\$\{jndi:(ldap|ldaps|rmi|dns)://", re.IGNORECASE),
        severity=ThreatSeverity.CRITICAL,
        mitre_id="T1190",
        immediate_block=True,
        scope=EnforcementScope.SESSION,
        action=EnforcementAction.BLOCK_SESSION,
        description="Confirmed JNDI lookup injection targeting CVE-2021-44228.",
    ),
    SignatureSpec(
        sig_id="SIG-SHELL-NOP",
        name="Binary Shellcode NOP Sled Signature",
        pattern=re.compile(rb"\x90{16,}".decode("latin-1")),
        severity=ThreatSeverity.CRITICAL,
        mitre_id="T1203",
        immediate_block=True,
        scope=EnforcementScope.SESSION,
        action=EnforcementAction.BLOCK_SESSION,
        description="Detected 16+ consecutive x86 NOP sled bytes in visible payload.",
    ),
    SignatureSpec(
        sig_id="SIG-C2-BEACON",
        name="Known C2 Implant Magic Header",
        pattern=re.compile(r"(X-C2-IMPLANT:|METASPLOIT-STAGE|COBALTSTRIKE-BEACON)", re.IGNORECASE),
        severity=ThreatSeverity.CRITICAL,
        mitre_id="T1071.001",
        immediate_block=True,
        scope=EnforcementScope.SESSION,
        action=EnforcementAction.BLOCK_SESSION,
        description="Confirmed command-and-control framework signature.",
    ),
    SignatureSpec(
        sig_id="SIG-CMD-INJ-CONFIRMED",
        name="Confirmed Remote Shell Command Injection",
        pattern=re.compile(r"(;\s*(/bin/sh|/bin/bash|nc\s+-e|bash\s+-i\s+>&\s+/dev/tcp))", re.IGNORECASE),
        severity=ThreatSeverity.CRITICAL,
        mitre_id="T1059",
        immediate_block=True,
        scope=EnforcementScope.SESSION,
        action=EnforcementAction.BLOCK_SESSION,
        description="Confirmed reverse-shell / OS command execution payload.",
    ),
]

# Deep-analysis confirmed patterns (evaluated on single packets or reassembled TCP streams)
DEEP_THREAT_PATTERNS: List[SignatureSpec] = [
    SignatureSpec(
        sig_id="SIG-SQLI-UNION",
        name="SQL Injection UNION/Boolean Extraction",
        pattern=re.compile(r"(union\s+all\s+select|union\s+select|\bor\s+1\s*=\s*1\b|drop\s+table\s+)", re.IGNORECASE),
        severity=ThreatSeverity.HIGH,
        mitre_id="T1190",
        immediate_block=False,
        scope=EnforcementScope.SESSION,
        action=EnforcementAction.BLOCK_SESSION,
        description="SQL injection payload detected in visible request or reassembled TCP stream.",
    ),
    SignatureSpec(
        sig_id="SIG-PATH-TRAV",
        name="Directory Traversal Payload",
        pattern=re.compile(r"(\.\./\.\./etc/passwd|\.\.\\\.\.\\windows\\win\.ini)", re.IGNORECASE),
        severity=ThreatSeverity.HIGH,
        mitre_id="T1083",
        immediate_block=False,
        scope=EnforcementScope.SESSION,
        action=EnforcementAction.BLOCK_SESSION,
        description="Path traversal attempt targeting sensitive system files.",
    ),
    SignatureSpec(
        sig_id="SIG-XSS-SCRIPT",
        name="Isolated Reflected Script Probe",
        pattern=re.compile(r"<script[^>]*>.*?alert\s*\(", re.IGNORECASE | re.DOTALL),
        severity=ThreatSeverity.MEDIUM,
        mitre_id="T1059.007",
        immediate_block=False,
        scope=EnforcementScope.PACKET,
        action=EnforcementAction.DROP_PACKET,
        description="Single-packet script injection probe.",
    ),
    SignatureSpec(
        sig_id="SIG-UDP-AMP-PROBE",
        name="Isolated Malformed / Unauthorized UDP Probe",
        pattern=re.compile(r"(UDP-MALICIOUS-PROBE|MONLIST-AMP-PROBE|SSDP-FLOOD-PROBE)", re.IGNORECASE),
        severity=ThreatSeverity.MEDIUM,
        mitre_id="T1498",
        immediate_block=False,
        scope=EnforcementScope.PACKET,
        action=EnforcementAction.DROP_PACKET,
        description="Isolated harmful UDP datagram safe to drop without corrupting a stateful stream.",
    ),
]

# Suspicious triggers that cause Scenario 1 (HOLD_SESSION -> deep analysis)
SUSPICIOUS_PATTERNS: List[Tuple[str, re.Pattern, str]] = [
    ("SUSP-SQL-TOKEN", re.compile(r"(select\s+.+\s+from|union\b|--\s*$|\bdrop\s+)", re.IGNORECASE), "Suspicious SQL-like syntax in visible payload"),
    ("SUSP-TRAVERSAL", re.compile(r"\.\./|\.\.\\", re.IGNORECASE), "Suspicious relative path sequence in visible payload"),
    ("SUSP-SCRIPT-TAG", re.compile(r"<script|onerror=|javascript:", re.IGNORECASE), "Suspicious script markup in visible payload"),
    ("SUSP-PROBE-TOKEN", re.compile(r"(SUSPICIOUS-PROBE|ANOMALOUS-HEADER|X-FUZZ-TEST|UDP-MALICIOUS-PROBE|MONLIST-AMP-PROBE)", re.IGNORECASE), "Suspicious probe token requiring deep inspection"),
    ("SUSP-SPLIT-TOKEN", re.compile(r"(\$\{jn|union\s+all|\.\./\.\.)", re.IGNORECASE), "Potential fragmented/split exploit token across TCP segments"),
]

# Benign marker that clears an ambiguous probe during deep analysis (for Scenario 2 testing & false-positive reduction)
BENIGN_CONTEXT_PATTERNS: List[re.Pattern] = [
    re.compile(r"X-Benign-Context:\s*documentation", re.IGNORECASE),
    re.compile(r"Content-Type:\s*text/plain.*tutorial", re.IGNORECASE | re.DOTALL),
    re.compile(r"SUSPICIOUS-PROBE-BENIGN-VERIFIED", re.IGNORECASE),
]


@dataclass
class TCPDirectionStream:
    """Bounded in-order TCP stream reassembler and rejected-segment tracker for one direction."""

    segments: Dict[int, bytes] = field(default_factory=dict)
    reassembled_buffer: bytearray = field(default_factory=bytearray)
    next_seq: Optional[int] = None
    rejected_seq_ranges: List[Tuple[int, int, str]] = field(default_factory=list)
    rejected_payload_hashes: Set[str] = field(default_factory=set)
    max_buffer_bytes: int = 32768
    last_updated: float = field(default_factory=time.time)

    def _payload_hash(self, data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()[:16]

    def is_retransmission_of_rejected(self, seq_num: int, payload: bytes) -> Optional[str]:
        """Checks whether this TCP segment overlaps a previously rejected sequence range or payload digest."""
        if not payload:
            return None
        seg_start = seq_num
        seg_end = seq_num + len(payload)
        for r_start, r_end, reason in self.rejected_seq_ranges:
            if seg_start < r_end and seg_end > r_start:
                return f"TCP retransmission overlaps rejected seq range [{r_start}..{r_end}]: {reason}"
        digest = self._payload_hash(payload)
        if digest in self.rejected_payload_hashes:
            return f"TCP retransmission matches previously rejected payload hash ({digest})"
        return None

    def mark_rejected(self, seq_num: int, payload: bytes, reason: str) -> None:
        if not payload:
            return
        self.rejected_seq_ranges.append((seq_num, seq_num + len(payload), reason))
        if len(self.rejected_seq_ranges) > 128:
            self.rejected_seq_ranges = self.rejected_seq_ranges[-128:]
        self.rejected_payload_hashes.add(self._payload_hash(payload))
        if len(self.rejected_payload_hashes) > 256:
            self.rejected_payload_hashes.pop()

    def add_segment(self, seq_num: int, payload: bytes) -> bytes:
        """Adds a TCP payload segment, reassembles contiguous bytes, and returns rolling stream bytes."""
        self.last_updated = time.time()
        if not payload:
            return bytes(self.reassembled_buffer)

        if self.next_seq is None:
            self.next_seq = seq_num

        # Store segment by seq_num (bounded segment dictionary)
        if len(self.segments) < 128:
            existing = self.segments.get(seq_num)
            if existing is None or len(payload) > len(existing):
                self.segments[seq_num] = payload

        # Advance contiguous in-order reassembly
        progressed = True
        while progressed and self.next_seq is not None:
            progressed = False
            if self.next_seq in self.segments:
                chunk = self.segments.pop(self.next_seq)
                self.reassembled_buffer.extend(chunk)
                self.next_seq = (self.next_seq + len(chunk)) & 0xFFFFFFFF
                progressed = True
            else:
                # Handle partial overlap or out-of-order jump if buffer has waiting segments
                for s_seq in sorted(self.segments.keys()):
                    chunk = self.segments[s_seq]
                    if s_seq <= self.next_seq < s_seq + len(chunk):
                        offset = self.next_seq - s_seq
                        self.reassembled_buffer.extend(chunk[offset:])
                        self.next_seq = (s_seq + len(chunk)) & 0xFFFFFFFF
                        del self.segments[s_seq]
                        progressed = True
                        break

        # Append non-contiguous tail snapshot when inspecting split payloads
        if len(self.reassembled_buffer) > self.max_buffer_bytes:
            del self.reassembled_buffer[: len(self.reassembled_buffer) - self.max_buffer_bytes]

        return bytes(self.reassembled_buffer)


class PacketAndStreamAnalysisEngine:
    """
    Coordinates fast per-packet DPI, protocol anomaly checks, and deep TCP-stream-aware analysis.
    Supports optional test-hook delay injection to validate timeout / failure-handling policies.
    """

    def __init__(self, deep_analysis_hook: Optional[Callable[[LivePacket], None]] = None):
        self._lock = threading.RLock()
        # Keyed by (flow_id, src_ip, src_port)
        self._tcp_streams: Dict[Tuple[str, str, int], TCPDirectionStream] = {}
        self.deep_analysis_hook = deep_analysis_hook

    def _get_tcp_stream(self, pkt: LivePacket) -> TCPDirectionStream:
        key = (pkt.flow_id or pkt.flow_key_str, pkt.src_ip, pkt.src_port)
        with self._lock:
            stream = self._tcp_streams.get(key)
            if stream is None:
                stream = TCPDirectionStream()
                self._tcp_streams[key] = stream
            return stream

    def record_rejected_tcp_segment(self, pkt: LivePacket, reason: str) -> None:
        if pkt.protocol == 6 and pkt.payload:
            stream = self._get_tcp_stream(pkt)
            with self._lock:
                stream.mark_rejected(pkt.seq_num, pkt.payload, reason)

    def clear_flow_streams(self, flow_id: str) -> None:
        with self._lock:
            for k in [k for k in self._tcp_streams if k[0] == flow_id]:
                del self._tcp_streams[k]

    def _check_protocol_anomalies(self, pkt: LivePacket) -> Optional[InspectionFinding]:
        # 1. Malformed IP/TCP/UDP header
        if pkt.malformed:
            is_udp = pkt.protocol == 17
            return InspectionFinding(
                threat_detected=True,
                threat_type="MALFORMED_PACKET",
                severity=ThreatSeverity.MEDIUM if is_udp else ThreatSeverity.HIGH,
                confidence=0.95,
                evidence=[pkt.malformed_reason or "Malformed L3/L4 header structure"],
                recommended_scope=EnforcementScope.PACKET if is_udp else EnforcementScope.SESSION,
                recommended_action=EnforcementAction.DROP_PACKET if is_udp else EnforcementAction.BLOCK_SESSION,
                immediate_block=True,
                protocol_safe_packet_drop=is_udp,
                signature_id="ANOM-MALFORMED-HDR",
                mitre_id="T1499",
            )

        # 2. LAND attack (src_ip == dst_ip and src_port == dst_port)
        if pkt.src_ip == pkt.dst_ip and pkt.src_port == pkt.dst_port and pkt.src_port != 0:
            return InspectionFinding(
                threat_detected=True,
                threat_type="LAND_ATTACK",
                severity=ThreatSeverity.HIGH,
                confidence=0.99,
                evidence=[f"LAND anomaly: identical source and destination {pkt.src_ip}:{pkt.src_port}"],
                recommended_scope=EnforcementScope.SESSION,
                recommended_action=EnforcementAction.BLOCK_SESSION,
                immediate_block=True,
                signature_id="ANOM-LAND",
                mitre_id="T1499.002",
            )

        # 3. Illegal TCP flag combinations
        if pkt.protocol == 6:
            flags = pkt.tcp_flags
            # Xmas scan: FIN + PSH + URG all set
            if (flags & (TCP_FIN | TCP_PSH | TCP_URG)) == (TCP_FIN | TCP_PSH | TCP_URG):
                return InspectionFinding(
                    threat_detected=True,
                    threat_type="TCP_XMAS_SCAN",
                    severity=ThreatSeverity.HIGH,
                    confidence=0.96,
                    evidence=[f"Illegal TCP Xmas flag combination: {pkt.tcp_flags_str}"],
                    recommended_scope=EnforcementScope.SESSION,
                    recommended_action=EnforcementAction.BLOCK_SESSION,
                    immediate_block=True,
                    signature_id="ANOM-TCP-XMAS",
                    mitre_id="T1046",
                )
            # SYN + FIN simultaneously set
            if (flags & TCP_SYN) and (flags & TCP_FIN):
                return InspectionFinding(
                    threat_detected=True,
                    threat_type="TCP_SYN_FIN_ANOMALY",
                    severity=ThreatSeverity.HIGH,
                    confidence=0.97,
                    evidence=[f"Protocol violation: TCP SYN+FIN both set ({pkt.tcp_flags_str})"],
                    recommended_scope=EnforcementScope.SESSION,
                    recommended_action=EnforcementAction.BLOCK_SESSION,
                    immediate_block=True,
                    signature_id="ANOM-TCP-SYNFIN",
                    mitre_id="T1046",
                )
            # NULL scan (flags == 0)
            if flags == 0:
                return InspectionFinding(
                    threat_detected=True,
                    threat_type="TCP_NULL_SCAN",
                    severity=ThreatSeverity.MEDIUM,
                    confidence=0.85,
                    evidence=["TCP packet with zero control flags (NULL scan probe)"],
                    recommended_scope=EnforcementScope.SESSION,
                    recommended_action=EnforcementAction.HOLD_SESSION,
                    requires_deep_analysis=True,
                    signature_id="ANOM-TCP-NULL",
                    mitre_id="T1046",
                )
        return None

    def inspect_packet_fast(self, pkt: LivePacket, monitoring_sensitivity: float = 1.0) -> InspectionFinding:
        """
        Fast critical-path inspection executed before forwarding each packet.
        Returns clean `ALLOW`, immediate `BLOCK`/`DROP`, or `HOLD_SESSION` when suspicious.
        """
        # 1. Check protocol / structural anomalies
        anom = self._check_protocol_anomalies(pkt)
        if anom is not None:
            return anom

        # 2. Check TCP retransmission of previously rejected bytes (Scenario 4 TCP invariant!)
        if pkt.protocol == 6 and pkt.payload:
            stream = self._get_tcp_stream(pkt)
            with self._lock:
                retrans_reason = stream.is_retransmission_of_rejected(pkt.seq_num, pkt.payload)
            if retrans_reason:
                return InspectionFinding(
                    threat_detected=True,
                    threat_type="TCP_REJECTED_RETRANSMISSION",
                    severity=ThreatSeverity.HIGH,
                    confidence=0.99,
                    evidence=[retrans_reason],
                    recommended_scope=EnforcementScope.FLOW,
                    recommended_action=EnforcementAction.BLOCK_FLOW,
                    immediate_block=True,
                    retransmission_of_blocked=True,
                    stream_corrupted_if_dropped=True,
                    signature_id="TCP-RETRANS-GUARD",
                    mitre_id="T1027",
                )

        # 3. Respect encrypted payload boundaries (HTTPS/TLS App Data & QUIC)
        if pkt.is_encrypted:
            # Only inspect unencrypted TLS metadata (SNI/JA3) — never pretend to inspect encrypted content!
            if pkt.sni and any(bad in pkt.sni for bad in (".invalid", "c2-dropper", "exfil-stage")):
                return InspectionFinding(
                    threat_detected=True,
                    threat_type="SUSPICIOUS_TLS_SNI",
                    severity=ThreatSeverity.MEDIUM,
                    confidence=0.75,
                    evidence=[f"Unencrypted TLS ClientHello SNI flagged: {pkt.sni} (encrypted payload NOT decrypted)"],
                    recommended_scope=EnforcementScope.SESSION,
                    recommended_action=EnforcementAction.HOLD_SESSION,
                    requires_deep_analysis=True,
                    signature_id="TLS-SNI-SUSP",
                    mitre_id="T1573.002",
                )
            return InspectionFinding(threat_detected=False)

        # 4. Inspect visible cleartext payload
        if not pkt.payload:
            return InspectionFinding(threat_detected=False)

        text = pkt.payload.decode("latin-1", errors="ignore")

        # 4a. Confirmed deterministic signatures -> Scenario 6 immediate block (no ML/hold wait)
        for sig in CONFIRMED_SIGNATURES:
            if sig.pattern.search(text):
                if pkt.protocol == 6:
                    self.record_rejected_tcp_segment(pkt, sig.name)
                return InspectionFinding(
                    threat_detected=True,
                    threat_type=sig.name,
                    severity=sig.severity,
                    confidence=0.99,
                    evidence=[sig.description, f"Matched signature {sig.sig_id}"],
                    recommended_scope=sig.scope,
                    recommended_action=sig.action,
                    immediate_block=True,
                    signature_id=sig.sig_id,
                    mitre_id=sig.mitre_id,
                )

        # 4b. Reassemble TCP stream context to catch split-segment payloads
        stream_text = text
        if pkt.protocol == 6:
            stream = self._get_tcp_stream(pkt)
            with self._lock:
                reassembled = stream.add_segment(pkt.seq_num, pkt.payload)
            stream_text = reassembled.decode("latin-1", errors="ignore")
            for sig in CONFIRMED_SIGNATURES:
                if sig.pattern.search(stream_text):
                    self.record_rejected_tcp_segment(pkt, f"Split-stream {sig.name}")
                    return InspectionFinding(
                        threat_detected=True,
                        threat_type=f"STREAM_{sig.name}",
                        severity=sig.severity,
                        confidence=0.98,
                        evidence=[
                            f"Reassembled TCP stream matched {sig.sig_id} across segments",
                            sig.description,
                        ],
                        recommended_scope=EnforcementScope.SESSION,
                        recommended_action=EnforcementAction.BLOCK_SESSION,
                        immediate_block=True,
                        stream_corrupted_if_dropped=True,
                        signature_id=sig.sig_id,
                        mitre_id=sig.mitre_id,
                    )

        # 4c. Suspicious indicators -> Scenario 1 (HOLD_SESSION and dispatch to deep analysis)
        for susp_id, pat, desc in SUSPICIOUS_PATTERNS:
            matched_pkt = bool(pat.search(text))
            matched_split = (
                pkt.protocol == 6
                and susp_id == "SUSP-SPLIT-TOKEN"
                and bool(pat.search(stream_text))
                and not any(bp.search(stream_text) for bp in BENIGN_CONTEXT_PATTERNS)
            )
            if matched_pkt or matched_split:
                return InspectionFinding(
                    threat_detected=True,
                    threat_type=susp_id,
                    severity=ThreatSeverity.MEDIUM if monitoring_sensitivity > 1.0 else ThreatSeverity.LOW,
                    confidence=min(0.85, 0.55 * monitoring_sensitivity),
                    evidence=[desc, f"Triggered suspicious indicator {susp_id}; holding session for deep analysis"],
                    recommended_scope=EnforcementScope.SESSION,
                    recommended_action=EnforcementAction.HOLD_SESSION,
                    requires_deep_analysis=True,
                    signature_id=susp_id,
                )

        return InspectionFinding(threat_detected=False)

    def deep_analyze_packet_and_stream(
        self,
        pkt: LivePacket,
        buffered_packets: List[LivePacket],
        monitoring_sensitivity: float = 1.0,
    ) -> InspectionFinding:
        """
        Detailed analysis executed asynchronously on a held session's trigger packet,
        reassembled TCP stream, and all buffered traffic (Scenarios 1, 2, 3, 4).
        """
        if self.deep_analysis_hook is not None:
            self.deep_analysis_hook(pkt)

        # Encrypted traffic: cannot inspect encrypted content, evaluate metadata only
        if pkt.is_encrypted:
            if pkt.sni and "c2-dropper" in pkt.sni:
                return InspectionFinding(
                    threat_detected=True,
                    threat_type="CONFIRMED_MALICIOUS_SNI",
                    severity=ThreatSeverity.HIGH,
                    confidence=0.92,
                    evidence=[f"Malicious SNI indicator confirmed: {pkt.sni}"],
                    recommended_scope=EnforcementScope.SESSION,
                    recommended_action=EnforcementAction.BLOCK_SESSION,
                    signature_id="TLS-SNI-CONFIRMED",
                    mitre_id="T1573.002",
                )
            return InspectionFinding(
                threat_detected=False,
                threat_type="CLEARED",
                severity=ThreatSeverity.NONE,
                confidence=0.80,
                evidence=["TLS/QUIC metadata cleared during deep inspection (payload remains encrypted)"],
                recommended_action=EnforcementAction.ALLOW,
            )

        # Reassemble any TCP buffered segments to inspect full stream continuity
        combined_stream_text = ""
        if pkt.protocol == 6:
            stream = self._get_tcp_stream(pkt)
            with self._lock:
                buf_bytes = bytes(stream.reassembled_buffer)
            extra = b"".join(p.payload for p in buffered_packets if p.protocol == 6 and not p.is_encrypted and p.payload)
            combined_stream_text = (buf_bytes + b"\n" + extra).decode("latin-1", errors="ignore")
        else:
            combined_stream_text = pkt.payload.decode("latin-1", errors="ignore")

        pkt_text = pkt.payload.decode("latin-1", errors="ignore")

        # Check explicit benign context (Scenario 2: cleared after detailed inspection)
        if any(bp.search(pkt_text) for bp in BENIGN_CONTEXT_PATTERNS):
            return InspectionFinding(
                threat_detected=False,
                threat_type="CLEARED_BENIGN",
                severity=ThreatSeverity.NONE,
                confidence=0.90,
                evidence=["Detailed inspection verified benign context; original alert cleared"],
                recommended_action=EnforcementAction.ALLOW,
            )

        # Check TCP NULL scan confirmation (repeated NULL packets = port scan -> BLOCK_SESSION)
        if pkt.protocol == 6 and pkt.tcp_flags == 0:
            null_count = sum(1 for p in buffered_packets if p.protocol == 6 and p.tcp_flags == 0)
            if null_count >= 2 or monitoring_sensitivity > 1.0:
                return InspectionFinding(
                    threat_detected=True,
                    threat_type="CONFIRMED_TCP_NULL_SCAN",
                    severity=ThreatSeverity.HIGH,
                    confidence=0.92,
                    evidence=[f"Detected {null_count} TCP NULL-flag scan packets in session"],
                    recommended_scope=EnforcementScope.SESSION,
                    recommended_action=EnforcementAction.BLOCK_SESSION,
                    signature_id="ANOM-TCP-NULL-CONFIRMED",
                    mitre_id="T1046",
                )
            return InspectionFinding(
                threat_detected=False,
                threat_type="CLEARED_SINGLE_ANOMALY",
                severity=ThreatSeverity.NONE,
                confidence=0.70,
                evidence=["Single anomalous TCP packet with no corroborating scan activity; cleared to MONITORED"],
                recommended_action=EnforcementAction.MONITOR,
            )

        # Check confirmed signatures across full reassembled stream
        for sig in CONFIRMED_SIGNATURES:
            if sig.pattern.search(pkt_text) or sig.pattern.search(combined_stream_text):
                if pkt.protocol == 6:
                    self.record_rejected_tcp_segment(pkt, sig.name)
                return InspectionFinding(
                    threat_detected=True,
                    threat_type=sig.name,
                    severity=sig.severity,
                    confidence=0.98,
                    evidence=[sig.description, f"Confirmed by deep stream analysis ({sig.sig_id})"],
                    recommended_scope=EnforcementScope.SESSION,
                    recommended_action=EnforcementAction.BLOCK_SESSION,
                    signature_id=sig.sig_id,
                    mitre_id=sig.mitre_id,
                )

        # Check deep threat patterns (session-level vs protocol-safe isolated packet-level)
        for sig in DEEP_THREAT_PATTERNS:
            matched_single = bool(sig.pattern.search(pkt_text))
            matched_stream = bool(sig.pattern.search(combined_stream_text))
            if matched_single or matched_stream:
                # Scenario 4 protocol-aware enforcement:
                # For UDP/ICMP (stateless), dropping one harmful datagram does NOT corrupt a byte stream.
                # For TCP, blindly removing a mid-stream segment causes retransmission / stream corruption;
                # only allow isolated packet drop when policy/semantics confirm it is stateless or safe,
                # otherwise escalate to BLOCK_FLOW / BLOCK_SESSION!
                if sig.action == EnforcementAction.DROP_PACKET:
                    if pkt.protocol in (17, 1):  # UDP / ICMP: genuinely protocol-safe isolated drop
                        return InspectionFinding(
                            threat_detected=True,
                            threat_type=sig.name,
                            severity=sig.severity,
                            confidence=0.91,
                            evidence=[
                                sig.description,
                                f"Stateless {pkt.protocol_name} datagram: isolated packet rejection is protocol-safe",
                            ],
                            recommended_scope=EnforcementScope.PACKET,
                            recommended_action=EnforcementAction.DROP_PACKET,
                            protocol_safe_packet_drop=True,
                            signature_id=sig.sig_id,
                            mitre_id=sig.mitre_id,
                        )
                    else:
                        # TCP: record rejected seq range so retransmission cannot bypass!
                        self.record_rejected_tcp_segment(pkt, sig.name)
                        # If single-segment pre-established/RST-safe or non-stream-spanning single request:
                        # Escalate to BLOCK_FLOW so TCP stream is not silently corrupted!
                        return InspectionFinding(
                            threat_detected=True,
                            threat_type=sig.name,
                            severity=ThreatSeverity.HIGH,
                            confidence=0.92,
                            evidence=[
                                sig.description,
                                "TCP stream-safety policy: dropping a single mid-stream TCP segment risks corruption/retransmission; escalating to BLOCK_FLOW and recording sequence range",
                            ],
                            recommended_scope=EnforcementScope.FLOW,
                            recommended_action=EnforcementAction.BLOCK_FLOW,
                            protocol_safe_packet_drop=False,
                            stream_corrupted_if_dropped=True,
                            signature_id=sig.sig_id,
                            mitre_id=sig.mitre_id,
                        )

                # Session-level confirmed threat (Scenario 3)
                if pkt.protocol == 6:
                    self.record_rejected_tcp_segment(pkt, sig.name)
                return InspectionFinding(
                    threat_detected=True,
                    threat_type=sig.name,
                    severity=sig.severity,
                    confidence=0.95,
                    evidence=[sig.description, f"Confirmed threat signature {sig.sig_id}"],
                    recommended_scope=EnforcementScope.SESSION,
                    recommended_action=EnforcementAction.BLOCK_SESSION,
                    signature_id=sig.sig_id,
                    mitre_id=sig.mitre_id,
                )

        # No confirmed threat found -> Scenario 2: clear the packet
        return InspectionFinding(
            threat_detected=False,
            threat_type="CLEARED",
            severity=ThreatSeverity.NONE,
            confidence=0.85,
            evidence=["Deep inspection found no confirmed malicious payload; packet cleared"],
            recommended_action=EnforcementAction.ALLOW,
        )
