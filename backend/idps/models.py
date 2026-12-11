"""
backend/idps/models.py
=============================================================================
Core data structures, enumerations, explicit session state machine, and
configuration models for the Real-Time Stateful DPI & IDPS engine.
=============================================================================
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


class OperationMode(str, Enum):
    """Explicit operational modes distinguishing passive observation, simulation/replay, and OS inline enforcement."""

    PASSIVE_MONITORING = "PASSIVE_MONITORING"
    SIMULATION_REPLAY = "SIMULATION_REPLAY"
    REAL_INLINE_PREVENTION = "REAL_INLINE_PREVENTION"
    # Backwards-compatible aliases preserved for existing tests/API clients
    INLINE_PREVENTION = "INLINE_PREVENTION"
    PCAP_REPLAY = "PCAP_REPLAY"


class SessionState(str, Enum):
    """Explicit lifecycle states for a stateful behavioral network session."""

    ACTIVE = "ACTIVE"
    SUSPICIOUS = "SUSPICIOUS"
    HELD = "HELD"
    UNDER_ANALYSIS = "UNDER_ANALYSIS"
    MONITORED = "MONITORED"
    BLOCKED = "BLOCKED"
    EXPIRED = "EXPIRED"
    CLOSED = "CLOSED"


# Strict allowed state transition graph to prevent inconsistent concurrent transitions.
ALLOWED_SESSION_TRANSITIONS: Dict[SessionState, Set[SessionState]] = {
    SessionState.ACTIVE: {
        SessionState.SUSPICIOUS,
        SessionState.HELD,
        SessionState.MONITORED,
        SessionState.BLOCKED,
        SessionState.EXPIRED,
        SessionState.CLOSED,
    },
    SessionState.SUSPICIOUS: {
        SessionState.HELD,
        SessionState.UNDER_ANALYSIS,
        SessionState.MONITORED,
        SessionState.BLOCKED,
        SessionState.ACTIVE,
        SessionState.EXPIRED,
        SessionState.CLOSED,
    },
    SessionState.HELD: {
        SessionState.UNDER_ANALYSIS,
        SessionState.MONITORED,
        SessionState.BLOCKED,
        SessionState.ACTIVE,
        SessionState.EXPIRED,
        SessionState.CLOSED,
    },
    SessionState.UNDER_ANALYSIS: {
        SessionState.MONITORED,
        SessionState.BLOCKED,
        SessionState.ACTIVE,
        SessionState.HELD,
        SessionState.EXPIRED,
        SessionState.CLOSED,
    },
    SessionState.MONITORED: {
        SessionState.ACTIVE,
        SessionState.SUSPICIOUS,
        SessionState.HELD,
        SessionState.BLOCKED,
        SessionState.EXPIRED,
        SessionState.CLOSED,
    },
    SessionState.BLOCKED: {
        # Administrative unblock transitions to MONITORED (never restores already-killed TCP flows)
        SessionState.MONITORED,
        SessionState.EXPIRED,
        SessionState.CLOSED,
    },
    SessionState.EXPIRED: {
        SessionState.CLOSED,
    },
    SessionState.CLOSED: set(),
}


class EnforcementAction(str, Enum):
    """Structured enforcement verdicts returned by detection & decision engines."""

    ALLOW = "ALLOW"
    HOLD_SESSION = "HOLD_SESSION"
    DROP_PACKET = "DROP_PACKET"
    BLOCK_FLOW = "BLOCK_FLOW"
    BLOCK_SESSION = "BLOCK_SESSION"
    BLOCK_CLIENT = "BLOCK_CLIENT"
    RATE_LIMIT = "RATE_LIMIT"
    MONITOR = "MONITOR"
    ESCALATE_FOR_REVIEW = "ESCALATE_FOR_REVIEW"


class EnforcementScope(str, Enum):
    """Granularity of a detection finding or enforcement action."""

    PACKET = "PACKET"
    FLOW = "FLOW"
    SESSION = "SESSION"
    CLIENT = "CLIENT"


class PacketDisposition(str, Enum):
    """Tracks the exact lifecycle state & final enforcement outcome of every observed packet."""

    OBSERVED = "OBSERVED"
    INSPECTING = "INSPECTING"
    HELD = "HELD"
    BUFFERED = "BUFFERED"
    RELEASED = "RELEASED"
    FORWARDED = "FORWARDED"
    DROPPED = "DROPPED"
    REJECTED = "REJECTED"
    REJECTED_BLOCKED = "REJECTED_BLOCKED"
    FORWARD_FAILED = "FORWARD_FAILED"
    ENFORCEMENT_FAILED = "ENFORCEMENT_FAILED"
    PASSIVE_ALERT_ONLY = "PASSIVE_ALERT_ONLY"


class FailurePolicy(str, Enum):
    """Behavior on analysis timeout, unavailable engine, or buffer exhaustion."""

    FAIL_OPEN = "FAIL_OPEN"
    FAIL_CLOSED = "FAIL_CLOSED"


class ThreatSeverity(str, Enum):
    """Standardized SOC threat severity tiers."""

    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


SEVERITY_RANK: Dict[ThreatSeverity, int] = {
    ThreatSeverity.NONE: 0,
    ThreatSeverity.LOW: 1,
    ThreatSeverity.MEDIUM: 2,
    ThreatSeverity.HIGH: 3,
    ThreatSeverity.CRITICAL: 4,
}


class AuthorizationStatus(str, Enum):
    """Distinguishes observed automation category from organizational authorization."""

    AUTHORIZED = "AUTHORIZED"
    UNAUTHORIZED = "UNAUTHORIZED"
    UNKNOWN = "UNKNOWN"
    ALLOWLISTED = "ALLOWLISTED"
    PROHIBITED = "PROHIBITED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class AutomationPolicyAction(str, Enum):
    """Administrator-configurable automation handling policies."""

    ALLOW = "ALLOW"
    MONITOR = "MONITOR"
    ESCALATE_FOR_REVIEW = "ESCALATE_FOR_REVIEW"
    BLOCK_SESSION = "BLOCK_SESSION"
    RATE_LIMIT = "RATE_LIMIT"


@dataclass
class LivePacket:
    """Rich real-time packet representation extending ParsedPacket with L3/L4/DPI metadata."""

    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int  # 6=TCP, 17=UDP, 1=ICMP
    length: int
    packet_id: str = field(default_factory=lambda: f"PKT-{uuid.uuid4().hex[:10]}")
    protocol_name: str = "TCP"
    direction: str = "OUTBOUND"  # OUTBOUND | INBOUND | INTERNAL
    tcp_flags: int = 0
    tcp_flags_str: str = ""
    seq_num: int = 0
    ack_num: int = 0
    tcp_window: int = 0
    ttl: int = 64
    ip_id: int = 0
    payload: bytes = b""
    raw_bytes: bytes = b""
    sni: Optional[str] = None
    ja3: Optional[str] = None
    is_tls: bool = False
    is_quic: bool = False
    is_dns: bool = False
    is_encrypted: bool = False
    malformed: bool = False
    malformed_reason: Optional[str] = None
    # Mandatory observation & interception metadata
    observation_id: str = field(default_factory=lambda: f"OBS-{uuid.uuid4().hex[:12].upper()}")
    acquisition_source: str = "direct"
    operating_mode: str = "INLINE_PREVENTION"
    parsing_status: str = "PARSED"  # PARSED | MALFORMED | DECODE_FAILED
    parsing_error: Optional[str] = None
    raw_pcap_file: str = ""
    raw_pcap_offset: int = 0
    raw_pcap_length: int = 0
    initial_inspection_result: str = "PENDING"  # NORMAL | SUSPICIOUS | CONFIRMED_THREAT | BLOCKED_EARLY
    matched_rule_id: str = ""
    incident_id: str = ""
    enforcement_timestamp: Optional[float] = None
    processing_latency_ms: float = 0.0
    held_since: Optional[float] = None
    hold_duration_ms: float = 0.0
    real_enforcement_capable: bool = False
    # Actual OS interception handle (e.g., pydivert.Packet) when intercepted inline via WinDivert
    intercept_handle: Any = field(default=None, repr=False)
    # Assigned during pipeline routing
    flow_id: Optional[str] = None
    session_id: Optional[str] = None
    session_hint: Optional[str] = None
    disposition: PacketDisposition = PacketDisposition.OBSERVED
    disposition_reason: str = ""
    received_at: float = field(default_factory=time.perf_counter)

    @property
    def canonical_flow_tuple(self) -> Tuple[Tuple[str, int], Tuple[str, int], int]:
        """Bidirectional 5-tuple canonical key matching backend/pcap_parser.py."""
        ep1 = (self.src_ip, self.src_port)
        ep2 = (self.dst_ip, self.dst_port)
        if ep1 <= ep2:
            return (ep1, ep2, self.protocol)
        return (ep2, ep1, self.protocol)

    @property
    def flow_key_str(self) -> str:
        (ip1, p1), (ip2, p2), proto = self.canonical_flow_tuple
        proto_lbl = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto, str(proto))
        return f"{proto_lbl}:{ip1}:{p1}<->{ip2}:{p2}"

    def to_metadata_dict(self) -> Dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "packet_id": self.packet_id,
            "timestamp": round(self.timestamp, 6),
            "acquisition_source": self.acquisition_source,
            "operating_mode": self.operating_mode,
            "raw_pcap_file": self.raw_pcap_file,
            "raw_pcap_offset": self.raw_pcap_offset,
            "raw_pcap_length": self.raw_pcap_length,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol_name,
            "length": self.length,
            "direction": self.direction,
            "tcp_flags": self.tcp_flags_str,
            "seq_num": self.seq_num,
            "sni": self.sni or "",
            "ja3": self.ja3 or "",
            "is_tls": self.is_tls,
            "is_encrypted": self.is_encrypted,
            "malformed": self.malformed,
            "parsing_status": self.parsing_status,
            "parsing_error": self.parsing_error or "",
            "initial_inspection_result": self.initial_inspection_result,
            "flow_id": self.flow_id or "",
            "session_id": self.session_id or "",
            "disposition": self.disposition.value,
            "final_outcome": self.disposition.value,
            "matched_rule_id": self.matched_rule_id,
            "incident_id": self.incident_id,
            "disposition_reason": self.disposition_reason,
            "enforcement_timestamp": self.enforcement_timestamp,
            "processing_latency_ms": round(float(self.processing_latency_ms), 4),
            "hold_duration_ms": round(float(self.hold_duration_ms), 3),
            "real_enforcement_capable": bool(self.real_enforcement_capable),
        }


@dataclass
class InspectionFinding:
    """Structured result emitted by the Packet & Stream Analysis Engine."""

    threat_detected: bool
    threat_type: str = "NONE"
    severity: ThreatSeverity = ThreatSeverity.NONE
    confidence: float = 0.0
    evidence: List[str] = field(default_factory=list)
    recommended_scope: EnforcementScope = EnforcementScope.PACKET
    recommended_action: EnforcementAction = EnforcementAction.ALLOW
    immediate_block: bool = False
    requires_deep_analysis: bool = False
    protocol_safe_packet_drop: bool = False
    signature_id: Optional[str] = None
    mitre_id: Optional[str] = None
    stream_corrupted_if_dropped: bool = False
    retransmission_of_blocked: bool = False
    engine_name: str = "PacketStreamInspector"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "threat_detected": self.threat_detected,
            "threat_type": self.threat_type,
            "severity": self.severity.value,
            "confidence": round(float(self.confidence), 4),
            "evidence": list(self.evidence),
            "recommended_scope": self.recommended_scope.value,
            "recommended_action": self.recommended_action.value,
            "immediate_block": self.immediate_block,
            "requires_deep_analysis": self.requires_deep_analysis,
            "protocol_safe_packet_drop": self.protocol_safe_packet_drop,
            "signature_id": self.signature_id,
            "mitre_id": self.mitre_id,
            "retransmission_of_blocked": self.retransmission_of_blocked,
            "engine_name": self.engine_name,
        }


@dataclass
class ThreatDecision:
    """Final enforcement verdict produced by the Threat Assessment & Decision Engine."""

    action: EnforcementAction
    scope: EnforcementScope
    severity: ThreatSeverity
    confidence: float
    reason: str
    origin_engine: str
    evidence: List[str] = field(default_factory=list)
    rule_id: Optional[str] = None
    signature_id: Optional[str] = None
    mitre_id: Optional[str] = None
    decision_source: str = "RULE"  # RULE | SIGNATURE | PACKET_ANOMALY | ML_BEHAVIORAL | ANALYST | TIMEOUT
    timestamp: float = field(default_factory=time.time)
    session_id: Optional[str] = None
    flow_id: Optional[str] = None
    packet_id: Optional[str] = None
    block_duration_sec: Optional[int] = None
    uncertainty_notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action.value,
            "scope": self.scope.value,
            "severity": self.severity.value,
            "confidence": round(float(self.confidence), 4),
            "reason": self.reason,
            "origin_engine": self.origin_engine,
            "evidence": list(self.evidence),
            "rule_id": self.rule_id,
            "signature_id": self.signature_id,
            "mitre_id": self.mitre_id,
            "decision_source": self.decision_source,
            "timestamp": round(self.timestamp, 3),
            "session_id": self.session_id,
            "flow_id": self.flow_id,
            "packet_id": self.packet_id,
            "block_duration_sec": self.block_duration_sec,
            "uncertainty_notes": self.uncertainty_notes,
        }


@dataclass
class SecurityRule:
    """Administrator-defined deterministic rule evaluated by the Rule Engine."""

    rule_id: str
    name: str
    description: str = ""
    conditions: Dict[str, Any] = field(default_factory=dict)
    action: EnforcementAction = EnforcementAction.BLOCK_SESSION
    scope: EnforcementScope = EnforcementScope.SESSION
    priority: int = 100  # Lower number = higher priority
    enabled: bool = True
    created_at: float = field(default_factory=time.time)
    expires_at: Optional[float] = None
    created_by: str = "admin"
    match_count: int = 0
    last_triggered_at: Optional[float] = None
    block_duration_sec: int = 600
    mitre_id: Optional[str] = None

    def is_active(self, now: Optional[float] = None) -> bool:
        if not self.enabled:
            return False
        ts = now if now is not None else time.time()
        if self.expires_at is not None and ts >= self.expires_at:
            return False
        return True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "conditions": dict(self.conditions),
            "action": self.action.value,
            "scope": self.scope.value,
            "priority": self.priority,
            "enabled": self.enabled,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "created_by": self.created_by,
            "match_count": self.match_count,
            "last_triggered_at": self.last_triggered_at,
            "block_duration_sec": self.block_duration_sec,
            "mitre_id": self.mitre_id,
        }


@dataclass
class AutomationPolicy:
    """Policy governing Human, Bot, AI-Agent, and Uncertain behavioral classifications."""

    human_action: AutomationPolicyAction = AutomationPolicyAction.ALLOW
    unauthorized_bot_action: AutomationPolicyAction = AutomationPolicyAction.BLOCK_SESSION
    authorized_bot_action: AutomationPolicyAction = AutomationPolicyAction.ALLOW
    unauthorized_agent_action: AutomationPolicyAction = AutomationPolicyAction.BLOCK_SESSION
    authorized_agent_action: AutomationPolicyAction = AutomationPolicyAction.ALLOW
    uncertain_action: AutomationPolicyAction = AutomationPolicyAction.ESCALATE_FOR_REVIEW
    min_confidence_for_enforcement: float = 0.72
    uncertainty_threshold: float = 0.65
    min_flows_for_classification: int = 2
    min_packets_for_classification: int = 4
    authorized_bot_ips: Set[str] = field(default_factory=set)
    authorized_agent_ips: Set[str] = field(default_factory=set)
    authorized_snis: Set[str] = field(default_factory=set)
    authorized_ja3s: Set[str] = field(default_factory=set)
    block_duration_sec: int = 600

    def to_dict(self) -> Dict[str, Any]:
        return {
            "human_action": self.human_action.value,
            "unauthorized_bot_action": self.unauthorized_bot_action.value,
            "authorized_bot_action": self.authorized_bot_action.value,
            "unauthorized_agent_action": self.unauthorized_agent_action.value,
            "authorized_agent_action": self.authorized_agent_action.value,
            "uncertain_action": self.uncertain_action.value,
            "min_confidence_for_enforcement": self.min_confidence_for_enforcement,
            "uncertainty_threshold": self.uncertainty_threshold,
            "min_flows_for_classification": self.min_flows_for_classification,
            "min_packets_for_classification": self.min_packets_for_classification,
            "authorized_bot_ips": sorted(self.authorized_bot_ips),
            "authorized_agent_ips": sorted(self.authorized_agent_ips),
            "authorized_snis": sorted(self.authorized_snis),
            "authorized_ja3s": sorted(self.authorized_ja3s),
            "block_duration_sec": self.block_duration_sec,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AutomationPolicy":
        return cls(
            human_action=AutomationPolicyAction(data.get("human_action", "ALLOW")),
            unauthorized_bot_action=AutomationPolicyAction(data.get("unauthorized_bot_action", "BLOCK_SESSION")),
            authorized_bot_action=AutomationPolicyAction(data.get("authorized_bot_action", "ALLOW")),
            unauthorized_agent_action=AutomationPolicyAction(data.get("unauthorized_agent_action", "BLOCK_SESSION")),
            authorized_agent_action=AutomationPolicyAction(data.get("authorized_agent_action", "ALLOW")),
            uncertain_action=AutomationPolicyAction(data.get("uncertain_action", "ESCALATE_FOR_REVIEW")),
            min_confidence_for_enforcement=float(data.get("min_confidence_for_enforcement", 0.72)),
            uncertainty_threshold=float(data.get("uncertainty_threshold", 0.65)),
            min_flows_for_classification=int(data.get("min_flows_for_classification", 2)),
            min_packets_for_classification=int(data.get("min_packets_for_classification", 4)),
            authorized_bot_ips=set(data.get("authorized_bot_ips", [])),
            authorized_agent_ips=set(data.get("authorized_agent_ips", [])),
            authorized_snis=set(data.get("authorized_snis", [])),
            authorized_ja3s=set(data.get("authorized_ja3s", [])),
            block_duration_sec=int(data.get("block_duration_sec", 600)),
        )


@dataclass
class BufferConfig:
    """Safeguard limits and failure-handling settings for selective session buffering."""

    max_packets_per_session: int = 256
    max_bytes_per_session: int = 2 * 1024 * 1024  # 2 MB
    max_total_buffer_bytes: int = 32 * 1024 * 1024  # 32 MB
    max_simultaneously_held_sessions: int = 64
    max_hold_duration_sec: float = 5.0
    max_analysis_duration_sec: float = 3.0
    session_inactivity_timeout_sec: float = 120.0
    monitored_duration_sec: float = 60.0
    default_block_duration_sec: int = 600
    timeout_failure_policy: FailurePolicy = FailurePolicy.FAIL_CLOSED
    overflow_failure_policy: FailurePolicy = FailurePolicy.FAIL_CLOSED
    engine_unavailable_policy: FailurePolicy = FailurePolicy.FAIL_OPEN

    def to_dict(self) -> Dict[str, Any]:
        return {
            "max_packets_per_session": self.max_packets_per_session,
            "max_bytes_per_session": self.max_bytes_per_session,
            "max_total_buffer_bytes": self.max_total_buffer_bytes,
            "max_simultaneously_held_sessions": self.max_simultaneously_held_sessions,
            "max_hold_duration_sec": self.max_hold_duration_sec,
            "max_analysis_duration_sec": self.max_analysis_duration_sec,
            "session_inactivity_timeout_sec": self.session_inactivity_timeout_sec,
            "monitored_duration_sec": self.monitored_duration_sec,
            "default_block_duration_sec": self.default_block_duration_sec,
            "timeout_failure_policy": self.timeout_failure_policy.value,
            "overflow_failure_policy": self.overflow_failure_policy.value,
            "engine_unavailable_policy": self.engine_unavailable_policy.value,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "BufferConfig":
        return cls(
            max_packets_per_session=int(data.get("max_packets_per_session", 256)),
            max_bytes_per_session=int(data.get("max_bytes_per_session", 2 * 1024 * 1024)),
            max_total_buffer_bytes=int(data.get("max_total_buffer_bytes", 32 * 1024 * 1024)),
            max_simultaneously_held_sessions=int(data.get("max_simultaneously_held_sessions", 64)),
            max_hold_duration_sec=float(data.get("max_hold_duration_sec", 5.0)),
            max_analysis_duration_sec=float(data.get("max_analysis_duration_sec", 3.0)),
            session_inactivity_timeout_sec=float(data.get("session_inactivity_timeout_sec", 120.0)),
            monitored_duration_sec=float(data.get("monitored_duration_sec", 60.0)),
            default_block_duration_sec=int(data.get("default_block_duration_sec", 600)),
            timeout_failure_policy=FailurePolicy(data.get("timeout_failure_policy", "FAIL_CLOSED")),
            overflow_failure_policy=FailurePolicy(data.get("overflow_failure_policy", "FAIL_CLOSED")),
            engine_unavailable_policy=FailurePolicy(data.get("engine_unavailable_policy", "FAIL_OPEN")),
        )
