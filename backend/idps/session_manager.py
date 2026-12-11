"""
backend/idps/session_manager.py
=============================================================================
Thread-Safe Stateful Flow & Behavioral Session Manager.

Distinguishes clearly among four distinct network entities:
  1. Individual Packets (`LivePacket`)
  2. Bidirectional Network Flows (`NetworkFlow`, keyed by canonical 5-tuple)
  3. Behavioral Sessions (`BehavioralSession`, grouping related flows for concurrency
     and behavioral ML analysis — NEVER blindly assuming all traffic from an IP
     belongs to the same behavioral session)
  4. Network Clients (`ClientEntity`, tracking client-level blocks and sessions)

Concurrency design:
  - Registry dictionary lookups use a short-lived registry lock ONLY to locate or
    create the object reference.
  - Every `BehavioralSession` owns its own `threading.RLock()` (`session.lock`) so
    inspecting, buffering, analyzing, or blocking Session A NEVER blocks or delays
    unrelated Session B!
  - Explicit state transition enforcement via `ALLOWED_SESSION_TRANSITIONS`.
=============================================================================
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from backend.idps.models import (
    ALLOWED_SESSION_TRANSITIONS,
    AuthorizationStatus,
    EnforcementAction,
    EnforcementScope,
    LivePacket,
    PacketDisposition,
    SEVERITY_RANK,
    SessionState,
    ThreatSeverity,
)


@dataclass
class NetworkFlow:
    """Bidirectional 5-tuple network flow belonging to one BehavioralSession."""

    flow_id: str
    flow_key: Tuple[Tuple[str, int], Tuple[str, int], int]
    session_id: str
    client_ip: str
    server_ip: str
    client_port: int
    server_port: int
    protocol: int
    protocol_name: str
    created_at: float
    last_activity: float
    packet_count: int = 0
    in_packets: int = 0
    out_packets: int = 0
    in_bytes: int = 0
    out_bytes: int = 0
    forwarded_packets: int = 0
    dropped_packets: int = 0
    buffered_packets: int = 0
    sni: Optional[str] = None
    ja3: Optional[str] = None
    is_tls: bool = False
    is_quic: bool = False
    is_dns: bool = False
    state: str = "ACTIVE"  # ACTIVE | HELD | BLOCKED | CLOSED
    blocked_reason: str = ""
    blocked_until: Optional[float] = None
    tcp_syn_seen: bool = False
    tcp_fin_or_rst_seen: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "session_id": self.session_id,
            "client_ip": self.client_ip,
            "server_ip": self.server_ip,
            "client_port": self.client_port,
            "server_port": self.server_port,
            "protocol": self.protocol_name,
            "created_at": round(self.created_at, 3),
            "last_activity": round(self.last_activity, 3),
            "duration_ms": round(max(1.0, (self.last_activity - self.created_at) * 1000.0), 1),
            "packet_count": self.packet_count,
            "in_packets": self.in_packets,
            "out_packets": self.out_packets,
            "in_bytes": self.in_bytes,
            "out_bytes": self.out_bytes,
            "forwarded_packets": self.forwarded_packets,
            "dropped_packets": self.dropped_packets,
            "buffered_packets": self.buffered_packets,
            "sni": self.sni or "",
            "ja3": self.ja3 or "",
            "is_tls": self.is_tls,
            "state": self.state,
            "blocked_reason": self.blocked_reason,
        }


@dataclass
class BehavioralSession:
    """
    Stateful behavioral session aggregating related flows (e.g., browser / agent task
    or service conversation) with its own fine-grained lock and complete forensic audit trail.
    """

    session_id: str
    client_ip: str
    session_group_key: str
    created_at: float
    last_activity: float
    # Fine-grained per-session lock (prevents race conditions without blocking unrelated sessions)
    lock: threading.RLock = field(default_factory=threading.RLock, repr=False)

    flow_ids: Set[str] = field(default_factory=set)
    destination_ips: Set[str] = field(default_factory=set)
    destination_ports: Set[int] = field(default_factory=set)
    protocols: Set[str] = field(default_factory=set)
    snis: Set[str] = field(default_factory=set)
    ja3s: Set[str] = field(default_factory=set)

    # Strict separation of observed vs forwarded vs dropped vs buffered counts
    total_packets: int = 0
    in_packets: int = 0
    out_packets: int = 0
    in_bytes: int = 0
    out_bytes: int = 0
    forwarded_packets: int = 0
    released_packets: int = 0
    dropped_packets: int = 0
    buffered_packets: int = 0
    current_buffered_packets: int = 0

    # Behavioral ML & Classification state (strictly separated from threat & authorization!)
    current_features: Dict[str, Any] = field(default_factory=dict)
    feature_history: List[Dict[str, Any]] = field(default_factory=list)
    predicted_class: str = "UNCERTAIN"
    class_probabilities: Dict[str, float] = field(
        default_factory=lambda: {"HUMAN": 0.333, "BOT": 0.333, "AI-AGENT": 0.334}
    )
    classification_confidence: float = 0.0
    classification_history: List[Dict[str, Any]] = field(default_factory=list)

    # Threat & Authorization state (independent of behavioral class)
    threat_score: float = 0.0
    threat_severity: ThreatSeverity = ThreatSeverity.NONE
    threat_confidence: float = 0.0
    authorization_status: AuthorizationStatus = AuthorizationStatus.UNKNOWN
    current_enforcement_action: EnforcementAction = EnforcementAction.ALLOW

    # State machine
    state: SessionState = SessionState.ACTIVE
    state_history: List[Dict[str, Any]] = field(default_factory=list)
    monitor_until: Optional[float] = None
    monitoring_sensitivity: float = 1.0  # >1.0 after cleared hold or isolated packet drop
    block_until: Optional[float] = None
    blocking_reason: str = ""
    last_analysis_at: Optional[float] = None
    analysis_in_progress: bool = False
    confirmed_block_decision: bool = False  # Fail-open MUST NEVER override this!

    # Evidence & Audit collections (bounded deques/lists)
    matched_rules: List[Dict[str, Any]] = field(default_factory=list)
    threat_indicators: List[Dict[str, Any]] = field(default_factory=list)
    threat_history: List[Dict[str, Any]] = field(default_factory=list)
    packet_timeline: Deque[Dict[str, Any]] = field(default_factory=lambda: deque(maxlen=400))
    buffering_events: List[Dict[str, Any]] = field(default_factory=list)
    shap_explanation: Optional[Dict[str, Any]] = None
    mitre_mappings: List[Dict[str, Any]] = field(default_factory=list)
    decision_source: str = "NONE"

    # Incremental behavioral accumulator ring (packets in current 30s window)
    window_packets: Deque[LivePacket] = field(default_factory=lambda: deque(maxlen=4000))
    window_index: int = 0
    window_start_ts: float = 0.0
    last_ml_eval_ts: float = 0.0
    last_ml_eval_packet_count: int = 0

    def duration_sec(self, now: Optional[float] = None) -> float:
        ref = now if now is not None else max(self.last_activity, self.created_at)
        return max(0.0, ref - self.created_at)

    def transition_to(
        self,
        new_state: SessionState,
        reason: str = "",
        actor: str = "IDPSEngine",
        ts: Optional[float] = None,
    ) -> bool:
        """
        Atomically executes an explicit state transition under `self.lock`.
        Returns True if the state changed, False if already in `new_state` or rejected.
        """
        with self.lock:
            if self.state == new_state:
                return False
            allowed = ALLOWED_SESSION_TRANSITIONS.get(self.state, set())
            if new_state not in allowed:
                return False
            old_state = self.state
            self.state = new_state
            event_ts = ts if ts is not None else time.time()
            self.state_history.append(
                {
                    "timestamp": round(event_ts, 3),
                    "from_state": old_state.value,
                    "to_state": new_state.value,
                    "reason": reason,
                    "actor": actor,
                }
            )
            if len(self.state_history) > 200:
                self.state_history = self.state_history[-200:]
            return True

    def record_packet_event(self, pkt: LivePacket, note: str = "") -> None:
        with self.lock:
            entry = pkt.to_metadata_dict()
            if note:
                entry["note"] = note
            self.packet_timeline.append(entry)

    def update_threat_severity(self, severity: ThreatSeverity, score: float, confidence: float) -> None:
        with self.lock:
            if SEVERITY_RANK[severity] >= SEVERITY_RANK[self.threat_severity]:
                self.threat_severity = severity
            self.threat_score = max(self.threat_score, min(1.0, float(score)))
            self.threat_confidence = max(self.threat_confidence, min(1.0, float(confidence)))

    def to_summary_dict(self) -> Dict[str, Any]:
        with self.lock:
            primary_dst = next(iter(self.destination_ips), "N/A")
            primary_proto = "/".join(sorted(self.protocols)) if self.protocols else "TCP"
            return {
                "session_id": self.session_id,
                "client_ip": self.client_ip,
                "session_group_key": self.session_group_key,
                "destination_ip": primary_dst,
                "destination_ips": sorted(self.destination_ips),
                "destination_ports": sorted(self.destination_ports),
                "protocol": primary_proto,
                "flow_count": len(self.flow_ids),
                "flow_ids": sorted(self.flow_ids),
                "snis": sorted(self.snis),
                "created_at": round(self.created_at, 3),
                "last_activity": round(self.last_activity, 3),
                "duration_sec": round(self.duration_sec(), 2),
                "total_packets": self.total_packets,
                "in_packets": self.in_packets,
                "out_packets": self.out_packets,
                "in_bytes": self.in_bytes,
                "out_bytes": self.out_bytes,
                "total_bytes": self.in_bytes + self.out_bytes,
                "forwarded_packets": self.forwarded_packets,
                "released_packets": self.released_packets,
                "dropped_packets": self.dropped_packets,
                "buffered_packets": self.buffered_packets,
                "current_buffered_packets": self.current_buffered_packets,
                "predicted_class": self.predicted_class,
                "class_probabilities": dict(self.class_probabilities),
                "classification_confidence": round(float(self.classification_confidence), 4),
                "threat_score": round(float(self.threat_score), 4),
                "threat_severity": self.threat_severity.value,
                "threat_confidence": round(float(self.threat_confidence), 4),
                "authorization_status": self.authorization_status.value,
                "state": self.state.value,
                "current_enforcement_action": self.current_enforcement_action.value,
                "blocking_reason": self.blocking_reason,
                "confirmed_block_decision": self.confirmed_block_decision,
                "monitoring_sensitivity": round(self.monitoring_sensitivity, 2),
                "last_analysis_at": self.last_analysis_at,
                "decision_source": self.decision_source,
                "matched_rules_count": len(self.matched_rules),
                "threat_indicators_count": len(self.threat_indicators),
            }

    def to_detail_dict(self) -> Dict[str, Any]:
        with self.lock:
            base = self.to_summary_dict()
            base.update(
                {
                    "current_features": dict(self.current_features),
                    "feature_history": list(self.feature_history[-50:]),
                    "classification_history": list(self.classification_history[-50:]),
                    "threat_history": list(self.threat_history[-50:]),
                    "state_history": list(self.state_history[-100:]),
                    "matched_rules": list(self.matched_rules[-50:]),
                    "threat_indicators": list(self.threat_indicators[-50:]),
                    "buffering_events": list(self.buffering_events[-50:]),
                    "packet_timeline": list(self.packet_timeline),
                    "shap_explanation": self.shap_explanation,
                    "mitre_mappings": list(self.mitre_mappings[-20:]),
                    "block_until": self.block_until,
                    "monitor_until": self.monitor_until,
                }
            )
            return base


@dataclass
class ClientEntity:
    """Tracks a network client IP separately from individual behavioral sessions."""

    client_ip: str
    first_seen: float
    last_seen: float
    session_ids: Set[str] = field(default_factory=set)
    blocked: bool = False
    block_reason: str = ""
    block_until: Optional[float] = None
    total_packets: int = 0
    dropped_packets: int = 0


class SessionManager:
    """
    Thread-safe registry for Packets -> Bidirectional Flows -> Behavioral Sessions -> Clients.

    Behavioral session grouping strategy:
    - If a packet specifies an explicit `session_hint` (e.g., from a multi-session replay or
      test harness), that hint scopes the behavioral session.
    - Otherwise, flows from the same client are grouped by `(client_ip, service_context)` where
      `service_context` separates distinct port-class / behavioral contexts (e.g., web/TLS
      browsing `WEB_TLS` on 80/443/8080/8443/53 allows multi-flow concurrency for Human/Bot/
      AI-Agent detection, while SSH/DB/custom-port/UDP-probe flows form distinct behavioral
      sessions instead of conflating all traffic from one client IP into one monolithic session!).
    """

    WEB_PORTS = {53, 80, 443, 8080, 8443}

    def __init__(self, inactivity_timeout_sec: float = 120.0, monitored_duration_sec: float = 60.0):
        self._registry_lock = threading.RLock()
        self._sessions: Dict[str, BehavioralSession] = {}
        self._session_by_group_key: Dict[str, str] = {}
        self._flows: Dict[Tuple[Tuple[str, int], Tuple[str, int], int], NetworkFlow] = {}
        self._flows_by_id: Dict[str, NetworkFlow] = {}
        self._clients: Dict[str, ClientEntity] = {}
        # Fast blocked registries (key -> {reason, blocked_at, expires_at, scope, actor})
        self._blocked_sessions: Dict[str, Dict[str, Any]] = {}
        self._blocked_flows: Dict[str, Dict[str, Any]] = {}
        self._blocked_clients: Dict[str, Dict[str, Any]] = {}

        self.inactivity_timeout_sec = inactivity_timeout_sec
        self.monitored_duration_sec = monitored_duration_sec
        self._seq_counter = 0

    def _determine_endpoints(self, pkt: LivePacket) -> Tuple[str, int, str, int]:
        """Returns (client_ip, client_port, server_ip, server_port)."""
        if pkt.direction == "OUTBOUND":
            return pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port
        if pkt.direction == "INBOUND":
            return pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port
        # INTERNAL / fallback: ephemeral port is client
        if pkt.src_port >= 1024 and pkt.dst_port < 1024:
            return pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port
        if pkt.dst_port >= 1024 and pkt.src_port < 1024:
            return pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port
        return pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port

    def _compute_session_group_key(
        self,
        pkt: LivePacket,
        client_ip: str,
        server_ip: str,
        server_port: int,
    ) -> str:
        if pkt.session_hint:
            return f"HINT:{client_ip}:{pkt.session_hint}"
        # Web/TLS/DNS traffic from a client shares a web-browsing behavioral session so
        # multi-flow concurrency, unique_dst_ips, unique_sni, and burstiness work identically
        # to the existing 30s ML model — while non-web protocols/ports (e.g., SSH, custom TCP,
        # isolated UDP services) are isolated into separate behavioral sessions by (proto, server_ip, server_port).
        if server_port in self.WEB_PORTS or pkt.is_tls or pkt.is_quic or pkt.is_dns:
            return f"WEB:{client_ip}"
        return f"SVC:{client_ip}:{pkt.protocol_name}:{server_ip}:{server_port}"

    def _make_flow_id(self, flow_key: Tuple[Tuple[str, int], Tuple[str, int], int]) -> str:
        digest = hashlib.sha1(repr(flow_key).encode("utf-8")).hexdigest()[:10].upper()
        return f"FLW-{digest}"

    def _make_session_id(self, group_key: str) -> str:
        self._seq_counter += 1
        digest = hashlib.sha1(f"{group_key}:{self._seq_counter}".encode("utf-8")).hexdigest()[:6].upper()
        return f"SES-RT-{self._seq_counter:04d}-{digest}"

    def get_or_create_for_packet(self, pkt: LivePacket) -> Tuple[BehavioralSession, NetworkFlow, ClientEntity]:
        """
        Associates `pkt` with its bidirectional NetworkFlow, BehavioralSession, and ClientEntity.
        Updates observed packet/byte counters atomically under fine-grained locks.
        """
        now = pkt.timestamp or time.time()
        client_ip, client_port, server_ip, server_port = self._determine_endpoints(pkt)
        flow_key = pkt.canonical_flow_tuple

        with self._registry_lock:
            # 1. Client entity
            client = self._clients.get(client_ip)
            if client is None:
                client = ClientEntity(client_ip=client_ip, first_seen=now, last_seen=now)
                self._clients[client_ip] = client
            else:
                client.last_seen = max(client.last_seen, now)

            # 2. Existing flow?
            flow = self._flows.get(flow_key)
            if flow is not None:
                session = self._sessions[flow.session_id]
            else:
                group_key = self._compute_session_group_key(pkt, client_ip, server_ip, server_port)
                sess_id = self._session_by_group_key.get(group_key)
                session = self._sessions.get(sess_id) if sess_id else None
                # Do not reuse EXPIRED or CLOSED sessions for new flows
                if session is None or session.state in (SessionState.EXPIRED, SessionState.CLOSED):
                    new_sid = self._make_session_id(group_key)
                    session = BehavioralSession(
                        session_id=new_sid,
                        client_ip=client_ip,
                        session_group_key=group_key,
                        created_at=now,
                        last_activity=now,
                        window_start_ts=now,
                    )
                    session.state_history.append(
                        {
                            "timestamp": round(now, 3),
                            "from_state": "NONE",
                            "to_state": SessionState.ACTIVE.value,
                            "reason": "Session created on initial flow observation",
                            "actor": "SessionManager",
                        }
                    )
                    self._sessions[new_sid] = session
                    self._session_by_group_key[group_key] = new_sid
                    client.session_ids.add(new_sid)

                flow_id = self._make_flow_id(flow_key)
                flow = NetworkFlow(
                    flow_id=flow_id,
                    flow_key=flow_key,
                    session_id=session.session_id,
                    client_ip=client_ip,
                    server_ip=server_ip,
                    client_port=client_port,
                    server_port=server_port,
                    protocol=pkt.protocol,
                    protocol_name=pkt.protocol_name,
                    created_at=now,
                    last_activity=now,
                )
                self._flows[flow_key] = flow
                self._flows_by_id[flow_id] = flow

        # Stamp packet references
        pkt.flow_id = flow.flow_id
        pkt.session_id = session.session_id

        # Update session & flow observed telemetry under the session's own lock
        with session.lock:
            is_outbound = pkt.src_ip == session.client_ip
            session.last_activity = max(session.last_activity, now)
            session.flow_ids.add(flow.flow_id)
            if server_ip != session.client_ip:
                session.destination_ips.add(server_ip)
            session.destination_ports.add(server_port)
            session.protocols.add(pkt.protocol_name)
            if pkt.sni:
                session.snis.add(pkt.sni)
            if pkt.ja3:
                session.ja3s.add(pkt.ja3)

            session.total_packets += 1
            if is_outbound:
                session.out_packets += 1
                session.out_bytes += pkt.length
            else:
                session.in_packets += 1
                session.in_bytes += pkt.length

            # Keep packet in behavioral rolling window
            session.window_packets.append(pkt)

            # Update flow counters
            flow.last_activity = max(flow.last_activity, now)
            flow.packet_count += 1
            if is_outbound:
                flow.out_packets += 1
                flow.out_bytes += pkt.length
            else:
                flow.in_packets += 1
                flow.in_bytes += pkt.length
            if pkt.sni:
                flow.sni = pkt.sni
            if pkt.ja3:
                flow.ja3 = pkt.ja3
            if pkt.is_tls:
                flow.is_tls = True
            if pkt.is_quic:
                flow.is_quic = True
            if pkt.is_dns:
                flow.is_dns = True
            if pkt.protocol == 6:
                if pkt.tcp_flags & 0x02:
                    flow.tcp_syn_seen = True
                if pkt.tcp_flags & (0x01 | 0x04):
                    flow.tcp_fin_or_rst_seen = True

            client.total_packets += 1

            # Auto-relax MONITORED -> ACTIVE after heightened monitoring window expires
            if (
                session.state == SessionState.MONITORED
                and session.monitor_until is not None
                and now >= session.monitor_until
            ):
                session.transition_to(
                    SessionState.ACTIVE,
                    reason="Heightened monitoring window elapsed with no further suspicious activity",
                    actor="SessionManager",
                    ts=now,
                )
                session.monitor_until = None
                session.monitoring_sensitivity = 1.0

        return session, flow, client

    # -------------------------------------------------------------------------
    # Blocked Registry Management (Fast Deterministic Lookups)
    # -------------------------------------------------------------------------
    def check_existing_block(
        self,
        session_id: str,
        flow_id: str,
        client_ip: str,
        now: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        ts = now if now is not None else time.time()
        with self._registry_lock:
            for registry, key, scope in [
                (self._blocked_clients, client_ip, EnforcementScope.CLIENT),
                (self._blocked_sessions, session_id, EnforcementScope.SESSION),
                (self._blocked_flows, flow_id, EnforcementScope.FLOW),
            ]:
                entry = registry.get(key)
                if entry is not None:
                    exp = entry.get("expires_at")
                    if exp is not None and ts >= exp:
                        # Block expired naturally
                        del registry[key]
                        if scope == EnforcementScope.SESSION and key in self._sessions:
                            self._sessions[key].transition_to(
                                SessionState.MONITORED,
                                reason="Session block duration expired",
                                actor="SessionManager",
                                ts=ts,
                            )
                            self._sessions[key].confirmed_block_decision = False
                        continue
                    return dict(entry)
        return None

    def register_block(
        self,
        scope: EnforcementScope,
        target_id: str,
        reason: str,
        duration_sec: Optional[int] = 600,
        actor: str = "IDPSEngine",
        severity: ThreatSeverity = ThreatSeverity.HIGH,
        mitre_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        now = time.time()
        expires_at = (now + duration_sec) if (duration_sec and duration_sec > 0) else None
        record = {
            "scope": scope.value,
            "target_id": target_id,
            "reason": reason,
            "blocked_at": round(now, 3),
            "expires_at": round(expires_at, 3) if expires_at else None,
            "actor": actor,
            "severity": severity.value,
            "mitre_id": mitre_id or "",
        }
        with self._registry_lock:
            if scope == EnforcementScope.SESSION:
                self._blocked_sessions[target_id] = record
                sess = self._sessions.get(target_id)
                if sess is not None:
                    with sess.lock:
                        sess.confirmed_block_decision = True
                        sess.blocking_reason = reason
                        sess.block_until = expires_at
                        sess.current_enforcement_action = EnforcementAction.BLOCK_SESSION
                        sess.transition_to(SessionState.BLOCKED, reason=reason, actor=actor, ts=now)
                        for fid in sess.flow_ids:
                            fl = self._flows_by_id.get(fid)
                            if fl:
                                fl.state = "BLOCKED"
                                fl.blocked_reason = reason
                                fl.blocked_until = expires_at
            elif scope == EnforcementScope.FLOW:
                self._blocked_flows[target_id] = record
                fl = self._flows_by_id.get(target_id)
                if fl:
                    fl.state = "BLOCKED"
                    fl.blocked_reason = reason
                    fl.blocked_until = expires_at
            elif scope == EnforcementScope.CLIENT:
                self._blocked_clients[target_id] = record
                client = self._clients.get(target_id)
                if client:
                    client.blocked = True
                    client.block_reason = reason
                    client.block_until = expires_at
                    for sid in list(client.session_ids):
                        sess = self._sessions.get(sid)
                        if sess and sess.state not in (SessionState.CLOSED, SessionState.EXPIRED):
                            with sess.lock:
                                sess.confirmed_block_decision = True
                                sess.blocking_reason = reason
                                sess.block_until = expires_at
                                sess.current_enforcement_action = EnforcementAction.BLOCK_CLIENT
                                sess.transition_to(SessionState.BLOCKED, reason=reason, actor=actor, ts=now)
        return record

    def remove_restriction(
        self,
        scope: EnforcementScope,
        target_id: str,
        actor: str = "SOC Analyst",
        note: str = "",
    ) -> Dict[str, Any]:
        """
        Administratively lifts a block restriction.
        Explicitly notes that lifting a restriction allows FUTURE connections/packets but
        NEVER claims to restore an already terminated TCP connection.
        """
        now = time.time()
        removed = False
        with self._registry_lock:
            if scope == EnforcementScope.SESSION:
                removed = self._blocked_sessions.pop(target_id, None) is not None
                sess = self._sessions.get(target_id)
                if sess is not None:
                    with sess.lock:
                        sess.confirmed_block_decision = False
                        sess.block_until = None
                        sess.blocking_reason = ""
                        sess.current_enforcement_action = EnforcementAction.MONITOR
                        sess.monitor_until = now + self.monitored_duration_sec
                        sess.transition_to(
                            SessionState.MONITORED,
                            reason=f"Restriction removed by {actor}: {note or 'Manual unblock'} (previously terminated TCP flows remain closed)",
                            actor=actor,
                            ts=now,
                        )
                        removed = True
            elif scope == EnforcementScope.FLOW:
                removed = self._blocked_flows.pop(target_id, None) is not None
                fl = self._flows_by_id.get(target_id)
                if fl:
                    fl.state = "CLOSED"  # Terminated flow is not restored
                    fl.blocked_until = None
                    removed = True
            elif scope == EnforcementScope.CLIENT:
                removed = self._blocked_clients.pop(target_id, None) is not None
                client = self._clients.get(target_id)
                if client:
                    client.blocked = False
                    client.block_reason = ""
                    client.block_until = None
                    for sid in list(client.session_ids):
                        sess = self._sessions.get(sid)
                        if sess and sess.state == SessionState.BLOCKED:
                            with sess.lock:
                                sess.confirmed_block_decision = False
                                sess.block_until = None
                                sess.current_enforcement_action = EnforcementAction.MONITOR
                                sess.monitor_until = now + self.monitored_duration_sec
                                sess.transition_to(
                                    SessionState.MONITORED,
                                    reason=f"Client restriction lifted by {actor}",
                                    actor=actor,
                                    ts=now,
                                )
                    removed = True

        return {
            "removed": removed,
            "scope": scope.value,
            "target_id": target_id,
            "actor": actor,
            "tcp_notice": "Policy restriction lifted for future traffic. Previously terminated TCP connections cannot be restored.",
        }

    # -------------------------------------------------------------------------
    # Queries & Lifecycle Maintenance
    # -------------------------------------------------------------------------
    def get_session(self, session_id: str) -> Optional[BehavioralSession]:
        with self._registry_lock:
            return self._sessions.get(session_id)

    def get_flow(self, flow_id: str) -> Optional[NetworkFlow]:
        with self._registry_lock:
            return self._flows_by_id.get(flow_id)

    def get_session_flows(self, session_id: str) -> List[NetworkFlow]:
        with self._registry_lock:
            sess = self._sessions.get(session_id)
            if not sess:
                return []
            return [self._flows_by_id[fid] for fid in sess.flow_ids if fid in self._flows_by_id]

    def list_sessions(self, state_filter: Optional[SessionState] = None) -> List[BehavioralSession]:
        with self._registry_lock:
            sessions = list(self._sessions.values())
        if state_filter is not None:
            sessions = [s for s in sessions if s.state == state_filter]
        sessions.sort(key=lambda s: s.last_activity, reverse=True)
        return sessions

    def list_blocked_entries(self) -> List[Dict[str, Any]]:
        with self._registry_lock:
            out: List[Dict[str, Any]] = []
            for reg in (self._blocked_sessions, self._blocked_flows, self._blocked_clients):
                out.extend(dict(v) for v in reg.values())
        out.sort(key=lambda r: r["blocked_at"], reverse=True)
        return out

    def expire_inactive_sessions(self, now: Optional[float] = None) -> List[str]:
        """Transitions idle sessions to EXPIRED and cleans up stale state."""
        ts = now if now is not None else time.time()
        expired_ids: List[str] = []
        for sess in self.list_sessions():
            with sess.lock:
                if sess.state in (SessionState.CLOSED, SessionState.EXPIRED, SessionState.HELD, SessionState.UNDER_ANALYSIS):
                    continue
                if sess.state == SessionState.BLOCKED and sess.block_until and ts < sess.block_until:
                    continue
                if (ts - sess.last_activity) >= self.inactivity_timeout_sec:
                    if sess.transition_to(
                        SessionState.EXPIRED,
                        reason=f"Session inactive for >={self.inactivity_timeout_sec:.0f}s",
                        actor="SessionManager",
                        ts=ts,
                    ):
                        expired_ids.append(sess.session_id)
        return expired_ids

    def close_all_sessions(self) -> int:
        """Gracefully transitions all open sessions to CLOSED on shutdown."""
        now = time.time()
        closed = 0
        for sess in self.list_sessions():
            with sess.lock:
                if sess.state != SessionState.CLOSED:
                    if sess.transition_to(SessionState.CLOSED, reason="Graceful IDPS engine shutdown", actor="IDPSEngine", ts=now):
                        closed += 1
        return closed

    def get_state_counts(self) -> Dict[str, int]:
        counts = {s.value: 0 for s in SessionState}
        for sess in self.list_sessions():
            counts[sess.state.value] += 1
        return counts

    def get_class_counts(self) -> Dict[str, int]:
        counts = {"HUMAN": 0, "BOT": 0, "AI-AGENT": 0, "UNCERTAIN": 0, "SYSTEM": 0}
        for sess in self.list_sessions():
            cls = sess.predicted_class if sess.predicted_class in counts else "UNCERTAIN"
            counts[cls] += 1
        return counts
