"""
backend/idps/behavioral_engine.py
=============================================================================
Continuous Behavioral Machine Learning Engine (Engine C) & Automation Policy.

Reuses the existing trained GBDT classifier (`backend.ml_engine`), canonical 28
behavioral feature schema (`FEATURE_COLUMNS`), and 30-second window semantics
(`backend.pcap_parser`) WITHOUT running ML per packet and WITHOUT holding normal
traffic while waiting for behavioral windows to fill.

Key principles enforced:
  - Preserves exact 30-second window feature definitions matching `pcap_parser.py`.
  - Runs periodically/asynchronously off the critical packet-forwarding path.
  - Treats insufficient behavioral evidence as `UNCERTAIN` rather than forcing a
    premature classification.
  - Strictly separates:
      1. Behavioral Classification (`HUMAN` / `BOT` / `AI-AGENT` / `UNCERTAIN`)
      2. Classification Confidence
      3. Authorization Status (`AUTHORIZED` / `ALLOWLISTED` / `UNAUTHORIZED` / `PROHIBITED`)
      4. Threat Severity & Threat Confidence
      5. Enforcement Action (determined by Administrator Automation Policy!)
  - Never equates Bot or AI-Agent classification with malicious intent unless
    explicitly prohibited by policy!
=============================================================================
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

from backend.idps.models import (
    AuthorizationStatus,
    AutomationPolicy,
    AutomationPolicyAction,
    EnforcementAction,
    EnforcementScope,
    LivePacket,
    ThreatDecision,
    ThreatSeverity,
)
from backend.idps.session_manager import BehavioralSession
from backend.ml_engine import CLASSES, FEATURE_COLUMNS, predict_feature_dicts
from backend.pcap_parser import _compute_shannon_entropy


SYSTEM_DISCOVERY_PORTS = {67, 68, 123, 137, 138, 1900, 5353, 5355}


def is_system_or_non_applicable_session(session: BehavioralSession) -> Tuple[bool, str]:
    """
    Identifies out-of-scope local discovery, multicast, broadcast, link-local,
    and ICMP control traffic that should NOT be classified as Human/Bot/AI-Agent.
    Such traffic is still recorded and inspected by the Rule & DPI engines.
    """
    with session.lock:
        dst_ips = set(session.destination_ips)
        dst_ports = set(session.destination_ports)
        protocols = set(session.protocols)
        group_key = session.session_group_key

    # Explicit test/replay hints are always evaluated behaviorally
    if group_key.startswith("HINT:"):
        return False, ""

    # Pure ICMP control traffic
    if protocols and protocols == {"ICMP"}:
        return True, "ICMP control traffic (non-applicable for Human/Bot/AI-Agent ML)"

    # All destination IPs are multicast, broadcast, or link-local
    if dst_ips:
        all_sys_ip = True
        for ip_s in dst_ips:
            try:
                ip_obj = ipaddress.IPv4Address(ip_s)
                if not (
                    ip_obj.is_multicast
                    or ip_obj.is_link_local
                    or ip_s == "255.255.255.255"
                    or ip_s.endswith(".255")
                ):
                    all_sys_ip = False
                    break
            except ValueError:
                all_sys_ip = False
                break
        if all_sys_ip:
            return True, f"Local multicast/broadcast/link-local discovery traffic ({', '.join(sorted(dst_ips))})"

    # Pure local discovery / infrastructure UDP ports (mDNS, SSDP, NetBIOS, DHCP, NTP, LLMNR)
    if dst_ports and dst_ports.issubset(SYSTEM_DISCOVERY_PORTS) and protocols.issubset({"UDP"}):
        return True, f"Local discovery/system UDP service ports ({sorted(dst_ports)})"

    return False, ""


class BehavioralMLEngine:
    """
    Incremental 30-second behavioral feature extractor + existing GBDT inference
    + administrator-configurable Human / Bot / AI-Agent automation policy evaluator.
    """

    def __init__(
        self,
        policy: Optional[AutomationPolicy] = None,
        window_size_sec: int = 30,
    ):
        self._lock = threading.RLock()
        self.policy = policy or AutomationPolicy()
        self.window_size_sec = int(window_size_sec)
        self._inference_count = 0
        self._total_inference_ns = 0
        self._available = True
        self.last_error: Optional[str] = None

    def update_policy(self, policy: AutomationPolicy) -> None:
        with self._lock:
            self.policy = policy

    def get_policy(self) -> AutomationPolicy:
        with self._lock:
            return self.policy

    def extract_session_window_features(
        self,
        session: BehavioralSession,
        now: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Extracts the exact 28 canonical numeric behavioral features (+ metadata) from
        the session's rolling 30-second window packets, matching `backend/pcap_parser.py`.
        """
        with session.lock:
            pkts = list(session.window_packets)
            client_ip = session.client_ip
            session_id = session.session_id
            w_idx = session.window_index

        if not pkts:
            return None

        # Select packets belonging to the latest `window_size_sec` span
        latest_ts = max(p.timestamp for p in pkts)
        cutoff_ts = latest_ts - float(self.window_size_sec)
        w_pkts = [p for p in pkts if p.timestamp >= cutoff_ts]
        if not w_pkts:
            w_pkts = pkts

        w_pkts.sort(key=lambda p: p.timestamp)

        # Group into bidirectional 5-tuple flows inside this window
        flows: Dict[Tuple, List[LivePacket]] = defaultdict(list)
        for p in w_pkts:
            flows[p.canonical_flow_tuple].append(p)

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

            if any(x.is_dns or x.dst_port == 53 or x.src_port == 53 for x in fp_list):
                dns_flows += 1
            if proto == 17 and any(x.is_quic or x.dst_port == 443 or x.src_port == 443 for x in fp_list):
                quic_flows += 1
            if any(x.is_tls for x in fp_list):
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

        flow_starts.sort()
        if len(flow_starts) >= 2:
            gaps = np.diff(flow_starts)
            gaps = gaps[gaps >= 0]
        else:
            pkt_ts = np.array([p.timestamp for p in w_pkts], dtype=float)
            gaps = np.diff(pkt_ts) if len(pkt_ts) >= 2 else np.array([0.2])
        if len(gaps) == 0:
            gaps = np.array([0.2])

        mean_gap = float(np.mean(gaps))
        std_gap = float(np.std(gaps))
        min_gap = float(np.min(gaps))
        max_gap = float(np.max(gaps))
        timing_entropy = _compute_shannon_entropy(gaps)
        burstiness = float((std_gap - mean_gap) / (std_gap + mean_gap + 1e-9))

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

        return {
            "session_id": session_id,
            "window_id": f"{session_id}_W{w_idx:02d}",
            "window_idx": w_idx,
            "window_start_sec": w_idx * self.window_size_sec,
            "source_file": "realtime_stream",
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
            "window_span_sec": round(max(0.0, w_pkts[-1].timestamp - w_pkts[0].timestamp), 2),
        }

    def _determine_authorization(
        self,
        predicted_class: str,
        session: BehavioralSession,
        policy: AutomationPolicy,
    ) -> AuthorizationStatus:
        with session.lock:
            client_ip = session.client_ip
            snis = set(session.snis)
            ja3s = set(session.ja3s)

        if predicted_class == "HUMAN":
            return AuthorizationStatus.AUTHORIZED
        if predicted_class == "UNCERTAIN":
            return AuthorizationStatus.UNKNOWN

        # Allowlist check by SNI or JA3
        if any(s in policy.authorized_snis for s in snis) or any(j in policy.authorized_ja3s for j in ja3s):
            return AuthorizationStatus.ALLOWLISTED

        if predicted_class == "BOT":
            if client_ip in policy.authorized_bot_ips:
                return AuthorizationStatus.AUTHORIZED
            if policy.unauthorized_bot_action == AutomationPolicyAction.BLOCK_SESSION:
                return AuthorizationStatus.PROHIBITED
            return AuthorizationStatus.UNAUTHORIZED

        if predicted_class == "AI-AGENT":
            if client_ip in policy.authorized_agent_ips:
                return AuthorizationStatus.AUTHORIZED
            if policy.unauthorized_agent_action == AutomationPolicyAction.BLOCK_SESSION:
                return AuthorizationStatus.PROHIBITED
            return AuthorizationStatus.UNAUTHORIZED

        return AuthorizationStatus.UNKNOWN

    def evaluate_session(
        self,
        session: BehavioralSession,
        force: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """
        Computes behavioral features, runs the existing trained GBDT model (when sufficient
        evidence exists), evaluates the AutomationPolicy, and returns structured classification
        + optional ThreatDecision.
        """
        policy = self.get_policy()

        # Skip redundant re-evaluation if no new packets arrived since last ML evaluation
        with session.lock:
            if not force and session.last_ml_eval_packet_count > 0 and session.total_packets == session.last_ml_eval_packet_count:
                return None

        # Separate out-of-scope local discovery / multicast / broadcast / ICMP system traffic
        is_sys, sys_reason = is_system_or_non_applicable_session(session)
        if is_sys:
            now_ts = time.time()
            with session.lock:
                session.predicted_class = "SYSTEM"
                session.classification_confidence = 0.0
                session.class_probabilities = {"HUMAN": 0.0, "BOT": 0.0, "AI-AGENT": 0.0}
                session.authorization_status = AuthorizationStatus.NOT_APPLICABLE
                session.last_ml_eval_ts = now_ts
                session.last_ml_eval_packet_count = session.total_packets
            return {
                "sufficient_evidence": False,
                "non_applicable": True,
                "features": {},
                "predicted_class": "SYSTEM",
                "confidence": 0.0,
                "probabilities": {"HUMAN": 0.0, "BOT": 0.0, "AI-AGENT": 0.0},
                "authorization_status": AuthorizationStatus.NOT_APPLICABLE.value,
                "decision": None,
                "uncertainty_reason": sys_reason,
            }

        features = self.extract_session_window_features(session)
        if features is None:
            return None

        # Insufficient behavioral evidence -> explicitly mark UNCERTAIN (never force premature verdict!)
        if not force and (
            features["num_flows"] < policy.min_flows_for_classification
            or features["total_packets"] < policy.min_packets_for_classification
        ):
            with session.lock:
                session.current_features = features
                session.predicted_class = "UNCERTAIN"
                session.classification_confidence = 0.0
                session.authorization_status = AuthorizationStatus.UNKNOWN
                session.last_ml_eval_ts = time.time()
                session.last_ml_eval_packet_count = session.total_packets
            return {
                "sufficient_evidence": False,
                "features": features,
                "predicted_class": "UNCERTAIN",
                "confidence": 0.0,
                "probabilities": {"HUMAN": 0.333, "BOT": 0.333, "AI-AGENT": 0.334},
                "authorization_status": AuthorizationStatus.UNKNOWN.value,
                "decision": None,
                "uncertainty_reason": (
                    f"Insufficient behavioral evidence ({features['num_flows']} flows, "
                    f"{features['total_packets']} packets; need >= {policy.min_flows_for_classification} flows & "
                    f">= {policy.min_packets_for_classification} packets)."
                ),
            }

        t0 = time.perf_counter_ns()
        try:
            scored = predict_feature_dicts(
                [features],
                uncertainty_threshold=policy.uncertainty_threshold,
            )[0]
            self._available = True
            self.last_error = None
        except Exception as exc:
            self._available = False
            self.last_error = str(exc)
            return None
        finally:
            elapsed_ns = time.perf_counter_ns() - t0
            with self._lock:
                self._inference_count += 1
                self._total_inference_ns += elapsed_ns

        raw_pred = str(scored["predicted_class"])
        conf = float(scored["confidence"])
        is_uncertain = bool(scored["is_uncertain"]) or (conf < policy.uncertainty_threshold)
        probs = {
            "HUMAN": float(scored["prob_human"]),
            "BOT": float(scored["prob_bot"]),
            "AI-AGENT": float(scored["prob_agent"]),
        }

        effective_class = "UNCERTAIN" if is_uncertain else raw_pred
        auth_status = self._determine_authorization(effective_class, session, policy)

        # Map (effective_class, auth_status, confidence) -> policy action & separate threat severity
        decision: Optional[ThreatDecision] = None
        threat_severity = ThreatSeverity.NONE
        threat_confidence = 0.0
        now_ts = time.time()

        if effective_class == "HUMAN":
            policy_act = policy.human_action
            threat_severity = ThreatSeverity.NONE
            threat_confidence = 0.0
        elif effective_class == "UNCERTAIN":
            policy_act = policy.uncertain_action
            # Uncertain classifications NEVER automatically become confirmed high-severity threats!
            threat_severity = ThreatSeverity.LOW
            threat_confidence = round(1.0 - conf, 4)
            if policy_act in (AutomationPolicyAction.MONITOR, AutomationPolicyAction.ESCALATE_FOR_REVIEW):
                action = (
                    EnforcementAction.ESCALATE_FOR_REVIEW
                    if policy_act == AutomationPolicyAction.ESCALATE_FOR_REVIEW
                    else EnforcementAction.MONITOR
                )
                decision = ThreatDecision(
                    action=action,
                    scope=EnforcementScope.SESSION,
                    severity=ThreatSeverity.LOW,
                    confidence=conf,
                    reason=(
                        f"Uncertain behavioral classification (top candidate {raw_pred} at {conf*100:.1f}% "
                        f"< threshold {policy.uncertainty_threshold*100:.0f}%): queued for analyst review, NOT blocked."
                    ),
                    origin_engine="BehavioralMLEngine",
                    evidence=[
                        f"top_candidate={raw_pred} ({conf*100:.1f}%)",
                        f"timing_entropy={features['timing_entropy']:.2f}",
                        f"burstiness={features['burstiness']:.2f}",
                        f"concurrent_flows_max={features['concurrent_flows_max']}",
                    ],
                    decision_source="ML_BEHAVIORAL",
                    timestamp=now_ts,
                    session_id=session.session_id,
                    mitre_id="T1036",
                    uncertainty_notes=f"Posterior confidence {conf*100:.1f}% below boundary {policy.uncertainty_threshold*100:.0f}%.",
                )
        elif effective_class == "BOT":
            if auth_status in (AuthorizationStatus.AUTHORIZED, AuthorizationStatus.ALLOWLISTED):
                policy_act = policy.authorized_bot_action
                threat_severity = ThreatSeverity.NONE
                threat_confidence = 0.0
            else:
                policy_act = policy.unauthorized_bot_action
                if policy_act == AutomationPolicyAction.BLOCK_SESSION and conf >= policy.min_confidence_for_enforcement:
                    threat_severity = ThreatSeverity.HIGH
                    threat_confidence = conf
                    decision = ThreatDecision(
                        action=EnforcementAction.BLOCK_SESSION,
                        scope=EnforcementScope.SESSION,
                        severity=ThreatSeverity.HIGH,
                        confidence=conf,
                        reason=(
                            f"Prohibited unauthorized BOT behavior detected ({conf*100:.1f}% confidence) "
                            f"violating administrator automation policy."
                        ),
                        origin_engine="BehavioralMLEngine",
                        evidence=[
                            f"predicted_class=BOT (p={probs['BOT']:.3f})",
                            f"timing_entropy={features['timing_entropy']:.2f}",
                            f"std_gap={features['std_gap']:.3f}s",
                            f"concurrent_flows_max={features['concurrent_flows_max']}",
                            f"in_out_ratio={features['in_out_ratio']:.2f}x",
                            f"authorization_status={auth_status.value}",
                        ],
                        decision_source="ML_BEHAVIORAL",
                        timestamp=now_ts,
                        session_id=session.session_id,
                        mitre_id="T1110.004",
                        block_duration_sec=policy.block_duration_sec,
                    )
                elif policy_act in (AutomationPolicyAction.MONITOR, AutomationPolicyAction.RATE_LIMIT, AutomationPolicyAction.ESCALATE_FOR_REVIEW):
                    threat_severity = ThreatSeverity.MEDIUM
                    threat_confidence = conf
                    decision = ThreatDecision(
                        action=EnforcementAction(policy_act.value),
                        scope=EnforcementScope.SESSION,
                        severity=ThreatSeverity.MEDIUM,
                        confidence=conf,
                        reason=f"Unauthorized BOT behavior ({conf*100:.1f}%): policy action {policy_act.value}.",
                        origin_engine="BehavioralMLEngine",
                        evidence=[f"predicted_class=BOT ({conf*100:.1f}%)", f"timing_entropy={features['timing_entropy']:.2f}"],
                        decision_source="ML_BEHAVIORAL",
                        timestamp=now_ts,
                        session_id=session.session_id,
                        mitre_id="T1595.002",
                    )
        elif effective_class == "AI-AGENT":
            if auth_status in (AuthorizationStatus.AUTHORIZED, AuthorizationStatus.ALLOWLISTED):
                policy_act = policy.authorized_agent_action
                threat_severity = ThreatSeverity.NONE
                threat_confidence = 0.0
            else:
                policy_act = policy.unauthorized_agent_action
                if policy_act == AutomationPolicyAction.BLOCK_SESSION and conf >= policy.min_confidence_for_enforcement:
                    threat_severity = ThreatSeverity.HIGH
                    threat_confidence = conf
                    decision = ThreatDecision(
                        action=EnforcementAction.BLOCK_SESSION,
                        scope=EnforcementScope.SESSION,
                        severity=ThreatSeverity.HIGH,
                        confidence=conf,
                        reason=(
                            f"Prohibited unauthorized AI-AGENT behavior detected ({conf*100:.1f}% confidence) "
                            f"violating administrator automation policy."
                        ),
                        origin_engine="BehavioralMLEngine",
                        evidence=[
                            f"predicted_class=AI-AGENT (p={probs['AI-AGENT']:.3f})",
                            f"burstiness={features['burstiness']:.2f}",
                            f"mean_gap={features['mean_gap']:.2f}s",
                            f"timing_entropy={features['timing_entropy']:.2f}",
                            f"concurrent_flows_max={features['concurrent_flows_max']}",
                            f"authorization_status={auth_status.value}",
                        ],
                        decision_source="ML_BEHAVIORAL",
                        timestamp=now_ts,
                        session_id=session.session_id,
                        mitre_id="T1059.007",
                        block_duration_sec=policy.block_duration_sec,
                    )
                elif policy_act in (AutomationPolicyAction.MONITOR, AutomationPolicyAction.RATE_LIMIT, AutomationPolicyAction.ESCALATE_FOR_REVIEW):
                    threat_severity = ThreatSeverity.MEDIUM
                    threat_confidence = conf
                    decision = ThreatDecision(
                        action=EnforcementAction(policy_act.value),
                        scope=EnforcementScope.SESSION,
                        severity=ThreatSeverity.MEDIUM,
                        confidence=conf,
                        reason=f"Unauthorized AI-AGENT behavior ({conf*100:.1f}%): policy action {policy_act.value}.",
                        origin_engine="BehavioralMLEngine",
                        evidence=[f"predicted_class=AI-AGENT ({conf*100:.1f}%)", f"burstiness={features['burstiness']:.2f}"],
                        decision_source="ML_BEHAVIORAL",
                        timestamp=now_ts,
                        session_id=session.session_id,
                        mitre_id="T1059.007",
                    )

        # Update session behavioral state (separate from threat severity!)
        with session.lock:
            session.current_features = features
            session.predicted_class = effective_class
            session.class_probabilities = probs
            session.classification_confidence = conf
            session.authorization_status = auth_status
            session.last_ml_eval_ts = now_ts
            session.last_ml_eval_packet_count = session.total_packets
            session.window_index += 1
            session.feature_history.append(
                {
                    "timestamp": round(now_ts, 3),
                    "window_id": features["window_id"],
                    "timing_entropy": features["timing_entropy"],
                    "burstiness": features["burstiness"],
                    "concurrent_flows_max": features["concurrent_flows_max"],
                    "in_out_ratio": features["in_out_ratio"],
                    "mean_gap": features["mean_gap"],
                    "std_gap": features["std_gap"],
                    "num_flows": features["num_flows"],
                }
            )
            if len(session.feature_history) > 100:
                session.feature_history = session.feature_history[-100:]
            session.classification_history.append(
                {
                    "timestamp": round(now_ts, 3),
                    "window_id": features["window_id"],
                    "predicted_class": effective_class,
                    "raw_top_class": raw_pred,
                    "prob_human": probs["HUMAN"],
                    "prob_bot": probs["BOT"],
                    "prob_agent": probs["AI-AGENT"],
                    "confidence": round(conf, 4),
                    "authorization_status": auth_status.value,
                }
            )
            if len(session.classification_history) > 100:
                session.classification_history = session.classification_history[-100:]
            if threat_severity != ThreatSeverity.NONE:
                session.update_threat_severity(threat_severity, threat_confidence, threat_confidence)

        return {
            "sufficient_evidence": True,
            "features": scored,
            "predicted_class": effective_class,
            "raw_top_class": raw_pred,
            "confidence": conf,
            "probabilities": probs,
            "authorization_status": auth_status.value,
            "threat_severity": threat_severity.value,
            "threat_confidence": threat_confidence,
            "decision": decision,
        }

    def get_avg_latency_ms(self) -> float:
        with self._lock:
            if self._inference_count == 0:
                return 0.0
            return round((self._total_inference_ns / self._inference_count) / 1e6, 3)

    def is_healthy(self) -> bool:
        return self._available
