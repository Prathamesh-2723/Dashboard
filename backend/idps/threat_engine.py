"""
backend/idps/threat_engine.py
=============================================================================
Threat Assessment and Decision Engine (Engine D).

Combines structured evidence from:
  - Existing Blocked Registry
  - Rule-Based Detection Engine (Engine A)
  - Packet & Stream Analysis Engine (Engine B)
  - Behavioral Machine Learning Engine (Engine C)
  - Session History & Monitoring Sensitivity

Produces a single auditable `ThreatDecision` specifying:
  - action (ALLOW, HOLD_SESSION, DROP_PACKET, BLOCK_FLOW, BLOCK_SESSION,
            BLOCK_CLIENT, RATE_LIMIT, MONITOR, ESCALATE_FOR_REVIEW)
  - scope (PACKET, FLOW, SESSION, CLIENT)
  - severity, confidence, reason, evidence, origin_engine, decision_source, mitre_id
=============================================================================
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from backend.idps.models import (
    EnforcementAction,
    EnforcementScope,
    InspectionFinding,
    LivePacket,
    SEVERITY_RANK,
    ThreatDecision,
    ThreatSeverity,
)
from backend.idps.session_manager import BehavioralSession


class ThreatAssessmentEngine:
    """Arbitrates multi-engine evidence into deterministic enforcement verdicts."""

    def __init__(self, default_block_duration_sec: int = 600):
        self.default_block_duration_sec = default_block_duration_sec

    def decision_from_existing_block(
        self,
        pkt: LivePacket,
        block_entry: Dict[str, Any],
    ) -> ThreatDecision:
        scope = EnforcementScope(block_entry.get("scope", "SESSION"))
        action = {
            EnforcementScope.CLIENT: EnforcementAction.BLOCK_CLIENT,
            EnforcementScope.SESSION: EnforcementAction.BLOCK_SESSION,
            EnforcementScope.FLOW: EnforcementAction.BLOCK_FLOW,
        }.get(scope, EnforcementAction.BLOCK_SESSION)
        return ThreatDecision(
            action=action,
            scope=scope,
            severity=ThreatSeverity(block_entry.get("severity", "HIGH")),
            confidence=1.0,
            reason=f"Existing active {scope.value} block enforced immediately: {block_entry.get('reason', '')}",
            origin_engine="BlockedRegistry",
            evidence=[f"Matched active block target={block_entry.get('target_id')}"],
            mitre_id=block_entry.get("mitre_id") or None,
            decision_source="RULE",
            timestamp=time.time(),
            session_id=pkt.session_id,
            flow_id=pkt.flow_id,
            packet_id=pkt.packet_id,
        )

    def assess_fast_inspection(
        self,
        pkt: LivePacket,
        session: BehavioralSession,
        finding: InspectionFinding,
    ) -> ThreatDecision:
        """Converts a fast packet/stream inspection finding into an inline ThreatDecision."""
        now = time.time()
        if not finding.threat_detected:
            return ThreatDecision(
                action=EnforcementAction.ALLOW,
                scope=EnforcementScope.PACKET,
                severity=ThreatSeverity.NONE,
                confidence=1.0,
                reason="Packet cleared fast rule and protocol/signature inspection.",
                origin_engine=finding.engine_name,
                evidence=[],
                decision_source="SIGNATURE",
                timestamp=now,
                session_id=pkt.session_id,
                flow_id=pkt.flow_id,
                packet_id=pkt.packet_id,
            )

        # Scenario 6: Confirmed immediate threat or TCP retransmission of blocked bytes
        if finding.immediate_block:
            return ThreatDecision(
                action=finding.recommended_action,
                scope=finding.recommended_scope,
                severity=finding.severity,
                confidence=finding.confidence,
                reason=f"Immediate threat detected ({finding.threat_type}): {'; '.join(finding.evidence)}",
                origin_engine=finding.engine_name,
                evidence=list(finding.evidence),
                signature_id=finding.signature_id,
                mitre_id=finding.mitre_id,
                decision_source="SIGNATURE",
                timestamp=now,
                session_id=pkt.session_id,
                flow_id=pkt.flow_id,
                packet_id=pkt.packet_id,
                block_duration_sec=self.default_block_duration_sec,
            )

        # Scenario 1: Suspicious indicator -> hold session before forwarding
        if finding.requires_deep_analysis or finding.recommended_action == EnforcementAction.HOLD_SESSION:
            return ThreatDecision(
                action=EnforcementAction.HOLD_SESSION,
                scope=EnforcementScope.SESSION,
                severity=finding.severity,
                confidence=finding.confidence,
                reason=f"Suspicious packet indicator ({finding.threat_type}): isolating session for deep inspection.",
                origin_engine=finding.engine_name,
                evidence=list(finding.evidence),
                signature_id=finding.signature_id,
                mitre_id=finding.mitre_id,
                decision_source="PACKET_ANOMALY",
                timestamp=now,
                session_id=pkt.session_id,
                flow_id=pkt.flow_id,
                packet_id=pkt.packet_id,
            )

        return ThreatDecision(
            action=finding.recommended_action,
            scope=finding.recommended_scope,
            severity=finding.severity,
            confidence=finding.confidence,
            reason=f"Inspection verdict ({finding.threat_type}): {'; '.join(finding.evidence)}",
            origin_engine=finding.engine_name,
            evidence=list(finding.evidence),
            signature_id=finding.signature_id,
            mitre_id=finding.mitre_id,
            decision_source="SIGNATURE",
            timestamp=now,
            session_id=pkt.session_id,
            flow_id=pkt.flow_id,
            packet_id=pkt.packet_id,
            block_duration_sec=self.default_block_duration_sec,
        )

    def assess_deep_analysis(
        self,
        pkt: LivePacket,
        session: BehavioralSession,
        finding: InspectionFinding,
    ) -> ThreatDecision:
        """
        Arbitrates deep analysis results considering session history & prior alerts:
          - Cleared -> ALLOW / MONITOR (Scenario 2)
          - Isolated packet-level safe threat -> DROP_PACKET (Scenario 4)
          - Confirmed high-severity or stream-level threat -> BLOCK_SESSION / BLOCK_FLOW (Scenario 3)
          - Repeated isolated threats in heightened monitoring -> escalate to BLOCK_SESSION
        """
        now = time.time()
        if not finding.threat_detected:
            return ThreatDecision(
                action=EnforcementAction.MONITOR,
                scope=EnforcementScope.SESSION,
                severity=ThreatSeverity.NONE,
                confidence=finding.confidence,
                reason="Suspicious packet cleared after deep analysis; resuming session under heightened monitoring.",
                origin_engine=finding.engine_name,
                evidence=list(finding.evidence),
                decision_source="PACKET_ANOMALY",
                timestamp=now,
                session_id=pkt.session_id,
                flow_id=pkt.flow_id,
                packet_id=pkt.packet_id,
            )

        # Escalate repeated isolated packet drops in an already-heightened session
        with session.lock:
            prior_drops = session.dropped_packets
            sensitivity = session.monitoring_sensitivity

        if (
            finding.recommended_action == EnforcementAction.DROP_PACKET
            and finding.protocol_safe_packet_drop
            and prior_drops < 3
            and sensitivity < 2.0
        ):
            return ThreatDecision(
                action=EnforcementAction.DROP_PACKET,
                scope=EnforcementScope.PACKET,
                severity=finding.severity,
                confidence=finding.confidence,
                reason=(
                    f"Isolated packet-level threat ({finding.threat_type}) rejected safely; "
                    f"session continues under increased monitoring sensitivity."
                ),
                origin_engine=finding.engine_name,
                evidence=list(finding.evidence),
                signature_id=finding.signature_id,
                mitre_id=finding.mitre_id,
                decision_source="SIGNATURE",
                timestamp=now,
                session_id=pkt.session_id,
                flow_id=pkt.flow_id,
                packet_id=pkt.packet_id,
            )

        # Confirmed session or flow block (Scenario 3 / TCP stream-safety escalation)
        action = (
            EnforcementAction.BLOCK_FLOW
            if finding.recommended_action == EnforcementAction.BLOCK_FLOW
            else EnforcementAction.BLOCK_SESSION
        )
        scope = (
            EnforcementScope.FLOW
            if action == EnforcementAction.BLOCK_FLOW
            else EnforcementScope.SESSION
        )
        return ThreatDecision(
            action=action,
            scope=scope,
            severity=finding.severity if SEVERITY_RANK[finding.severity] >= SEVERITY_RANK[ThreatSeverity.HIGH] else ThreatSeverity.HIGH,
            confidence=finding.confidence,
            reason=f"Confirmed threat ({finding.threat_type}) during deep analysis: {'; '.join(finding.evidence)}",
            origin_engine=finding.engine_name,
            evidence=list(finding.evidence),
            signature_id=finding.signature_id,
            mitre_id=finding.mitre_id,
            decision_source="SIGNATURE",
            timestamp=now,
            session_id=pkt.session_id,
            flow_id=pkt.flow_id,
            packet_id=pkt.packet_id,
            block_duration_sec=self.default_block_duration_sec,
        )
