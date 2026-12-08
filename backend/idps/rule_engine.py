"""
backend/idps/rule_engine.py
=============================================================================
Fast Deterministic Rule-Based Detection & Policy Engine (Engine A).

Evaluates administrator-defined blocking rules, allowlists, IP/CIDR blocks,
port/protocol restrictions, SNI/JA3 matches, and deterministic payload rules
with:
  - Priority ordering (lower priority number evaluated first)
  - Expiration enforcement
  - Conflict resolution (explicit highest-priority match wins; allowlist rules
    at higher priority short-circuit lower-priority blocks)
  - Live hot-reload without restarting the packet pipeline
  - Match count & last-triggered telemetry + measured rule evaluation latency
=============================================================================
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from backend.idps.models import (
    EnforcementAction,
    EnforcementScope,
    LivePacket,
    SecurityRule,
    ThreatDecision,
    ThreatSeverity,
)


def _match_ip_or_cidr(ip_str: str, pattern: str) -> bool:
    if not pattern or pattern == "*":
        return True
    pattern = pattern.strip()
    if ip_str == pattern:
        return True
    if "/" in pattern:
        try:
            return ipaddress.IPv4Address(ip_str) in ipaddress.IPv4Network(pattern, strict=False)
        except ValueError:
            return False
    return False


class RuleBasedDetectionEngine:
    """Thread-safe deterministic rule engine supporting hot reload and sub-ms evaluation."""

    def __init__(self, rules: Optional[List[SecurityRule]] = None):
        self._lock = threading.RLock()
        self._rules: Dict[str, SecurityRule] = {}
        self._sorted_rules: List[SecurityRule] = []
        self._eval_count: int = 0
        self._total_eval_ns: int = 0
        if rules:
            for r in rules:
                self._rules[r.rule_id] = r
            self._rebuild_index()

    def _rebuild_index(self) -> None:
        # Deterministic conflict resolution: priority ASC, then creation timestamp ASC
        self._sorted_rules = sorted(
            self._rules.values(),
            key=lambda r: (r.priority, r.created_at, r.rule_id),
        )

    def load_rules(self, rules: List[SecurityRule]) -> None:
        """Hot-replaces the active rule table atomically."""
        with self._lock:
            self._rules = {r.rule_id: r for r in rules}
            self._rebuild_index()

    def upsert_rule(self, rule: SecurityRule) -> SecurityRule:
        with self._lock:
            self._rules[rule.rule_id] = rule
            self._rebuild_index()
            return rule

    def delete_rule(self, rule_id: str) -> bool:
        with self._lock:
            removed = self._rules.pop(rule_id, None) is not None
            if removed:
                self._rebuild_index()
            return removed

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> Optional[SecurityRule]:
        with self._lock:
            r = self._rules.get(rule_id)
            if r is None:
                return None
            r.enabled = enabled
            return r

    def get_rule(self, rule_id: str) -> Optional[SecurityRule]:
        with self._lock:
            return self._rules.get(rule_id)

    def list_rules(self) -> List[SecurityRule]:
        with self._lock:
            return list(self._sorted_rules)

    def _matches_conditions(self, pkt: LivePacket, cond: Dict[str, Any]) -> Tuple[bool, List[str]]:
        if not cond:
            return False, []
        evidence: List[str] = []

        # Source IP / CIDR
        if "src_ip" in cond and cond["src_ip"]:
            if not _match_ip_or_cidr(pkt.src_ip, str(cond["src_ip"])):
                return False, []
            evidence.append(f"src_ip matched {cond['src_ip']}")

        # Destination IP / CIDR
        if "dst_ip" in cond and cond["dst_ip"]:
            if not _match_ip_or_cidr(pkt.dst_ip, str(cond["dst_ip"])):
                return False, []
            evidence.append(f"dst_ip matched {cond['dst_ip']}")

        # Either endpoint IP / CIDR
        if "ip" in cond and cond["ip"]:
            pat = str(cond["ip"])
            if not (_match_ip_or_cidr(pkt.src_ip, pat) or _match_ip_or_cidr(pkt.dst_ip, pat)):
                return False, []
            evidence.append(f"endpoint IP matched {pat}")

        # Ports
        if "src_port" in cond and cond["src_port"] is not None:
            if pkt.src_port != int(cond["src_port"]):
                return False, []
            evidence.append(f"src_port == {pkt.src_port}")

        if "dst_port" in cond and cond["dst_port"] is not None:
            target_ports = cond["dst_port"]
            if isinstance(target_ports, list):
                if pkt.dst_port not in [int(p) for p in target_ports]:
                    return False, []
            else:
                if pkt.dst_port != int(target_ports):
                    return False, []
            evidence.append(f"dst_port == {pkt.dst_port}")

        if "port" in cond and cond["port"] is not None:
            p_val = int(cond["port"])
            if pkt.src_port != p_val and pkt.dst_port != p_val:
                return False, []
            evidence.append(f"port == {p_val}")

        # Protocol
        if "protocol" in cond and cond["protocol"]:
            want = str(cond["protocol"]).upper()
            if want != "ANY" and pkt.protocol_name.upper() != want:
                return False, []
            if want != "ANY":
                evidence.append(f"protocol == {want}")

        # Direction
        if "direction" in cond and cond["direction"]:
            if pkt.direction.upper() != str(cond["direction"]).upper():
                return False, []
            evidence.append(f"direction == {pkt.direction}")

        # TLS SNI substring or regex
        if "sni" in cond and cond["sni"]:
            pat = str(cond["sni"]).lower()
            if not pkt.sni or pat not in pkt.sni.lower():
                return False, []
            evidence.append(f"TLS SNI matched '{pat}' ({pkt.sni})")

        # JA3 fingerprint
        if "ja3" in cond and cond["ja3"]:
            if not pkt.ja3 or str(cond["ja3"]) not in pkt.ja3:
                return False, []
            evidence.append(f"TLS JA3 matched '{cond['ja3']}'")

        # Cleartext payload substring / regex (only when payload is NOT encrypted)
        if "payload_contains" in cond and cond["payload_contains"]:
            if pkt.is_encrypted or not pkt.payload:
                return False, []
            needle = str(cond["payload_contains"]).encode("utf-8", errors="ignore").lower()
            if needle not in pkt.payload.lower():
                return False, []
            evidence.append(f"visible payload matched '{cond['payload_contains']}'")

        if "payload_regex" in cond and cond["payload_regex"]:
            if pkt.is_encrypted or not pkt.payload:
                return False, []
            try:
                text = pkt.payload.decode("latin-1", errors="ignore")
                if not re.search(str(cond["payload_regex"]), text, flags=re.IGNORECASE):
                    return False, []
                evidence.append(f"visible payload matched regex /{cond['payload_regex']}/")
            except re.error:
                return False, []

        return bool(evidence), evidence

    def evaluate(self, pkt: LivePacket, now: Optional[float] = None) -> Optional[ThreatDecision]:
        """
        Evaluates all active rules in priority order. Returns the winning ThreatDecision
        on first match (highest priority), or None if no deterministic rule matched.
        """
        t0 = time.perf_counter_ns()
        ts = now if now is not None else time.time()
        matched_rule: Optional[SecurityRule] = None
        matched_evidence: List[str] = []

        with self._lock:
            rules_snapshot = list(self._sorted_rules)

        for rule in rules_snapshot:
            if not rule.is_active(now=ts):
                continue
            ok, ev = self._matches_conditions(pkt, rule.conditions)
            if ok:
                matched_rule = rule
                matched_evidence = ev
                break

        elapsed_ns = time.perf_counter_ns() - t0
        with self._lock:
            self._eval_count += 1
            self._total_eval_ns += elapsed_ns
            if matched_rule is not None:
                matched_rule.match_count += 1
                matched_rule.last_triggered_at = ts

        if matched_rule is None:
            return None

        severity = ThreatSeverity.NONE if matched_rule.action == EnforcementAction.ALLOW else (
            ThreatSeverity.LOW if matched_rule.action in (EnforcementAction.MONITOR, EnforcementAction.RATE_LIMIT)
            else ThreatSeverity.HIGH
        )
        return ThreatDecision(
            action=matched_rule.action,
            scope=matched_rule.scope,
            severity=severity,
            confidence=1.0,
            reason=f"Rule '{matched_rule.name}' ({matched_rule.rule_id}) matched: {', '.join(matched_evidence)}",
            origin_engine="RuleBasedDetectionEngine",
            evidence=matched_evidence,
            rule_id=matched_rule.rule_id,
            mitre_id=matched_rule.mitre_id,
            decision_source="RULE",
            timestamp=ts,
            session_id=pkt.session_id,
            flow_id=pkt.flow_id,
            packet_id=pkt.packet_id,
            block_duration_sec=matched_rule.block_duration_sec,
        )

    def get_avg_latency_ms(self) -> float:
        with self._lock:
            if self._eval_count == 0:
                return 0.0
            return round((self._total_eval_ns / self._eval_count) / 1e6, 4)


def default_security_rules() -> List[SecurityRule]:
    """Baseline deterministic SOC security rules seeded into SQLite on first launch."""
    return [
        SecurityRule(
            rule_id="RULE-001",
            name="Block Known C2 Test Subnet",
            description="Immediately blocks confirmed malicious command-and-control indicator 198.51.100.250.",
            conditions={"dst_ip": "198.51.100.250"},
            action=EnforcementAction.BLOCK_SESSION,
            scope=EnforcementScope.SESSION,
            priority=10,
            enabled=True,
            created_by="system",
            block_duration_sec=900,
            mitre_id="T1071.001",
        ),
        SecurityRule(
            rule_id="RULE-002",
            name="Block Cleartext Telnet Administration",
            description="Blocks unencrypted legacy Telnet traffic on TCP port 23.",
            conditions={"protocol": "TCP", "dst_port": 23},
            action=EnforcementAction.BLOCK_SESSION,
            scope=EnforcementScope.SESSION,
            priority=20,
            enabled=True,
            created_by="system",
            block_duration_sec=600,
            mitre_id="T1021",
        ),
        SecurityRule(
            rule_id="RULE-003",
            name="Block Prohibited Headless Runner SNI",
            description="Demonstrates deterministic SNI policy enforcement (disabled by default; enable in Admin Console).",
            conditions={"sni": "malicious-c2.invalid"},
            action=EnforcementAction.BLOCK_SESSION,
            scope=EnforcementScope.SESSION,
            priority=30,
            enabled=True,
            created_by="system",
            block_duration_sec=900,
            mitre_id="T1573.002",
        ),
    ]
