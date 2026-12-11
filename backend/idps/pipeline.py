"""
backend/idps/pipeline.py
=============================================================================
Real-Time Stateful Deep Packet Inspection & Intrusion Prevention Engine (IDPS).

Orchestrates concurrent multi-session packet processing across:
  - Acquisition (Passive Live NIC / Inline Gateway / PCAP Replay / Direct Injection)
  - Per-session ordered worker shards (parallel across sessions, ordered within flows)
  - Engine A: Fast Deterministic Rule Engine
  - Engine B: Packet & TCP-Stream Analysis Engine
  - Selective Session Buffer Manager (bounded memory + timeout/overflow policies)
  - Engine C: Background Behavioral ML Engine (30s rolling window, existing GBDT model)
  - Engine D: Threat Assessment & Decision Engine
  - Off-critical-path Explainability (SHAP ONLY for ML decisions + MITRE ATT&CK RAG)
  - Non-blocking Async Batched SQLite Writer
  - Real-time Performance & Health Telemetry (measured, never fabricated)
=============================================================================
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import queue
import threading
import time
import uuid
from collections import deque
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from backend.database import (
    append_audit_log,
    delete_security_rule_record,
    get_setting,
    list_security_rule_records,
    set_setting,
    upsert_security_rule_record,
)
from backend.explainer import compute_local_attributions
from backend.idps.behavioral_engine import BehavioralMLEngine
from backend.idps.buffer_manager import SelectiveSessionBufferManager
from backend.idps.db_writer import AsyncDatabaseWriter
from backend.idps.enforcement import (
    EnforcementAdapter,
    InlineTestGatewayAdapter,
    LiveInterfaceCaptureSource,
    LocalSocketInlineProxy,
    OSInlineEnforcementProbe,
    PCAPReplaySource,
    PassiveMonitorAdapter,
    WinDivertGatewayAdapter,
)
from backend.idps.recorder import DEFAULT_CAPTURE_DIR, PacketRecordingPipeline
from backend.idps.models import (
    AutomationPolicy,
    BufferConfig,
    EnforcementAction,
    EnforcementScope,
    FailurePolicy,
    InspectionFinding,
    LivePacket,
    OperationMode,
    PacketDisposition,
    SecurityRule,
    SessionState,
    ThreatDecision,
    ThreatSeverity,
)
from backend.idps.packet_inspector import PacketAndStreamAnalysisEngine
from backend.idps.rule_engine import RuleBasedDetectionEngine, default_security_rules
from backend.idps.session_manager import BehavioralSession, NetworkFlow, SessionManager
from backend.idps.threat_engine import ThreatAssessmentEngine
from backend.rag_engine import get_rag_engine


class IDPSEngine:
    """
    Production-grade Real-Time Stateful DPI & IDPS Coordinator.
    Supports both synchronous direct injection (for deterministic tests / benchmarks)
    and asynchronous multi-threaded sharded streaming (for continuous live / replay traffic).
    """

    def __init__(
        self,
        mode: OperationMode = OperationMode.INLINE_PREVENTION,
        adapter: Optional[EnforcementAdapter] = None,
        buffer_config: Optional[BufferConfig] = None,
        automation_policy: Optional[AutomationPolicy] = None,
        num_workers: int = 4,
        max_queue_per_worker: int = 4096,
        enable_db_writer: bool = True,
        enable_recording: Optional[bool] = None,
        enable_raw_pcap: bool = True,
        capture_dir: str = DEFAULT_CAPTURE_DIR,
        load_persisted_rules: bool = True,
        ml_eval_interval_sec: float = 2.0,
        shap_explainer_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        rag_query_fn: Optional[Callable[[str, Optional[str]], Dict[str, Any]]] = None,
    ):
        self.mode = mode
        if adapter is not None:
            self.adapter = adapter
        elif mode == OperationMode.PASSIVE_MONITORING:
            self.adapter = PassiveMonitorAdapter()
        elif mode == OperationMode.REAL_INLINE_PREVENTION:
            self.adapter = WinDivertGatewayAdapter(allow_os_interception=False)
        else:
            self.adapter = InlineTestGatewayAdapter()

        self.buffer_config = buffer_config or self._load_buffer_config_from_settings()
        self.automation_policy = automation_policy or self._load_automation_policy_from_settings()

        # Core engines
        self.session_manager = SessionManager(
            inactivity_timeout_sec=self.buffer_config.session_inactivity_timeout_sec,
            monitored_duration_sec=self.buffer_config.monitored_duration_sec,
        )
        self.buffer_manager = SelectiveSessionBufferManager(config=self.buffer_config)
        self.rule_engine = RuleBasedDetectionEngine()
        self.packet_inspector = PacketAndStreamAnalysisEngine()
        self.behavioral_engine = BehavioralMLEngine(policy=self.automation_policy, window_size_sec=30)
        self.threat_engine = ThreatAssessmentEngine(
            default_block_duration_sec=self.buffer_config.default_block_duration_sec
        )

        # Optional injected hooks (also useful for testing explainability/LLM fault tolerance!)
        self._shap_fn = shap_explainer_fn or compute_local_attributions
        self._rag_fn = rag_query_fn

        # Load deterministic rules from SQLite (or seed defaults if empty)
        if load_persisted_rules:
            self._init_rules_from_db()

        # Async batched DB writer (sessions/flows/incidents/decisions) + Mandatory Packet Recorder
        self.enable_db_writer = enable_db_writer
        self.enable_recording = enable_db_writer if enable_recording is None else bool(enable_recording)
        self.db_writer = AsyncDatabaseWriter()
        self.recorder = PacketRecordingPipeline(
            capture_dir=capture_dir,
            enable_raw_pcap=enable_raw_pcap,
        )

        # Sharded worker queues (ordered per session, concurrent across independent sessions)
        self.num_workers = max(1, int(num_workers))
        self._worker_queues: List[queue.Queue] = [
            queue.Queue(maxsize=max_queue_per_worker) for _ in range(self.num_workers)
        ]
        self._worker_threads: List[threading.Thread] = []
        self._stop_event = threading.Event()
        self._running = False

        # Independent thread pools for off-critical-path tasks
        self._analysis_pool: Optional[concurrent.futures.ThreadPoolExecutor] = None
        self._explain_pool: Optional[concurrent.futures.ThreadPoolExecutor] = None
        self._bg_ml_thread: Optional[threading.Thread] = None
        self._bg_housekeeper_thread: Optional[threading.Thread] = None
        self._ml_eval_interval_sec = ml_eval_interval_sec

        # Active acquisition sources
        self._replay_source: Optional[PCAPReplaySource] = None
        self._live_source: Optional[LiveInterfaceCaptureSource] = None
        self._windivert_adapter: Optional[WinDivertGatewayAdapter] = None

        # SOC Analyst live alerts & incidents ring buffer
        self._alerts_lock = threading.RLock()
        self._recent_alerts: Deque[Dict[str, Any]] = deque(maxlen=300)
        self._recent_incidents: Deque[Dict[str, Any]] = deque(maxlen=300)

        # Measured operational telemetry (NO hardcoded/simulated figures)
        self._metrics_lock = threading.Lock()
        self._started_at: float = time.time()
        self._total_observed: int = 0
        self._total_passively_observed: int = 0
        self._total_forwarded: int = 0
        self._total_released: int = 0
        self._total_dropped: int = 0
        self._total_buffered: int = 0
        self._capture_losses: int = 0
        self._in_bytes_total: int = 0
        self._out_bytes_total: int = 0
        self._latencies_ms: Deque[float] = deque(maxlen=2000)
        self._normal_latencies_ms: Deque[float] = deque(maxlen=2000)
        self._held_durations_ms: Deque[float] = deque(maxlen=1000)
        self._rate_samples: Deque[Tuple[float, int, int, int]] = deque(maxlen=5000)  # (ts, pkt=1, in_b, out_b)
        self._explain_service_healthy: bool = True
        self._explain_failures: int = 0
        self._analysis_queue_count: int = 0

    # -------------------------------------------------------------------------
    # Settings & Rule Persistence Synchronization
    # -------------------------------------------------------------------------
    def _load_automation_policy_from_settings(self) -> AutomationPolicy:
        try:
            raw = get_setting("idps_automation_policy", "")
            if raw:
                return AutomationPolicy.from_dict(json.loads(raw))
            thresh = float(get_setting("uncertainty_threshold", "0.65"))
            return AutomationPolicy(uncertainty_threshold=thresh)
        except Exception:
            return AutomationPolicy()

    def _load_buffer_config_from_settings(self) -> BufferConfig:
        try:
            raw = get_setting("idps_buffer_config", "")
            if raw:
                return BufferConfig.from_dict(json.loads(raw))
        except Exception:
            pass
        return BufferConfig()

    def _init_rules_from_db(self) -> None:
        try:
            rows = list_security_rule_records()
            if not rows:
                for r in default_security_rules():
                    upsert_security_rule_record(r.to_dict())
                rows = list_security_rule_records()
            rules = [
                SecurityRule(
                    rule_id=r["rule_id"],
                    name=r["name"],
                    description=r["description"],
                    conditions=r["conditions"],
                    action=EnforcementAction(r["action"]),
                    scope=EnforcementScope(r["scope"]),
                    priority=int(r["priority"]),
                    enabled=bool(r["enabled"]),
                    created_at=float(r["created_at"]),
                    expires_at=r["expires_at"],
                    created_by=r["created_by"],
                    match_count=int(r["match_count"]),
                    last_triggered_at=r["last_triggered_at"],
                    block_duration_sec=int(r["block_duration_sec"]),
                    mitre_id=r["mitre_id"] or None,
                )
                for r in rows
            ]
            self.rule_engine.load_rules(rules)
        except Exception:
            self.rule_engine.load_rules(default_security_rules())

    def reload_rules_from_db(self) -> int:
        """Hot-reloads rules from SQLite into memory without restarting packet processing."""
        self._init_rules_from_db()
        return len(self.rule_engine.list_rules())

    def upsert_rule(self, rule: SecurityRule, persist: bool = True, actor: str = "Admin") -> SecurityRule:
        self.rule_engine.upsert_rule(rule)
        if persist:
            upsert_security_rule_record(rule.to_dict())
            append_audit_log(
                action="IDPS Rule Upserted",
                target=rule.rule_id,
                details=f"Rule '{rule.name}' ({rule.action.value}/{rule.scope.value}, priority={rule.priority}, enabled={rule.enabled})",
                status="Success",
                user=actor,
                role="Admin",
            )
        return rule

    def delete_rule(self, rule_id: str, persist: bool = True, actor: str = "Admin") -> bool:
        ok = self.rule_engine.delete_rule(rule_id)
        if persist:
            db_ok = delete_security_rule_record(rule_id)
            ok = ok or db_ok
            if ok:
                append_audit_log(
                    action="IDPS Rule Deleted",
                    target=rule_id,
                    details=f"Deleted security rule {rule_id}",
                    status="Success",
                    user=actor,
                    role="Admin",
                )
        return ok

    def update_automation_policy(self, policy: AutomationPolicy, persist: bool = True, actor: str = "Admin") -> None:
        self.automation_policy = policy
        self.behavioral_engine.update_policy(policy)
        if persist:
            set_setting("idps_automation_policy", json.dumps(policy.to_dict()), updated_by=actor)
            append_audit_log(
                action="Automation Policy Updated",
                target="IDPS_AUTOMATION_POLICY",
                details=f"BOT={policy.unauthorized_bot_action.value}, AI-AGENT={policy.unauthorized_agent_action.value}, UNCERTAIN={policy.uncertain_action.value}",
                status="Updated",
                user=actor,
                role="Admin",
            )

    def update_buffer_config(self, config: BufferConfig, persist: bool = True, actor: str = "Admin") -> None:
        self.buffer_config = config
        self.buffer_manager.update_config(config)
        self.session_manager.inactivity_timeout_sec = config.session_inactivity_timeout_sec
        self.session_manager.monitored_duration_sec = config.monitored_duration_sec
        self.threat_engine.default_block_duration_sec = config.default_block_duration_sec
        if persist:
            set_setting("idps_buffer_config", json.dumps(config.to_dict()), updated_by=actor)
            append_audit_log(
                action="Buffer & Timeout Policy Updated",
                target="IDPS_BUFFER_CONFIG",
                details=f"max_held={config.max_simultaneously_held_sessions}, timeout={config.max_analysis_duration_sec}s, policy={config.timeout_failure_policy.value}",
                status="Updated",
                user=actor,
                role="Admin",
            )

    # -------------------------------------------------------------------------
    # Lifecycle Management (Start / Stop / Mode Switch)
    # -------------------------------------------------------------------------
    def start(self) -> None:
        if self._running:
            return
        self._stop_event.clear()
        self._running = True
        self._started_at = time.time()

        if self.enable_db_writer:
            self.db_writer.start()
        if self.enable_recording:
            self.recorder.start()

        self._analysis_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=max(2, self.num_workers), thread_name_prefix="IDPS-DeepAnalysis"
        )
        self._explain_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=2, thread_name_prefix="IDPS-Explain"
        )

        self._worker_threads = []
        for idx in range(self.num_workers):
            t = threading.Thread(
                target=self._worker_shard_loop,
                args=(idx,),
                name=f"IDPS-Worker-{idx}",
                daemon=True,
            )
            t.start()
            self._worker_threads.append(t)

        self._bg_ml_thread = threading.Thread(
            target=self._background_ml_loop, name="IDPS-BehavioralML", daemon=True
        )
        self._bg_ml_thread.start()

        self._bg_housekeeper_thread = threading.Thread(
            target=self._housekeeper_loop, name="IDPS-Housekeeper", daemon=True
        )
        self._bg_housekeeper_thread.start()

    def shutdown(self, timeout: float = 5.0) -> Dict[str, Any]:
        """Graceful shutdown: stops sources, drains/cleans buffers, closes sessions, flushes DB."""
        self.stop_acquisition()
        self._stop_event.set()

        for t in self._worker_threads:
            if t.is_alive():
                t.join(timeout=min(2.0, timeout))
        if self._bg_ml_thread and self._bg_ml_thread.is_alive():
            self._bg_ml_thread.join(timeout=1.5)
        if self._bg_housekeeper_thread and self._bg_housekeeper_thread.is_alive():
            self._bg_housekeeper_thread.join(timeout=1.5)

        if self._analysis_pool:
            self._analysis_pool.shutdown(wait=True, cancel_futures=True)
            self._analysis_pool = None
        if self._explain_pool:
            self._explain_pool.shutdown(wait=True, cancel_futures=True)
            self._explain_pool = None

        dropped_buf = self.buffer_manager.clear_all()
        closed_sessions = self.session_manager.close_all_sessions()

        # Persist final closed states for active sessions and drain mandatory recorder
        if self.enable_db_writer:
            for s in self.session_manager.list_sessions():
                self.db_writer.enqueue("session", s.to_summary_dict())
            self.db_writer.stop(timeout=timeout)
        if self.enable_recording:
            self.recorder.stop(timeout=timeout)

        self._running = False
        return {
            "shutdown_clean": True,
            "buffered_packets_cleaned": dropped_buf,
            "sessions_closed": closed_sessions,
            "recording_stats": self.recorder.get_stats() if self.enable_recording else {},
        }

    def set_mode(self, mode: OperationMode) -> Dict[str, Any]:
        """Switches between PASSIVE_MONITORING, INLINE_PREVENTION, and PCAP_REPLAY."""
        self.mode = mode
        if mode == OperationMode.PASSIVE_MONITORING:
            self.adapter = PassiveMonitorAdapter()
        else:
            if not isinstance(self.adapter, InlineTestGatewayAdapter):
                self.adapter = InlineTestGatewayAdapter()
        return self.adapter.get_capabilities()

    def start_pcap_replay(
        self,
        pcap_bytes: bytes,
        speed_multiplier: float = 20.0,
        loop: bool = False,
        session_hint: Optional[str] = None,
        inline_enforcement: bool = True,
    ) -> Dict[str, Any]:
        """Starts continuous PCAP replay feeding packets into the live IDPS worker pool."""
        self.stop_acquisition()
        if not self._running:
            self.start()
        if inline_enforcement:
            self.mode = OperationMode.PCAP_REPLAY
            if not isinstance(self.adapter, InlineTestGatewayAdapter):
                self.adapter = InlineTestGatewayAdapter()
        else:
            self.mode = OperationMode.PASSIVE_MONITORING
            self.adapter = PassiveMonitorAdapter()

        self._replay_source = PCAPReplaySource(
            pcap_bytes=pcap_bytes,
            on_packet=self.submit_packet,
            speed_multiplier=speed_multiplier,
            loop=loop,
            session_hint=session_hint,
        )
        self._replay_source.start()
        return {
            "started": True,
            "mode": self.mode.value,
            "speed_multiplier": speed_multiplier,
            "loop": loop,
            "inline_enforcement": inline_enforcement,
        }

    def start_passive_capture(self, interface: Optional[str] = None, bpf_filter: str = "ip and (tcp or udp or icmp)") -> Dict[str, Any]:
        """Starts real passive NIC sniffing (no wire modification, honest passive mode)."""
        self.stop_acquisition()
        if not self._running:
            self.start()
        self.mode = OperationMode.PASSIVE_MONITORING
        self.adapter = PassiveMonitorAdapter()
        self._live_source = LiveInterfaceCaptureSource(
            interface=interface,
            on_packet=self.submit_packet,
            bpf_filter=bpf_filter,
        )
        ok, msg = self._live_source.start()
        return {
            "started": ok,
            "message": msg,
            "mode": self.mode.value,
            "supports_real_blocking": False,
        }

    def start_windivert_interception(
        self,
        filter_expr: str = "tcp.DstPort == 18080 or tcp.SrcPort == 18080 or udp.DstPort == 18081 or udp.SrcPort == 18081",
        allow_os_interception: bool = False,
        allow_unrestricted_filter: bool = False,
    ) -> Dict[str, Any]:
        """
        Mode 3 — Starts genuine Windows OS-level inline interception via WinDivertGatewayAdapter.
        Requires explicit authorization (`allow_os_interception=True`), scoped filter, pydivert,
        and Administrator privileges. Never activates silently!
        """
        self.stop_acquisition()
        if not self._running:
            self.start()
        wd = WinDivertGatewayAdapter(
            filter_expr=filter_expr,
            allow_os_interception=allow_os_interception,
            allow_unrestricted_filter=allow_unrestricted_filter,
        )
        ok, msg = wd.start_interception(on_packet=self.submit_packet)
        if ok:
            self._windivert_adapter = wd
            self.adapter = wd
            self.mode = OperationMode.REAL_INLINE_PREVENTION
        return {
            "started": ok,
            "message": msg,
            "mode": self.mode.value,
            "capabilities": wd.get_capabilities(),
            "prerequisites": WinDivertGatewayAdapter.check_prerequisites(),
        }

    def emergency_stop(self) -> Dict[str, Any]:
        """Immediately halts all active interception/capture and clears held buffers safely."""
        self.stop_acquisition()
        dropped = self.buffer_manager.clear_all()
        for sess in self.session_manager.list_sessions():
            with sess.lock:
                sess.current_buffered_packets = 0
                sess.analysis_in_progress = False
                if sess.state in (SessionState.HELD, SessionState.UNDER_ANALYSIS):
                    sess.transition_to(
                        SessionState.CLOSED,
                        reason="Emergency stop halted interception and cleared held buffers",
                        actor="EmergencyStop",
                    )
        if self.enable_recording:
            self.recorder.flush(timeout=2.0)
        return {
            "emergency_stopped": True,
            "buffered_packets_cleared": dropped,
            "os_interception_active": False,
        }

    def stop_acquisition(self) -> None:
        if self._replay_source is not None:
            self._replay_source.stop()
            self._replay_source = None
        if self._live_source is not None:
            self._live_source.stop()
            self._live_source = None
        if self._windivert_adapter is not None:
            self._windivert_adapter.stop()
            self._windivert_adapter = None

    # -------------------------------------------------------------------------
    # Packet Submission & Sharded Concurrent Dispatch
    # -------------------------------------------------------------------------
    def _shard_index_for_packet(self, pkt: LivePacket) -> int:
        # Consistent shard assignment per client+hint guarantees in-order flow & session processing
        # while parallelizing independent clients/sessions across workers!
        client_key = pkt.src_ip if pkt.direction == "OUTBOUND" else pkt.dst_ip
        key = f"{client_key}:{pkt.session_hint or ''}".encode("utf-8")
        return int(hashlib.md5(key).hexdigest()[:8], 16) % self.num_workers

    def submit_packet(self, pkt: LivePacket) -> bool:
        """Non-blocking submission to the sharded worker pool (for live/replay streaming)."""
        if not self._running:
            self.process_packet(pkt)
            return True
        idx = self._shard_index_for_packet(pkt)
        try:
            self._worker_queues[idx].put_nowait(pkt)
            return True
        except queue.Full:
            with self._metrics_lock:
                self._capture_losses += 1
            return False

    def drain_queues(self, timeout: float = 5.0) -> None:
        """Waits until all sharded worker queues and active deep analysis tasks finish."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            q_total = sum(q.qsize() for q in self._worker_queues)
            with self._metrics_lock:
                a_cnt = self._analysis_queue_count
            if q_total == 0 and a_cnt == 0:
                time.sleep(0.02)
                if sum(q.qsize() for q in self._worker_queues) == 0 and self._analysis_queue_count == 0:
                    break
            time.sleep(0.01)

    def _worker_shard_loop(self, shard_idx: int) -> None:
        q = self._worker_queues[shard_idx]
        while not self._stop_event.is_set() or not q.empty():
            try:
                pkt = q.get(timeout=0.05)
            except queue.Empty:
                continue
            try:
                self.process_packet(pkt)
            finally:
                q.task_done()

    # -------------------------------------------------------------------------
    # CRITICAL PATH: REAL-TIME PACKET PROCESSING & ENFORCEMENT
    # -------------------------------------------------------------------------
    def process_packet(self, pkt: LivePacket, sync_deep_analysis: bool = False) -> ThreatDecision:
        """
        Processes a single packet through the complete real-time stateful DPI pipeline:
          1. Flow & Session association
          2. Stage 1 Immediate Enforcement (Blocked Registry + Deterministic Rules)
          3. Stage 2 Atomic Session State Gate (BLOCKED -> reject; HELD/UNDER_ANALYSIS -> buffer)
          4. Stage 3 Fast Packet & TCP-Stream Inspection
             - Clean -> forward immediately (zero artificial delay!)
             - Confirmed Immediate Threat -> Scenario 6 immediate block
             - Suspicious Indicator -> Scenario 1 hold & buffer + trigger deep analysis
          5. Background DB recording & telemetry metrics (non-blocking)
        """
        t_start = time.perf_counter()

        # =====================================================================
        # STAGE 0: MANDATORY PRE-ENFORCEMENT PACKET RECORDING (SECTION 5)
        # Every observed packet MUST be recorded BEFORE any early return,
        # rule rejection, blocked-session drop, or parsing error!
        # =====================================================================
        pkt.operating_mode = self.mode.value
        pkt.real_enforcement_capable = bool(self.adapter.supports_real_blocking)
        if pkt.malformed and pkt.parsing_status == "PARSED":
            pkt.parsing_status = "MALFORMED"
            pkt.parsing_error = pkt.malformed_reason
        if self.enable_recording:
            self.recorder.record_initial_observation(pkt)

        session, flow, _client = self.session_manager.get_or_create_for_packet(pkt)
        is_outbound = pkt.src_ip == session.client_ip

        with self._metrics_lock:
            self._total_observed += 1
            if is_outbound:
                self._out_bytes_total += pkt.length
            else:
                self._in_bytes_total += pkt.length
            self._rate_samples.append(
                (time.time(), 1, 0 if is_outbound else pkt.length, pkt.length if is_outbound else 0)
            )

        decision: Optional[ThreatDecision] = None

        # =====================================================================
        # STAGE 1: IMMEDIATE DETERMINISTIC CHECKS (Scenario 6 - NO ML/SHAP WAIT)
        # =====================================================================
        # 1a. Already in Blocked Registry?
        existing_block = self.session_manager.check_existing_block(
            session_id=session.session_id,
            flow_id=flow.flow_id,
            client_ip=session.client_ip,
            now=pkt.timestamp,
        )
        if existing_block is not None:
            decision = self.threat_engine.decision_from_existing_block(pkt, existing_block)
            self._reject_packet_for_session(pkt, session, flow, decision, blocked_session=True)
            self._finish_packet_accounting(t_start, pkt, session, flow, decision)
            return decision

        # 1b. Fast Deterministic Rule Engine (Manual Blocking Rules / Allowlists / Policies)
        rule_decision = self.rule_engine.evaluate(pkt, now=pkt.timestamp)
        if rule_decision is not None:
            with session.lock:
                session.matched_rules.append(
                    {
                        "timestamp": round(rule_decision.timestamp, 3),
                        "rule_id": rule_decision.rule_id,
                        "action": rule_decision.action.value,
                        "reason": rule_decision.reason,
                    }
                )
            if rule_decision.action == EnforcementAction.ALLOW:
                # Explicit high-priority allowlist rule -> forward immediately
                self._forward_packet_for_session(pkt, session, flow, released=False)
                self._finish_packet_accounting(t_start, pkt, session, flow, rule_decision)
                return rule_decision
            elif rule_decision.action in (
                EnforcementAction.BLOCK_SESSION,
                EnforcementAction.BLOCK_FLOW,
                EnforcementAction.BLOCK_CLIENT,
            ):
                self._apply_block_decision(session, flow, pkt, rule_decision, actor="RuleBasedDetectionEngine")
                self._finish_packet_accounting(t_start, pkt, session, flow, rule_decision)
                return rule_decision
            elif rule_decision.action == EnforcementAction.DROP_PACKET:
                self._reject_packet_for_session(pkt, session, flow, rule_decision, blocked_session=False)
                self._finish_packet_accounting(t_start, pkt, session, flow, rule_decision)
                return rule_decision
            elif rule_decision.action == EnforcementAction.MONITOR:
                with session.lock:
                    session.transition_to(SessionState.MONITORED, reason=rule_decision.reason, actor="RuleEngine")
                    session.monitor_until = time.time() + self.buffer_config.monitored_duration_sec

        # =====================================================================
        # STAGE 2 & 3: ATOMIC SESSION-LOCKED STATE GATE + FAST PACKET INSPECTION
        # Prevents race conditions where a packet is forwarded after HELD/BLOCKED!
        # =====================================================================
        dispatch_analysis = False
        with session.lock:
            # Re-verify state atomically under session lock
            if session.state == SessionState.BLOCKED or flow.state == "BLOCKED":
                decision = ThreatDecision(
                    action=EnforcementAction.BLOCK_SESSION,
                    scope=EnforcementScope.SESSION,
                    severity=session.threat_severity,
                    confidence=1.0,
                    reason=session.blocking_reason or "Session is in BLOCKED state",
                    origin_engine="SessionStateGate",
                    decision_source="RULE",
                    session_id=session.session_id,
                    flow_id=flow.flow_id,
                    packet_id=pkt.packet_id,
                )
                self._reject_packet_for_session(pkt, session, flow, decision, blocked_session=True)
                self._finish_packet_accounting(t_start, pkt, session, flow, decision)
                return decision

            if session.state in (SessionState.HELD, SessionState.UNDER_ANALYSIS):
                # Scenario 1 step 5: Hold subsequent packets of the affected session in FIFO order
                pkt.held_since = time.perf_counter()
                pkt.initial_inspection_result = "HELD_EXISTING_SESSION"
                ok, overflow_reason = self.buffer_manager.enqueue(session.session_id, pkt, trigger_packet=False)
                if ok:
                    session.buffered_packets += 1
                    session.current_buffered_packets += 1
                    flow.buffered_packets += 1
                    with self._metrics_lock:
                        self._total_buffered += 1
                    if self.enable_recording:
                        self.recorder.record_lifecycle_transition(
                            pkt, PacketDisposition.HELD,
                            reason="Subsequent packet buffered while session is HELD/UNDER_ANALYSIS",
                            actor="SelectiveSessionBufferManager",
                        )
                    session.record_packet_event(pkt, note="Held in session buffer while session is under analysis")
                    decision = ThreatDecision(
                        action=EnforcementAction.HOLD_SESSION,
                        scope=EnforcementScope.SESSION,
                        severity=session.threat_severity,
                        confidence=0.7,
                        reason="Subsequent packet buffered while session is HELD/UNDER_ANALYSIS",
                        origin_engine="SelectiveSessionBufferManager",
                        decision_source="PACKET_ANOMALY",
                        session_id=session.session_id,
                        flow_id=flow.flow_id,
                        packet_id=pkt.packet_id,
                    )
                    self._finish_packet_accounting(t_start, pkt, session, flow, decision)
                    return decision
                else:
                    # Buffer overflow policy (NEVER overrides confirmed block!)
                    decision = self._handle_buffer_overflow_locked(session, flow, pkt, overflow_reason or "Buffer overflow")
                    self._finish_packet_accounting(t_start, pkt, session, flow, decision)
                    return decision

            # Stage 3: Fast Packet & Stream Inspection
            finding = self.packet_inspector.inspect_packet_fast(
                pkt, monitoring_sensitivity=session.monitoring_sensitivity
            )
            decision = self.threat_engine.assess_fast_inspection(pkt, session, finding)

            if decision.action == EnforcementAction.ALLOW:
                # Normal legitimate traffic -> forward immediately with minimal latency!
                pkt.initial_inspection_result = "NORMAL"
                self._forward_packet_for_session(pkt, session, flow, released=False)
                self._finish_packet_accounting(t_start, pkt, session, flow, decision)
                return decision

            if decision.action in (
                EnforcementAction.BLOCK_SESSION,
                EnforcementAction.BLOCK_FLOW,
                EnforcementAction.BLOCK_CLIENT,
            ):
                # Scenario 6: Confirmed known threat / protocol violation -> immediate block
                pkt.initial_inspection_result = "CONFIRMED_THREAT"
                self._apply_block_decision(session, flow, pkt, decision, actor=decision.origin_engine)
                self._finish_packet_accounting(t_start, pkt, session, flow, decision)
                return decision

            if decision.action == EnforcementAction.DROP_PACKET:
                # Immediate isolated malformed stateless packet drop
                pkt.initial_inspection_result = "CONFIRMED_THREAT"
                self._reject_packet_for_session(pkt, session, flow, decision, blocked_session=False)
                session.monitoring_sensitivity = min(2.5, session.monitoring_sensitivity + 0.5)
                session.transition_to(SessionState.MONITORED, reason=decision.reason, actor="PacketStreamInspector")
                session.monitor_until = time.time() + self.buffer_config.monitored_duration_sec
                self._finish_packet_accounting(t_start, pkt, session, flow, decision)
                return decision

            if decision.action == EnforcementAction.HOLD_SESSION:
                # Scenario 1: Suspicious packet -> isolate BEFORE forwarding!
                pkt.initial_inspection_result = "SUSPICIOUS"
                pkt.held_since = time.perf_counter()
                session.transition_to(SessionState.SUSPICIOUS, reason=decision.reason, actor="PacketStreamInspector")
                session.transition_to(SessionState.HELD, reason=decision.reason, actor="PacketStreamInspector")
                session.current_enforcement_action = EnforcementAction.HOLD_SESSION
                session.update_threat_severity(decision.severity, decision.confidence, decision.confidence)
                session.threat_indicators.append(
                    {
                        "timestamp": round(decision.timestamp, 3),
                        "signature_id": decision.signature_id,
                        "severity": decision.severity.value,
                        "reason": decision.reason,
                        "evidence": decision.evidence,
                    }
                )
                ok, overflow_reason = self.buffer_manager.enqueue(session.session_id, pkt, trigger_packet=True)
                if ok:
                    session.buffered_packets += 1
                    session.current_buffered_packets += 1
                    flow.buffered_packets += 1
                    with self._metrics_lock:
                        self._total_buffered += 1
                    if self.enable_recording:
                        self.recorder.record_lifecycle_transition(
                            pkt, PacketDisposition.HELD,
                            reason=decision.reason,
                            actor="PacketStreamInspector",
                        )
                    session.buffering_events.append(
                        {
                            "timestamp": round(time.time(), 3),
                            "event": "SESSION_HELD",
                            "packet_id": pkt.packet_id,
                            "reason": decision.reason,
                        }
                    )
                    session.record_packet_event(pkt, note="Suspicious packet held before forwarding")
                    if not session.analysis_in_progress:
                        session.analysis_in_progress = True
                        dispatch_analysis = True
                else:
                    decision = self._handle_buffer_overflow_locked(session, flow, pkt, overflow_reason or "Buffer limit reached")

        self._finish_packet_accounting(t_start, pkt, session, flow, decision)

        # Dispatch deep analysis outside `session.lock` so unrelated sessions never stall
        if dispatch_analysis:
            if sync_deep_analysis or self._analysis_pool is None:
                self._run_deep_analysis(session, pkt)
            else:
                with self._metrics_lock:
                    self._analysis_queue_count += 1
                self._analysis_pool.submit(self._run_deep_analysis_tracked, session, pkt)

        return decision

    # -------------------------------------------------------------------------
    # DEEP ANALYSIS WORKER (SCENARIOS 1, 2, 3, 4 + TIMEOUT / FAILURE POLICY)
    # -------------------------------------------------------------------------
    def _run_deep_analysis_tracked(self, session: BehavioralSession, trigger_pkt: LivePacket) -> None:
        try:
            self._run_deep_analysis(session, trigger_pkt)
        finally:
            with self._metrics_lock:
                self._analysis_queue_count = max(0, self._analysis_queue_count - 1)

    def _run_deep_analysis(self, session: BehavioralSession, trigger_pkt: LivePacket) -> ThreatDecision:
        """
        Executes detailed analysis on a HELD session with strict timeout enforcement.
        Implements Scenarios 2 (Clear & inspect remaining buffered), 3 (Block session),
        4 (Isolated safe packet drop + inspect remaining buffered), and timeout fail-open/closed.
        """
        with session.lock:
            if session.state == SessionState.BLOCKED:
                session.analysis_in_progress = False
                return ThreatDecision(
                    action=EnforcementAction.BLOCK_SESSION,
                    scope=EnforcementScope.SESSION,
                    severity=session.threat_severity,
                    confidence=1.0,
                    reason="Session already BLOCKED prior to deep analysis",
                    origin_engine="IDPSEngine",
                    session_id=session.session_id,
                )
            session.transition_to(
                SessionState.UNDER_ANALYSIS,
                reason=f"Deep inspection started on trigger packet {trigger_pkt.packet_id}",
                actor="DeepAnalysisWorker",
            )
            sensitivity = session.monitoring_sensitivity

        buffered_snapshot = self.buffer_manager.peek_packets(session.session_id)

        # Execute deep inspection with strict `max_analysis_duration_sec` timeout guard
        timed_out = False
        analysis_error: Optional[str] = None
        finding: Optional[InspectionFinding] = None

        timeout_sec = max(0.05, float(self.buffer_config.max_analysis_duration_sec))
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as guard_exec:
            fut = guard_exec.submit(
                self.packet_inspector.deep_analyze_packet_and_stream,
                trigger_pkt,
                buffered_snapshot,
                sensitivity,
            )
            try:
                finding = fut.result(timeout=timeout_sec)
            except concurrent.futures.TimeoutError:
                timed_out = True
                fut.cancel()
            except Exception as exc:
                analysis_error = str(exc)

        now = time.time()

        # Handle timeout or engine failure according to configured FailurePolicy
        if timed_out or analysis_error is not None or finding is None:
            policy = (
                self.buffer_config.timeout_failure_policy
                if timed_out
                else self.buffer_config.engine_unavailable_policy
            )
            reason = (
                f"Deep analysis exceeded timeout ({timeout_sec:.2f}s); executing {policy.value}"
                if timed_out
                else f"Deep analysis engine unavailable ({analysis_error}); executing {policy.value}"
            )
            return self._apply_failure_policy(session, trigger_pkt, policy, reason)

        decision = self.threat_engine.assess_deep_analysis(trigger_pkt, session, finding)

        # Apply verdict atomically under `session.lock` so no concurrent packet slips out of order!
        with session.lock:
            session.last_analysis_at = now
            session.analysis_in_progress = False
            session.decision_source = decision.decision_source

            # Guard: if another thread already blocked this session, never downgrade!
            if session.confirmed_block_decision or session.state == SessionState.BLOCKED:
                discarded = self.buffer_manager.discard_buffer(session.session_id, reason=session.blocking_reason)
                session.current_buffered_packets = 0
                for p in discarded:
                    self._reject_packet_for_session(p, session, self.session_manager.get_flow(p.flow_id or ""), decision, blocked_session=True)
                return decision

            # -----------------------------------------------------------------
            # SCENARIO 3: Confirmed Session-Level or Flow-Level Threat -> BLOCK
            # -----------------------------------------------------------------
            if decision.action in (EnforcementAction.BLOCK_SESSION, EnforcementAction.BLOCK_CLIENT):
                discarded = self.buffer_manager.discard_buffer(session.session_id, reason=decision.reason)
                session.current_buffered_packets = 0
                for p in discarded:
                    fl = self.session_manager.get_flow(p.flow_id or "")
                    self._reject_packet_for_session(p, session, fl, decision, blocked_session=True)
                self._register_block_and_incident_locked(session, self.session_manager.get_flow(trigger_pkt.flow_id or ""), trigger_pkt, decision)
                return decision

            if decision.action == EnforcementAction.BLOCK_FLOW:
                # Block ONLY the offending flow, discard its buffered packets, transition session to MONITORED
                bad_flow_id = trigger_pkt.flow_id
                all_buf = self.buffer_manager.drain_ordered(session.session_id)
                session.current_buffered_packets = 0
                for p in all_buf:
                    fl = self.session_manager.get_flow(p.flow_id or "")
                    if p.flow_id == bad_flow_id:
                        self._reject_packet_for_session(p, session, fl, decision, blocked_session=True)
                    else:
                        self._forward_packet_for_session(p, session, fl, released=True)
                self._register_block_and_incident_locked(session, self.session_manager.get_flow(bad_flow_id or ""), trigger_pkt, decision)
                session.transition_to(
                    SessionState.MONITORED,
                    reason=f"Flow {bad_flow_id} blocked; remaining session transitioned to MONITORED",
                    actor="DeepAnalysisWorker",
                    ts=now,
                )
                session.monitor_until = now + self.buffer_config.monitored_duration_sec
                session.monitoring_sensitivity = min(2.5, session.monitoring_sensitivity + 0.5)
                self._enqueue_db("session", session.to_summary_dict())
                return decision

            # -----------------------------------------------------------------
            # SCENARIO 4: Isolated Packet-Level Threat (Protocol-Safe Drop)
            # -----------------------------------------------------------------
            if decision.action == EnforcementAction.DROP_PACKET:
                # 1. Remove & reject ONLY the harmful trigger packet
                dropped_pkt = self.buffer_manager.drop_packet(session.session_id, trigger_pkt.packet_id)
                if dropped_pkt is None:
                    dropped_pkt = trigger_pkt
                fl = self.session_manager.get_flow(dropped_pkt.flow_id or "")
                self._reject_packet_for_session(dropped_pkt, session, fl, decision, blocked_session=False)
                session.monitoring_sensitivity = min(2.5, session.monitoring_sensitivity + 0.5)
                session.update_threat_severity(decision.severity, decision.confidence, decision.confidence)
                session.threat_history.append(decision.to_dict())
                session.buffering_events.append(
                    {
                        "timestamp": round(now, 3),
                        "event": "ISOLATED_PACKET_DROPPED",
                        "packet_id": dropped_pkt.packet_id,
                        "reason": decision.reason,
                    }
                )
                # 2. Independently inspect ALL remaining buffered packets before releasing!
                self._inspect_and_drain_remaining_buffer_locked(session, original_cleared=False, trigger_pkt_id=dropped_pkt.packet_id)
                return decision

            # -----------------------------------------------------------------
            # SCENARIO 2: Suspicious Packet Cleared After Analysis
            # Do NOT blindly release every buffered packet — inspect each one!
            # -----------------------------------------------------------------
            session.buffering_events.append(
                {
                    "timestamp": round(now, 3),
                    "event": "SUSPICIOUS_PACKET_CLEARED",
                    "packet_id": trigger_pkt.packet_id,
                    "reason": decision.reason,
                }
            )
            self._inspect_and_drain_remaining_buffer_locked(session, original_cleared=True, trigger_pkt_id=trigger_pkt.packet_id)
            return decision

    def _inspect_and_drain_remaining_buffer_locked(
        self,
        session: BehavioralSession,
        original_cleared: bool,
        trigger_pkt_id: str,
    ) -> None:
        """
        Caller MUST hold `session.lock`.
        Independently inspects every packet waiting in the session buffer:
          - Safe packets are released in exact FIFO order.
          - If a subsequently buffered packet is a confirmed high-severity threat -> BLOCK_SESSION
            and discard the rest!
          - If a subsequently buffered packet is an isolated safe threat -> DROP_PACKET and continue!
        """
        remaining = self.buffer_manager.drain_ordered(session.session_id)
        session.current_buffered_packets = 0
        now = time.time()

        for idx, bpkt in enumerate(remaining):
            fl = self.session_manager.get_flow(bpkt.flow_id or "")
            # Trigger packet was already verified safe in Scenario 2
            if original_cleared and bpkt.packet_id == trigger_pkt_id:
                self._forward_packet_for_session(bpkt, session, fl, released=True)
                continue

            # Independently inspect every subsequently buffered packet!
            sub_fast = self.packet_inspector.inspect_packet_fast(bpkt, monitoring_sensitivity=session.monitoring_sensitivity)
            if sub_fast.threat_detected:
                if sub_fast.immediate_block:
                    sub_dec = self.threat_engine.assess_fast_inspection(bpkt, session, sub_fast)
                else:
                    sub_deep = self.packet_inspector.deep_analyze_packet_and_stream(
                        bpkt, [bpkt], monitoring_sensitivity=session.monitoring_sensitivity
                    )
                    sub_dec = self.threat_engine.assess_deep_analysis(bpkt, session, sub_deep)

                if sub_dec.action in (EnforcementAction.BLOCK_SESSION, EnforcementAction.BLOCK_FLOW, EnforcementAction.BLOCK_CLIENT):
                    # Discard this packet and ALL subsequent packets in the buffer!
                    for tail_pkt in remaining[idx:]:
                        tfl = self.session_manager.get_flow(tail_pkt.flow_id or "")
                        self._reject_packet_for_session(tail_pkt, session, tfl, sub_dec, blocked_session=True)
                    self._register_block_and_incident_locked(session, fl, bpkt, sub_dec)
                    return
                elif sub_dec.action == EnforcementAction.DROP_PACKET:
                    self._reject_packet_for_session(bpkt, session, fl, sub_dec, blocked_session=False)
                    session.monitoring_sensitivity = min(2.5, session.monitoring_sensitivity + 0.5)
                    continue

            # Packet verified safe -> release in order!
            self._forward_packet_for_session(bpkt, session, fl, released=True)

        # Resume session under heightened monitoring (Scenario 2 step 5-7 & Scenario 4 step 4-6)
        session.transition_to(
            SessionState.MONITORED,
            reason="Buffered traffic inspected and safe packets released; heightened monitoring active",
            actor="DeepAnalysisWorker",
            ts=now,
        )
        session.current_enforcement_action = EnforcementAction.MONITOR
        session.monitor_until = now + self.buffer_config.monitored_duration_sec
        session.monitoring_sensitivity = max(session.monitoring_sensitivity, 1.35)
        self._enqueue_db("session", session.to_summary_dict())

    def _apply_failure_policy(
        self,
        session: BehavioralSession,
        pkt: LivePacket,
        policy: FailurePolicy,
        reason: str,
    ) -> ThreatDecision:
        """Applies configured FAIL_OPEN or FAIL_CLOSED policy; NEVER overrides confirmed BLOCKED!"""
        now = time.time()
        with session.lock:
            session.analysis_in_progress = False
            session.last_analysis_at = now

            # Invariant: NEVER use fail-open to override an already confirmed blocking decision!
            effective_policy = FailurePolicy.FAIL_CLOSED if session.confirmed_block_decision else policy
            buffered = self.buffer_manager.drain_ordered(session.session_id)
            session.current_buffered_packets = 0

            if effective_policy == FailurePolicy.FAIL_CLOSED:
                dec = ThreatDecision(
                    action=EnforcementAction.BLOCK_SESSION,
                    scope=EnforcementScope.SESSION,
                    severity=ThreatSeverity.HIGH,
                    confidence=0.8,
                    reason=f"{reason} (FAIL_CLOSED enforced)",
                    origin_engine="TimeoutFailureGuard",
                    evidence=[reason],
                    decision_source="TIMEOUT",
                    timestamp=now,
                    session_id=session.session_id,
                    flow_id=pkt.flow_id,
                    packet_id=pkt.packet_id,
                    block_duration_sec=self.buffer_config.default_block_duration_sec,
                )
                for bp in buffered:
                    fl = self.session_manager.get_flow(bp.flow_id or "")
                    self._reject_packet_for_session(bp, session, fl, dec, blocked_session=True)
                self._register_block_and_incident_locked(session, self.session_manager.get_flow(pkt.flow_id or ""), pkt, dec)
                self.buffer_manager.log_timeout_event(session.session_id, effective_policy, "BLOCK_SESSION", reason)
                return dec
            else:
                dec = ThreatDecision(
                    action=EnforcementAction.MONITOR,
                    scope=EnforcementScope.SESSION,
                    severity=ThreatSeverity.LOW,
                    confidence=0.5,
                    reason=f"{reason} (FAIL_OPEN: released buffered packets under heightened monitoring)",
                    origin_engine="TimeoutFailureGuard",
                    evidence=[reason],
                    decision_source="TIMEOUT",
                    timestamp=now,
                    session_id=session.session_id,
                    flow_id=pkt.flow_id,
                    packet_id=pkt.packet_id,
                )
                for bp in buffered:
                    fl = self.session_manager.get_flow(bp.flow_id or "")
                    self._forward_packet_for_session(bp, session, fl, released=True)
                session.transition_to(SessionState.MONITORED, reason=dec.reason, actor="TimeoutFailureGuard", ts=now)
                session.current_enforcement_action = EnforcementAction.MONITOR
                session.monitor_until = now + self.buffer_config.monitored_duration_sec
                self.buffer_manager.log_timeout_event(session.session_id, effective_policy, "RELEASE_AND_MONITOR", reason)
                self._enqueue_db("decision", dec.to_dict())
                self._enqueue_db("session", session.to_summary_dict())
                return dec

    def _handle_buffer_overflow_locked(
        self,
        session: BehavioralSession,
        flow: NetworkFlow,
        pkt: LivePacket,
        overflow_reason: str,
    ) -> ThreatDecision:
        """Caller holds `session.lock`. Handles per-session/global buffer exhaustion."""
        policy = (
            FailurePolicy.FAIL_CLOSED
            if session.confirmed_block_decision
            else self.buffer_config.overflow_failure_policy
        )
        if policy == FailurePolicy.FAIL_CLOSED:
            dec = ThreatDecision(
                action=EnforcementAction.DROP_PACKET,
                scope=EnforcementScope.PACKET,
                severity=ThreatSeverity.MEDIUM,
                confidence=0.8,
                reason=f"Buffer limit reached ({overflow_reason}): FAIL_CLOSED dropped packet",
                origin_engine="SelectiveSessionBufferManager",
                evidence=[overflow_reason],
                decision_source="TIMEOUT",
                session_id=session.session_id,
                flow_id=flow.flow_id,
                packet_id=pkt.packet_id,
            )
            self._reject_packet_for_session(pkt, session, flow, dec, blocked_session=False)
            return dec
        else:
            dec = ThreatDecision(
                action=EnforcementAction.ALLOW,
                scope=EnforcementScope.PACKET,
                severity=ThreatSeverity.LOW,
                confidence=0.5,
                reason=f"Buffer limit reached ({overflow_reason}): FAIL_OPEN forwarded packet",
                origin_engine="SelectiveSessionBufferManager",
                evidence=[overflow_reason],
                decision_source="TIMEOUT",
                session_id=session.session_id,
                flow_id=flow.flow_id,
                packet_id=pkt.packet_id,
            )
            self._forward_packet_for_session(pkt, session, flow, released=False)
            return dec

    # -------------------------------------------------------------------------
    # BACKGROUND BEHAVIORAL ML ENGINE (SCENARIO 5 - OFF CRITICAL PATH)
    # -------------------------------------------------------------------------
    def _background_ml_loop(self) -> None:
        while not self._stop_event.is_set():
            self._stop_event.wait(self._ml_eval_interval_sec)
            if self._stop_event.is_set():
                break
            try:
                self.evaluate_active_sessions_ml()
            except Exception:
                pass

    def evaluate_active_sessions_ml(self, session_ids: Optional[List[str]] = None, force: bool = False) -> List[Dict[str, Any]]:
        """
        Runs BehavioralMLEngine on active/monitored sessions (Scenario 5).
        Can be called periodically in background OR invoked explicitly in tests/replay.
        """
        targets = (
            [self.session_manager.get_session(sid) for sid in session_ids]
            if session_ids is not None
            else self.session_manager.list_sessions()
        )
        results: List[Dict[str, Any]] = []
        for sess in targets:
            if sess is None:
                continue
            with sess.lock:
                if sess.state in (SessionState.CLOSED, SessionState.EXPIRED, SessionState.BLOCKED):
                    continue
            eval_res = self.behavioral_engine.evaluate_session(sess, force=force)
            if eval_res is None:
                continue
            results.append({"session_id": sess.session_id, **eval_res})

            if eval_res.get("sufficient_evidence"):
                probs = eval_res["probabilities"]
                self._enqueue_db(
                    "prediction",
                    {
                        "timestamp": time.time(),
                        "session_id": sess.session_id,
                        "window_id": eval_res["features"].get("window_id", ""),
                        "predicted_class": eval_res["predicted_class"],
                        "prob_human": probs["HUMAN"],
                        "prob_bot": probs["BOT"],
                        "prob_agent": probs["AI-AGENT"],
                        "confidence": eval_res["confidence"],
                        "authorization_status": eval_res["authorization_status"],
                        "threat_severity": eval_res.get("threat_severity", "NONE"),
                        "features": eval_res["features"],
                    },
                )
                # Compute SHAP asynchronously ONLY for ML predictions (never fabricated for rules!)
                self._schedule_explainability(sess, eval_res["features"], eval_res.get("decision"), is_ml_decision=True)

            decision: Optional[ThreatDecision] = eval_res.get("decision")
            if decision is not None:
                self._apply_behavioral_decision(sess, decision)
            else:
                self._enqueue_db("session", sess.to_summary_dict())

        return results

    def _apply_behavioral_decision(self, session: BehavioralSession, decision: ThreatDecision) -> None:
        with session.lock:
            session.decision_source = "ML_BEHAVIORAL"
            session.threat_history.append(decision.to_dict())
            if decision.action == EnforcementAction.BLOCK_SESSION:
                # Discard any held packets and block session
                discarded = self.buffer_manager.discard_buffer(session.session_id, reason=decision.reason)
                session.current_buffered_packets = 0
                for p in discarded:
                    fl = self.session_manager.get_flow(p.flow_id or "")
                    self._reject_packet_for_session(p, session, fl, decision, blocked_session=True)
                self._register_block_and_incident_locked(session, None, None, decision)
            elif decision.action in (EnforcementAction.MONITOR, EnforcementAction.ESCALATE_FOR_REVIEW, EnforcementAction.RATE_LIMIT):
                session.current_enforcement_action = decision.action
                if session.state == SessionState.ACTIVE:
                    session.transition_to(SessionState.MONITORED, reason=decision.reason, actor="BehavioralMLEngine")
                    session.monitor_until = time.time() + self.buffer_config.monitored_duration_sec
                self._push_alert(session, decision)
                self._enqueue_db("decision", decision.to_dict())
                self._enqueue_db("session", session.to_summary_dict())

    # -------------------------------------------------------------------------
    # HOUSEKEEPER (BUFFER EXPIRATION & SESSION INACTIVITY CLEANUP)
    # -------------------------------------------------------------------------
    def _housekeeper_loop(self) -> None:
        while not self._stop_event.is_set():
            self._stop_event.wait(0.5)
            if self._stop_event.is_set():
                break
            try:
                for sid in self.buffer_manager.get_expired_sessions():
                    sess = self.session_manager.get_session(sid)
                    if sess is not None:
                        pkts = self.buffer_manager.peek_packets(sid)
                        ref_pkt = pkts[0] if pkts else LivePacket(
                            timestamp=time.time(), src_ip=sess.client_ip, dst_ip="0.0.0.0",
                            src_port=0, dst_port=0, protocol=6, length=0, session_id=sid
                        )
                        self._apply_failure_policy(
                            sess,
                            ref_pkt,
                            self.buffer_config.timeout_failure_policy,
                            f"Max hold duration exceeded ({self.buffer_config.max_hold_duration_sec:.1f}s)",
                        )
                expired_ids = self.session_manager.expire_inactive_sessions()
                for sid in expired_ids:
                    exp_sess = self.session_manager.get_session(sid)
                    if exp_sess is not None:
                        self._enqueue_db("session", exp_sess.to_summary_dict())
            except Exception:
                pass

    # -------------------------------------------------------------------------
    # ENFORCEMENT & EXPLAINABILITY HELPERS
    # -------------------------------------------------------------------------
    def _forward_packet_for_session(
        self,
        pkt: LivePacket,
        session: BehavioralSession,
        flow: Optional[NetworkFlow],
        released: bool = False,
    ) -> None:
        if pkt.held_since is not None:
            pkt.hold_duration_ms = (time.perf_counter() - pkt.held_since) * 1000.0
            with self._metrics_lock:
                self._held_durations_ms.append(pkt.hold_duration_ms)
        ok = self.adapter.forward_packet(pkt, released_from_buffer=released)
        pkt.processing_latency_ms = (time.perf_counter() - pkt.received_at) * 1000.0
        is_active_forward = bool(ok and self.adapter.supports_real_blocking)
        with session.lock:
            if is_active_forward:
                session.forwarded_packets += 1
                if released:
                    session.released_packets += 1
                if flow is not None:
                    flow.forwarded_packets += 1
            note = (
                "Passively observed (no inline forwarding control)"
                if not self.adapter.supports_real_blocking
                else ("Released from buffer" if released else "Forwarded immediately")
            )
            session.record_packet_event(pkt, note=note)
        with self._metrics_lock:
            if is_active_forward:
                self._total_forwarded += 1
                if released:
                    self._total_released += 1
            elif ok:
                self._total_passively_observed += 1
        if self.enable_recording:
            if released and ok:
                self.recorder.record_lifecycle_transition(
                    pkt, PacketDisposition.RELEASED,
                    reason="Cleared by deep analysis and released from buffer",
                    actor=self.adapter.adapter_name,
                    update_final=False,
                )
            final_state = (
                pkt.disposition
                if ok
                else PacketDisposition.FORWARD_FAILED
            )
            self.recorder.record_lifecycle_transition(
                pkt,
                final_state,
                reason=pkt.disposition_reason,
                actor=self.adapter.adapter_name,
                update_final=True,
            )

    def _reject_packet_for_session(
        self,
        pkt: LivePacket,
        session: BehavioralSession,
        flow: Optional[NetworkFlow],
        decision: ThreatDecision,
        blocked_session: bool = False,
    ) -> None:
        if pkt.held_since is not None:
            pkt.hold_duration_ms = (time.perf_counter() - pkt.held_since) * 1000.0
            with self._metrics_lock:
                self._held_durations_ms.append(pkt.hold_duration_ms)
        if decision.rule_id:
            pkt.matched_rule_id = decision.rule_id
        self.adapter.reject_packet(pkt, reason=decision.reason, blocked_session=blocked_session)
        pkt.processing_latency_ms = (time.perf_counter() - pkt.received_at) * 1000.0
        with session.lock:
            session.dropped_packets += 1
            if flow is not None:
                flow.dropped_packets += 1
            session.record_packet_event(pkt, note=decision.reason)
        with self._metrics_lock:
            self._total_dropped += 1
        if self.enable_recording:
            self.recorder.record_lifecycle_transition(
                pkt,
                pkt.disposition,
                reason=pkt.disposition_reason or decision.reason,
                actor=decision.origin_engine,
                update_final=True,
            )

    def _apply_block_decision(
        self,
        session: BehavioralSession,
        flow: NetworkFlow,
        pkt: LivePacket,
        decision: ThreatDecision,
        actor: str,
    ) -> None:
        with session.lock:
            self._reject_packet_for_session(pkt, session, flow, decision, blocked_session=True)
            discarded = self.buffer_manager.discard_buffer(session.session_id, reason=decision.reason)
            session.current_buffered_packets = 0
            for bp in discarded:
                bfl = self.session_manager.get_flow(bp.flow_id or "")
                self._reject_packet_for_session(bp, session, bfl, decision, blocked_session=True)
            self._register_block_and_incident_locked(session, flow, pkt, decision, actor=actor)

    def _register_block_and_incident_locked(
        self,
        session: BehavioralSession,
        flow: Optional[NetworkFlow],
        pkt: Optional[LivePacket],
        decision: ThreatDecision,
        actor: Optional[str] = None,
    ) -> None:
        """Caller holds `session.lock`."""
        eff_actor = actor or decision.origin_engine
        target_id = (
            session.client_ip
            if decision.scope == EnforcementScope.CLIENT
            else (flow.flow_id if (decision.scope == EnforcementScope.FLOW and flow is not None) else session.session_id)
        )
        block_rec = self.session_manager.register_block(
            scope=decision.scope,
            target_id=target_id,
            reason=decision.reason,
            duration_sec=decision.block_duration_sec or self.buffer_config.default_block_duration_sec,
            actor=eff_actor,
            severity=decision.severity,
            mitre_id=decision.mitre_id,
        )
        session.update_threat_severity(decision.severity, decision.confidence, decision.confidence)
        session.decision_source = decision.decision_source
        session.threat_history.append(decision.to_dict())
        session.threat_indicators.append(
            {
                "timestamp": round(decision.timestamp, 3),
                "signature_id": decision.signature_id or decision.rule_id,
                "severity": decision.severity.value,
                "reason": decision.reason,
                "evidence": decision.evidence,
            }
        )

        # Terminate affected TCP flows via enforcement adapter (emits TCP RST in inline mode)
        flows_to_term = [flow] if (decision.scope == EnforcementScope.FLOW and flow is not None) else self.session_manager.get_session_flows(session.session_id)
        for fl in flows_to_term:
            if fl is not None:
                self.adapter.terminate_flow(
                    src_ip=fl.client_ip,
                    dst_ip=fl.server_ip,
                    src_port=fl.client_port,
                    dst_port=fl.server_port,
                    protocol=fl.protocol,
                    reason=decision.reason,
                )

        # Create security incident & SOC analyst notification
        incident = {
            "incident_id": f"INC-{uuid.uuid4().hex[:8].upper()}",
            "session_id": session.session_id,
            "flow_id": flow.flow_id if flow else "",
            "client_ip": session.client_ip,
            "severity": decision.severity.value,
            "title": f"{decision.action.value}: {decision.reason[:120]}",
            "decision_source": decision.decision_source,
            "action_taken": decision.action.value,
            "reason": decision.reason,
            "evidence": list(decision.evidence),
            "mitre_id": decision.mitre_id or "",
            "shap_summary": session.shap_explanation or {},
            "status": "OPEN",
            "timestamp": round(decision.timestamp, 3),
        }
        with self._alerts_lock:
            self._recent_incidents.appendleft(incident)
        self._push_alert(session, decision)

        self._enqueue_db("blocked_entity", block_rec)
        self._enqueue_db("incident", incident)
        self._enqueue_db("decision", decision.to_dict())
        self._enqueue_db("session", session.to_summary_dict())

        # Schedule MITRE enrichment asynchronously (NEVER fabricate SHAP for non-ML decisions!)
        is_ml = decision.decision_source == "ML_BEHAVIORAL"
        self._schedule_explainability(session, session.current_features if is_ml else None, decision, is_ml_decision=is_ml)

    def _push_alert(self, session: BehavioralSession, decision: ThreatDecision) -> None:
        alert = {
            "alert_id": f"ALT-{uuid.uuid4().hex[:8].upper()}",
            "timestamp": round(decision.timestamp, 3),
            "session_id": session.session_id,
            "client_ip": session.client_ip,
            "severity": decision.severity.value,
            "action": decision.action.value,
            "decision_source": decision.decision_source,
            "mitre_id": decision.mitre_id or "",
            "reason": decision.reason,
            "mode": self.mode.value,
            "enforced_inline": self.adapter.supports_real_blocking,
        }
        with self._alerts_lock:
            self._recent_alerts.appendleft(alert)

    def _schedule_explainability(
        self,
        session: BehavioralSession,
        features: Optional[Dict[str, Any]],
        decision: Optional[ThreatDecision],
        is_ml_decision: bool,
    ) -> None:
        """Runs SHAP (ONLY for ML decisions) & MITRE lookup off the critical path with fault isolation."""
        def _task() -> None:
            try:
                # 1. SHAP ONLY for genuine ML behavioral predictions — NEVER fabricated for rule/signature decisions!
                if is_ml_decision and features:
                    shap_res = self._shap_fn(features)
                    with session.lock:
                        session.shap_explanation = shap_res
                # 2. Grounded MITRE ATT&CK lookup
                query_text = (
                    decision.reason
                    if decision
                    else f"{session.predicted_class} behavioral network traffic analysis"
                )
                if self._rag_fn is not None:
                    rag_res = self._rag_fn(query_text, session.session_id)
                else:
                    rag = get_rag_engine()
                    hits = rag.retrieve(query_text, session_class=session.predicted_class if session.predicted_class != "UNCERTAIN" else None, top_k=1)
                    rag_res = hits[0] if hits else None

                if rag_res:
                    mapping = {
                        "mitre_id": rag_res.get("mitre_id", decision.mitre_id if decision else ""),
                        "mitre_name": rag_res.get("mitre_name", ""),
                        "mitre_tactic": rag_res.get("mitre_tactic", ""),
                        "mitre_snippet": rag_res.get("mitre_snippet", ""),
                        "decision_source": decision.decision_source if decision else "ML_BEHAVIORAL",
                    }
                    with session.lock:
                        if not any(m["mitre_id"] == mapping["mitre_id"] for m in session.mitre_mappings):
                            session.mitre_mappings.append(mapping)
                with self._metrics_lock:
                    self._explain_service_healthy = True
            except Exception:
                # Fault isolation invariant (Test #23): SHAP/LLM failure MUST NOT stop packet processing!
                with self._metrics_lock:
                    self._explain_service_healthy = False
                    self._explain_failures += 1

        if self._explain_pool is not None:
            try:
                self._explain_pool.submit(_task)
                return
            except Exception:
                pass
        _task()

    def _finish_packet_accounting(
        self,
        t_start: float,
        pkt: LivePacket,
        session: BehavioralSession,
        flow: NetworkFlow,
        decision: Optional[ThreatDecision],
    ) -> None:
        elapsed_ms = (time.perf_counter() - t_start) * 1000.0
        pkt.processing_latency_ms = elapsed_ms
        with self._metrics_lock:
            self._latencies_ms.append(elapsed_ms)
            if pkt.held_since is None:
                self._normal_latencies_ms.append(elapsed_ms)

        # Packet observations are owned by `self.recorder` (pre-enforcement mandatory recording)
        # when enabled, preventing duplicate observation rows!
        if not self.enable_recording:
            self._enqueue_db("packet", pkt.to_metadata_dict())
        self._enqueue_db("flow", flow.to_dict())
        self._enqueue_db("session", session.to_summary_dict())
        if decision is not None and decision.action != EnforcementAction.ALLOW:
            self._enqueue_db("decision", decision.to_dict())

    def _enqueue_db(self, rec_type: str, payload: Dict[str, Any]) -> None:
        if self.enable_db_writer:
            self.db_writer.enqueue(rec_type, payload)

    # -------------------------------------------------------------------------
    # ANALYST & ADMIN MANUAL ENFORCEMENT ACTIONS (HUMAN-IN-THE-LOOP)
    # -------------------------------------------------------------------------
    def manual_block_session(self, session_id: str, reason: str, actor: str = "SOC Analyst", duration_sec: int = 600) -> Dict[str, Any]:
        sess = self.session_manager.get_session(session_id)
        if sess is None:
            return {"success": False, "message": f"Session {session_id} not found."}
        dec = ThreatDecision(
            action=EnforcementAction.BLOCK_SESSION,
            scope=EnforcementScope.SESSION,
            severity=ThreatSeverity.HIGH,
            confidence=1.0,
            reason=f"Manual analyst block by {actor}: {reason}",
            origin_engine="ManualAnalystAction",
            evidence=[reason],
            decision_source="ANALYST",
            session_id=session_id,
            block_duration_sec=duration_sec,
        )
        with sess.lock:
            discarded = self.buffer_manager.discard_buffer(session_id, reason=dec.reason)
            sess.current_buffered_packets = 0
            for bp in discarded:
                fl = self.session_manager.get_flow(bp.flow_id or "")
                self._reject_packet_for_session(bp, sess, fl, dec, blocked_session=True)
            self._register_block_and_incident_locked(sess, None, None, dec, actor=actor)
        append_audit_log("Manual Session Block", session_id, dec.reason, "Blocked", user=actor, role="SOC Operator")
        return {"success": True, "session_id": session_id, "state": SessionState.BLOCKED.value, "decision": dec.to_dict()}

    def manual_unblock_session(self, session_id: str, actor: str = "SOC Analyst", note: str = "") -> Dict[str, Any]:
        res = self.session_manager.remove_restriction(
            scope=EnforcementScope.SESSION,
            target_id=session_id,
            actor=actor,
            note=note,
        )
        self._enqueue_db("blocked_entity", {"scope": "SESSION", "target_id": session_id, "active": False})
        sess = self.session_manager.get_session(session_id)
        if sess is not None:
            self._enqueue_db("session", sess.to_summary_dict())
        append_audit_log(
            "Manual Session Restriction Lifted",
            session_id,
            f"{note or 'Unblocked by analyst'} | {res['tcp_notice']}",
            "Updated",
            user=actor,
            role="SOC Operator",
        )
        return res

    # -------------------------------------------------------------------------
    # LIVE TELEMETRY & HEALTH SNAPSHOTS (MEASURED, NEVER SIMULATED)
    # -------------------------------------------------------------------------
    def get_health_and_metrics(self) -> Dict[str, Any]:
        now = time.time()
        window_sec = 5.0
        with self._metrics_lock:
            # Prune old rate samples (>5s)
            while self._rate_samples and (now - self._rate_samples[0][0]) > window_sec:
                self._rate_samples.popleft()
            sample_span = max(1.0, min(window_sec, now - self._started_at))
            recent_pkts = sum(s[1] for s in self._rate_samples)
            recent_in_b = sum(s[2] for s in self._rate_samples)
            recent_out_b = sum(s[3] for s in self._rate_samples)
            lats = list(self._latencies_ms)
            normal_lats = list(self._normal_latencies_ms)
            held_durs = list(self._held_durations_ms)
            total_obs = self._total_observed
            total_passive = self._total_passively_observed
            total_fwd = self._total_forwarded
            total_rel = self._total_released
            total_drp = self._total_dropped
            total_buf = self._total_buffered
            cap_loss = self._capture_losses
            in_b_tot = self._in_bytes_total
            out_b_tot = self._out_bytes_total
            exp_ok = self._explain_service_healthy
            exp_fail = self._explain_failures
            analysis_q = self._analysis_queue_count

        if lats:
            lats_sorted = sorted(lats)
            avg_lat = sum(lats_sorted) / len(lats_sorted)
            p50_lat = lats_sorted[len(lats_sorted) // 2]
            p95_lat = lats_sorted[min(len(lats_sorted) - 1, int(len(lats_sorted) * 0.95))]
        else:
            avg_lat = p50_lat = p95_lat = 0.0

        cpu_pct = 0.0
        mem_pct = 0.0
        rss_mb = 0.0
        try:
            import psutil
            proc = psutil.Process()
            cpu_pct = float(psutil.cpu_percent(interval=None))
            mem_pct = float(psutil.virtual_memory().percent)
            rss_mb = float(proc.memory_info().rss) / (1024 * 1024)
        except Exception:
            pass

        state_counts = self.session_manager.get_state_counts()
        class_counts = self.session_manager.get_class_counts()
        buf_stats = self.buffer_manager.get_stats()
        db_stats = self.db_writer.get_stats()
        worker_q_depth = sum(q.qsize() for q in self._worker_queues)

        active_threats = (
            state_counts.get("SUSPICIOUS", 0)
            + state_counts.get("HELD", 0)
            + state_counts.get("UNDER_ANALYSIS", 0)
            + state_counts.get("BLOCKED", 0)
        )

        rec_stats = self.recorder.get_stats()
        acq_status = (
            "WINDIVERT_INLINE_ACTIVE" if (self._windivert_adapter and self._windivert_adapter.running)
            else "PASSIVE_SNIFF_ACTIVE" if (self._live_source and self._live_source.running)
            else "PCAP_REPLAY_ACTIVE" if (self._replay_source and self._replay_source.running)
            else "IDLE"
        )
        normal_avg_lat = (sum(normal_lats) / len(normal_lats)) if normal_lats else 0.0
        held_avg_dur = (sum(held_durs) / len(held_durs)) if held_durs else 0.0

        return {
            "running": self._running,
            "uptime_sec": round(now - self._started_at, 1),
            "mode": self.mode.value,
            "acquisition_status": acq_status,
            "enforcement_capabilities": self.adapter.get_capabilities(),
            "windivert_prerequisites": WinDivertGatewayAdapter.check_prerequisites(),
            "replay_active": bool(self._replay_source and self._replay_source.running),
            "live_capture_active": bool(self._live_source and self._live_source.running),
            "windivert_active": bool(self._windivert_adapter and self._windivert_adapter.running),
            "live_capture_error": (
                self._windivert_adapter.last_error if self._windivert_adapter else (
                    self._live_source.last_error if self._live_source else None
                )
            ),
            # Measured Traffic Rates
            "packets_per_sec": round(recent_pkts / sample_span, 2),
            "incoming_bps": round((recent_in_b * 8.0) / sample_span, 1),
            "outgoing_bps": round((recent_out_b * 8.0) / sample_span, 1),
            "throughput_bps": round(((recent_in_b + recent_out_b) * 8.0) / sample_span, 1),
            # Strict Observed vs Recorded vs Passively Observed vs Actively Forwarded Accounting
            "total_observed_packets": total_obs,
            "total_recorded_packets": rec_stats["observations_persisted"],
            "total_passively_observed_packets": total_passive,
            "total_forwarded_packets": total_fwd,
            "total_released_packets": total_rel,
            "total_dropped_packets": total_drp,
            "total_buffered_packets": total_buf,
            "currently_held_packets": buf_stats["buffered_packets"],
            "total_in_bytes": in_b_tot,
            "total_out_bytes": out_b_tot,
            "capture_losses": cap_loss,
            "recording_failures": rec_stats["recording_failures"],
            "enforcement_failures": getattr(self.adapter, "enforcement_failures", 0),
            # Session State & Behavioral Class Counts
            "session_states": state_counts,
            "active_sessions": state_counts.get("ACTIVE", 0) + state_counts.get("MONITORED", 0),
            "suspicious_sessions": state_counts.get("SUSPICIOUS", 0),
            "held_sessions": state_counts.get("HELD", 0),
            "under_analysis_sessions": state_counts.get("UNDER_ANALYSIS", 0),
            "blocked_sessions": state_counts.get("BLOCKED", 0),
            "expired_sessions": state_counts.get("EXPIRED", 0),
            "total_sessions": sum(state_counts.values()),
            "class_counts": class_counts,
            "active_threat_count": active_threats,
            # Measured Latencies & Queues (Normal vs Held separated!)
            "avg_packet_latency_ms": round(avg_lat, 4),
            "normal_avg_latency_ms": round(normal_avg_lat, 4),
            "held_avg_duration_ms": round(held_avg_dur, 3),
            "p50_packet_latency_ms": round(p50_lat, 4),
            "p95_packet_latency_ms": round(p95_lat, 4),
            "rule_eval_latency_ms": self.rule_engine.get_avg_latency_ms(),
            "ml_inference_latency_ms": self.behavioral_engine.get_avg_latency_ms(),
            "db_write_latency_ms": db_stats["avg_write_latency_ms"],
            "worker_queue_size": worker_q_depth,
            "analysis_queue_size": analysis_q,
            "buffer_stats": buf_stats,
            "db_stats": db_stats,
            "recording_stats": rec_stats,
            # Host Resource Utilization
            "cpu_utilization_pct": round(cpu_pct, 1),
            "memory_utilization_pct": round(mem_pct, 1),
            "process_rss_mb": round(rss_mb, 1),
            # Detection Engine Health
            "engine_health": {
                "rule_engine": "OPERATIONAL",
                "packet_inspector": "OPERATIONAL",
                "behavioral_ml": "OPERATIONAL" if self.behavioral_engine.is_healthy() else "DEGRADED",
                "buffer_manager": "OPERATIONAL" if buf_stats["memory_utilization_pct"] < 90.0 else "HIGH_MEMORY",
                "packet_recorder": "CRITICAL_FAILURE" if rec_stats["critical_recording_condition"] else "OPERATIONAL",
                "explainability_xai": "OPERATIONAL" if exp_ok else f"DEGRADED ({exp_fail} errors, forwarding unaffected)",
                "db_writer": "OPERATIONAL" if db_stats["write_errors"] == 0 else "DEGRADED",
            },
        }

    def get_recent_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._alerts_lock:
            return list(self._recent_alerts)[:limit]

    def get_recent_incidents(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._alerts_lock:
            return list(self._recent_incidents)[:limit]

    def get_live_topology_data(self, mask_fn: Optional[Callable[[str], str]] = None) -> Dict[str, Any]:
        """
        Builds real-time 3D topology graph data directly from observed live sessions & flows.
        Clearly marks logical inferred gateway relationships vs observed client->server flows.
        Visually distinguishes ALLOWED/ACTIVE, HELD/SUSPICIOUS, and BLOCKED connections!
        """
        import math

        sessions = self.session_manager.list_sessions()
        nodes: List[Dict[str, Any]] = [
            {
                "id": "idps_gateway",
                "name": f"IDPS Sensor ({self.mode.value})",
                "ip": "LOCAL-SENSOR",
                "raw_ip": "LOCAL-SENSOR",
                "type": "GATEWAY",
                "class": "INFRA",
                "state": "ACTIVE",
                "color": "#38BDF8",
                "size": 18,
                "symbol": "diamond",
                "x": 0.0,
                "y": 0.0,
                "z": 0.0,
                "details": (
                    f"Logical IDPS Inspection Point • Mode: {self.mode.value} • "
                    f"Real Inline Blocking: {self.adapter.supports_real_blocking}"
                ),
            }
        ]

        client_map: Dict[str, List[BehavioralSession]] = {}
        dst_set: Dict[str, Dict[str, Any]] = {}
        for s in sessions:
            client_map.setdefault(s.client_ip, []).append(s)
            for dip in s.destination_ips:
                if dip not in dst_set:
                    dst_set[dip] = {"ip": dip, "snis": set(), "states": set(), "classes": set()}
                dst_set[dip]["snis"].update(s.snis)
                dst_set[dip]["states"].add(s.state.value)
                dst_set[dip]["classes"].add(s.predicted_class)

        state_colors = {
            "BLOCKED": "#F43F5E",
            "HELD": "#FB923C",
            "UNDER_ANALYSIS": "#FB923C",
            "SUSPICIOUS": "#FACC15",
            "MONITORED": "#38BDF8",
            "ACTIVE": "#2ECC71",
            "EXPIRED": "#64748B",
            "CLOSED": "#64748B",
        }
        class_colors = {
            "HUMAN": "#2ECC71",
            "BOT": "#F5A623",
            "AI-AGENT": "#8B5CF6",
            "UNCERTAIN": "#94A3B8",
            "SYSTEM": "#64748B",
        }

        client_coords: Dict[str, Tuple[float, float, float]] = {}
        clients_sorted = sorted(client_map.keys())
        for idx, cip in enumerate(clients_sorted):
            csess = client_map[cip]
            angle = (idx / max(1, len(clients_sorted))) * 2.0 * math.pi
            cx, cy, cz = 5.5 * math.cos(angle), 5.5 * math.sin(angle), ((idx % 3) - 1) * 1.4
            client_coords[cip] = (cx, cy, cz)
            # Pick highest-risk state across client's sessions
            states = [x.state.value for x in csess]
            dom_state = (
                "BLOCKED" if "BLOCKED" in states
                else "HELD" if ("HELD" in states or "UNDER_ANALYSIS" in states)
                else "SUSPICIOUS" if "SUSPICIOUS" in states
                else "MONITORED" if "MONITORED" in states
                else "ACTIVE"
            )
            dom_cls = csess[0].predicted_class
            disp_ip = mask_fn(cip) if mask_fn else cip
            nodes.append(
                {
                    "id": f"rt_client_{cip}",
                    "name": f"Client {disp_ip}",
                    "ip": disp_ip,
                    "raw_ip": cip,
                    "type": "CLIENT",
                    "class": dom_cls,
                    "state": dom_state,
                    "color": state_colors.get(dom_state, class_colors.get(dom_cls, "#94A3B8")),
                    "size": min(16, 10 + len(csess)),
                    "symbol": "circle",
                    "x": round(cx, 3),
                    "y": round(cy, 3),
                    "z": round(cz, 3),
                    "details": f"Observed Client • Sessions: {len(csess)} • State: {dom_state} • Class: {dom_cls}",
                }
            )

        dst_coords: Dict[str, Tuple[float, float, float]] = {}
        dsts_sorted = sorted(dst_set.keys())
        for idx, dip in enumerate(dsts_sorted):
            info = dst_set[dip]
            angle = (idx / max(1, len(dsts_sorted))) * 2.0 * math.pi + 0.35
            dx, dy, dz = 11.5 * math.cos(angle), 11.5 * math.sin(angle), ((idx % 5) - 2) * 1.3
            dst_coords[dip] = (dx, dy, dz)
            label_sni = next(iter(info["snis"]), dip)
            dom_cls = next(iter(info["classes"]), "UNCERTAIN")
            dom_state = "BLOCKED" if "BLOCKED" in info["states"] else ("HELD" if "HELD" in info["states"] else "ACTIVE")
            nodes.append(
                {
                    "id": f"rt_dst_{dip}",
                    "name": label_sni if label_sni != dip else dip,
                    "ip": dip,
                    "raw_ip": dip,
                    "type": "DESTINATION",
                    "class": dom_cls,
                    "state": dom_state,
                    "category": "Observed Destination Server",
                    "risk": "High" if dom_state == "BLOCKED" else ("Medium" if dom_state == "HELD" else "Low"),
                    "mitre": "Observed Live Flow",
                    "color": state_colors.get(dom_state, "#94A3B8"),
                    "size": 12,
                    "symbol": "square",
                    "x": round(dx, 3),
                    "y": round(dy, 3),
                    "z": round(dz, 3),
                    "details": f"Observed Endpoint {dip} | SNIs: {', '.join(sorted(info['snis'])[:3]) or 'None'} | State: {dom_state}",
                }
            )

        edges: List[Dict[str, Any]] = []
        for s in sessions:
            c_pos = client_coords.get(s.client_ip)
            if c_pos is None:
                continue
            for dip in s.destination_ips:
                d_pos = dst_coords.get(dip)
                if d_pos is None:
                    continue
                edges.append(
                    {
                        "session_id": s.session_id,
                        "source_ip": mask_fn(s.client_ip) if mask_fn else s.client_ip,
                        "target_domain": dip,
                        "class": s.predicted_class,
                        "state": s.state.value,
                        "severity": s.threat_severity.value,
                        "action": s.current_enforcement_action.value,
                        "color": state_colors.get(s.state.value, "#2ECC71"),
                        "volume_mb": round((s.in_bytes + s.out_bytes) / (1024 * 1024), 4),
                        "concurrency": float(len(s.flow_ids)),
                        "confidence": round(s.classification_confidence, 3),
                        "x0": c_pos[0],
                        "y0": c_pos[1],
                        "z0": c_pos[2],
                        "x1": d_pos[0],
                        "y1": d_pos[1],
                        "z1": d_pos[2],
                    }
                )

        return {
            "nodes": nodes,
            "edges": edges,
            "total_clients": len(clients_sorted),
            "total_destinations": len(dsts_sorted),
            "total_edges": len(edges),
            "topology_disclaimer": (
                "Logical flow-relationship visualization derived from observed packet 5-tuples "
                "and TLS SNI metadata; node spatial positions do not represent physical L1/L2 wiring."
            ),
        }


# =============================================================================
# PROCESS-WIDE SINGLETON INSTANCE (SHARED BY STREAMLIT UI & FASTAPI)
# =============================================================================
_GLOBAL_IDPS_LOCK = threading.Lock()
_GLOBAL_IDPS_ENGINE: Optional[IDPSEngine] = None


def get_idps_engine(auto_start: bool = True) -> IDPSEngine:
    global _GLOBAL_IDPS_ENGINE
    with _GLOBAL_IDPS_LOCK:
        if _GLOBAL_IDPS_ENGINE is None:
            _GLOBAL_IDPS_ENGINE = IDPSEngine(mode=OperationMode.INLINE_PREVENTION)
        if auto_start and not _GLOBAL_IDPS_ENGINE._running:
            _GLOBAL_IDPS_ENGINE.start()
        return _GLOBAL_IDPS_ENGINE


def get_platform_probe() -> Dict[str, Any]:
    return OSInlineEnforcementProbe.probe()
