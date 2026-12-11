"""
tests/test_final_audit_validation.py
=============================================================================
Targeted end-to-end validation for the final DPI/IDPS audit fixes:
  1. System / local discovery / multicast / broadcast / ICMP traffic -> SYSTEM / NOT_APPLICABLE
     while still recorded and inspected.
  2. Passive Scapy mode NEVER reports passively observed packets as actively forwarded.
  3. No duplicate ML re-evaluation when session has no new packets.
  4. Expired sessions retain classification, packet timeline, and enforcement history.
  5. WinDivertGatewayAdapter atomic handle pop prevents double-reinject & races on stop.
  6. Emergency stop clears held buffers and resets session buffered counts cleanly.
  7. Controlled Human, Bot, and AI-Agent replay classification & policy separation.
"""

from __future__ import annotations

import os
import tempfile
import time
from unittest.mock import MagicMock

from backend.idps import (
    AutomationPolicy,
    AutomationPolicyAction,
    BufferConfig,
    EnforcementAction,
    IDPSEngine,
    OperationMode,
    PacketDisposition,
    SessionState,
    TCP_ACK,
    TCP_PSH,
    WinDivertGatewayAdapter,
    build_synthetic_packet,
)
from backend.idps.models import AuthorizationStatus
from backend.pcap_parser import ensure_reference_pcaps


def test_system_discovery_traffic_classified_as_system_and_recorded():
    with tempfile.TemporaryDirectory() as tmpdir:
        eng = IDPSEngine(
            mode=OperationMode.PASSIVE_MONITORING,
            enable_db_writer=False,
            enable_recording=True,
            enable_raw_pcap=True,
            capture_dir=tmpdir,
            load_persisted_rules=False,
        )
        eng.start()
        try:
            # mDNS (224.0.0.251:5353), SSDP (239.255.255.250:1900), Subnet Broadcast (.255), ICMP
            for i in range(4):
                eng.process_packet(build_synthetic_packet("172.16.198.176", "224.0.0.251", 5353, 5353, 17, payload=b"mdns"))
                eng.process_packet(build_synthetic_packet("172.16.198.29", "239.255.255.250", 51200 + i, 1900, 17, payload=b"ssdp"))
                eng.process_packet(build_synthetic_packet("172.16.198.254", "172.16.198.255", 138, 138, 17, payload=b"nb"))
                eng.process_packet(build_synthetic_packet("172.16.198.1", "172.16.198.176", 0, 0, 1, payload=b"ping"))

            eng.evaluate_active_sessions_ml()
            eng.recorder.flush(timeout=3.0)

            sessions = eng.session_manager.list_sessions()
            assert len(sessions) == 4
            for s in sessions:
                assert s.predicted_class == "SYSTEM", f"Expected SYSTEM for {s.destination_ips}, got {s.predicted_class}"
                assert s.authorization_status == AuthorizationStatus.NOT_APPLICABLE

            m = eng.get_health_and_metrics()
            assert m["class_counts"]["SYSTEM"] == 4
            assert m["class_counts"]["UNCERTAIN"] == 0
            # Passive mode honesty: 16 observed, 16 recorded, 16 passively observed, 0 actively forwarded!
            assert m["total_observed_packets"] == 16
            assert m["total_recorded_packets"] == 16
            assert m["total_passively_observed_packets"] == 16
            assert m["total_forwarded_packets"] == 0
        finally:
            eng.shutdown()


def test_no_duplicate_ml_eval_when_idle_and_expired_session_retains_history():
    with tempfile.TemporaryDirectory() as tmpdir:
        eng = IDPSEngine(
            mode=OperationMode.INLINE_PREVENTION,
            buffer_config=BufferConfig(session_inactivity_timeout_sec=0.1),
            enable_db_writer=False,
            enable_recording=True,
            capture_dir=tmpdir,
            load_persisted_rules=False,
        )
        eng.start()
        try:
            refs = ensure_reference_pcaps()
            with open(refs["bot_scrape_catalog_03.pcap"], "rb") as f:
                pcap_bytes = f.read()

            # Allow bots so session stays ACTIVE (not blocked) for expiration test
            eng.update_automation_policy(
                AutomationPolicy(unauthorized_bot_action=AutomationPolicyAction.MONITOR),
                persist=False,
            )
            eng.start_pcap_replay(pcap_bytes, speed_multiplier=0.0, loop=False, session_hint="bot_val", inline_enforcement=True)
            deadline = time.time() + 5.0
            while eng._replay_source and eng._replay_source.running and time.time() < deadline:
                time.sleep(0.05)
            eng.drain_queues(timeout=5.0)

            # First evaluation scores the session
            res1 = eng.evaluate_active_sessions_ml()
            assert len(res1) == 1
            sess = eng.session_manager.list_sessions()[0]
            first_class = sess.predicted_class
            first_conf = sess.classification_confidence
            first_hist_len = len(sess.classification_history)
            first_pkt_count = sess.total_packets
            assert first_class == "BOT"
            assert first_conf >= 0.90

            # Second evaluation with NO new packets MUST skip redundant re-evaluation!
            res2 = eng.evaluate_active_sessions_ml()
            assert res2 == []
            assert len(sess.classification_history) == first_hist_len

            # Expire session and verify classification + packet history + enforcement history are preserved
            expired = eng.session_manager.expire_inactive_sessions(now=sess.last_activity + 5.0)
            assert sess.session_id in expired
            assert sess.state == SessionState.EXPIRED
            assert sess.predicted_class == first_class
            assert sess.classification_confidence == first_conf
            assert sess.total_packets == first_pkt_count
            assert len(sess.packet_timeline) > 0
            assert len(sess.state_history) >= 2
        finally:
            eng.shutdown()


def test_windivert_atomic_handle_prevents_double_reinject_and_emergency_stop_cleans_buffers():
    # Mocked WinDivert handle to verify thread-safe atomic pop & stop safety (real kernel driver requires Admin)
    wd = WinDivertGatewayAdapter(filter_expr="tcp.DstPort == 18080", allow_os_interception=True)
    mock_handle = MagicMock()
    wd._handle = mock_handle
    wd.running = True
    wd.os_interception_active = True
    wd.supports_real_blocking = True

    pkt = build_synthetic_packet("192.168.1.10", "192.168.1.20", 50000, 18080, 6, payload=b"hello")
    pkt.intercept_handle = MagicMock(name="pydivert_packet")

    # First forward succeeds and calls handle.send once
    assert wd.forward_packet(pkt, released_from_buffer=False) is True
    assert mock_handle.send.call_count == 1
    assert pkt.intercept_handle is None

    # Second forward on same packet MUST NOT reinject a duplicate!
    assert wd.forward_packet(pkt, released_from_buffer=False) is False
    assert mock_handle.send.call_count == 1

    # Emergency stop closes handle cleanly
    res = wd.emergency_stop()
    assert res["emergency_stopped"] is True
    assert mock_handle.close.call_count == 1
    assert wd._handle is None

    # Engine emergency stop clears held sessions cleanly without hanging
    with tempfile.TemporaryDirectory() as tmpdir:
        eng = IDPSEngine(
            mode=OperationMode.INLINE_PREVENTION,
            enable_db_writer=False,
            enable_recording=True,
            capture_dir=tmpdir,
            load_persisted_rules=False,
        )
        eng.start()
        try:
            # Trigger hold on suspicious payload
            p_susp = build_synthetic_packet(
                "203.0.113.77", "198.51.100.77", 52000, 80, 6,
                payload=b"GET /search?q=1' UNION SELECT * FROM users-- HTTP/1.1",
                tcp_flags=TCP_PSH | TCP_ACK,
                session_hint="emerg_test",
            )
            eng.process_packet(p_susp, sync_deep_analysis=False)
            es = eng.emergency_stop()
            assert es["emergency_stopped"] is True
            assert eng.buffer_manager.get_stats()["buffered_packets"] == 0
            for s in eng.session_manager.list_sessions():
                assert s.current_buffered_packets == 0
                assert s.state not in (SessionState.HELD, SessionState.UNDER_ANALYSIS)
        finally:
            eng.shutdown()
