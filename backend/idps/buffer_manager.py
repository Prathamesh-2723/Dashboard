"""
backend/idps/buffer_manager.py
=============================================================================
Selective Session Buffer Manager.

Manages independent, bounded FIFO packet buffers for sessions in the HELD or
UNDER_ANALYSIS state with strict memory accounting, concurrency safety, and
configurable fail-open / fail-closed safeguards.

Crucial invariant:
  - Unrelated sessions NEVER share a buffer or wait on another session's buffer.
  - Memory usage is strictly bounded per session AND globally.
  - Fail-open NEVER overrides an already-confirmed BLOCKED decision.
=============================================================================
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Tuple

from backend.idps.models import BufferConfig, FailurePolicy, LivePacket, PacketDisposition


@dataclass
class BufferedPacketEntry:
    packet: LivePacket
    enqueued_at: float
    byte_size: int
    trigger_packet: bool = False


@dataclass
class SessionBuffer:
    session_id: str
    created_at: float
    expires_at: float
    lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    packets: Deque[BufferedPacketEntry] = field(default_factory=deque)
    total_bytes: int = 0
    total_enqueued: int = 0
    total_released: int = 0
    total_dropped: int = 0


class SelectiveSessionBufferManager:
    """Thread-safe bounded buffer manager for selectively held suspicious sessions."""

    def __init__(self, config: Optional[BufferConfig] = None):
        self.config = config or BufferConfig()
        self._lock = threading.RLock()
        self._buffers: Dict[str, SessionBuffer] = {}
        self._total_bytes: int = 0
        self._total_packets: int = 0
        self._overflow_events: List[Dict[str, Any]] = []
        self._timeout_events: List[Dict[str, Any]] = []
        self._peak_memory_bytes: int = 0

    def update_config(self, config: BufferConfig) -> None:
        with self._lock:
            self.config = config

    def create_buffer(self, session_id: str, now: Optional[float] = None) -> Tuple[Optional[SessionBuffer], Optional[str]]:
        """
        Allocates an independent buffer for `session_id`.
        Returns (SessionBuffer, None) on success, or (None, reason) if max held sessions reached.
        """
        ts = now if now is not None else time.time()
        with self._lock:
            existing = self._buffers.get(session_id)
            if existing is not None:
                return existing, None
            if len(self._buffers) >= self.config.max_simultaneously_held_sessions:
                reason = (
                    f"Max simultaneously held sessions reached "
                    f"({len(self._buffers)}/{self.config.max_simultaneously_held_sessions})"
                )
                self._overflow_events.append(
                    {
                        "timestamp": round(ts, 3),
                        "session_id": session_id,
                        "reason": reason,
                        "policy": self.config.overflow_failure_policy.value,
                    }
                )
                if len(self._overflow_events) > 200:
                    self._overflow_events = self._overflow_events[-200:]
                return None, reason
            buf = SessionBuffer(
                session_id=session_id,
                created_at=ts,
                expires_at=ts + self.config.max_hold_duration_sec,
            )
            self._buffers[session_id] = buf
            return buf, None

    def has_buffer(self, session_id: str) -> bool:
        with self._lock:
            return session_id in self._buffers

    def enqueue(
        self,
        session_id: str,
        packet: LivePacket,
        trigger_packet: bool = False,
        now: Optional[float] = None,
    ) -> Tuple[bool, Optional[str]]:
        """
        Inserts `packet` into `session_id`'s dedicated buffer, enforcing per-session and
        global packet/byte ceilings. Returns (True, None) on success or (False, reason) on overflow.
        """
        ts = now if now is not None else time.time()
        pkt_bytes = max(len(packet.raw_bytes), len(packet.payload), packet.length, 64)

        with self._lock:
            buf = self._buffers.get(session_id)
            if buf is None:
                buf, err = self.create_buffer(session_id, now=ts)
                if buf is None:
                    return False, err

            if len(buf.packets) >= self.config.max_packets_per_session:
                reason = f"Session buffer packet limit exceeded ({self.config.max_packets_per_session})"
                self._record_overflow(session_id, reason, ts)
                return False, reason

            if buf.total_bytes + pkt_bytes > self.config.max_bytes_per_session:
                reason = f"Session buffer byte limit exceeded ({self.config.max_bytes_per_session} bytes)"
                self._record_overflow(session_id, reason, ts)
                return False, reason

            if self._total_bytes + pkt_bytes > self.config.max_total_buffer_bytes:
                reason = f"Global buffer memory ceiling exceeded ({self.config.max_total_buffer_bytes} bytes)"
                self._record_overflow(session_id, reason, ts)
                return False, reason

            with buf.lock:
                entry = BufferedPacketEntry(
                    packet=packet,
                    enqueued_at=ts,
                    byte_size=pkt_bytes,
                    trigger_packet=trigger_packet,
                )
                buf.packets.append(entry)
                buf.total_bytes += pkt_bytes
                buf.total_enqueued += 1
                packet.disposition = PacketDisposition.BUFFERED

            self._total_bytes += pkt_bytes
            self._total_packets += 1
            if self._total_bytes > self._peak_memory_bytes:
                self._peak_memory_bytes = self._total_bytes
            return True, None

    def _record_overflow(self, session_id: str, reason: str, ts: float) -> None:
        self._overflow_events.append(
            {
                "timestamp": round(ts, 3),
                "session_id": session_id,
                "reason": reason,
                "policy": self.config.overflow_failure_policy.value,
            }
        )
        if len(self._overflow_events) > 200:
            self._overflow_events = self._overflow_events[-200:]

    def peek_packets(self, session_id: str) -> List[LivePacket]:
        """Returns a snapshot of currently buffered packets in FIFO arrival order."""
        with self._lock:
            buf = self._buffers.get(session_id)
            if buf is None:
                return []
            with buf.lock:
                return [entry.packet for entry in buf.packets]

    def drain_ordered(self, session_id: str) -> List[LivePacket]:
        """
        Atomically removes and returns all buffered packets for `session_id` in exact FIFO order,
        freeing memory accounting and deleting the buffer container.
        """
        with self._lock:
            buf = self._buffers.pop(session_id, None)
            if buf is None:
                return []
            with buf.lock:
                entries = list(buf.packets)
                buf.packets.clear()
                freed_bytes = buf.total_bytes
                freed_pkts = len(entries)
                buf.total_bytes = 0
                buf.total_released += freed_pkts
            self._total_bytes = max(0, self._total_bytes - freed_bytes)
            self._total_packets = max(0, self._total_packets - freed_pkts)
            return [e.packet for e in entries]

    def drop_packet(self, session_id: str, packet_id: str) -> Optional[LivePacket]:
        """Selectively removes a single harmful packet from the session buffer by packet_id."""
        with self._lock:
            buf = self._buffers.get(session_id)
            if buf is None:
                return None
            with buf.lock:
                for idx, entry in enumerate(buf.packets):
                    if entry.packet.packet_id == packet_id:
                        del buf.packets[idx]
                        buf.total_bytes = max(0, buf.total_bytes - entry.byte_size)
                        buf.total_dropped += 1
                        self._total_bytes = max(0, self._total_bytes - entry.byte_size)
                        self._total_packets = max(0, self._total_packets - 1)
                        entry.packet.disposition = PacketDisposition.DROPPED
                        return entry.packet
        return None

    def discard_buffer(self, session_id: str, reason: str = "Session blocked") -> List[LivePacket]:
        """Discards and returns all buffered packets for a blocked/timed-out session."""
        with self._lock:
            buf = self._buffers.pop(session_id, None)
            if buf is None:
                return []
            with buf.lock:
                entries = list(buf.packets)
                buf.packets.clear()
                freed_bytes = buf.total_bytes
                freed_pkts = len(entries)
                buf.total_bytes = 0
                buf.total_dropped += freed_pkts
            self._total_bytes = max(0, self._total_bytes - freed_bytes)
            self._total_packets = max(0, self._total_packets - freed_pkts)
            for e in entries:
                e.packet.disposition = PacketDisposition.REJECTED_BLOCKED
                e.packet.disposition_reason = reason
            return [e.packet for e in entries]

    def get_expired_sessions(self, now: Optional[float] = None) -> List[str]:
        """Returns session IDs whose hold duration has exceeded `max_hold_duration_sec`."""
        ts = now if now is not None else time.time()
        expired: List[str] = []
        with self._lock:
            for sid, buf in self._buffers.items():
                if ts >= buf.expires_at:
                    expired.append(sid)
        return expired

    def log_timeout_event(self, session_id: str, policy: FailurePolicy, action_taken: str, reason: str) -> None:
        with self._lock:
            self._timeout_events.append(
                {
                    "timestamp": round(time.time(), 3),
                    "session_id": session_id,
                    "policy": policy.value,
                    "action_taken": action_taken,
                    "reason": reason,
                }
            )
            if len(self._timeout_events) > 200:
                self._timeout_events = self._timeout_events[-200:]

    def clear_all(self) -> int:
        """Discards all active buffers during graceful shutdown. Returns dropped packet count."""
        dropped = 0
        with self._lock:
            for sid in list(self._buffers.keys()):
                pkts = self.discard_buffer(sid, reason="Engine shutdown buffer cleanup")
                dropped += len(pkts)
        return dropped

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            utilization = (
                (self._total_bytes / max(1, self.config.max_total_buffer_bytes)) * 100.0
            )
            return {
                "held_sessions": len(self._buffers),
                "max_held_sessions": self.config.max_simultaneously_held_sessions,
                "buffered_packets": self._total_packets,
                "buffered_bytes": self._total_bytes,
                "peak_memory_bytes": self._peak_memory_bytes,
                "max_total_buffer_bytes": self.config.max_total_buffer_bytes,
                "memory_utilization_pct": round(utilization, 2),
                "overflow_events_count": len(self._overflow_events),
                "timeout_events_count": len(self._timeout_events),
                "recent_overflows": list(self._overflow_events[-10:]),
                "recent_timeouts": list(self._timeout_events[-10:]),
            }
