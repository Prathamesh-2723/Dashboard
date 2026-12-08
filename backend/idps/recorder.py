"""
backend/idps/recorder.py
=============================================================================
Mandatory Pre-Enforcement Packet Recording Pipeline & Rotating Raw PCAP Store.

Strict Invariant:
  Every packet received by the acquisition/interception engine MUST be assigned
  an `observation_id`, persisted to rotating raw `.pcap` storage (when raw bytes
  are available), and submitted to the reliable metadata + lifecycle recording
  pipeline BEFORE any enforcement branch can drop or reject it.

Features:
  - `RotatingPCAPWriter`: Wireshark-compatible libpcap (.pcap) rotating capture
    files under `data/captures/` with configurable file size, total storage cap,
    and retention cleanup. Captures ALL observed traffic (forwarded, held,
    dropped, blocked, malformed, undecodable).
  - `PacketRecordingPipeline`:
    - Single observation row per `observation_id` in `rt_packet_metadata`
      (updated in place as final outcome / latency / hold duration arrive —
      never duplicated!).
    - Separate append-only lifecycle transition log in `rt_packet_lifecycle`
      (`OBSERVED` -> `INSPECTING` -> `HELD` -> `RELEASED` -> `FORWARDED` / `DROPPED` / `REJECTED`).
    - Explicit backpressure & durable JSONL overflow spooling (`recording_spool.jsonl`)
      so records are NEVER silently discarded when the queue is full.
    - Exact reconciliation metrics: `received`, `persisted`, `pending`,
      `queue_overflows`, `recording_failures`, `storage_exhausted`, and
      `critical_recording_condition`.
=============================================================================
"""

from __future__ import annotations

import json
import os
import queue
import struct
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from backend.database import (
    BASE_DIR,
    PacketLifecycleRecord,
    PacketMetadataRecord,
    SessionLocal,
)
from backend.idps.models import LivePacket, PacketDisposition

DEFAULT_CAPTURE_DIR = os.path.join(BASE_DIR, "data", "captures")


class RotatingPCAPWriter:
    """Thread-safe rotating binary libpcap writer (DLT_EN10MB Ethernet)."""

    def __init__(
        self,
        capture_dir: str = DEFAULT_CAPTURE_DIR,
        max_file_size_bytes: int = 10 * 1024 * 1024,  # 10 MB per file
        max_total_storage_bytes: int = 200 * 1024 * 1024,  # 200 MB total cap
        retention_hours: float = 24.0,
        prefix: str = "idps_capture",
    ):
        self.capture_dir = capture_dir
        self.max_file_size_bytes = max(4096, int(max_file_size_bytes))
        self.max_total_storage_bytes = max(self.max_file_size_bytes, int(max_total_storage_bytes))
        self.retention_hours = max(0.01, float(retention_hours))
        self.prefix = prefix

        os.makedirs(self.capture_dir, exist_ok=True)
        self._lock = threading.RLock()
        self._fp = None
        self._current_file_name = ""
        self._current_file_path = ""
        self._current_size = 0
        self._file_seq = 0

        self.packets_written = 0
        self.total_bytes_written = 0
        self.write_errors = 0
        self.storage_exhausted = False
        self.last_error: Optional[str] = None

    def _open_new_file_locked(self) -> None:
        if self._fp is not None:
            try:
                self._fp.flush()
                self._fp.close()
            except Exception:
                pass
            self._fp = None

        self._prune_old_files_locked()
        self._file_seq += 1
        ts_tag = time.strftime("%Y%m%d_%H%M%S", time.localtime())
        fname = f"{self.prefix}_{ts_tag}_{self._file_seq:04d}.pcap"
        fpath = os.path.join(self.capture_dir, fname)
        fp = open(fpath, "wb")
        # Standard libpcap global header (little-endian, microsecond, snaplen=65535, Ethernet=1)
        fp.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        fp.flush()
        self._fp = fp
        self._current_file_name = fname
        self._current_file_path = fpath
        self._current_size = 24

    def _list_capture_files_locked(self) -> List[Tuple[str, float, int]]:
        items: List[Tuple[str, float, int]] = []
        if not os.path.isdir(self.capture_dir):
            return items
        for fn in os.listdir(self.capture_dir):
            if fn.startswith(self.prefix) and fn.endswith(".pcap"):
                fp = os.path.join(self.capture_dir, fn)
                try:
                    st = os.stat(fp)
                    items.append((fp, st.st_mtime, st.st_size))
                except OSError:
                    continue
        items.sort(key=lambda x: x[1])  # oldest first
        return items

    def _prune_old_files_locked(self) -> None:
        now = time.time()
        cutoff = now - self.retention_hours * 3600.0
        files = self._list_capture_files_locked()
        total_size = sum(sz for _, _, sz in files)

        for fpath, mtime, sz in files:
            if fpath == self._current_file_path:
                continue
            if mtime < cutoff or total_size > self.max_total_storage_bytes:
                try:
                    os.remove(fpath)
                    total_size = max(0, total_size - sz)
                except OSError:
                    pass

    def _ensure_ethernet_frame(self, raw_bytes: bytes) -> bytes:
        """Wraps bare IPv4 bytes (e.g. from WinDivert Layer.NETWORK) in a 14-byte Ethernet header."""
        if not raw_bytes:
            return b""
        if len(raw_bytes) >= 14 and raw_bytes[12:14] in (b"\x08\x00", b"\x81\x00", b"\x86\xdd"):
            return raw_bytes
        # Bare IPv4 packet (version nibble == 4) -> prepend synthetic Ethernet IPv4 header
        if (raw_bytes[0] >> 4) == 4:
            return b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x08\x00" + raw_bytes
        return b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x08\x00" + raw_bytes

    def write_packet(self, raw_bytes: bytes, timestamp: float, orig_len: Optional[int] = None) -> Tuple[str, int, int]:
        """Writes raw packet bytes to the active rotating .pcap file and returns (filename, offset, length)."""
        if not raw_bytes:
            return "", 0, 0

        frame = self._ensure_ethernet_frame(raw_bytes)
        rec_len = 16 + len(frame)
        with self._lock:
            try:
                if self._fp is None or (self._current_size + rec_len) > self.max_file_size_bytes:
                    self._open_new_file_locked()

                # Check global storage ceiling after pruning
                used = sum(sz for _, _, sz in self._list_capture_files_locked())
                if used + rec_len > self.max_total_storage_bytes:
                    self._prune_old_files_locked()
                    used = sum(sz for _, _, sz in self._list_capture_files_locked())
                    if used + rec_len > self.max_total_storage_bytes:
                        self.storage_exhausted = True
                        self.write_errors += 1
                        self.last_error = f"PCAP storage limit exhausted ({used}/{self.max_total_storage_bytes} bytes)"
                        return "", 0, 0

                offset = self._current_size
                ts_sec = int(timestamp)
                ts_usec = int(max(0.0, timestamp - ts_sec) * 1e6) % 1_000_000
                olen = max(len(frame), orig_len or len(frame))
                self._fp.write(struct.pack("<IIII", ts_sec, ts_usec, len(frame), olen))
                self._fp.write(frame)
                self._current_size += rec_len
                self.packets_written += 1
                self.total_bytes_written += rec_len
                self.storage_exhausted = False
                return self._current_file_name, offset, len(frame)
            except Exception as exc:
                self.write_errors += 1
                self.last_error = str(exc)
                return "", 0, 0

    def flush(self) -> None:
        with self._lock:
            if self._fp is not None:
                try:
                    self._fp.flush()
                except Exception:
                    pass

    def close(self) -> None:
        with self._lock:
            if self._fp is not None:
                try:
                    self._fp.flush()
                    self._fp.close()
                except Exception:
                    pass
                self._fp = None

    def list_files(self) -> List[Dict[str, Any]]:
        with self._lock:
            out = []
            for fpath, mtime, sz in reversed(self._list_capture_files_locked()):
                out.append(
                    {
                        "file_name": os.path.basename(fpath),
                        "path": fpath,
                        "size_bytes": sz,
                        "modified_at": round(mtime, 3),
                    }
                )
            return out

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            files = self._list_capture_files_locked()
            used = sum(sz for _, _, sz in files)
            pct = (used / max(1, self.max_total_storage_bytes)) * 100.0
            return {
                "capture_dir": self.capture_dir,
                "active_file": self._current_file_name,
                "file_count": len(files),
                "storage_used_bytes": used,
                "max_total_storage_bytes": self.max_total_storage_bytes,
                "storage_utilization_pct": round(pct, 2),
                "packets_written": self.packets_written,
                "write_errors": self.write_errors,
                "storage_exhausted": self.storage_exhausted,
                "last_error": self.last_error,
            }


class PacketRecordingPipeline:
    """
    Reliable, non-blocking mandatory packet recording pipeline.
    Guarantees every observed packet receives a single DB observation row +
    rotating raw PCAP capture entry + append-only lifecycle transition history.
    """

    def __init__(
        self,
        capture_dir: str = DEFAULT_CAPTURE_DIR,
        max_queue_size: int = 20000,
        batch_size: int = 100,
        flush_interval_sec: float = 0.2,
        enable_raw_pcap: bool = True,
        max_pcap_file_bytes: int = 10 * 1024 * 1024,
        max_pcap_total_bytes: int = 200 * 1024 * 1024,
        max_spool_bytes: int = 16 * 1024 * 1024,
    ):
        self.max_queue_size = max(16, int(max_queue_size))
        self.batch_size = max(1, int(batch_size))
        self.flush_interval_sec = float(flush_interval_sec)
        self.enable_raw_pcap = bool(enable_raw_pcap)
        self.max_spool_bytes = int(max_spool_bytes)
        self.spool_path = os.path.join(capture_dir, "recording_spool.jsonl")

        self.pcap_writer = RotatingPCAPWriter(
            capture_dir=capture_dir,
            max_file_size_bytes=max_pcap_file_bytes,
            max_total_storage_bytes=max_pcap_total_bytes,
        )

        self._queue: queue.Queue = queue.Queue(maxsize=self.max_queue_size)
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._spool_lock = threading.Lock()
        self._running = False

        # Exact reconciliation & reliability counters
        self._packets_received = 0
        self._observations_persisted = 0
        self._lifecycle_events_persisted = 0
        self._queue_overflows = 0
        self._spooled_events = 0
        self._recording_failures = 0
        self._total_write_ns = 0
        self._write_batches = 0
        self._last_error: Optional[str] = None

    def start(self) -> None:
        with self._lock:
            if self._running:
                return
            self._stop_event.clear()
            self._running = True
            self._thread = threading.Thread(target=self._worker_loop, name="IDPS-PacketRecorder", daemon=True)
            self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self.flush(timeout=timeout)
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self.pcap_writer.close()
        with self._lock:
            self._running = False

    def record_initial_observation(self, pkt: LivePacket) -> bool:
        """
        MUST be called immediately upon packet reception, BEFORE any enforcement decision.
        Persists raw packet bytes to rotating PCAP and enqueues the initial OBSERVED record.
        """
        if self.enable_raw_pcap and pkt.raw_bytes:
            fname, offset, rlen = self.pcap_writer.write_packet(
                pkt.raw_bytes, pkt.timestamp, orig_len=pkt.length
            )
            pkt.raw_pcap_file = fname
            pkt.raw_pcap_offset = offset
            pkt.raw_pcap_length = rlen

        with self._lock:
            self._packets_received += 1

        meta = pkt.to_metadata_dict()
        meta["disposition"] = PacketDisposition.OBSERVED.value
        meta["final_outcome"] = PacketDisposition.OBSERVED.value
        ok_obs = self._enqueue_reliable("obs_create", meta)
        self._enqueue_reliable(
            "lifecycle",
            {
                "observation_id": pkt.observation_id,
                "packet_id": pkt.packet_id,
                "session_id": pkt.session_id or "",
                "event_state": PacketDisposition.OBSERVED.value,
                "timestamp": round(pkt.timestamp, 6),
                "reason": f"Packet observed via {pkt.acquisition_source} ({pkt.operating_mode})",
                "actor": "PacketRecordingPipeline",
            },
        )
        return ok_obs

    def record_lifecycle_transition(
        self,
        pkt: LivePacket,
        state: PacketDisposition,
        reason: str = "",
        actor: str = "IDPSEngine",
        update_final: bool = True,
    ) -> None:
        """Appends a lifecycle transition event and optionally updates the single observation row."""
        now = time.time()
        self._enqueue_reliable(
            "lifecycle",
            {
                "observation_id": pkt.observation_id,
                "packet_id": pkt.packet_id,
                "session_id": pkt.session_id or "",
                "event_state": state.value,
                "timestamp": round(now, 6),
                "reason": reason,
                "actor": actor,
            },
        )
        if update_final:
            meta = pkt.to_metadata_dict()
            meta["disposition"] = state.value
            meta["final_outcome"] = state.value
            meta["disposition_reason"] = reason or pkt.disposition_reason
            meta["enforcement_timestamp"] = round(now, 6)
            self._enqueue_reliable("obs_update", meta)

    def _enqueue_reliable(self, kind: str, payload: Dict[str, Any]) -> bool:
        try:
            self._queue.put_nowait((kind, payload))
            return True
        except queue.Full:
            with self._lock:
                self._queue_overflows += 1
            return self._write_to_spool(kind, payload)

    def _write_to_spool(self, kind: str, payload: Dict[str, Any]) -> bool:
        """Durable JSONL overflow spool so observations are not silently dropped under queue pressure."""
        with self._spool_lock:
            try:
                cur_sz = os.path.getsize(self.spool_path) if os.path.exists(self.spool_path) else 0
                if cur_sz >= self.max_spool_bytes:
                    with self._lock:
                        self._recording_failures += 1
                        self._last_error = f"Recording spool exhausted ({cur_sz}/{self.max_spool_bytes} bytes)"
                    return False
                with open(self.spool_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps({"kind": kind, "payload": payload}) + "\n")
                with self._lock:
                    self._spooled_events += 1
                return True
            except Exception as exc:
                with self._lock:
                    self._recording_failures += 1
                    self._last_error = f"Spool write failed: {exc}"
                return False

    def flush(self, timeout: float = 5.0) -> bool:
        self.pcap_writer.flush()
        if not self._running:
            self._drain_sync()
            return True
        barrier = threading.Event()
        try:
            self._queue.put(("__FLUSH__", {"event": barrier}), timeout=timeout)
            return barrier.wait(timeout=timeout)
        except Exception:
            return False

    def _drain_sync(self) -> None:
        batch = []
        while True:
            try:
                item = self._queue.get_nowait()
                if item[0] == "__FLUSH__":
                    item[1]["event"].set()
                else:
                    batch.append(item)
            except queue.Empty:
                break
        if batch:
            self._commit_batch(batch)

    def _worker_loop(self) -> None:
        pending: List[Any] = []
        barriers: List[threading.Event] = []
        last_flush = time.perf_counter()

        while not self._stop_event.is_set() or not self._queue.empty():
            try:
                item = self._queue.get(timeout=0.05)
                if item[0] == "__FLUSH__":
                    barriers.append(item[1]["event"])
                else:
                    pending.append(item)
            except queue.Empty:
                pass

            now = time.perf_counter()
            if (
                len(pending) >= self.batch_size
                or bool(barriers)
                or (pending and (now - last_flush) >= self.flush_interval_sec)
            ):
                if pending:
                    self._commit_batch(pending)
                    pending = []
                self.pcap_writer.flush()
                for b in barriers:
                    b.set()
                barriers = []
                last_flush = now

        if pending:
            self._commit_batch(pending)
        self.pcap_writer.flush()
        for b in barriers:
            b.set()

    def _commit_batch(self, batch: List[Any]) -> None:
        t0 = time.perf_counter_ns()
        # Coalesce obs_create + obs_update for the same observation_id within the same batch
        obs_by_id: Dict[str, Dict[str, Any]] = {}
        new_obs_ids = set()
        lifecycle_items: List[Dict[str, Any]] = []

        for kind, p in batch:
            if kind == "obs_create":
                oid = p["observation_id"]
                obs_by_id[oid] = dict(p)
                new_obs_ids.add(oid)
            elif kind == "obs_update":
                oid = p["observation_id"]
                if oid in obs_by_id:
                    obs_by_id[oid].update(p)
                else:
                    obs_by_id[oid] = dict(p)
            elif kind == "lifecycle":
                lifecycle_items.append(p)

        db = SessionLocal()
        persisted_new = 0
        persisted_lc = 0
        try:
            for oid, p in obs_by_id.items():
                rec = db.query(PacketMetadataRecord).filter_by(observation_id=oid).first()
                if rec is None:
                    rec = PacketMetadataRecord(
                        observation_id=oid,
                        packet_id=p["packet_id"],
                        session_id=p.get("session_id", ""),
                        flow_id=p.get("flow_id", ""),
                        timestamp=float(p.get("timestamp", time.time())),
                        acquisition_source=p.get("acquisition_source", "direct"),
                        operating_mode=p.get("operating_mode", ""),
                        raw_pcap_file=p.get("raw_pcap_file", ""),
                        raw_pcap_offset=int(p.get("raw_pcap_offset", 0)),
                        raw_pcap_length=int(p.get("raw_pcap_length", 0)),
                        src_ip=p.get("src_ip", "0.0.0.0"),
                        dst_ip=p.get("dst_ip", "0.0.0.0"),
                        src_port=int(p.get("src_port", 0)),
                        dst_port=int(p.get("dst_port", 0)),
                        protocol=p.get("protocol", "TCP"),
                        length=int(p.get("length", 0)),
                        direction=p.get("direction", "OUTBOUND"),
                        tcp_flags=p.get("tcp_flags", ""),
                        sni=p.get("sni", ""),
                        is_encrypted=bool(p.get("is_encrypted", False)),
                        parsing_status=p.get("parsing_status", "PARSED"),
                        parsing_error=p.get("parsing_error", ""),
                        initial_inspection_result=p.get("initial_inspection_result", "PENDING"),
                        disposition=p.get("disposition", "OBSERVED"),
                        final_outcome=p.get("final_outcome", p.get("disposition", "OBSERVED")),
                        matched_rule_id=p.get("matched_rule_id", ""),
                        incident_id=p.get("incident_id", ""),
                        disposition_reason=p.get("disposition_reason", ""),
                        enforcement_timestamp=p.get("enforcement_timestamp"),
                        processing_latency_ms=float(p.get("processing_latency_ms", 0.0)),
                        hold_duration_ms=float(p.get("hold_duration_ms", 0.0)),
                        real_enforcement_capable=bool(p.get("real_enforcement_capable", False)),
                    )
                    db.add(rec)
                    if oid in new_obs_ids:
                        persisted_new += 1
                else:
                    # Update single observation row in place (no duplicate observation rows!)
                    rec.session_id = p.get("session_id") or rec.session_id
                    rec.flow_id = p.get("flow_id") or rec.flow_id
                    rec.initial_inspection_result = p.get("initial_inspection_result", rec.initial_inspection_result)
                    rec.disposition = p.get("disposition", rec.disposition)
                    rec.final_outcome = p.get("final_outcome", p.get("disposition", rec.final_outcome))
                    rec.matched_rule_id = p.get("matched_rule_id") or rec.matched_rule_id
                    rec.incident_id = p.get("incident_id") or rec.incident_id
                    rec.disposition_reason = p.get("disposition_reason") or rec.disposition_reason
                    if p.get("enforcement_timestamp") is not None:
                        rec.enforcement_timestamp = p["enforcement_timestamp"]
                    if p.get("processing_latency_ms"):
                        rec.processing_latency_ms = float(p["processing_latency_ms"])
                    if p.get("hold_duration_ms"):
                        rec.hold_duration_ms = float(p["hold_duration_ms"])
                    rec.real_enforcement_capable = bool(p.get("real_enforcement_capable", rec.real_enforcement_capable))

            for lc in lifecycle_items:
                db.add(
                    PacketLifecycleRecord(
                        observation_id=lc["observation_id"],
                        packet_id=lc.get("packet_id", ""),
                        session_id=lc.get("session_id", ""),
                        event_state=lc["event_state"],
                        timestamp=float(lc.get("timestamp", time.time())),
                        reason=lc.get("reason", ""),
                        actor=lc.get("actor", "IDPSEngine"),
                    )
                )
                persisted_lc += 1

            db.commit()
            with self._lock:
                self._observations_persisted += persisted_new
                self._lifecycle_events_persisted += persisted_lc
        except Exception as exc:
            db.rollback()
            with self._lock:
                self._recording_failures += max(1, len(new_obs_ids))
                self._last_error = str(exc)
        finally:
            db.close()

        elapsed_ns = time.perf_counter_ns() - t0
        with self._lock:
            self._write_batches += 1
            self._total_write_ns += elapsed_ns

    def get_stats(self) -> Dict[str, Any]:
        pcap_s = self.pcap_writer.get_stats()
        with self._lock:
            q_sz = self._queue.qsize()
            q_pct = (q_sz / max(1, self.max_queue_size)) * 100.0
            avg_ms = (self._total_write_ns / self._write_batches) / 1e6 if self._write_batches else 0.0
            crit = bool(self._recording_failures > 0 or pcap_s["storage_exhausted"] or pcap_s["write_errors"] > 0)
            return {
                "running": self._running,
                "packets_received": self._packets_received,
                "observations_persisted": self._observations_persisted,
                "lifecycle_events_persisted": self._lifecycle_events_persisted,
                "pending_operations": q_sz,
                "max_queue_size": self.max_queue_size,
                "queue_utilization_pct": round(q_pct, 2),
                "queue_overflows": self._queue_overflows,
                "spooled_events": self._spooled_events,
                "recording_failures": self._recording_failures,
                "avg_commit_latency_ms": round(avg_ms, 3),
                "critical_recording_condition": crit,
                "last_error": self._last_error or pcap_s["last_error"],
                "pcap_storage": pcap_s,
            }
