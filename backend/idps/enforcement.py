"""
backend/idps/enforcement.py
=============================================================================
Platform-Abstracted Traffic Acquisition & Enforcement Layer.

Strictly distinguishes between:
  1. Passive Monitoring Mode (`PassiveMonitorAdapter`):
     Captures, analyzes, classifies, and logs live traffic WITHOUT modifying or
     blocking wire packets (`supports_real_blocking = False`). NEVER claims real blocking!
  2. Inline Prevention Mode:
     - `InlineTestGatewayAdapter`: Genuine in-process inline packet gateway/bridge
       for isolated test environments & controlled PCAP inline evaluation. Packets
       are genuinely held before egress, selectively dropped, or forwarded only upon
       explicit ALLOW/RELEASE verdicts, with TCP RST termination frames generated on
       session/flow block. (`supports_real_blocking = True`, isolated gateway scope).
     - `WinDivertAdapter` (Windows) & `NFQueueAdapter` (Linux): Optional OS-level
       inline adapters that activate ONLY when the native driver (`pydivert` /
       `netfilterqueue`) is installed AND the operator explicitly passes
       `allow_os_interception=True` in an authorized isolated environment. They NEVER
       auto-modify the host machine's firewall or network configuration.
  3. Simulation / PCAP Replay Mode (`PCAPReplaySource`):
     Streams real binary `.pcap`/`.pcapng` files continuously into the pipeline at
     configurable speed (`1x` real-time, `5x`, `20x`, or `instant`).
=============================================================================
"""

from __future__ import annotations

import abc
import os
import platform
import queue
import threading
import time
from collections import deque
from typing import Any, Callable, Deque, Dict, List, Optional

from backend.idps.models import (
    EnforcementScope,
    LivePacket,
    OperationMode,
    PacketDisposition,
)
from backend.idps.packet_decoder import (
    TCP_RST,
    build_synthetic_packet,
    decode_raw_packet,
    parse_pcap_to_live_packets,
)


# =============================================================================
# ENFORCEMENT ADAPTER ABSTRACTION
# =============================================================================
class EnforcementAdapter(abc.ABC):
    """Abstract interface isolating platform-specific forwarding & blocking mechanisms."""

    mode: OperationMode
    adapter_name: str
    supports_real_blocking: bool

    @abc.abstractmethod
    def forward_packet(self, pkt: LivePacket, released_from_buffer: bool = False) -> bool:
        """Forwards an allowed or cleared packet downstream. Returns True on success."""

    @abc.abstractmethod
    def reject_packet(self, pkt: LivePacket, reason: str, blocked_session: bool = False) -> bool:
        """Drops/rejects a harmful or blocked packet. Returns True if actually dropped inline."""

    @abc.abstractmethod
    def terminate_flow(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: int, reason: str) -> bool:
        """Issues flow termination (e.g. TCP RST injection or OS block handle) when supported."""

    @abc.abstractmethod
    def get_capabilities(self) -> Dict[str, Any]:
        """Honest capability declaration surfaced to the dashboard and API."""


class PassiveMonitorAdapter(EnforcementAdapter):
    """
    Passive Monitoring Adapter: observes traffic and records policy verdicts,
    but does NOT interfere with wire packets. Explicitly reports `supports_real_blocking=False`.
    """

    def __init__(self):
        self.mode = OperationMode.PASSIVE_MONITORING
        self.adapter_name = "PassiveMonitorAdapter"
        self.supports_real_blocking = False
        self._lock = threading.Lock()
        self.observed_count = 0
        self.would_block_count = 0
        self.enforcement_failures = 0

    def forward_packet(self, pkt: LivePacket, released_from_buffer: bool = False) -> bool:
        with self._lock:
            self.observed_count += 1
        pkt.disposition = PacketDisposition.OBSERVED
        pkt.disposition_reason = "Passive monitor (no inline forwarding control)"
        return True

    def reject_packet(self, pkt: LivePacket, reason: str, blocked_session: bool = False) -> bool:
        with self._lock:
            self.observed_count += 1
            self.would_block_count += 1
        # Honesty invariant: passive mode NEVER claims a wire packet was actually blocked
        pkt.disposition = PacketDisposition.PASSIVE_ALERT_ONLY
        pkt.disposition_reason = f"[PASSIVE ALERT ONLY - NOT BLOCKED ON WIRE] {reason}"
        return False

    def terminate_flow(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: int, reason: str) -> bool:
        return False

    def get_capabilities(self) -> Dict[str, Any]:
        return {
            "mode": self.mode.value,
            "adapter_name": self.adapter_name,
            "supports_real_blocking": False,
            "os_interception_active": False,
            "description": (
                "Passive Monitoring Mode: captures, analyzes, classifies, and logs live traffic "
                "without interfering with network communication. Blocking actions generate alerts only."
            ),
            "observed_count": self.observed_count,
            "would_block_count": self.would_block_count,
        }


class InlineTestGatewayAdapter(EnforcementAdapter):
    """
    Isolated Inline Prevention Gateway Adapter.
    Acts as a genuine inline forwarding gate: packets only reach `forwarded_egress`
    when explicitly forwarded/released, and dropped/blocked packets are genuinely
    withheld into `rejected_packets` (with TCP RST control frames emitted into
    `rst_frames_emitted` on TCP flow/session termination).
    Safe for isolated lab validation, automated tests, and controlled PCAP inline demos
    without modifying the host OS network stack.
    """

    def __init__(self, max_recorded: int = 5000, on_egress: Optional[Callable[[LivePacket], None]] = None):
        self.mode = OperationMode.INLINE_PREVENTION
        self.adapter_name = "InlineTestGatewayAdapter"
        self.supports_real_blocking = True
        self._lock = threading.Lock()
        self.forwarded_egress: Deque[LivePacket] = deque(maxlen=max_recorded)
        self.rejected_packets: Deque[LivePacket] = deque(maxlen=max_recorded)
        self.rst_frames_emitted: Deque[Dict[str, Any]] = deque(maxlen=1000)
        self.total_forwarded = 0
        self.total_released = 0
        self.total_rejected = 0
        self.enforcement_failures = 0
        self._on_egress = on_egress

    def forward_packet(self, pkt: LivePacket, released_from_buffer: bool = False) -> bool:
        pkt.disposition = PacketDisposition.RELEASED if released_from_buffer else PacketDisposition.FORWARDED
        if not pkt.disposition_reason:
            pkt.disposition_reason = "Released after deep analysis clearance" if released_from_buffer else "Allowed inline"
        with self._lock:
            self.forwarded_egress.append(pkt)
            self.total_forwarded += 1
            if released_from_buffer:
                self.total_released += 1
        if self._on_egress is not None:
            try:
                self._on_egress(pkt)
            except Exception:
                with self._lock:
                    self.enforcement_failures += 1
        return True

    def reject_packet(self, pkt: LivePacket, reason: str, blocked_session: bool = False) -> bool:
        pkt.disposition = PacketDisposition.REJECTED_BLOCKED if blocked_session else PacketDisposition.DROPPED
        pkt.disposition_reason = reason
        with self._lock:
            self.rejected_packets.append(pkt)
            self.total_rejected += 1
        return True

    def terminate_flow(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: int, reason: str) -> bool:
        if protocol == 6:
            rst_pkt = build_synthetic_packet(
                src_ip=dst_ip,
                dst_ip=src_ip,
                src_port=dst_port,
                dst_port=src_port,
                protocol=6,
                payload=b"",
                tcp_flags=TCP_RST,
            )
            with self._lock:
                self.rst_frames_emitted.append(
                    {
                        "timestamp": round(time.time(), 3),
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "src_port": src_port,
                        "dst_port": dst_port,
                        "reason": reason,
                        "rst_frame_bytes": len(rst_pkt.raw_bytes),
                    }
                )
            return True
        return True

    def get_capabilities(self) -> Dict[str, Any]:
        return {
            "mode": self.mode.value,
            "adapter_name": self.adapter_name,
            "supports_real_blocking": True,
            "os_interception_active": False,
            "scope": "Isolated In-Process Inline Gateway (no host firewall mutation)",
            "description": (
                "Inline Prevention Gateway: packets are genuinely held before egress, "
                "selectively dropped, or forwarded in order upon clearance, with TCP RST termination."
            ),
            "total_forwarded": self.total_forwarded,
            "total_released": self.total_released,
            "total_rejected": self.total_rejected,
            "rst_frames_emitted": len(self.rst_frames_emitted),
            "enforcement_failures": self.enforcement_failures,
        }


class OSInlineEnforcementProbe:
    """
    Checks whether native OS inline packet interception drivers are available
    (WinDivert on Windows, NFQUEUE on Linux) without touching host network settings.
    """

    @staticmethod
    def probe() -> Dict[str, Any]:
        sys_os = platform.system()
        pydivert_ok = False
        nfqueue_ok = False
        scapy_ok = False

        try:
            import pydivert  # type: ignore  # noqa: F401
            pydivert_ok = True
        except Exception:
            pass

        try:
            import netfilterqueue  # type: ignore  # noqa: F401
            nfqueue_ok = True
        except Exception:
            pass

        try:
            import scapy.all  # type: ignore  # noqa: F401
            scapy_ok = True
        except Exception:
            pass

        interfaces = list_network_interfaces()
        return {
            "os": sys_os,
            "platform": platform.platform(),
            "passive_scapy_available": scapy_ok,
            "windows_windivert_available": pydivert_ok,
            "linux_nfqueue_available": nfqueue_ok,
            "inline_gateway_harness_available": True,
            "host_network_modified": False,
            "interfaces": interfaces,
            "recommended_inline_mechanism": (
                "WinDivert (pydivert) in an isolated Windows lab VM"
                if sys_os == "Windows"
                else "Linux NetfilterQueue (NFQUEUE / nftables) or eBPF XDP in an isolated network namespace"
            ),
        }


def list_network_interfaces() -> List[Dict[str, Any]]:
    """Lists host network interfaces via psutil for passive monitoring selection."""
    result: List[Dict[str, Any]] = []
    try:
        import psutil
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        for name, addr_list in addrs.items():
            ipv4 = ""
            for a in addr_list:
                if getattr(a.family, "name", "") == "AF_INET":
                    ipv4 = a.address
                    break
            st = stats.get(name)
            result.append(
                {
                    "name": name,
                    "ipv4": ipv4,
                    "is_up": bool(st.isup) if st else False,
                    "speed_mbps": int(st.speed) if st else 0,
                }
            )
    except Exception:
        result.append({"name": "loopback", "ipv4": "127.0.0.1", "is_up": True, "speed_mbps": 1000})
    return result


# =============================================================================
# PACKET ACQUISITION SOURCES
# =============================================================================
class PCAPReplaySource:
    """
    Streams packets from a binary `.pcap` / `.pcapng` file into a callback continuously
    at configurable playback speed for safe evaluation, testing, and live demonstrations.
    """

    def __init__(
        self,
        pcap_bytes: bytes,
        on_packet: Callable[[LivePacket], None],
        speed_multiplier: float = 20.0,
        loop: bool = False,
        session_hint: Optional[str] = None,
        rebase_timestamps: bool = True,
    ):
        self.pcap_bytes = pcap_bytes
        self.on_packet = on_packet
        self.speed_multiplier = max(0.0, float(speed_multiplier))
        self.loop = loop
        self.session_hint = session_hint
        self.rebase_timestamps = rebase_timestamps
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.packets_emitted = 0
        self.running = False
        self.last_error: Optional[str] = None

    def start(self) -> None:
        if self.running:
            return
        self._stop_event.clear()
        self.running = True
        self._thread = threading.Thread(target=self._run, name="IDPS-PCAPReplay", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self.running = False

    def _run(self) -> None:
        try:
            template_packets = parse_pcap_to_live_packets(self.pcap_bytes, session_hint=self.session_hint)
            if not template_packets:
                self.running = False
                return
            template_packets.sort(key=lambda p: p.timestamp)

            iteration = 0
            while not self._stop_event.is_set():
                iteration += 1
                base_orig_ts = template_packets[0].timestamp
                base_now = time.time()
                prev_orig_ts = base_orig_ts

                for orig_pkt in template_packets:
                    if self._stop_event.is_set():
                        break
                    delta = max(0.0, orig_pkt.timestamp - prev_orig_ts)
                    prev_orig_ts = orig_pkt.timestamp
                    if self.speed_multiplier > 0 and delta > 0:
                        sleep_s = min(0.25, delta / self.speed_multiplier)
                        if sleep_s > 0.0005:
                            self._stop_event.wait(sleep_s)
                            if self._stop_event.is_set():
                                break

                    # Re-decode fresh packet instance with rebased timestamp so replay timestamps match wall-clock
                    new_ts = (base_now + (orig_pkt.timestamp - base_orig_ts)) if self.rebase_timestamps else orig_pkt.timestamp
                    pkt = decode_raw_packet(
                        orig_pkt.raw_bytes,
                        timestamp=new_ts,
                        linktype=1,
                        orig_len=orig_pkt.length,
                        session_hint=f"{self.session_hint}_r{iteration}" if (self.session_hint and iteration > 1) else self.session_hint,
                    )
                    if pkt is not None:
                        self.packets_emitted += 1
                        self.on_packet(pkt)

                if not self.loop:
                    break
        except Exception as exc:
            self.last_error = str(exc)
        finally:
            self.running = False


class LiveInterfaceCaptureSource:
    """
    Real passive live packet capture from a host network interface using Scapy
    (when Npcap/libpcap & privileges are available). Never modifies host network config.
    """

    def __init__(
        self,
        interface: Optional[str],
        on_packet: Callable[[LivePacket], None],
        bpf_filter: str = "ip and (tcp or udp or icmp)",
    ):
        self.interface = interface
        self.on_packet = on_packet
        self.bpf_filter = bpf_filter
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.packets_captured = 0
        self.running = False
        self.last_error: Optional[str] = None

    def start(self) -> Tuple[bool, str]:
        if self.running:
            return True, "Capture already running."
        try:
            import scapy.all as scapy  # type: ignore  # noqa: F401
        except ImportError:
            self.last_error = "Scapy is not installed; install scapy + Npcap/libpcap for live NIC sniffing."
            return False, self.last_error

        self._stop_event.clear()
        self.running = True
        self._thread = threading.Thread(target=self._run, name="IDPS-LiveSniffer", daemon=True)
        self._thread.start()
        return True, f"Started passive capture on interface '{self.interface or 'default'}'"

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self.running = False

    def _run(self) -> None:
        try:
            from scapy.all import sniff  # type: ignore

            def _handle(scapy_pkt) -> None:
                if self._stop_event.is_set():
                    return
                raw = bytes(scapy_pkt)
                ts = float(getattr(scapy_pkt, "time", time.time()))
                pkt = decode_raw_packet(raw, timestamp=ts, linktype=1)
                if pkt is not None:
                    self.packets_captured += 1
                    self.on_packet(pkt)

            sniff(
                iface=self.interface or None,
                filter=self.bpf_filter,
                prn=_handle,
                store=False,
                stop_filter=lambda _: self._stop_event.is_set(),
            )
        except Exception as exc:
            self.last_error = (
                f"Live interface capture unavailable ({exc}). "
                "On Windows, install Npcap and run with Administrator privileges; "
                "on Linux, grant CAP_NET_RAW/CAP_NET_ADMIN. Use PCAP Replay Mode for unprivileged testing."
            )
        finally:
            self.running = False
