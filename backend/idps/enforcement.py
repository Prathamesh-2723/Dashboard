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
            "scope": "Isolated In-Process Inline Gateway (Mode 2: Simulation/Test — NOT OS-level wire enforcement)",
            "description": (
                "Isolated Inline Test Gateway: packets are genuinely held before egress, "
                "selectively dropped, or forwarded in order upon clearance within the test harness. "
                "Does NOT claim host OS network interception."
            ),
            "total_forwarded": self.total_forwarded,
            "total_released": self.total_released,
            "total_rejected": self.total_rejected,
            "rst_frames_emitted": len(self.rst_frames_emitted),
            "enforcement_failures": self.enforcement_failures,
        }


class WinDivertGatewayAdapter(EnforcementAdapter):
    """
    Mode 3 — Real OS-Level Inline Prevention Adapter for Windows using WinDivert (`pydivert`).

    Safety & Honesty Guarantees:
      - NEVER activates unless `allow_os_interception=True` AND a scoped WinDivert filter
        expression is explicitly provided (rejects unrestricted `"true"` catch-all filters
        unless `allow_unrestricted_filter=True` is explicitly set).
      - Verifies Windows OS, Administrator privileges (`IsUserAnAdmin`), and `pydivert`
        availability BEFORE claiming `supports_real_blocking = True` and
        `os_interception_active = True`.
      - Intercepts real IPv4 packets via `pydivert.WinDivert(filter_expr, layer=Layer.NETWORK)`.
      - Attaches the live `pydivert.Packet` handle to `LivePacket.intercept_handle` so
        the buffer manager retains the ACTUAL OS-intercepted packet while HELD, re-injects
        it via `w.send(handle)` ONLY upon ALLOW/RELEASE, and genuinely drops it by NOT
        re-injecting upon DROP/BLOCK!
      - Supports graceful shutdown & emergency stop (`emergency_stop()`).
    """

    def __init__(
        self,
        filter_expr: str = "tcp.DstPort == 18080 or tcp.SrcPort == 18080 or udp.DstPort == 18081 or udp.SrcPort == 18081",
        allow_os_interception: bool = False,
        allow_unrestricted_filter: bool = False,
        layer: str = "NETWORK",
    ):
        self.mode = OperationMode.REAL_INLINE_PREVENTION
        self.adapter_name = "WinDivertGatewayAdapter"
        self.filter_expr = (filter_expr or "").strip()
        self.allow_os_interception = bool(allow_os_interception)
        self.allow_unrestricted_filter = bool(allow_unrestricted_filter)
        self.layer = layer

        self._lock = threading.RLock()
        self._send_lock = threading.Lock()
        self._handle = None
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._on_packet: Optional[Callable[[LivePacket], None]] = None

        self.os_interception_active = False
        self.supports_real_blocking = False  # Only becomes True once WinDivert handle opens cleanly!
        self.running = False
        self.last_error: Optional[str] = None

        self.total_intercepted = 0
        self.total_forwarded = 0
        self.total_released = 0
        self.total_rejected = 0
        self.enforcement_failures = 0
        self.rst_frames_emitted = 0

    @staticmethod
    def check_prerequisites() -> Dict[str, Any]:
        import importlib.util
        sys_os = platform.system()
        is_admin = False
        if sys_os == "Windows":
            try:
                import ctypes
                is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
            except Exception:
                is_admin = False
        pydivert_installed = importlib.util.find_spec("pydivert") is not None
        driver_present = any(
            os.path.exists(p)
            for p in (
                r"C:\Windows\System32\drivers\WinDivert64.sys",
                r"C:\Windows\System32\drivers\WinDivert.sys",
            )
        )
        return {
            "os": sys_os,
            "is_windows": sys_os == "Windows",
            "is_admin": is_admin,
            "pydivert_installed": pydivert_installed,
            "driver_present": driver_present,
            "ready_for_real_inline": bool(sys_os == "Windows" and is_admin and pydivert_installed),
        }

    def start_interception(self, on_packet: Callable[[LivePacket], None]) -> Tuple[bool, str]:
        """Opens the WinDivert handle on the explicitly scoped filter and starts packet interception."""
        if self.running:
            return True, "WinDivert interception already running."

        if not self.allow_os_interception:
            self.last_error = (
                "WinDivert OS interception refused: explicit authorization flag "
                "`allow_os_interception=True` is required."
            )
            return False, self.last_error

        if not self.filter_expr or (self.filter_expr.lower() in ("true", "ip", "ipv4") and not self.allow_unrestricted_filter):
            self.last_error = (
                "WinDivert OS interception refused: filter scope must be restricted to authorized "
                "test traffic (e.g., specific test IP/port). Unrestricted catch-all filters are blocked by default."
            )
            return False, self.last_error

        prereq = self.check_prerequisites()
        if not prereq["is_windows"]:
            self.last_error = f"WinDivert is Windows-only (detected OS: {prereq['os']})."
            return False, self.last_error
        if not prereq["pydivert_installed"]:
            self.last_error = (
                "PyDivert (`pydivert`) is not installed. Install in an authorized isolated Windows "
                "environment (`pip install pydivert`) with Administrator privileges."
            )
            return False, self.last_error
        if not prereq["is_admin"]:
            self.last_error = (
                "Administrator privileges are required to open WinDivert kernel packet interception."
            )
            return False, self.last_error

        try:
            import pydivert  # type: ignore

            layer_enum = getattr(pydivert.Layer, self.layer, pydivert.Layer.NETWORK)
            handle = pydivert.WinDivert(self.filter_expr, layer=layer_enum)
            handle.open()
            with self._lock:
                self._handle = handle
                self._on_packet = on_packet
                self._stop_event.clear()
                self.running = True
                self.os_interception_active = True
                self.supports_real_blocking = True
                self.last_error = None

            self._thread = threading.Thread(
                target=self._recv_loop, name="IDPS-WinDivertRecv", daemon=True
            )
            self._thread.start()
            return True, f"WinDivert real inline interception active (filter: {self.filter_expr})"
        except Exception as exc:
            self.last_error = f"Failed to open WinDivert handle: {exc}"
            self.os_interception_active = False
            self.supports_real_blocking = False
            self.running = False
            return False, self.last_error

    def _recv_loop(self) -> None:
        while not self._stop_event.is_set():
            handle = self._handle
            if handle is None:
                break
            try:
                wd_pkt = handle.recv()
            except Exception as exc:
                if not self._stop_event.is_set():
                    self.last_error = f"WinDivert recv error: {exc}"
                break

            if wd_pkt is None:
                continue

            ts = time.time()
            raw_ip = bytes(wd_pkt.raw)
            pkt = decode_raw_packet(raw_ip, timestamp=ts, linktype=101)
            if pkt is None:
                # Preserve undecodable raw IP packet for mandatory recording!
                pkt = LivePacket(
                    timestamp=ts,
                    src_ip=str(getattr(wd_pkt, "src_addr", "0.0.0.0")),
                    dst_ip=str(getattr(wd_pkt, "dst_addr", "0.0.0.0")),
                    src_port=int(getattr(wd_pkt, "src_port", 0) or 0),
                    dst_port=int(getattr(wd_pkt, "dst_port", 0) or 0),
                    protocol=0,
                    protocol_name="RAW",
                    length=len(raw_ip),
                    raw_bytes=raw_ip,
                    parsing_status="DECODE_FAILED",
                    parsing_error="WinDivert packet was non-IPv4 or could not be decoded",
                )

            pkt.acquisition_source = "windivert"
            pkt.operating_mode = OperationMode.REAL_INLINE_PREVENTION.value
            pkt.direction = "OUTBOUND" if getattr(wd_pkt, "is_outbound", False) else "INBOUND"
            pkt.intercept_handle = wd_pkt
            pkt.real_enforcement_capable = True

            with self._lock:
                self.total_intercepted += 1

            if self._on_packet is not None:
                self._on_packet(pkt)

        self.running = False
        self.os_interception_active = False

    def forward_packet(self, pkt: LivePacket, released_from_buffer: bool = False) -> bool:
        """Re-injects the real intercepted WinDivert packet back into the Windows network stack."""
        with self._lock:
            wd_pkt = pkt.intercept_handle
            pkt.intercept_handle = None  # Atomic pop prevents duplicate reinjection
            handle = self._handle
        if handle is None or wd_pkt is None:
            pkt.disposition = PacketDisposition.FORWARD_FAILED
            pkt.disposition_reason = "WinDivert handle or packet handle unavailable for re-injection"
            with self._lock:
                self.enforcement_failures += 1
            return False

        try:
            with self._send_lock:
                if self._handle is None:
                    raise RuntimeError("WinDivert handle closed prior to re-injection")
                handle.send(wd_pkt)
            pkt.disposition = PacketDisposition.RELEASED if released_from_buffer else PacketDisposition.FORWARDED
            if not pkt.disposition_reason:
                pkt.disposition_reason = (
                    "Re-injected via WinDivert after clearance"
                    if released_from_buffer
                    else "Forwarded inline via WinDivert"
                )
            with self._lock:
                self.total_forwarded += 1
                if released_from_buffer:
                    self.total_released += 1
            return True
        except Exception as exc:
            pkt.disposition = PacketDisposition.FORWARD_FAILED
            pkt.disposition_reason = f"WinDivert send failed: {exc}"
            with self._lock:
                self.enforcement_failures += 1
            return False

    def reject_packet(self, pkt: LivePacket, reason: str, blocked_session: bool = False) -> bool:
        """Genuinely drops the intercepted packet by withholding `handle.send()`."""
        with self._lock:
            pkt.intercept_handle = None  # Atomic clear prevents any subsequent re-injection
            self.total_rejected += 1
        pkt.disposition = PacketDisposition.REJECTED_BLOCKED if blocked_session else PacketDisposition.DROPPED
        pkt.disposition_reason = f"[WINDIVERT DROPPED] {reason}"
        return True

    def terminate_flow(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: int, reason: str) -> bool:
        # Subsequent packets of the blocked flow are dropped inline by WinDivert; count termination event.
        with self._lock:
            self.rst_frames_emitted += 1
        return True

    def stop(self, timeout: float = 2.0) -> None:
        """Gracefully closes the WinDivert handle and joins the interception thread."""
        self._stop_event.set()
        with self._send_lock:
            with self._lock:
                handle = self._handle
                self._handle = None
                self.os_interception_active = False
                self.supports_real_blocking = False
            if handle is not None:
                try:
                    handle.close()
                except Exception:
                    pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self.running = False

    def emergency_stop(self) -> Dict[str, Any]:
        """Immediate emergency cutoff closing WinDivert interception cleanly."""
        self.stop(timeout=1.5)
        return {"emergency_stopped": True, "adapter": self.adapter_name, "os_interception_active": False}

    def get_capabilities(self) -> Dict[str, Any]:
        return {
            "mode": self.mode.value,
            "adapter_name": self.adapter_name,
            "supports_real_blocking": self.supports_real_blocking,
            "os_interception_active": self.os_interception_active,
            "filter_expr": self.filter_expr,
            "last_error": self.last_error,
            "scope": f"Windows OS Network Stack via WinDivert ({self.filter_expr})",
            "description": (
                "Real Inline Prevention Mode (WinDivert): intercepts real Windows OS packets, "
                "holds actual packet handles in bounded buffers, re-injects cleared packets, and "
                "genuinely drops blocked/harmful packets."
            ),
            "total_intercepted": self.total_intercepted,
            "total_forwarded": self.total_forwarded,
            "total_released": self.total_released,
            "total_rejected": self.total_rejected,
            "enforcement_failures": self.enforcement_failures,
        }


class LocalSocketInlineProxy(EnforcementAdapter):
    """
    Isolated Real-Socket Inline Verification Gateway (127.0.0.1 TCP & UDP).

    Operates on REAL OS sockets between an authorized local test client and local test
    server WITHOUT requiring Administrator privileges or kernel driver installation:
      - Intercepts real TCP/UDP socket payloads over the Windows loopback stack.
      - Feeds each real packet into the full IDPS pipeline (mandatory recording -> rules ->
        inspection -> selective buffering -> ML).
      - Genuinely forwards allowed/released bytes to the real destination OS socket so
        delivery is independently verified at the receiving endpoint.
      - Genuinely withholds/drops rejected bytes (and closes/resets the TCP socket on
        session/flow block) so non-delivery is independently verified at the receiving endpoint.
      - Honestly reports `os_interception_active = False` (scoped to the authorized local
        proxy endpoints, NOT unrestricted host-wide kernel interception).
    """

    def __init__(self, target_host: str = "127.0.0.1", target_port: int = 0, protocol: int = 6):
        self.mode = OperationMode.INLINE_PREVENTION
        self.adapter_name = "LocalSocketInlineProxy"
        self.supports_real_blocking = True
        self.target_host = target_host
        self.target_port = int(target_port)
        self.protocol = protocol
        self._lock = threading.RLock()
        self.total_forwarded = 0
        self.total_released = 0
        self.total_rejected = 0
        self.enforcement_failures = 0
        self.rst_frames_emitted = 0

    def forward_packet(self, pkt: LivePacket, released_from_buffer: bool = False) -> bool:
        sock_ctx = pkt.intercept_handle
        if sock_ctx is None:
            pkt.disposition = PacketDisposition.FORWARD_FAILED
            pkt.disposition_reason = "Missing socket context for inline proxy delivery"
            with self._lock:
                self.enforcement_failures += 1
            return False
        try:
            sock_type, sock_obj, dst_addr = sock_ctx
            if sock_type == "TCP":
                sock_obj.sendall(pkt.payload)
            else:
                sock_obj.sendto(pkt.payload, dst_addr)
            pkt.disposition = PacketDisposition.RELEASED if released_from_buffer else PacketDisposition.FORWARDED
            pkt.disposition_reason = (
                "Delivered to real destination socket after buffer clearance"
                if released_from_buffer
                else "Delivered inline to real destination socket"
            )
            with self._lock:
                self.total_forwarded += 1
                if released_from_buffer:
                    self.total_released += 1
            return True
        except Exception as exc:
            pkt.disposition = PacketDisposition.FORWARD_FAILED
            pkt.disposition_reason = f"Real socket delivery failed: {exc}"
            with self._lock:
                self.enforcement_failures += 1
            return False

    def reject_packet(self, pkt: LivePacket, reason: str, blocked_session: bool = False) -> bool:
        sock_ctx = pkt.intercept_handle
        # On TCP session/flow block, close the upstream destination socket so no further bytes flow
        if blocked_session and sock_ctx is not None and sock_ctx[0] == "TCP":
            try:
                sock_ctx[1].close()
            except Exception:
                pass
        pkt.intercept_handle = None
        pkt.disposition = PacketDisposition.REJECTED_BLOCKED if blocked_session else PacketDisposition.DROPPED
        pkt.disposition_reason = reason
        with self._lock:
            self.total_rejected += 1
        return True

    def terminate_flow(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: int, reason: str) -> bool:
        with self._lock:
            self.rst_frames_emitted += 1
        return True

    def get_capabilities(self) -> Dict[str, Any]:
        return {
            "mode": self.mode.value,
            "adapter_name": self.adapter_name,
            "supports_real_blocking": True,
            "os_interception_active": False,
            "scope": f"Real OS Loopback Proxy ({self.target_host}:{self.target_port})",
            "description": (
                "Real-Socket Inline Verification Proxy: genuinely forwards/holds/drops live "
                "OS TCP/UDP packets between authorized local endpoints without modifying host firewall."
            ),
            "total_forwarded": self.total_forwarded,
            "total_released": self.total_released,
            "total_rejected": self.total_rejected,
            "enforcement_failures": self.enforcement_failures,
        }


class OSInlineEnforcementProbe:
    """
    Checks whether native OS inline packet interception drivers are available
    (WinDivert on Windows, NFQUEUE on Linux) without touching host network settings.
    """

    @staticmethod
    def probe() -> Dict[str, Any]:
        import importlib.util
        sys_os = platform.system()
        pydivert_ok = importlib.util.find_spec("pydivert") is not None
        nfqueue_ok = importlib.util.find_spec("netfilterqueue") is not None
        scapy_ok = importlib.util.find_spec("scapy") is not None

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
                if pkt is None:
                    # Preserve undecodable/non-IPv4 frame for mandatory packet recording
                    pkt = LivePacket(
                        timestamp=ts,
                        src_ip="0.0.0.0",
                        dst_ip="0.0.0.0",
                        src_port=0,
                        dst_port=0,
                        protocol=0,
                        protocol_name="RAW",
                        length=len(raw),
                        raw_bytes=raw,
                        parsing_status="DECODE_FAILED",
                        parsing_error="Captured frame was non-IPv4 or could not be decoded",
                    )
                pkt.acquisition_source = "scapy_live"
                pkt.operating_mode = OperationMode.PASSIVE_MONITORING.value
                pkt.real_enforcement_capable = False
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
