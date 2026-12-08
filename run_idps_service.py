"""
run_idps_service.py
=============================================================================
Standalone Entrypoint for the Independent Real-Time Stateful DPI & IDPS Service.

Runs independently of Streamlit so closing the browser, logging out, or
restarting the UI never stops packet acquisition, mandatory recording, or
enforcement.

Usage:
  # Default safe Passive Monitoring service (idle until started via API/UI):
  python run_idps_service.py

  # Auto-start Passive Monitoring on a specific NIC (requires Npcap/Admin on Windows):
  python run_idps_service.py --mode passive --auto-start-passive --interface "Wi-Fi"

  # Authorized isolated WinDivert Real Inline Prevention (requires Admin + pydivert):
  python run_idps_service.py --mode inline --allow-os-interception --windivert-filter "tcp.DstPort == 18080 or tcp.SrcPort == 18080"
=============================================================================
"""

from __future__ import annotations

import argparse
import signal
import sys

from backend.idps.models import OperationMode
from backend.idps.service import DEFAULT_SERVICE_HOST, DEFAULT_SERVICE_PORT, IDPSStandaloneService


def main() -> int:
    parser = argparse.ArgumentParser(description="Independent Real-Time Stateful DPI & IDPS Service")
    parser.add_argument("--host", default=DEFAULT_SERVICE_HOST, help="Bind host (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_SERVICE_PORT, help="Bind port (default 8765)")
    parser.add_argument(
        "--mode",
        choices=["passive", "replay", "inline"],
        default="passive",
        help="Initial operational mode (default: passive)",
    )
    parser.add_argument("--auto-start-passive", action="store_true", help="Auto-start passive Scapy capture on startup")
    parser.add_argument("--interface", default=None, help="Network interface for passive capture")
    parser.add_argument("--allow-os-interception", action="store_true", help="Explicit authorization for WinDivert OS inline interception")
    parser.add_argument(
        "--windivert-filter",
        default="tcp.DstPort == 18080 or tcp.SrcPort == 18080 or udp.DstPort == 18081 or udp.SrcPort == 18081",
        help="Scoped WinDivert filter expression (restricted test traffic by default)",
    )
    args = parser.parse_args()

    mode_map = {
        "passive": OperationMode.PASSIVE_MONITORING,
        "replay": OperationMode.SIMULATION_REPLAY,
        "inline": OperationMode.REAL_INLINE_PREVENTION,
    }
    svc = IDPSStandaloneService(host=args.host, port=args.port, mode=mode_map[args.mode])

    def _handle_sig(_signum, _frame):
        print("\n[IDPS Service] Shutdown signal received; flushing recordings and stopping cleanly...")
        svc.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, _handle_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_sig)

    ok, msg = svc.start(blocking=False)
    if not ok:
        print(f"[IDPS Service] ERROR: {msg}", file=sys.stderr)
        return 1

    print(f"[IDPS Service] {msg} (mode={args.mode})")

    if args.mode == "passive" and args.auto_start_passive:
        res = svc.engine.start_passive_capture(interface=args.interface)
        print(f"[IDPS Service] Passive capture: {res}")
    elif args.mode == "inline" and args.allow_os_interception:
        res = svc.engine.start_windivert_interception(
            filter_expr=args.windivert_filter,
            allow_os_interception=True,
        )
        print(f"[IDPS Service] WinDivert inline: {res}")

    try:
        while svc._running:
            signal.pause() if hasattr(signal, "pause") else svc._thread.join(timeout=0.5)
    except KeyboardInterrupt:
        print("\n[IDPS Service] Stopping...")
        svc.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
