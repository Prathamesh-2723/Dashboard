"""
backend/idps/service.py
=============================================================================
Independent Real-Time IDPS Engine Service & Client.

Decouples packet acquisition, mandatory recording, stateful session tracking,
and enforcement from the Streamlit UI process so closing a browser tab,
logging out, refreshing Streamlit, or RAG unavailability NEVER interrupts
the running IDPS service.

Features:
  - Single-instance PID lockfile (`data/idps_service.lock`) preventing
    duplicate capture or duplicate recording across processes.
  - Lightweight stdlib `ThreadingHTTPServer` control & telemetry API
    (`127.0.0.1:8765` by default — zero FastAPI dependency required).
  - Graceful shutdown (`SIGINT`/`SIGTERM` or `POST /shutdown`) and immediate
    `POST /capture/emergency-stop`.
  - `IDPSServiceClient` used by Streamlit/CLI to query the running standalone
    service transparently when active.
=============================================================================
"""

from __future__ import annotations

import json
import os
import signal
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

from backend.database import (
    BASE_DIR,
    get_packet_lifecycle_db,
    get_packet_metadata_db,
)
from backend.explainer import build_decision_explanation
from backend.idps.models import OperationMode
from backend.idps.pipeline import IDPSEngine, get_platform_probe
from backend.pcap_parser import ensure_reference_pcaps

DEFAULT_SERVICE_HOST = "127.0.0.1"
DEFAULT_SERVICE_PORT = 8765
LOCK_FILE_PATH = os.path.join(BASE_DIR, "data", "idps_service.lock")


def _pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        import psutil
        return psutil.pid_exists(pid)
    except Exception:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False


class SingleInstanceLock:
    """Prevents two independent IDPS services from owning the same capture/recording pipeline."""

    def __init__(self, lock_path: str = LOCK_FILE_PATH):
        self.lock_path = lock_path
        self.acquired = False

    def acquire(self, host: str, port: int) -> Tuple[bool, str]:
        os.makedirs(os.path.dirname(self.lock_path), exist_ok=True)
        if os.path.exists(self.lock_path):
            try:
                with open(self.lock_path, "r", encoding="utf-8") as f:
                    info = json.load(f)
                old_pid = int(info.get("pid", 0))
                if old_pid and old_pid != os.getpid() and _pid_is_alive(old_pid):
                    return False, f"IDPS service already running (PID {old_pid} at {info.get('url')})."
            except Exception:
                pass
        payload = {
            "pid": os.getpid(),
            "host": host,
            "port": port,
            "url": f"http://{host}:{port}",
            "started_at": round(time.time(), 3),
        }
        with open(self.lock_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        self.acquired = True
        return True, "Lock acquired."

    def release(self) -> None:
        if self.acquired and os.path.exists(self.lock_path):
            try:
                os.remove(self.lock_path)
            except OSError:
                pass
        self.acquired = False


class IDPSStandaloneService:
    """Standalone HTTP-managed Real-Time IDPS Service."""

    def __init__(
        self,
        host: str = DEFAULT_SERVICE_HOST,
        port: int = DEFAULT_SERVICE_PORT,
        mode: OperationMode = OperationMode.PASSIVE_MONITORING,
        lock_path: str = LOCK_FILE_PATH,
        capture_dir: Optional[str] = None,
    ):
        self.host = host
        self.port = int(port)
        self.lock = SingleInstanceLock(lock_path=lock_path)
        eng_kwargs: Dict[str, Any] = dict(mode=mode, enable_db_writer=True, enable_recording=True)
        if capture_dir:
            eng_kwargs["capture_dir"] = capture_dir
        self.engine = IDPSEngine(**eng_kwargs)
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._running = False

    def start(self, blocking: bool = False) -> Tuple[bool, str]:
        ok, msg = self.lock.acquire(self.host, self.port)
        if not ok:
            return False, msg

        self.engine.start()
        service_ref = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return  # keep stdout clean

            def _send_json(self, code: int, body: Dict[str, Any]) -> None:
                raw = json.dumps(body, default=str).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _read_json(self) -> Dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0") or 0)
                if length <= 0:
                    return {}
                raw = self.rfile.read(length)
                try:
                    return json.loads(raw.decode("utf-8"))
                except Exception:
                    return {}

            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path.rstrip("/") or "/"
                qs = urllib.parse.parse_qs(parsed.query)
                eng = service_ref.engine

                if path == "/health":
                    self._send_json(
                        200,
                        {
                            "status": "operational",
                            "service_pid": os.getpid(),
                            "independent_service": True,
                            "url": f"http://{service_ref.host}:{service_ref.port}",
                            "metrics": eng.get_health_and_metrics(),
                            "platform": get_platform_probe(),
                        },
                    )
                    return

                if path == "/metrics":
                    self._send_json(200, eng.get_health_and_metrics())
                    return

                if path == "/sessions":
                    state_f = qs.get("state", [None])[0]
                    rows = [s.to_summary_dict() for s in eng.session_manager.list_sessions()]
                    if state_f:
                        rows = [r for r in rows if r["state"] == state_f.upper()]
                    self._send_json(200, {"total": len(rows), "sessions": rows})
                    return

                if path.startswith("/sessions/"):
                    sid = path.split("/sessions/", 1)[1]
                    sess = eng.session_manager.get_session(sid)
                    if sess is None:
                        self._send_json(404, {"error": f"Session {sid} not found"})
                        return
                    detail = sess.to_detail_dict()
                    flows = [f.to_dict() for f in eng.session_manager.get_session_flows(sid)]
                    self._send_json(
                        200,
                        {"session": detail, "flows": flows, "explanation": build_decision_explanation(detail)},
                    )
                    return

                if path == "/packets":
                    pkts = get_packet_metadata_db(
                        session_id=qs.get("session_id", [None])[0],
                        flow_id=qs.get("flow_id", [None])[0],
                        disposition=qs.get("disposition", [None])[0],
                        src_ip=qs.get("src_ip", [None])[0],
                        dst_ip=qs.get("dst_ip", [None])[0],
                        protocol=qs.get("protocol", [None])[0],
                        matched_rule_id=qs.get("matched_rule_id", [None])[0],
                        parsing_status=qs.get("parsing_status", [None])[0],
                        limit=int(qs.get("limit", ["200"])[0]),
                    )
                    self._send_json(200, {"total": len(pkts), "packets": pkts})
                    return

                if path.startswith("/packets/") and path.endswith("/lifecycle"):
                    obs_id = path[len("/packets/") : -len("/lifecycle")]
                    events = get_packet_lifecycle_db(obs_id)
                    self._send_json(200, {"observation_id": obs_id, "events": events})
                    return

                if path == "/captures":
                    self._send_json(
                        200,
                        {
                            "files": eng.recorder.pcap_writer.list_files(),
                            "stats": eng.recorder.pcap_writer.get_stats(),
                        },
                    )
                    return

                if path == "/alerts":
                    limit = int(qs.get("limit", ["50"])[0])
                    self._send_json(200, {"alerts": eng.get_recent_alerts(limit=limit)})
                    return

                if path == "/incidents":
                    limit = int(qs.get("limit", ["50"])[0])
                    self._send_json(200, {"incidents": eng.get_recent_incidents(limit=limit)})
                    return

                if path == "/rules":
                    self._send_json(200, {"rules": [r.to_dict() for r in eng.rule_engine.list_rules()]})
                    return

                self._send_json(404, {"error": f"Unknown endpoint: {path}"})

            def do_POST(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path.rstrip("/") or "/"
                body = self._read_json()
                eng = service_ref.engine

                if path == "/capture/start-passive":
                    res = eng.start_passive_capture(
                        interface=body.get("interface"),
                        bpf_filter=body.get("bpf_filter", "ip and (tcp or udp or icmp)"),
                    )
                    self._send_json(200, res)
                    return

                if path == "/capture/start-replay":
                    refs = ensure_reference_pcaps()
                    fname = body.get("file_name", "agent_browse_ecommerce_01.pcap")
                    if fname not in refs:
                        self._send_json(404, {"error": f"Reference PCAP '{fname}' not found"})
                        return
                    with open(refs[fname], "rb") as f:
                        raw = f.read()
                    res = eng.start_pcap_replay(
                        pcap_bytes=raw,
                        speed_multiplier=float(body.get("speed_multiplier", 20.0)),
                        loop=bool(body.get("loop", False)),
                        session_hint=fname,
                        inline_enforcement=bool(body.get("inline_enforcement", True)),
                    )
                    self._send_json(200, res)
                    return

                if path == "/capture/start-windivert":
                    res = eng.start_windivert_interception(
                        filter_expr=body.get("filter_expr", "tcp.DstPort == 18080 or tcp.SrcPort == 18080"),
                        allow_os_interception=bool(body.get("allow_os_interception", False)),
                        allow_unrestricted_filter=bool(body.get("allow_unrestricted_filter", False)),
                    )
                    self._send_json(200 if res.get("started") else 400, res)
                    return

                if path == "/capture/stop":
                    eng.stop_acquisition()
                    self._send_json(200, {"stopped": True})
                    return

                if path == "/capture/emergency-stop":
                    self._send_json(200, eng.emergency_stop())
                    return

                if path.startswith("/sessions/") and path.endswith("/block"):
                    sid = path[len("/sessions/") : -len("/block")]
                    res = eng.manual_block_session(
                        sid,
                        reason=body.get("reason", "Manual service block"),
                        actor=body.get("actor", "SOC Analyst"),
                        duration_sec=int(body.get("duration_sec", 600)),
                    )
                    self._send_json(200 if res.get("success") else 404, res)
                    return

                if path.startswith("/sessions/") and path.endswith("/unblock"):
                    sid = path[len("/sessions/") : -len("/unblock")]
                    res = eng.manual_unblock_session(
                        sid,
                        actor=body.get("actor", "SOC Analyst"),
                        note=body.get("reason", "Manual service unblock"),
                    )
                    self._send_json(200, res)
                    return

                if path == "/shutdown":
                    self._send_json(200, {"shutting_down": True})
                    threading.Thread(target=service_ref.stop, daemon=True).start()
                    return

                self._send_json(404, {"error": f"Unknown endpoint: {path}"})

        self._httpd = ThreadingHTTPServer((self.host, self.port), _Handler)
        self._running = True

        if blocking:
            try:
                self._httpd.serve_forever(poll_interval=0.25)
            finally:
                self.stop()
        else:
            self._thread = threading.Thread(
                target=self._httpd.serve_forever,
                kwargs={"poll_interval": 0.2},
                name="IDPS-ServiceHTTP",
                daemon=True,
            )
            self._thread.start()
        return True, f"Independent IDPS service listening at http://{self.host}:{self.port}"

    def stop(self) -> Dict[str, Any]:
        if not self._running:
            return {"stopped": True}
        self._running = False
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        res = self.engine.shutdown(timeout=5.0)
        self.lock.release()
        return res


class IDPSServiceClient:
    """Lightweight HTTP client allowing Streamlit or scripts to talk to the standalone IDPS service."""

    def __init__(self, base_url: Optional[str] = None, timeout: float = 1.5):
        self.base_url = (base_url or os.environ.get("IDPS_SERVICE_URL", f"http://{DEFAULT_SERVICE_HOST}:{DEFAULT_SERVICE_PORT}")).rstrip("/")
        self.timeout = timeout

    def _request(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        url = f"{self.base_url}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception:
            return None

    def get_health(self) -> Optional[Dict[str, Any]]:
        return self._request("GET", "/health")

    def is_running(self) -> bool:
        h = self.get_health()
        return bool(h and h.get("status") == "operational")

    def get_metrics(self) -> Optional[Dict[str, Any]]:
        return self._request("GET", "/metrics")

    def get_sessions(self) -> Optional[Dict[str, Any]]:
        return self._request("GET", "/sessions")

    def emergency_stop(self) -> Optional[Dict[str, Any]]:
        return self._request("POST", "/capture/emergency-stop", {})

    def shutdown(self) -> Optional[Dict[str, Any]]:
        return self._request("POST", "/shutdown", {})
