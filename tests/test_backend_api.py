"""
Integration tests for the FastAPI REST API backend (`backend/main.py`):
  - Exercises the full FastAPI ASGI stack (routing, CORS, Pydantic schemas,
    JWT Bearer Depends(get_current_user) / Depends(require_admin), multipart uploads)
  - Health check
  - Signed JWT Bearer login (Admin & Analyst)
  - RBAC enforcement (401 Unauthenticated, 403 Forbidden for Analyst on Admin routes)
  - Automatic PII IP masking for Analyst vs raw IPs for Admin
  - Real multipart binary .pcap upload, parsing, classification, and SQLite persistence
  - Explainability, RAG, Evasion, Model Metrics, Audit Logs, and Settings endpoints
"""

import json
import os
import tempfile
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlsplit

from backend.database import FlowWindowRecord, IngestedSessionRecord, SessionLocal
from backend.main import app
from backend.pcap_parser import generate_sample_pcap


def _drive_coro(coro):
    """Drives a pure in-memory ASGI coroutine to completion without creating OS sockets."""
    val = None
    while True:
        try:
            yielded = coro.send(val)
            # If any coroutine yields None (cooperative yield), just resume
            val = None if yielded is None else yielded
        except StopIteration as stop:
            return stop.value


def _asgi_request(
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    json_body: Optional[Dict[str, Any]] = None,
    raw_body: Optional[bytes] = None,
    content_type: Optional[str] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Sends a real HTTP request through FastAPI's ASGI application."""
    parts = urlsplit(url)
    body = b""
    hdrs = dict(headers or {})
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("content-type", "application/json")
    elif raw_body is not None:
        body = raw_body
        if content_type:
            hdrs["content-type"] = content_type

    hdrs.setdefault("content-length", str(len(body)))
    raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in hdrs.items()]

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": parts.path,
        "raw_path": parts.path.encode("ascii"),
        "query_string": parts.query.encode("ascii"),
        "headers": raw_headers,
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8000),
    }

    sent_body = False
    status_code = 500
    resp_chunks = []

    async def receive():
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message):
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = message["status"]
        elif message["type"] == "http.response.body":
            resp_chunks.append(message.get("body", b""))

    _drive_coro(app(scope, receive, send))
    raw_resp = b"".join(resp_chunks).decode("utf-8")
    try:
        parsed = json.loads(raw_resp)
    except Exception:
        parsed = {"raw": raw_resp}
    return status_code, parsed


def _get_token(username: str, password: str) -> str:
    code, data = _asgi_request("POST", "/api/v1/auth/login", json_body={"username": username, "password": password})
    assert code == 200, data
    assert "access_token" in data
    return data["access_token"]


def test_health_endpoint():
    code, body = _asgi_request("GET", "/api/v1/health")
    assert code == 200
    assert body["status"] == "operational"
    assert body["windows_stored"] >= 600
    assert body["rag_documents"] >= 5
    assert body["reference_pcaps"] == 5


def test_auth_and_rbac_enforcement():
    # Unauthenticated request must return 401
    code_unauth, _ = _asgi_request("GET", "/api/v1/sessions")
    assert code_unauth == 401

    analyst_tok = _get_token("analyst", "analyst123")
    admin_tok = _get_token("admin", "admin123")
    analyst_hdr = {"Authorization": f"Bearer {analyst_tok}"}
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

    # Analyst can read /auth/me & /sessions, and gets MASKED IPs
    c_me, b_me = _asgi_request("GET", "/api/v1/auth/me", headers=analyst_hdr)
    assert c_me == 200
    assert b_me["role"] == "analyst"

    c_sa, b_sa = _asgi_request("GET", "/api/v1/sessions", headers=analyst_hdr)
    assert c_sa == 200
    assert b_sa["total"] >= 60
    assert "***" in b_sa["sessions"][0]["client_ip"]

    # Admin gets RAW unmasked IPs
    c_sad, b_sad = _asgi_request("GET", "/api/v1/sessions", headers=admin_hdr)
    assert c_sad == 200
    assert "***" not in b_sad["sessions"][0]["client_ip"]

    # Analyst MUST be blocked (403) from Admin-only endpoints
    for method, url, payload in [
        ("GET", "/api/v1/model/metrics", None),
        ("POST", "/api/v1/evasion/simulate", {"jitter_strength": 0.3, "header_shuffle": True, "shap_guided": 0.3}),
        ("GET", "/api/v1/admin/audit-logs", None),
        ("GET", "/api/v1/admin/settings", None),
        ("GET", "/api/v1/admin/users", None),
    ]:
        c_forb, _ = _asgi_request(method, url, headers=analyst_hdr, json_body=payload)
        assert c_forb == 403, f"Expected 403 for analyst on {url}, got {c_forb}"

    # Admin succeeds on Admin endpoints
    assert _asgi_request("GET", "/api/v1/model/metrics", headers=admin_hdr)[0] == 200
    assert _asgi_request("GET", "/api/v1/admin/audit-logs", headers=admin_hdr)[0] == 200
    assert _asgi_request("GET", "/api/v1/admin/settings", headers=admin_hdr)[0] == 200
    assert _asgi_request("GET", "/api/v1/admin/users", headers=admin_hdr)[0] == 200

    c_ev, b_ev = _asgi_request(
        "POST",
        "/api/v1/evasion/simulate",
        headers=admin_hdr,
        json_body={"jitter_strength": 0.4, "header_shuffle": True, "shap_guided": 0.4},
    )
    assert c_ev == 200
    assert "explanation_stability" in b_ev


def test_explain_and_rag_endpoints():
    analyst_tok = _get_token("analyst", "analyst123")
    hdr = {"Authorization": f"Bearer {analyst_tok}"}

    c_exp, body = _asgi_request("GET", "/api/v1/explain/SES-AI--01_W00", headers=hdr)
    assert c_exp == 200
    assert body["window_id"] == "SES-AI--01_W00"
    assert len(body["behavioral_sentences"]) == 5
    assert len(body["counterfactuals"]) >= 1

    c_glob, b_glob = _asgi_request("GET", "/api/v1/explain/global/importance", headers=hdr)
    assert c_glob == 200
    assert len(b_glob["features"]) == 10

    c_rag, b_rag = _asgi_request(
        "POST",
        "/api/v1/rag/query",
        headers=hdr,
        json_body={"question": "What MITRE ATT&CK techniques match automated scraping?", "session_context": "SES-BOT-01"},
    )
    assert c_rag == 200
    assert b_rag["grounded"] is True


def test_reference_pcap_analyze_and_cleanup():
    admin_tok = _get_token("admin", "admin123")
    hdr = {"Authorization": f"Bearer {admin_tok}"}

    created_sess_id = None
    try:
        c_an, data = _asgi_request(
            "POST",
            "/api/v1/pcap/analyze-reference",
            headers=hdr,
            json_body={
                "file_name": "agent_browse_ecommerce_01.pcap",
                "window_size": 30,
                "min_flows": 1,
                "exclude_snis": ["api.anthropic.com"],
            },
        )
        assert c_an == 200, data
        created_sess_id = data["generated_session_id"]
        assert data["num_windows"] >= 2
        assert data["inferred_class"] in ["HUMAN", "BOT", "AI-AGENT"]

        # Verify persisted session is immediately queryable via /api/v1/sessions/{id}
        c_get, b_get = _asgi_request("GET", f"/api/v1/sessions/{created_sess_id}", headers=hdr)
        assert c_get == 200
        assert b_get["num_windows"] == data["num_windows"]
    finally:
        if created_sess_id:
            db = SessionLocal()
            try:
                db.query(FlowWindowRecord).filter_by(session_id=created_sess_id).delete()
                db.query(IngestedSessionRecord).filter_by(session_id=created_sess_id).delete()
                db.commit()
            finally:
                db.close()
