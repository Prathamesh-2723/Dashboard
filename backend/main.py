"""
backend/main.py
=============================================================================
Explainable AI Network Security SOC — FastAPI REST API Server.

Launch standalone with:
    uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload

Interactive API documentation:
    http://127.0.0.1:8000/docs   (Swagger UI)
    http://127.0.0.1:8000/redoc  (ReDoc)
=============================================================================
"""

import os
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

import numpy as np
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware

import auth_db
from backend.database import (
    append_audit_log,
    get_active_model_record,
    get_all_flow_windows_df,
    get_ingested_sessions,
    get_model_history,
    get_persistent_audit_logs,
    get_setting,
    init_backend_db,
    set_setting,
)
from backend.evasion_engine import run_adversarial_evasion
from backend.explainer import (
    compute_counterfactual_explanation,
    compute_global_feature_importance,
    generate_behavioral_sentences,
    get_window_shap_waterfall,
    reset_explainer_cache,
)
from backend.ml_engine import (
    CLASSES,
    analyze_pcap_and_persist,
    get_evaluation_metrics,
    get_model_bundle,
    retrain_production_model,
)
from backend.pcap_parser import ensure_reference_pcaps
from backend.rag_engine import get_rag_engine, query_offline_rag
from backend.schemas import (
    AutomationPolicyRequest,
    BufferConfigRequest,
    EvasionSimulationRequest,
    HealthResponse,
    LoginRequest,
    ManualEnforcementRequest,
    RAGQueryRequest,
    ReferencePCAPAnalyzeRequest,
    RegisterRequest,
    ReplayStartRequest,
    SecurityRuleRequest,
    SettingsUpdateRequest,
)
from backend.explainer import build_decision_explanation
from backend.idps import (
    AutomationPolicy,
    AutomationPolicyAction,
    BufferConfig,
    EnforcementAction,
    EnforcementScope,
    FailurePolicy,
    SecurityRule,
    get_idps_engine,
    get_platform_probe,
)
from backend.security import (
    create_access_token,
    get_current_user,
    mask_ip_for_role,
    require_admin,
)

@asynccontextmanager
async def _lifespan(_app: FastAPI):
    init_backend_db()
    ensure_reference_pcaps()
    get_model_bundle()
    get_rag_engine()
    yield


app = FastAPI(
    title="Explainable AI Network Security SOC — Backend API",
    description=(
        "Offline-first REST API powering passive PCAP/PCAPNG behavioral flow extraction, "
        "Gradient-Boosted classification (Human vs Bot vs AI-Agent), local SHAP explainability, "
        "counterfactual recourse, MITRE ATT&CK RAG grounding, adversarial evasion testing, and RBAC governance."
    ),
    version="1.0.0",
    lifespan=_lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# =============================================================================
# 1. SYSTEM HEALTH & PIPELINE STATUS
# =============================================================================
@app.get("/api/v1/health", response_model=HealthResponse, tags=["System"])
async def health_check() -> Dict[str, Any]:
    df = get_all_flow_windows_df()
    bundle = get_model_bundle()
    rag = get_rag_engine()
    refs = ensure_reference_pcaps()
    return {
        "status": "operational",
        "database": "sqlite://data/soc_backend.db",
        "model_version": bundle.get("version", "v1.0-gbdt"),
        "model_algorithm": bundle.get("algorithm", "HistGradientBoosting"),
        "windows_stored": int(len(df)),
        "sessions_stored": int(df["session_id"].nunique()) if not df.empty else 0,
        "rag_documents": len(rag.documents),
        "reference_pcaps": len(refs),
    }


# =============================================================================
# 2. AUTHENTICATION & IDENTITY (RBAC)
# =============================================================================
@app.post("/api/v1/auth/login", tags=["Authentication"])
async def api_login(req: LoginRequest) -> Dict[str, Any]:
    res = auth_db.authenticate_user_detailed(req.username, req.password)
    if not res["success"]:
        append_audit_log(
            action="API_AUTH_FAILURE",
            target=req.username,
            details=res["message"],
            status="Denied",
            user=req.username,
            role="Anonymous",
        )
        code = status.HTTP_423_LOCKED if res["status"] == "locked" else status.HTTP_401_UNAUTHORIZED
        raise HTTPException(status_code=code, detail=res["message"])

    user = res["user"]
    token = create_access_token(user)
    append_audit_log(
        action="API_AUTH_LOGIN",
        target="SOC REST API",
        details=f"Issued JWT token for '{user['username']}' ({user['role']})",
        status="Success",
        user=user["name"],
        role="Admin" if user["role"] == "admin" else "User (Analyst)",
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user,
    }


@app.post("/api/v1/auth/register", tags=["Authentication"], status_code=status.HTTP_201_CREATED)
async def api_register(req: RegisterRequest) -> Dict[str, Any]:
    res = auth_db.register_user(
        username=req.username,
        password=req.password,
        name=req.name,
        email=req.email,
        role=req.role,
        justification=req.justification,
        require_approval=True,
    )
    if not res["success"]:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=res["message"])

    append_audit_log(
        action="USER_REGISTERED",
        target=req.username,
        details=f"Self-registration submitted for role '{req.role}' (pending admin approval)",
        status="Pending",
        user=req.name,
        role="Applicant",
    )
    return res


@app.get("/api/v1/auth/me", tags=["Authentication"])
async def api_me(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    profile = auth_db.get_user_profile(current_user["sub"])
    if not profile:
        raise HTTPException(status_code=404, detail="User profile not found.")
    return profile


# =============================================================================
# 3. SESSIONS & FLOW WINDOWS TELEMETRY (WITH RBAC PII IP MASKING)
# =============================================================================
@app.get("/api/v1/sessions", tags=["Telemetry"])
async def list_sessions(
    class_filter: Optional[str] = Query(default=None, description="Filter by HUMAN, BOT, or AI-AGENT"),
    uncertain_only: bool = Query(default=False),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    df = get_all_flow_windows_df()
    thresh = float(get_setting("uncertainty_threshold", "0.65"))
    role = current_user["role"]

    sessions: List[Dict[str, Any]] = []
    for sess_id, grp in df.groupby("session_id"):
        mean_h = float(grp["prob_human"].mean())
        mean_b = float(grp["prob_bot"].mean())
        mean_a = float(grp["prob_agent"].mean())
        probs = {"HUMAN": mean_h, "BOT": mean_b, "AI-AGENT": mean_a}
        top_cls = max(probs, key=probs.get)
        top_prob = probs[top_cls]
        unc_windows = int((grp["confidence"] < thresh).sum())
        is_unc = bool((top_prob < thresh) or (unc_windows >= 2))

        if class_filter and top_cls != class_filter.upper():
            continue
        if uncertain_only and not is_unc:
            continue

        sessions.append(
            {
                "session_id": str(sess_id),
                "source_file": str(grp["source_file"].iloc[0]),
                "client_ip": mask_ip_for_role(str(grp["client_ip"].iloc[0]), role),
                "true_class": str(grp["class"].iloc[0]),
                "predicted_class": top_cls,
                "prob_human": round(mean_h, 3),
                "prob_bot": round(mean_b, 3),
                "prob_agent": round(mean_a, 3),
                "confidence": round(top_prob, 3),
                "is_uncertain": is_unc,
                "num_windows": int(len(grp)),
                "total_bytes": int(grp["total_bytes"].sum()),
                "avg_concurrency": round(float(grp["concurrent_flows_max"].mean()), 1),
                "avg_entropy": round(float(grp["timing_entropy"].mean()), 2),
                "avg_burstiness": round(float(grp["burstiness"].mean()), 2),
            }
        )

    return {
        "total": len(sessions),
        "uncertainty_threshold": thresh,
        "ip_masked": role != "admin" and get_setting("privacy_masking_enabled", "true").lower() == "true",
        "sessions": sessions,
    }


@app.get("/api/v1/sessions/{session_id}", tags=["Telemetry"])
async def get_session_detail(
    session_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    df = get_all_flow_windows_df()
    grp = df[df["session_id"] == session_id].sort_values(by="window_idx")
    if grp.empty:
        raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found.")

    role = current_user["role"]
    windows = []
    for _, r in grp.iterrows():
        d = r.to_dict()
        d["client_ip"] = mask_ip_for_role(d["client_ip"], role)
        windows.append(d)

    return {
        "session_id": session_id,
        "source_file": str(grp["source_file"].iloc[0]),
        "client_ip": mask_ip_for_role(str(grp["client_ip"].iloc[0]), role),
        "num_windows": len(windows),
        "windows": windows,
    }


@app.get("/api/v1/windows/{window_id}", tags=["Telemetry"])
async def get_window_detail(
    window_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    df = get_all_flow_windows_df()
    matches = df[df["window_id"] == window_id]
    if matches.empty:
        raise HTTPException(status_code=404, detail=f"Window '{window_id}' not found.")
    d = matches.iloc[0].to_dict()
    d["client_ip"] = mask_ip_for_role(d["client_ip"], current_user["role"])
    return d


# =============================================================================
# 4. REAL PCAP / PCAPNG INGESTION & CLASSIFICATION PIPELINE
# =============================================================================
@app.get("/api/v1/pcap/references", tags=["PCAP Pipeline"])
async def list_reference_pcaps(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    refs = ensure_reference_pcaps()
    items = []
    for fname, path in refs.items():
        items.append({"file_name": fname, "size_bytes": os.path.getsize(path)})
    return {"references": items, "ingested_history": get_ingested_sessions()}


@app.post("/api/v1/pcap/analyze", tags=["PCAP Pipeline"])
async def analyze_uploaded_pcap(
    file: UploadFile = File(...),
    window_size: int = Form(default=30),
    min_flows: int = Form(default=2),
    exclude_snis: str = Form(default=""),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    raw_bytes = await file.read()
    snis = [s.strip() for s in exclude_snis.split(",") if s.strip()]
    try:
        res = analyze_pcap_and_persist(
            file_name=file.filename or "uploaded_capture.pcap",
            file_bytes=raw_bytes,
            window_size=window_size,
            min_flows=min_flows,
            exclude_snis=snis,
            uploaded_by=current_user["name"],
            user_role="Admin" if current_user["role"] == "admin" else "User (Analyst)",
        )
        res["client_ip"] = mask_ip_for_role(res["client_ip"], current_user["role"])
        return res
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@app.post("/api/v1/pcap/analyze-reference", tags=["PCAP Pipeline"])
async def analyze_reference_pcap(
    req: ReferencePCAPAnalyzeRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    try:
        res = analyze_pcap_and_persist(
            file_name=req.file_name,
            file_bytes=None,
            window_size=req.window_size,
            min_flows=req.min_flows,
            exclude_snis=req.exclude_snis,
            uploaded_by=current_user["name"],
            user_role="Admin" if current_user["role"] == "admin" else "User (Analyst)",
        )
        res["client_ip"] = mask_ip_for_role(res["client_ip"], current_user["role"])
        return res
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


# =============================================================================
# 5. EXPLAINABILITY (SHAP WATERFALL, SENTENCES, COUNTERFACTUALS)
# =============================================================================
@app.get("/api/v1/explain/global/importance", tags=["Explainability"])
async def api_global_importance(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    imp_df = compute_global_feature_importance()
    return {"features": imp_df.to_dict(orient="records")}


@app.get("/api/v1/explain/{window_id}", tags=["Explainability"])
async def api_explain_window(
    window_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    df = get_all_flow_windows_df()
    if df[df["window_id"] == window_id].empty:
        raise HTTPException(status_code=404, detail=f"Window '{window_id}' not found.")

    waterfall = get_window_shap_waterfall(window_id, df=df)
    sentences = generate_behavioral_sentences(window_id, df=df)
    counterfactuals = compute_counterfactual_explanation(window_id, df=df).to_dict(orient="records")
    return {
        "window_id": window_id,
        "waterfall": waterfall,
        "behavioral_sentences": sentences,
        "counterfactuals": counterfactuals,
    }


# =============================================================================
# 6. OFFLINE MITRE ATT&CK RAG ASSISTANT
# =============================================================================
@app.post("/api/v1/rag/query", tags=["RAG Assistant"])
async def api_rag_query(
    req: RAGQueryRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return query_offline_rag(question=req.question, session_context=req.session_context)


# =============================================================================
# 7. ADMIN-ONLY ML OPERATIONS (EVASION LAB, MODEL METRICS, RETRAINING)
# =============================================================================
@app.post("/api/v1/evasion/simulate", tags=["Admin ML Operations"])
async def api_simulate_evasion(
    req: EvasionSimulationRequest,
    admin_user: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    res = run_adversarial_evasion(
        jitter_strength=req.jitter_strength,
        header_shuffle=req.header_shuffle,
        shap_guided=req.shap_guided,
    )
    append_audit_log(
        action="Evasion Simulation (API)",
        target="AI-AGENT Cohort",
        details=f"jitter={req.jitter_strength}, shuffle={req.header_shuffle}, shap_mask={req.shap_guided} -> evaded={res['evasion_success']}",
        status="Simulated",
        user=admin_user["name"],
        role="Admin",
    )
    return res


@app.get("/api/v1/model/metrics", tags=["Admin ML Operations"])
async def api_model_metrics(admin_user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    m = get_evaluation_metrics()
    return {
        "version": m["version"],
        "algorithm": m["algorithm"],
        "sessions_evaluated": m["sessions_evaluated"],
        "windows_evaluated": m["windows_evaluated"],
        "session_accuracy": m["session_accuracy"],
        "macro_f1": m["macro_f1"],
        "brier_score": m["brier_score"],
        "latency_ms": m["latency_ms"],
        "classes": CLASSES,
        "confusion_matrix": m["confusion_matrix"].tolist(),
        "classification_report": m["classification_report"].to_dict(orient="records"),
        "model_comparison": m["model_comparison"].to_dict(orient="records"),
        "cross_network": m["cross_network"].to_dict(orient="records"),
        "roc": {
            "fpr": m["roc"]["fpr"].tolist(),
            "tpr_human": m["roc"]["tpr_human"].tolist(),
            "tpr_bot": m["roc"]["tpr_bot"].tolist(),
            "tpr_agent": m["roc"]["tpr_agent"].tolist(),
            "auc_human": m["roc"]["auc_human"],
            "auc_bot": m["roc"]["auc_bot"],
            "auc_agent": m["roc"]["auc_agent"],
        },
        "calibration": {
            "predicted": m["calibration"]["predicted"].tolist(),
            "true": m["calibration"]["true"].tolist(),
        },
        "registry_history": get_model_history(),
    }


@app.post("/api/v1/model/retrain", tags=["Admin ML Operations"])
async def api_retrain_model(admin_user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    res = retrain_production_model(triggered_by=admin_user["name"])
    reset_explainer_cache()
    return res


# =============================================================================
# 8. ADMIN GOVERNANCE (AUDIT LOGS, SETTINGS, USER LIFECYCLE)
# =============================================================================
@app.get("/api/v1/admin/audit-logs", tags=["Admin Governance"])
async def api_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    admin_user: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    logs = get_persistent_audit_logs(limit=limit)
    return {"total": len(logs), "logs": logs}


@app.get("/api/v1/admin/settings", tags=["Admin Governance"])
async def api_get_settings(admin_user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    active_model = get_active_model_record()
    return {
        "uncertainty_threshold": float(get_setting("uncertainty_threshold", "0.65")),
        "privacy_masking_enabled": get_setting("privacy_masking_enabled", "true").lower() == "true",
        "active_model_version": active_model["version"] if active_model else get_setting("active_model_version", "v1.0-gbdt"),
    }


@app.patch("/api/v1/admin/settings", tags=["Admin Governance"])
async def api_update_settings(
    req: SettingsUpdateRequest,
    admin_user: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    if req.uncertainty_threshold is not None:
        set_setting("uncertainty_threshold", f"{req.uncertainty_threshold:.2f}", updated_by=admin_user["name"])
        append_audit_log(
            action="Threshold Update",
            target="UNCERTAINTY_THRESHOLD",
            details=f"Updated boundary to {req.uncertainty_threshold:.2f} via REST API",
            status="Updated",
            user=admin_user["name"],
            role="Admin",
        )
    if req.privacy_masking_enabled is not None:
        set_setting("privacy_masking_enabled", "true" if req.privacy_masking_enabled else "false", updated_by=admin_user["name"])
        append_audit_log(
            action="Privacy Policy Updated",
            target="IP_MASKING",
            details=f"Enforcement set to {req.privacy_masking_enabled} via REST API",
            status="Updated",
            user=admin_user["name"],
            role="Admin",
        )
    return await api_get_settings(admin_user)


@app.get("/api/v1/admin/users", tags=["Admin Governance"])
async def api_list_users(admin_user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    return {
        "users": auth_db.get_all_users(),
        "pending_approvals": auth_db.get_pending_users(),
    }


@app.post("/api/v1/admin/users/{user_id}/approve", tags=["Admin Governance"])
async def api_approve_user(user_id: int, admin_user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    ok = auth_db.approve_user_registration(user_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Pending user not found or already active.")
    append_audit_log("User Approved", f"user_id={user_id}", "Approved pending registration", "Success", admin_user["name"], "Admin")
    return {"success": True, "user_id": user_id, "status": "active"}


@app.post("/api/v1/admin/users/{user_id}/reject", tags=["Admin Governance"])
async def api_reject_user(user_id: int, admin_user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    ok = auth_db.reject_user_registration(user_id)
    if not ok:
        raise HTTPException(status_code=404, detail="User not found.")
    append_audit_log("User Rejected", f"user_id={user_id}", "Rejected pending registration", "Success", admin_user["name"], "Admin")
    return {"success": True, "user_id": user_id, "status": "rejected"}


@app.post("/api/v1/admin/users/{user_id}/unlock", tags=["Admin Governance"])
async def api_unlock_user(user_id: int, admin_user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    ok = auth_db.unlock_user_account(user_id)
    if not ok:
        raise HTTPException(status_code=404, detail="User not found.")
    append_audit_log("Account Unlocked", f"user_id={user_id}", "Cleared brute-force lockout", "Success", admin_user["name"], "Admin")
    return {"success": True, "user_id": user_id, "unlocked": True}


# =============================================================================
# 9. REAL-TIME STATEFUL DPI & IDPS ENDPOINTS (RBAC + PII IP MASKING)
# =============================================================================
@app.get("/api/v1/idps/health", tags=["Real-Time IDPS"])
async def api_idps_health(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    eng = get_idps_engine(auto_start=True)
    return {
        "metrics": eng.get_health_and_metrics(),
        "platform": get_platform_probe(),
    }


@app.get("/api/v1/idps/sessions", tags=["Real-Time IDPS"])
async def api_idps_sessions(
    state: Optional[str] = Query(default=None),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    eng = get_idps_engine(auto_start=True)
    role = current_user["role"]
    sessions = []
    for s in eng.session_manager.list_sessions():
        d = s.to_summary_dict()
        if state and d["state"] != state.upper():
            continue
        d["client_ip"] = mask_ip_for_role(d["client_ip"], role)
        sessions.append(d)
    return {"total": len(sessions), "sessions": sessions}


@app.get("/api/v1/idps/sessions/{session_id}", tags=["Real-Time IDPS"])
async def api_idps_session_detail(
    session_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    eng = get_idps_engine(auto_start=True)
    sess = eng.session_manager.get_session(session_id)
    if sess is None:
        raise HTTPException(status_code=404, detail=f"Live session '{session_id}' not found.")
    role = current_user["role"]
    detail = sess.to_detail_dict()
    detail["client_ip"] = mask_ip_for_role(detail["client_ip"], role)
    for pkt in detail.get("packet_timeline", []):
        pkt["src_ip"] = mask_ip_for_role(pkt["src_ip"], role)
    flows = [f.to_dict() for f in eng.session_manager.get_session_flows(session_id)]
    for fl in flows:
        fl["client_ip"] = mask_ip_for_role(fl["client_ip"], role)
    return {
        "session": detail,
        "flows": flows,
        "explanation": build_decision_explanation(detail),
    }


@app.post("/api/v1/idps/sessions/{session_id}/block", tags=["Real-Time IDPS"])
async def api_idps_block_session(
    session_id: str,
    req: ManualEnforcementRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    eng = get_idps_engine(auto_start=True)
    res = eng.manual_block_session(
        session_id=session_id,
        reason=req.reason,
        actor=current_user["name"],
        duration_sec=req.duration_sec,
    )
    if not res.get("success"):
        raise HTTPException(status_code=404, detail=res.get("message", "Session not found"))
    return res


@app.post("/api/v1/idps/sessions/{session_id}/unblock", tags=["Real-Time IDPS"])
async def api_idps_unblock_session(
    session_id: str,
    req: ManualEnforcementRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    eng = get_idps_engine(auto_start=True)
    return eng.manual_unblock_session(
        session_id=session_id,
        actor=current_user["name"],
        note=req.reason,
    )


@app.get("/api/v1/idps/alerts", tags=["Real-Time IDPS"])
async def api_idps_alerts(
    limit: int = Query(default=50, ge=1, le=300),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    eng = get_idps_engine(auto_start=True)
    role = current_user["role"]
    alerts = []
    for a in eng.get_recent_alerts(limit=limit):
        item = dict(a)
        item["client_ip"] = mask_ip_for_role(item["client_ip"], role)
        alerts.append(item)
    return {"total": len(alerts), "alerts": alerts}


@app.get("/api/v1/idps/incidents", tags=["Real-Time IDPS"])
async def api_idps_incidents(
    limit: int = Query(default=50, ge=1, le=300),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    eng = get_idps_engine(auto_start=True)
    role = current_user["role"]
    incidents = []
    for inc in eng.get_recent_incidents(limit=limit):
        item = dict(inc)
        item["client_ip"] = mask_ip_for_role(item["client_ip"], role)
        incidents.append(item)
    return {"total": len(incidents), "incidents": incidents}


@app.get("/api/v1/idps/topology", tags=["Real-Time IDPS"])
async def api_idps_topology(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    eng = get_idps_engine(auto_start=True)
    role = current_user["role"]
    return eng.get_live_topology_data(mask_fn=lambda ip: mask_ip_for_role(ip, role))


@app.post("/api/v1/idps/replay/start", tags=["Real-Time IDPS"])
async def api_idps_start_replay(
    req: ReplayStartRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    refs = ensure_reference_pcaps()
    if req.file_name not in refs:
        raise HTTPException(status_code=404, detail=f"Reference PCAP '{req.file_name}' not found.")
    with open(refs[req.file_name], "rb") as f:
        raw = f.read()
    eng = get_idps_engine(auto_start=True)
    return eng.start_pcap_replay(
        pcap_bytes=raw,
        speed_multiplier=req.speed_multiplier,
        loop=req.loop,
        session_hint=req.file_name,
        inline_enforcement=req.inline_enforcement,
    )


@app.post("/api/v1/idps/capture/stop", tags=["Real-Time IDPS"])
async def api_idps_stop_capture(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    eng = get_idps_engine(auto_start=False)
    eng.stop_acquisition()
    return {"stopped": True}


@app.post("/api/v1/idps/emergency-stop", tags=["Real-Time IDPS"])
async def api_idps_emergency_stop(admin_user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    eng = get_idps_engine(auto_start=False)
    res = eng.emergency_stop()
    append_audit_log("IDPS Emergency Stop", "IDPSEngine", "Emergency stop triggered via API", "Stopped", admin_user["name"], "Admin")
    return res


@app.get("/api/v1/idps/packets", tags=["Real-Time IDPS"])
async def api_idps_packets(
    session_id: Optional[str] = Query(default=None),
    flow_id: Optional[str] = Query(default=None),
    disposition: Optional[str] = Query(default=None),
    src_ip: Optional[str] = Query(default=None),
    dst_ip: Optional[str] = Query(default=None),
    protocol: Optional[str] = Query(default=None),
    matched_rule_id: Optional[str] = Query(default=None),
    parsing_status: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    from backend.database import get_packet_metadata_db
    role = current_user["role"]
    pkts = get_packet_metadata_db(
        session_id=session_id,
        flow_id=flow_id,
        disposition=disposition,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        matched_rule_id=matched_rule_id,
        parsing_status=parsing_status,
        limit=limit,
    )
    for p in pkts:
        p["src_ip"] = mask_ip_for_role(p["src_ip"], role)
    return {"total": len(pkts), "packets": pkts}


@app.get("/api/v1/idps/packets/{observation_id}/lifecycle", tags=["Real-Time IDPS"])
async def api_idps_packet_lifecycle(
    observation_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    from backend.database import get_packet_lifecycle_db
    events = get_packet_lifecycle_db(observation_id)
    return {"observation_id": observation_id, "events": events}


@app.get("/api/v1/idps/captures", tags=["Real-Time IDPS"])
async def api_idps_captures(admin_user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    eng = get_idps_engine(auto_start=True)
    return {
        "files": eng.recorder.pcap_writer.list_files(),
        "stats": eng.recorder.pcap_writer.get_stats(),
    }


@app.get("/api/v1/idps/rules", tags=["Admin Policy Management"])
async def api_idps_list_rules(admin_user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    eng = get_idps_engine(auto_start=True)
    rules = [r.to_dict() for r in eng.rule_engine.list_rules()]
    return {"total": len(rules), "rules": rules}


@app.post("/api/v1/idps/rules", tags=["Admin Policy Management"])
async def api_idps_upsert_rule(
    req: SecurityRuleRequest,
    admin_user: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    import uuid as _uuid
    eng = get_idps_engine(auto_start=True)
    rid = req.rule_id or f"RULE-{_uuid.uuid4().hex[:6].upper()}"
    rule = SecurityRule(
        rule_id=rid,
        name=req.name,
        description=req.description,
        conditions=req.conditions,
        action=EnforcementAction(req.action),
        scope=EnforcementScope(req.scope),
        priority=req.priority,
        enabled=req.enabled,
        expires_at=req.expires_at,
        created_by=admin_user["name"],
        block_duration_sec=req.block_duration_sec,
        mitre_id=req.mitre_id,
    )
    saved = eng.upsert_rule(rule, persist=True, actor=admin_user["name"])
    return {"success": True, "rule": saved.to_dict()}


@app.delete("/api/v1/idps/rules/{rule_id}", tags=["Admin Policy Management"])
async def api_idps_delete_rule(
    rule_id: str,
    admin_user: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    eng = get_idps_engine(auto_start=True)
    ok = eng.delete_rule(rule_id, persist=True, actor=admin_user["name"])
    if not ok:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found.")
    return {"deleted": True, "rule_id": rule_id}


@app.get("/api/v1/idps/policies", tags=["Admin Policy Management"])
async def api_idps_get_policies(admin_user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    eng = get_idps_engine(auto_start=True)
    return {
        "automation_policy": eng.automation_policy.to_dict(),
        "buffer_config": eng.buffer_config.to_dict(),
    }


@app.patch("/api/v1/idps/policies/automation", tags=["Admin Policy Management"])
async def api_idps_update_automation_policy(
    req: AutomationPolicyRequest,
    admin_user: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    eng = get_idps_engine(auto_start=True)
    policy = AutomationPolicy(
        human_action=AutomationPolicyAction(req.human_action),
        unauthorized_bot_action=AutomationPolicyAction(req.unauthorized_bot_action),
        authorized_bot_action=AutomationPolicyAction(req.authorized_bot_action),
        unauthorized_agent_action=AutomationPolicyAction(req.unauthorized_agent_action),
        authorized_agent_action=AutomationPolicyAction(req.authorized_agent_action),
        uncertain_action=AutomationPolicyAction(req.uncertain_action),
        min_confidence_for_enforcement=req.min_confidence_for_enforcement,
        uncertainty_threshold=req.uncertainty_threshold,
        authorized_bot_ips=set(req.authorized_bot_ips),
        authorized_agent_ips=set(req.authorized_agent_ips),
        authorized_snis=set(req.authorized_snis),
        authorized_ja3s=set(req.authorized_ja3s),
        block_duration_sec=req.block_duration_sec,
    )
    eng.update_automation_policy(policy, persist=True, actor=admin_user["name"])
    return {"success": True, "automation_policy": policy.to_dict()}


@app.patch("/api/v1/idps/policies/buffer", tags=["Admin Policy Management"])
async def api_idps_update_buffer_config(
    req: BufferConfigRequest,
    admin_user: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    eng = get_idps_engine(auto_start=True)
    cfg = BufferConfig(
        max_packets_per_session=req.max_packets_per_session,
        max_bytes_per_session=req.max_bytes_per_session,
        max_total_buffer_bytes=req.max_total_buffer_bytes,
        max_simultaneously_held_sessions=req.max_simultaneously_held_sessions,
        max_hold_duration_sec=req.max_hold_duration_sec,
        max_analysis_duration_sec=req.max_analysis_duration_sec,
        session_inactivity_timeout_sec=req.session_inactivity_timeout_sec,
        monitored_duration_sec=req.monitored_duration_sec,
        timeout_failure_policy=FailurePolicy(req.timeout_failure_policy),
        overflow_failure_policy=FailurePolicy(req.overflow_failure_policy),
        engine_unavailable_policy=FailurePolicy(req.engine_unavailable_policy),
    )
    eng.update_buffer_config(cfg, persist=True, actor=admin_user["name"])
    return {"success": True, "buffer_config": cfg.to_dict()}
