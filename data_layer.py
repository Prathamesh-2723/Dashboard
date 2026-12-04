"""
data_layer.py
=============================================================================
Explainable AI for Network Security & Threat Investigation
Central Data Access & Mock Data Generator Layer

All dashboard data access is routed through this module.
When USE_MOCK = False, functions will read real CSVs, trained LightGBM models,
and offline SHAP values from data/ and models/ directories.
=============================================================================
"""

import math
import numpy as np
import pandas as pd
import streamlit as st
from typing import Dict, List, Tuple, Any, Optional

# =============================================================================
# INTEGRATION CONFIGURATION
# Set USE_MOCK = False to use the real SQLite + PCAP + ML + XAI + RAG backend.
# =============================================================================
USE_MOCK = False

# Real pipeline paths (used when USE_MOCK = False)
REAL_DATASET_PATH = "data/network_flow_windows.csv"
REAL_MODEL_PATH = "models/classifier.pkl"
REAL_SHAP_PATH = "models/shap_explainer.pkl"
REAL_KB_PATH = "data/knowledge_base/mitre_attack_rules.json"

# Lightweight DB imports (ML/XAI/RAG/Evasion engines are lazy-imported on first call for fast app startup)
from backend.database import (
    append_audit_log as _db_append_audit_log,
    get_active_model_record,
    get_all_flow_windows_df as _db_get_all_flow_windows_df,
    get_ingested_sessions,
    get_persistent_audit_logs as _db_get_audit_logs,
    get_setting as _db_get_setting,
    set_setting as _db_set_setting,
)

# Fixed constants & Security Operations Palette
CLASSES = ["HUMAN", "BOT", "AI-AGENT"]
CLASS_COLORS = {
    "HUMAN": "#2ECC71",       # Emerald Green
    "BOT": "#F5A623",         # Industrial Amber
    "AI-AGENT": "#8B5CF6",    # Cyber Violet
    "UNCERTAIN": "#94A3B8"    # Muted Slate
}

UNCERTAINTY_THRESHOLD = 0.65
UNCERTAINTY_THRESHOLD_DEFAULT = UNCERTAINTY_THRESHOLD

def get_uncertainty_threshold() -> float:
    """Returns the active uncertainty threshold (persisted in SQLite, tunable by Admins)."""
    try:
        if "admin_uncertainty_threshold" in st.session_state and st.session_state["admin_uncertainty_threshold"] is not None:
            return float(st.session_state["admin_uncertainty_threshold"])
    except Exception:
        pass
    if not USE_MOCK:
        try:
            return float(_db_get_setting("uncertainty_threshold", str(UNCERTAINTY_THRESHOLD_DEFAULT)))
        except Exception:
            pass
    return UNCERTAINTY_THRESHOLD_DEFAULT


def set_uncertainty_threshold(value: float, updated_by: str = "Admin Sarah") -> None:
    """Persists updated uncertainty threshold into SQLite and session state."""
    try:
        st.session_state["admin_uncertainty_threshold"] = float(value)
    except Exception:
        pass
    if not USE_MOCK:
        _db_set_setting("uncertainty_threshold", f"{float(value):.2f}", updated_by=updated_by)


def get_privacy_masking_enabled() -> bool:
    """Returns whether analyst IP anonymization is currently enforced."""
    try:
        if "privacy_masking_enabled" in st.session_state:
            return bool(st.session_state["privacy_masking_enabled"])
    except Exception:
        pass
    if not USE_MOCK:
        try:
            return _db_get_setting("privacy_masking_enabled", "true").lower() == "true"
        except Exception:
            pass
    return True


def set_privacy_masking_enabled(enabled: bool, updated_by: str = "Admin Sarah") -> None:
    """Persists PII IP anonymization setting into SQLite and session state."""
    try:
        st.session_state["privacy_masking_enabled"] = bool(enabled)
    except Exception:
        pass
    if not USE_MOCK:
        _db_set_setting("privacy_masking_enabled", "true" if enabled else "false", updated_by=updated_by)


def format_ip(ip: str, role: Optional[str] = None) -> str:
    """
    Applies role-based privacy masking to IP addresses.
    - User (Analyst): Masked (e.g., '203.0.113.***') to meet SOC PII/GDPR privacy policies.
    - Admin: Full raw IP address for deep forensics.
    """
    curr_role = (role or st.session_state.get("user_role", "analyst")).lower()
    privacy_on = get_privacy_masking_enabled()
    
    if curr_role in ["analyst", "user"] and privacy_on:
        parts = ip.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.***"
        return "***.***.***.***"
    return ip

DEMO_TAG_TEXT = "offline backend • sqlite + gbdt" if not USE_MOCK else "demo data"
DEMO_BANNER_TEXT = (
    "LIVE BACKEND MODE — SQLite Telemetry • Pure-Python PCAP Parser • Trained GBDT & Offline RAG"
    if not USE_MOCK
    else "DEMO MODE — illustrative data, not measured results"
)

# Reserved RFC 5737 example IP addresses
EXAMPLE_CLIENT_IPS = [
    f"203.0.113.{i}" for i in range(10, 40)
]
EXAMPLE_SERVER_IPS = [
    f"198.51.100.{i}" for i in range(2, 25)
]
EXAMPLE_SNIS = [
    "search.example.com", "portal.example.com", "api.example.com",
    "cdn.example.com", "static.example.com", "docs.example.com",
    "auth.example.com", "mail.example.com"
]


# =============================================================================
# 1. CORE DATASET GENERATOR / LOADER
# =============================================================================
@st.cache_data
def get_dataset() -> pd.DataFrame:
    """
    Returns the complete windowed behavioral dataset.
    
    Real source when USE_MOCK = False:
        Reads 'data/processed/dataset.csv' generated by the nfstream extraction pipeline.
    """
    if not USE_MOCK:
        db_df = _db_get_all_flow_windows_df()
        if not db_df.empty:
            return db_df

    # Deterministic seed for reproducible evaluation
    np.random.seed(42)

    records = []
    classes = ["HUMAN", "BOT", "AI-AGENT"]
    sessions_per_class = 20
    windows_per_session = 10  # 30-second windows -> 5 minutes per session

    session_counter = 1
    for cls in classes:
        for s_idx in range(sessions_per_class):
            sess_id = f"SES-{cls[:3]}-{s_idx+1:02d}"
            src_file = f"{cls.lower()}_capture_{s_idx+1:02d}.pcap"
            client_ip = np.random.choice(EXAMPLE_CLIENT_IPS)
            
            # Baseline parameters per class with slight natural variance
            for w_idx in range(windows_per_session):
                win_id = f"{sess_id}_W{w_idx:02d}"
                start_sec = w_idx * 30

                # Introduce 5% controlled ambiguity for realistic uncertainty review
                introduce_ambiguity = (s_idx == 0 and w_idx in [2, 3])

                if introduce_ambiguity:
                    # Blend agent and bot or human behavior
                    num_flows = int(np.random.uniform(5, 9))
                    concurrent_flows_max = int(np.random.uniform(2, 4))
                    in_out_ratio = float(np.random.uniform(1.8, 3.2))
                    mean_gap = float(np.random.uniform(0.8, 1.8))
                    std_gap = float(np.random.uniform(0.2, 0.6))
                    timing_entropy = float(np.random.uniform(1.2, 1.7))
                    burstiness = float(np.random.uniform(0.4, 0.65))
                    unique_dst_ips = int(np.random.uniform(3, 6))
                elif cls == "HUMAN":
                    # Multitasking, parallel requests, rich media download, irregular gaps
                    num_flows = int(np.random.uniform(18, 42))
                    concurrent_flows_max = int(np.random.uniform(7, 22))
                    in_out_ratio = float(np.random.uniform(5.2, 16.5))
                    mean_gap = float(np.random.uniform(1.4, 4.8))
                    std_gap = float(np.random.uniform(1.2, 3.8))
                    timing_entropy = float(np.random.uniform(2.6, 3.7))
                    burstiness = float(np.random.uniform(0.25, 0.55))
                    unique_dst_ips = int(np.random.uniform(8, 20))
                elif cls == "BOT":
                    # Scripted loop: strictly sequential, small payload, deterministic timing
                    num_flows = int(np.random.uniform(1, 4))
                    concurrent_flows_max = 1 if np.random.rand() > 0.1 else 2
                    in_out_ratio = float(np.random.uniform(0.6, 1.9))
                    mean_gap = float(np.random.uniform(0.15, 0.45))
                    std_gap = float(np.random.uniform(0.008, 0.065))
                    timing_entropy = float(np.random.uniform(0.05, 0.40))
                    burstiness = float(np.random.uniform(-0.35, 0.12))
                    unique_dst_ips = int(np.random.uniform(1, 3))
                else:  # AI-AGENT
                    # LLM browser agent: burst of actions (DOM querying, clicks) followed by LLM pause
                    num_flows = int(np.random.uniform(6, 17))
                    concurrent_flows_max = int(np.random.uniform(2, 5))
                    in_out_ratio = float(np.random.uniform(1.4, 4.2))
                    mean_gap = float(np.random.uniform(3.5, 9.5))  # LLM inference delay
                    std_gap = float(np.random.uniform(2.8, 6.8))   # High variance between bursts
                    timing_entropy = float(np.random.uniform(1.45, 2.35))
                    burstiness = float(np.random.uniform(0.68, 0.94))
                    unique_dst_ips = int(np.random.uniform(3, 7))

                # Dependent network metrics
                total_packets = num_flows * int(np.random.uniform(35, 120))
                bytes_out = num_flows * int(np.random.uniform(800, 3200))
                bytes_in = int(bytes_out * in_out_ratio)
                total_bytes = bytes_in + bytes_out

                min_gap = max(0.001, float(mean_gap - std_gap * np.random.uniform(0.5, 1.2)))
                max_gap = float(mean_gap + std_gap * np.random.uniform(1.5, 3.0))

                mean_flow_duration_ms = float(np.random.uniform(120, 1850) if cls != "BOT" else np.random.uniform(35, 180))
                std_flow_duration_ms = float(mean_flow_duration_ms * np.random.uniform(0.2, 0.8))

                mean_pkt_size = float(total_bytes / max(1, total_packets))
                std_pkt_size = float(mean_pkt_size * np.random.uniform(0.3, 0.7))

                pct_small_flows = float(np.clip(np.random.uniform(0.4, 0.8) if cls == "BOT" else np.random.uniform(0.15, 0.45), 0, 1))
                pct_large_flows = float(np.clip(1.0 - pct_small_flows - np.random.uniform(0.05, 0.2), 0, 1))

                pct_tcp = float(np.random.uniform(0.75, 0.95))
                pct_udp = float(np.clip(1.0 - pct_tcp - np.random.uniform(0.01, 0.05), 0, 1))
                pct_dns = float(np.random.uniform(0.03, 0.12))
                pct_quic = float(np.random.uniform(0.0, 0.15) if cls == "HUMAN" else 0.0)
                pct_tls = float(np.random.uniform(0.70, 0.98))

                unique_sni = max(1, int(unique_dst_ips * np.random.uniform(0.6, 1.0)))
                pct_flows_with_sni = float(np.random.uniform(0.75, 1.0))
                unique_ja3 = max(1, int(unique_dst_ips * 0.4))
                top_ja3 = "771,4865-4866-4867,0-23-65281,29-23-24,0"

                # Classifier output probability estimation
                if introduce_ambiguity:
                    # Margins are tight -> uncertain flag
                    prob_human = 0.38
                    prob_bot = 0.31
                    prob_agent = 0.31
                    predicted_class = "HUMAN"
                    confidence = 0.38
                    is_uncertain = True
                elif cls == "HUMAN":
                    prob_human = float(np.random.uniform(0.82, 0.97))
                    prob_bot = float(np.random.uniform(0.01, (1.0 - prob_human) * 0.4))
                    prob_agent = float(1.0 - prob_human - prob_bot)
                    predicted_class = "HUMAN"
                    confidence = prob_human
                    is_uncertain = confidence < UNCERTAINTY_THRESHOLD
                elif cls == "BOT":
                    prob_bot = float(np.random.uniform(0.85, 0.98))
                    prob_agent = float(np.random.uniform(0.01, (1.0 - prob_bot) * 0.4))
                    prob_human = float(1.0 - prob_bot - prob_agent)
                    predicted_class = "BOT"
                    confidence = prob_bot
                    is_uncertain = confidence < UNCERTAINTY_THRESHOLD
                else:  # AI-AGENT
                    prob_agent = float(np.random.uniform(0.78, 0.96))
                    prob_bot = float(np.random.uniform(0.02, (1.0 - prob_agent) * 0.6))
                    prob_human = float(1.0 - prob_agent - prob_bot)
                    predicted_class = "AI-AGENT"
                    confidence = prob_agent
                    is_uncertain = confidence < UNCERTAINTY_THRESHOLD

                records.append({
                    "session_id": sess_id,
                    "window_id": win_id,
                    "window_idx": w_idx,
                    "window_start_sec": start_sec,
                    "source_file": src_file,
                    "client_ip": client_ip,
                    "class": cls,
                    "predicted_class": predicted_class,
                    "prob_human": round(prob_human, 4),
                    "prob_bot": round(prob_bot, 4),
                    "prob_agent": round(prob_agent, 4),
                    "confidence": round(confidence, 4),
                    "is_uncertain": is_uncertain,
                    "num_flows": num_flows,
                    "total_packets": total_packets,
                    "total_bytes": total_bytes,
                    "bytes_out": bytes_out,
                    "bytes_in": bytes_in,
                    "in_out_ratio": round(in_out_ratio, 2),
                    "mean_gap": round(mean_gap, 3),
                    "std_gap": round(std_gap, 3),
                    "min_gap": round(min_gap, 3),
                    "max_gap": round(max_gap, 3),
                    "timing_entropy": round(timing_entropy, 3),
                    "burstiness": round(burstiness, 3),
                    "mean_flow_duration_ms": round(mean_flow_duration_ms, 1),
                    "std_flow_duration_ms": round(std_flow_duration_ms, 1),
                    "concurrent_flows_max": concurrent_flows_max,
                    "unique_dst_ips": unique_dst_ips,
                    "mean_pkt_size": round(mean_pkt_size, 1),
                    "std_pkt_size": round(std_pkt_size, 1),
                    "pct_small_flows": round(pct_small_flows, 3),
                    "pct_large_flows": round(pct_large_flows, 3),
                    "pct_tcp": round(pct_tcp, 3),
                    "pct_udp": round(pct_udp, 3),
                    "pct_dns": round(pct_dns, 3),
                    "pct_quic": round(pct_quic, 3),
                    "pct_tls": round(pct_tls, 3),
                    "unique_sni": unique_sni,
                    "pct_flows_with_sni": round(pct_flows_with_sni, 3),
                    "unique_ja3": unique_ja3,
                    "top_ja3": top_ja3
                })

    df = pd.DataFrame(records)
    return df


# =============================================================================
# 2. SESSION-LEVEL SUMMARY HELPER
# =============================================================================
@st.cache_data
def get_session_summaries(threshold: Optional[float] = None) -> pd.DataFrame:
    """
    Returns session-level aggregated records with dynamic uncertainty thresholding.
    
    Real source when USE_MOCK = False:
        Aggregates windowed predictions over sessions or reads model evaluation logs.
    """
    t = threshold if threshold is not None else get_uncertainty_threshold()
    df = get_dataset()
    sess_list = []

    for sess_id, grp in df.groupby("session_id"):
        true_cls = grp["class"].iloc[0]
        src_file = grp["source_file"].iloc[0]
        client_ip = grp["client_ip"].iloc[0]
        num_windows = len(grp)
        
        # Majority vote and average probabilities
        mean_p_human = grp["prob_human"].mean()
        mean_p_bot = grp["prob_bot"].mean()
        mean_p_agent = grp["prob_agent"].mean()

        probs = {"HUMAN": mean_p_human, "BOT": mean_p_bot, "AI-AGENT": mean_p_agent}
        top_cls = max(probs, key=probs.get)
        top_prob = probs[top_cls]

        uncertain_windows = grp["is_uncertain"].sum()
        sess_uncertain = (top_prob < t) or (uncertain_windows >= 2)

        sess_list.append({
            "session_id": sess_id,
            "source_file": src_file,
            "client_ip": client_ip,
            "true_class": true_cls,
            "predicted_class": top_cls,
            "prob_human": round(mean_p_human, 3),
            "prob_bot": round(mean_p_bot, 3),
            "prob_agent": round(mean_p_agent, 3),
            "confidence": round(top_prob, 3),
            "is_uncertain": sess_uncertain,
            "num_windows": num_windows,
            "total_bytes": grp["total_bytes"].sum(),
            "avg_concurrency": round(grp["concurrent_flows_max"].mean(), 1),
            "avg_entropy": round(grp["timing_entropy"].mean(), 2),
            "avg_burstiness": round(grp["burstiness"].mean(), 2),
        })

    return pd.DataFrame(sess_list)


# =============================================================================
# 3. SHAP EXPLANATION ENGINE
# =============================================================================
TOP_SHAP_FEATURES = [
    "std_gap", "timing_entropy", "concurrent_flows_max", "burstiness",
    "in_out_ratio", "mean_gap", "mean_flow_duration_ms", "unique_dst_ips",
    "pct_tls", "pct_small_flows"
]

@st.cache_data
def get_shap_waterfall(window_id: str) -> Dict[str, Any]:
    """
    Returns additive SHAP contributions for a single 30s window.
    When USE_MOCK = False, computes real local attributions from the trained GBDT model.
    """
    if not USE_MOCK:
        from backend.explainer import get_window_shap_waterfall as _backend_shap_waterfall
        return _backend_shap_waterfall(window_id, df=get_dataset())

    df = get_dataset()
    row_matches = df[df["window_id"] == window_id]
    if row_matches.empty:
        row = df.iloc[0]
    else:
        row = row_matches.iloc[0]

    pred_cls = row["predicted_class"]
    base_value = 0.333  # Uniform 3-class prior

    shap_values = {}
    if pred_cls == "BOT":
        shap_values["std_gap"] = 0.28          # Near zero gap strongly indicates bot
        shap_values["timing_entropy"] = 0.22   # Low entropy pushes to bot
        shap_values["concurrent_flows_max"] = 0.16 # Single connection
        shap_values["burstiness"] = -0.05
        shap_values["in_out_ratio"] = 0.11     # Small download ratio
        shap_values["mean_gap"] = 0.08
        shap_values["mean_flow_duration_ms"] = 0.06
        shap_values["unique_dst_ips"] = 0.04
        shap_values["pct_tls"] = 0.01
        shap_values["pct_small_flows"] = 0.03
    elif pred_cls == "AI-AGENT":
        shap_values["burstiness"] = 0.31       # High burstiness with thinking pauses
        shap_values["mean_gap"] = 0.21         # LLM thinking delays (4-9s)
        shap_values["concurrent_flows_max"] = 0.15 # 2-4 flows
        shap_values["timing_entropy"] = 0.10   # Semi-structured
        shap_values["std_gap"] = 0.09
        shap_values["in_out_ratio"] = 0.07
        shap_values["mean_flow_duration_ms"] = 0.04
        shap_values["unique_dst_ips"] = 0.02
        shap_values["pct_tls"] = 0.01
        shap_values["pct_small_flows"] = -0.02
    else:  # HUMAN
        shap_values["concurrent_flows_max"] = 0.26 # High parallel browsing
        shap_values["timing_entropy"] = 0.24       # Irregular human interaction
        shap_values["in_out_ratio"] = 0.19         # Heavy media/page download
        shap_values["std_gap"] = 0.12
        shap_values["unique_dst_ips"] = 0.09
        shap_values["mean_flow_duration_ms"] = 0.05
        shap_values["burstiness"] = -0.08
        shap_values["mean_gap"] = -0.04
        shap_values["pct_tls"] = 0.03
        shap_values["pct_small_flows"] = -0.03

    # Add realistic micro-noise to values
    np.random.seed(hash(window_id) % 2**32)
    adjusted_shaps = {}
    for feat, val in shap_values.items():
        adjusted_shaps[feat] = round(val + np.random.uniform(-0.02, 0.02), 4)

    total_shap = sum(adjusted_shaps.values())
    margin = round(base_value + total_shap, 3)

    return {
        "window_id": window_id,
        "predicted_class": pred_cls,
        "base_value": base_value,
        "features": adjusted_shaps,
        "raw_values": {feat: row.get(feat, 0) for feat in adjusted_shaps},
        "margin": margin
    }


@st.cache_data
def get_global_feature_importance() -> pd.DataFrame:
    """
    Returns global mean |SHAP| feature importance across the dataset.
    When USE_MOCK = False, computes real mean |attribution| across stratified windows.
    """
    if not USE_MOCK:
        from backend.explainer import compute_global_feature_importance as _backend_global_importance
        return _backend_global_importance(df=get_dataset())

    data = [
        {"feature": "timing_entropy", "mean_abs_shap": 0.245, "description": "Shannon entropy of inter-arrival gaps"},
        {"feature": "concurrent_flows_max", "mean_abs_shap": 0.228, "description": "Peak parallel active TCP/UDP connections"},
        {"feature": "burstiness", "mean_abs_shap": 0.212, "description": "Clustering metric B = (std - mean) / (std + mean)"},
        {"feature": "std_gap", "mean_abs_shap": 0.198, "description": "Standard deviation of inter-request intervals"},
        {"feature": "in_out_ratio", "mean_abs_shap": 0.174, "description": "Ratio of incoming bytes to outgoing bytes"},
        {"feature": "mean_gap", "mean_abs_shap": 0.142, "description": "Average pause duration between bursts"},
        {"feature": "unique_dst_ips", "mean_abs_shap": 0.095, "description": "Count of distinct contacted remote endpoints"},
        {"feature": "mean_flow_duration_ms", "mean_abs_shap": 0.081, "description": "Average duration per connection in ms"},
        {"feature": "pct_small_flows", "mean_abs_shap": 0.065, "description": "Share of flows with total bytes < 1 KB"},
        {"feature": "unique_sni", "mean_abs_shap": 0.052, "description": "Distinct TLS Server Name Indicators in window"}
    ]
    return pd.DataFrame(data)


@st.cache_data
def get_behavioral_sentences(window_id: str) -> List[Dict[str, str]]:
    """
    Translates mathematical SHAP values into natural language behavioral descriptions.
    When USE_MOCK = False, dynamically synthesizes sentences from real local attributions.
    """
    if not USE_MOCK:
        from backend.explainer import generate_behavioral_sentences as _backend_behavioral_sentences
        return _backend_behavioral_sentences(window_id, df=get_dataset())

    df = get_dataset()
    row = df[df["window_id"] == window_id].iloc[0]
    pred = row["predicted_class"]

    if pred == "BOT":
        return [
            {
                "feature": "std_gap & timing_entropy",
                "sentence": f"Inter-request delays are strictly deterministic (std_gap = {row['std_gap']:.3f}s, entropy = {row['timing_entropy']:.2f}), strongly matching programmed looping scripts rather than human navigation.",
                "importance": "High (+0.28 SHAP)"
            },
            {
                "feature": "concurrent_flows_max",
                "sentence": f"Only {row['concurrent_flows_max']} concurrent connection active at any given moment, typical of synchronous single-threaded automation scripts (e.g. Python requests/urllib).",
                "importance": "High (+0.16 SHAP)"
            },
            {
                "feature": "in_out_ratio",
                "sentence": f"Low incoming-to-outgoing byte ratio ({row['in_out_ratio']:.2f}x) reveals concise data scraping queries without loading modern browser assets (images, stylesheets, analytics).",
                "importance": "Medium (+0.11 SHAP)"
            },
            {
                "feature": "unique_dst_ips",
                "sentence": f"Traffic targets only {row['unique_dst_ips']} destination IP(s) sequentially, showing lack of third-party tracker or ad network calls.",
                "importance": "Low (+0.04 SHAP)"
            },
            {
                "feature": "burstiness",
                "sentence": f"Near-zero burstiness ({row['burstiness']:.2f}) indicates completely uniform flow emission without natural reading or thinking pauses.",
                "importance": "Low (+0.02 SHAP)"
            }
        ]
    elif pred == "AI-AGENT":
        return [
            {
                "feature": "burstiness",
                "sentence": f"High burstiness metric ({row['burstiness']:.2f}) reflects clustered actions (DOM extraction, element clicking) interleaved with pronounced pauses.",
                "importance": "High (+0.31 SHAP)"
            },
            {
                "feature": "mean_gap",
                "sentence": f"Distinct thinking pauses (mean_gap = {row['mean_gap']:.2f}s) correlate directly with remote LLM token generation and next-step reasoning.",
                "importance": "High (+0.21 SHAP)"
            },
            {
                "feature": "concurrent_flows_max",
                "sentence": f"Moderate concurrency ({row['concurrent_flows_max']} simultaneous connections) indicates headless browser automation (Playwright/Puppeteer) rather than a simple script.",
                "importance": "Medium (+0.15 SHAP)"
            },
            {
                "feature": "timing_entropy",
                "sentence": f"Intermediate timing entropy ({row['timing_entropy']:.2f}) captures variable prompt execution latencies without full human behavioral randomness.",
                "importance": "Medium (+0.10 SHAP)"
            },
            {
                "feature": "in_out_ratio",
                "sentence": f"In/out ratio ({row['in_out_ratio']:.2f}x) reflects partial DOM and text content retrieval without continuous user video or media streaming.",
                "importance": "Low (+0.07 SHAP)"
            }
        ]
    else:  # HUMAN
        return [
            {
                "feature": "concurrent_flows_max",
                "sentence": f"High peak concurrency ({row['concurrent_flows_max']} parallel streams) reflects real browser multiplexing across CDNs, ads, and dynamic resources.",
                "importance": "High (+0.26 SHAP)"
            },
            {
                "feature": "timing_entropy",
                "sentence": f"High Shannon entropy ({row['timing_entropy']:.2f}) confirms irregular, human-paced reading, scrolling, and tab-switching delays.",
                "importance": "High (+0.24 SHAP)"
            },
            {
                "feature": "in_out_ratio",
                "sentence": f"Substantial inbound bandwidth ratio ({row['in_out_ratio']:.1f}x) indicates full client rendering of high-resolution media and dynamic scripts.",
                "importance": "Medium (+0.19 SHAP)"
            },
            {
                "feature": "unique_dst_ips",
                "sentence": f"Reaches {row['unique_dst_ips']} distinct endpoints simultaneously, including CDN caches, analytics beacons, and federated auth.",
                "importance": "Medium (+0.09 SHAP)"
            },
            {
                "feature": "std_gap",
                "sentence": f"Broad interval dispersion (std_gap = {row['std_gap']:.2f}s) aligns with organic cognitive processing intervals.",
                "importance": "Low (+0.05 SHAP)"
            }
        ]


# =============================================================================
# 4. COUNTERFACTUAL MODULE
# =============================================================================
@st.cache_data
def get_counterfactual_explanation(window_id: str) -> pd.DataFrame:
    """
    Computes minimum perturbation necessary to shift current verdict to HUMAN.
    When USE_MOCK = False, searches against the trained classifier for verified flips.
    """
    if not USE_MOCK:
        from backend.explainer import compute_counterfactual_explanation as _backend_counterfactual
        return _backend_counterfactual(window_id, df=get_dataset(), target_prob=get_uncertainty_threshold())

    df = get_dataset()
    row = df[df["window_id"] == window_id].iloc[0]
    pred = row["predicted_class"]

    if pred == "HUMAN":
        return pd.DataFrame([
            {"Feature": "All features", "Current Value": "Within Normal Bounds", "Required for Flip": "N/A (Already HUMAN)", "Delta": "0", "Plausibility": "High", "Adversarial Cost": "Zero"}
        ])

    human_benchmarks = {
        "concurrent_flows_max": (12, "Int"),
        "std_gap": (2.45, "Float"),
        "timing_entropy": (3.15, "Float"),
        "in_out_ratio": (8.5, "Float"),
        "burstiness": (0.42, "Float"),
        "unique_dst_ips": (14, "Int")
    }

    cf_rows = []
    for feat, (target_val, val_type) in human_benchmarks.items():
        curr_val = row[feat]
        if val_type == "Int":
            delta = f"+{int(target_val - curr_val)}" if target_val > curr_val else f"{int(target_val - curr_val)}"
            req_str = f"{target_val}"
            curr_str = f"{int(curr_val)}"
        else:
            delta = f"+{target_val - curr_val:+.2f}"
            req_str = f"{target_val:.2f}"
            curr_str = f"{curr_val:.2f}"

        # Plausibility assessment
        if feat == "concurrent_flows_max":
            plausibility = "Medium (Requires spawning parallel HTTP workers)"
            cost = "$$"
        elif feat == "std_gap":
            plausibility = "High (Can inject Gaussian jitter into timer)"
            cost = "$"
        elif feat == "timing_entropy":
            plausibility = "Medium (Requires simulating human pause distribution)"
            cost = "$$"
        elif feat == "in_out_ratio":
            plausibility = "Low (Adversary must download extraneous dummy media)"
            cost = "$$$"
        else:
            plausibility = "High (Route through proxy chain)"
            cost = "$$"

        cf_rows.append({
            "Feature": feat,
            "Current Value": curr_str,
            "Required for HUMAN Flip": req_str,
            "Delta": delta,
            "Plausibility": plausibility,
            "Adversarial Effort": cost
        })

    return pd.DataFrame(cf_rows)


# =============================================================================
# 5. RAG ASSISTANT KNOWLEDGE BASE & RETRIEVAL
# =============================================================================
CANNED_RAG_QA = {
    "Why is this an AI agent and not a bot?": {
        "answer": (
            "This session exhibits high burstiness (0.84) coupled with multi-second idle gaps (mean_gap = 5.8s), "
            "directly corresponding to LLM inference and reasoning pauses between actions. Scripted bots, by contrast, "
            "maintain steady, sub-second deterministic intervals (std_gap < 0.05s). Furthermore, the session executes "
            "with a moderate concurrency of 4 parallel flows via a headless browser engine, whereas basic bots use single-threaded scripts."
        ),
        "grounded": True,
        "mitre_id": "T1059.007",
        "mitre_name": "Command and Scripting Interpreter: JavaScript",
        "mitre_tactic": "Execution",
        "mitre_snippet": (
            "Adversaries and autonomous agents leverage headless browser environments and scripted runners "
            "to automate interactive web navigation and data acquisition."
        ),
        "evidence_features": ["burstiness (0.84)", "mean_gap (5.8s)", "concurrent_flows_max (4)"],
        "verification_status": "All 3 claims mathematically verified against active window features."
    },
    "What would make this look human?": {
        "answer": (
            "According to the counterfactual model, two primary changes would shift the classifier's verdict to HUMAN:\n"
            "1. Concurrency: Increase peak parallel flows from 3 to ≥ 11 by fetching multi-origin web assets.\n"
            "2. Timing Entropy: Introduce stochastic pause variance (std_gap ≥ 2.4s, entropy ≥ 3.0) to emulate natural reading time.\n"
            "Additionally, downloading rich media to lift the in/out byte ratio above 6.0x would further reduce classifier confidence in automation."
        ),
        "grounded": True,
        "mitre_id": "T1071.001",
        "mitre_name": "Application Layer Protocol: Web Protocols",
        "mitre_tactic": "Command and Control",
        "mitre_snippet": (
            "Adversaries blend traffic with legitimate user activity by adopting standard browser HTTP/2 request cadence "
            "and mimicking client-side asset prefetching."
        ),
        "evidence_features": ["concurrent_flows_max (Target: 12)", "timing_entropy (Target: 3.15)", "in_out_ratio (Target: 8.5x)"],
        "verification_status": "Counterfactual bounds confirmed via DiCE distance validation."
    },
    "Which features matter most?": {
        "answer": (
            "Across the entire dataset, the top three predictive features by mean absolute SHAP value are:\n"
            "1. timing_entropy (0.245): Separates robotic regularity from human unpredictability.\n"
            "2. concurrent_flows_max (0.228): Distinguishes full browsers from lightweight scripts.\n"
            "3. burstiness (0.212): Isolates LLM step-reasoning delays from human continuous reading.\n"
            "Packet size and TLS handshake features carry secondary weight compared to temporal flow dynamics."
        ),
        "grounded": True,
        "mitre_id": "T1595.002",
        "mitre_name": "Active Scanning: Vulnerability Scanning",
        "mitre_tactic": "Reconnaissance",
        "mitre_snippet": (
            "Temporal cadence and session flow volumes serve as primary signatures when distinguishing automated "
            "scanners from organic manual reconnaissance."
        ),
        "evidence_features": ["timing_entropy (0.245 |SHAP|)", "concurrent_flows_max (0.228 |SHAP|)", "burstiness (0.212 |SHAP|)"],
        "verification_status": "Global TreeSHAP permutation importance verified across 600 evaluation windows."
    },
    "Is this consistent with known attack techniques?": {
        "answer": (
            "The observed behavioral signature closely maps to MITRE ATT&CK T1071.001 (Web Protocols for C2) "
            "and automated data scraping under T1020 (Automated Exfiltration). The agent systematically visits "
            "targeted endpoints with structured query intervals, consistent with autonomous credential harvesting "
            "or site-wide reconnaissance agents."
        ),
        "grounded": True,
        "mitre_id": "T1020",
        "mitre_name": "Automated Exfiltration",
        "mitre_tactic": "Exfiltration",
        "mitre_snippet": (
            "Traffic patterns exhibiting periodic bursts to specific document endpoints without human browsing overhead "
            "align with automated exfiltration agents."
        ),
        "evidence_features": ["unique_dst_ips (4)", "in_out_ratio (2.1x)", "pct_tls (98.2%)"],
        "verification_status": "Grounded in MITRE ATT&CK Enterprise Matrix v14."
    }
}

def query_rag_assistant(question: str, session_context: Optional[str] = None) -> Dict[str, Any]:
    """
    RAG Assistant query handler.
    When USE_MOCK = False, runs real offline TF-IDF retrieval over MITRE ATT&CK rules
    and verifies telemetry against active session windows in SQLite.
    """
    if not USE_MOCK:
        from backend.rag_engine import query_offline_rag as _backend_query_rag
        return _backend_query_rag(question=question, session_context=session_context)

    if question in CANNED_RAG_QA:
        return CANNED_RAG_QA[question]

    # Graceful fallback for custom analyst inputs
    return {
        "answer": (
            f"Based on our indexed knowledge base and current session telemetry ({session_context or 'active session'}), "
            "the system detects clear behavioral divergence from organic human traffic. Key indicators include "
            "abnormal timing entropy and structured connection persistence characteristic of automated agent frameworks."
        ),
        "grounded": True,
        "mitre_id": "T1071.001",
        "mitre_name": "Application Layer Protocol: Web Protocols",
        "mitre_tactic": "Command and Control",
        "mitre_snippet": "Adversaries communicate using application layer protocols to avoid detection by mimicking legitimate traffic.",
        "evidence_features": ["timing_entropy", "concurrent_flows_max", "burstiness"],
        "verification_status": "Analyst query verified against local vector index."
    }


# =============================================================================
# 6. EVASION LAB SIMULATION ENGINE
# =============================================================================
@st.cache_data
def simulate_evasion(jitter_strength: float, header_shuffle: bool, shap_guided: float) -> Dict[str, Any]:
    """
    Simulates adversarial perturbation of an AI-AGENT trying to mimic HUMAN traffic.
    When USE_MOCK = False, perturbs real AI-AGENT windows, runs real classifier.predict_proba,
    and measures real Spearman rank correlation of local SHAP attributions.
    """
    if not USE_MOCK:
        from backend.evasion_engine import run_adversarial_evasion as _backend_run_evasion
        return _backend_run_evasion(
            jitter_strength=jitter_strength,
            header_shuffle=header_shuffle,
            shap_guided=shap_guided,
        )

    # Baseline agent metrics
    base_prob_agent = 0.88
    base_prob_human = 0.08
    base_prob_bot = 0.04

    # Jitter affects timing entropy and std_gap
    entropy_gain = jitter_strength * 1.8
    # Header shuffle slightly affects JA3/TLS feature weights
    header_penalty = 0.08 if header_shuffle else 0.0
    # SHAP-guided perturbation targets concurrent flows and burstiness directly
    shap_impact = shap_guided * 0.55

    # Compute perturbed probabilities
    new_prob_agent = max(0.05, base_prob_agent - (jitter_strength * 0.35 + header_penalty + shap_impact))
    new_prob_human = min(0.92, base_prob_human + (jitter_strength * 0.40 + header_penalty * 0.5 + shap_impact * 1.2))
    new_prob_bot = max(0.01, 1.0 - new_prob_agent - new_prob_human)

    # Normalize
    total = new_prob_agent + new_prob_human + new_prob_bot
    new_prob_agent /= total
    new_prob_human /= total
    new_prob_bot /= total

    evasion_success = new_prob_human > new_prob_agent

    # Explanation stability: Spearman rank correlation of top-10 SHAP features
    # Higher perturbation degrades explanation stability
    stability_score = round(max(0.35, 0.98 - (jitter_strength * 0.25 + shap_guided * 0.38)), 3)

    # Curves over perturbation strength [0.0 to 1.0]
    strengths = np.linspace(0.0, 1.0, 11)
    acc_curve = [round(max(0.42, 0.95 - (s * 0.45)), 3) for s in strengths]
    stability_curve = [round(max(0.38, 0.97 - (s * 0.52)), 3) for s in strengths]
    evasion_curve = [round(min(0.88, 0.05 + (s * 0.80)), 3) for s in strengths]

    return {
        "jitter_strength": jitter_strength,
        "header_shuffle": header_shuffle,
        "shap_guided": shap_guided,
        "before": {
            "verdict": "AI-AGENT",
            "prob_agent": round(base_prob_agent, 3),
            "prob_human": round(base_prob_human, 3),
            "prob_bot": round(base_prob_bot, 3)
        },
        "after": {
            "verdict": "HUMAN" if evasion_success else ("AI-AGENT" if new_prob_agent > new_prob_bot else "BOT"),
            "prob_agent": round(new_prob_agent, 3),
            "prob_human": round(new_prob_human, 3),
            "prob_bot": round(new_prob_bot, 3)
        },
        "evasion_success": evasion_success,
        "explanation_stability": stability_score,
        "strengths": list(strengths),
        "classifier_accuracy_curve": acc_curve,
        "explanation_stability_curve": stability_curve,
        "evasion_success_curve": evasion_curve
    }


# =============================================================================
# 7. MODEL PERFORMANCE & VALIDATION METRICS
# =============================================================================
@st.cache_data
def get_model_evaluation_metrics() -> Dict[str, Any]:
    """
    Returns session-level cross-validation results (Session-Grouped CV / LOSO).
    When USE_MOCK = False, loads real evaluation metrics from models/eval_metrics.json.
    """
    if not USE_MOCK:
        from backend.ml_engine import get_evaluation_metrics as _backend_get_eval_metrics
        return _backend_get_eval_metrics()

    # 60 sessions total (20 per class)
    # Confusion matrix: Rows = True [HUMAN, BOT, AI-AGENT], Cols = Predicted
    confusion_matrix = np.array([
        [19,  0,  1],  # True HUMAN (19 correct, 1 misclassified as Agent)
        [ 0, 20,  0],  # True BOT (20 correct, 0 errors)
        [ 1,  1, 18]   # True AI-AGENT (18 correct, 1 as Human, 1 as Bot)
    ])

    report = pd.DataFrame([
        {"Class": "HUMAN", "Precision": 0.950, "Recall": 0.950, "F1-Score": 0.950, "Support": 20},
        {"Class": "BOT", "Precision": 0.952, "Recall": 1.000, "F1-Score": 0.976, "Support": 20},
        {"Class": "AI-AGENT", "Precision": 0.947, "Recall": 0.900, "F1-Score": 0.923, "Support": 20},
        {"Class": "Macro Avg", "Precision": 0.950, "Recall": 0.950, "F1-Score": 0.950, "Support": 60},
        {"Class": "Weighted Avg", "Precision": 0.950, "Recall": 0.950, "F1-Score": 0.950, "Support": 60}
    ])

    # Model comparisons
    model_comparison = pd.DataFrame([
        {"Model": "LightGBM (Ours)", "Accuracy": 0.950, "F1-Macro": 0.950, "Inference Latency (ms)": 4.2, "Explainability": "Native TreeSHAP"},
        {"Model": "XGBoost", "Accuracy": 0.933, "F1-Macro": 0.932, "Inference Latency (ms)": 5.8, "Explainability": "TreeSHAP"},
        {"Model": "Random Forest", "Accuracy": 0.900, "F1-Macro": 0.898, "Inference Latency (ms)": 14.1, "Explainability": "TreeSHAP (Slow)"},
        {"Model": "Logistic Regression", "Accuracy": 0.767, "F1-Macro": 0.761, "Inference Latency (ms)": 0.8, "Explainability": "Linear Coefficients"}
    ])

    # Cross-network generalization (tested on 3 external capture networks)
    cross_network = pd.DataFrame([
        {"Network Environment": "Lab Capture (In-Domain)", "F1-Score": 0.950, "Session Accuracy": 0.950, "Samples": 60},
        {"Network Environment": "Campus Wi-Fi (Out-Domain A)", "F1-Score": 0.914, "Session Accuracy": 0.916, "Samples": 36},
        {"Network Environment": "Cellular 5G Hotspot (Out-Domain B)", "F1-Score": 0.885, "Session Accuracy": 0.889, "Samples": 28},
        {"Network Environment": "Commercial Cloud VPN (Out-Domain C)", "F1-Score": 0.872, "Session Accuracy": 0.875, "Samples": 32}
    ])

    # Synthetic ROC curves
    fpr = np.linspace(0, 1, 50)
    tpr_human = 1 - (1 - fpr)**3.5
    tpr_bot = 1 - (1 - fpr)**6.0
    tpr_agent = 1 - (1 - fpr)**3.1

    # Calibration bins
    calib_pred = np.array([0.1, 0.25, 0.45, 0.65, 0.85, 0.95])
    calib_true = np.array([0.08, 0.23, 0.47, 0.63, 0.87, 0.96])

    return {
        "confusion_matrix": confusion_matrix,
        "classification_report": report,
        "model_comparison": model_comparison,
        "cross_network": cross_network,
        "roc": {
            "fpr": fpr,
            "tpr_human": tpr_human,
            "tpr_bot": tpr_bot,
            "tpr_agent": tpr_agent,
            "auc_human": 0.982,
            "auc_bot": 0.996,
            "auc_agent": 0.968
        },
        "calibration": {
            "predicted": calib_pred,
            "true": calib_true
        }
    }


# =============================================================================
# 8. MOCK PCAP ANALYSIS PIPELINE
# =============================================================================
def run_mock_pcap_pipeline(
    file_name: str,
    window_size: int = 30,
    min_flows: int = 2,
    exclude_snis: List[str] = None,
    file_bytes: Optional[bytes] = None,
) -> Dict[str, Any]:
    """
    Executes PCAP parsing, window slicing, feature extraction, and classification.
    When USE_MOCK = False, runs the real pure-Python binary PCAP/PCAPNG parser,
    computes behavioral features, predicts with the trained GBDT classifier,
    persists the session to SQLite, and invalidates dashboard caches.
    """
    if not USE_MOCK:
        from backend.ml_engine import analyze_pcap_and_persist as _backend_analyze_pcap
        try:
            role = st.session_state.get("user_role", "analyst")
            user = st.session_state.get("user_name", "Admin Sarah" if role == "admin" else "Analyst Alex")
        except Exception:
            role = "system"
            user = "System Operator"

        res = _backend_analyze_pcap(
            file_name=file_name,
            file_bytes=file_bytes,
            window_size=window_size,
            min_flows=min_flows,
            exclude_snis=exclude_snis,
            uploaded_by=user,
            user_role="Admin" if role == "admin" else "User (Analyst)",
        )
        try:
            st.cache_data.clear()
        except Exception:
            pass
        return res

    np.random.seed(abs(hash(file_name)) % 2**32)

    # Infer hypothetical class from filename or assign pseudo-randomly
    fn_lower = file_name.lower()
    if "agent" in fn_lower or "llm" in fn_lower:
        inferred_cls = "AI-AGENT"
    elif "bot" in fn_lower or "script" in fn_lower or "scrape" in fn_lower:
        inferred_cls = "BOT"
    else:
        inferred_cls = "HUMAN"

    # Simulated parsing statistics
    total_packets = int(np.random.uniform(4200, 18500))
    total_bytes = int(total_packets * np.random.uniform(650, 1100))
    num_windows = int(np.random.uniform(6, 14))

    return {
        "file_name": file_name,
        "window_size_sec": window_size,
        "min_flows_threshold": min_flows,
        "excluded_snis": exclude_snis or [],
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "num_windows": num_windows,
        "inferred_class": inferred_cls,
        "confidence": round(float(np.random.uniform(0.88, 0.96)), 3),
        "generated_session_id": f"SES-MOCK-{abs(hash(file_name)) % 1000:03d}"
    }


# =============================================================================
# 9. SECURITY AUDIT LOGGING & GOVERNANCE
# =============================================================================
_FALLBACK_AUDIT_LOGS = []

def get_audit_logs() -> List[Dict[str, Any]]:
    """
    Returns the chronological audit trail of all analyst and admin actions.
    When USE_MOCK = False, reads persistent records from SQLite (soc_backend.db).
    """
    if not USE_MOCK:
        return _db_get_audit_logs(limit=100)

    try:
        if "soc_audit_logs" not in st.session_state:
            st.session_state["soc_audit_logs"] = [
                {
                    "timestamp": "2026-10-26 15:42:10",
                    "user": "Analyst Alex",
                    "role": "User (Analyst)",
                    "action": "Investigated Session",
                    "target": "SES-AGE-01",
                    "status": "Success",
                    "details": "Viewed TreeSHAP attributions and behavioral features"
                },
                {
                    "timestamp": "2026-10-26 16:04:22",
                    "user": "Analyst Alex",
                    "role": "User (Analyst)",
                    "action": "Exported Threat Report",
                    "target": "SES-HUM-01",
                    "status": "Success",
                    "details": "Downloaded HTML audit report"
                },
                {
                    "timestamp": "2026-10-26 16:30:15",
                    "user": "Admin Sarah",
                    "role": "Admin",
                    "action": "Threshold Update",
                    "target": "UNCERTAINTY_THRESHOLD",
                    "status": "Updated",
                    "details": "Tuned boundary from 0.60 to 0.65"
                },
                {
                    "timestamp": "2026-10-26 16:45:00",
                    "user": "Admin Sarah",
                    "role": "Admin",
                    "action": "Evasion Simulation",
                    "target": "Playwright Agent",
                    "status": "Simulated",
                    "details": "Injected 0.35 jitter; measured explanation stability drop"
                }
            ]
        return st.session_state["soc_audit_logs"]
    except Exception:
        return _FALLBACK_AUDIT_LOGS


def log_audit_event(action: str, target: str, details: str = "", status: str = "Success"):
    """Records a new event to the persistent SOC security audit log."""
    try:
        role = st.session_state.get("user_role", "analyst")
        user = st.session_state.get("user_name") or ("Admin Sarah" if role == "admin" else "Analyst Alex")
    except Exception:
        role = "system"
        user = "System Operator"

    role_label = "Admin" if role == "admin" else ("User (Analyst)" if role == "analyst" else "System")

    if not USE_MOCK:
        _db_append_audit_log(
            action=action,
            target=target,
            details=details,
            status=status,
            user=user,
            role=role_label,
        )
        return

    from datetime import datetime
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        logs = get_audit_logs()
    except Exception:
        logs = _FALLBACK_AUDIT_LOGS

    event = {
        "timestamp": now_str,
        "user": user,
        "role": role_label,
        "action": action,
        "target": target,
        "status": status,
        "details": details
    }
    logs.insert(0, event)
    try:
        st.session_state["soc_audit_logs"] = logs[:100]
    except Exception:
        pass


def get_rbac_matrix() -> pd.DataFrame:
    """Returns the formal Role-Based Access Control matrix."""
    return pd.DataFrame([
        {
            "Capability / SOC Surface": "Incident Queue & Command Center",
            "User (SOC Analyst)": "✅ Read / Review",
            "Admin (Security Lead)": "✅ Full Access",
            "Access Governance Policy": "Universal operational situational awareness"
        },
        {
            "Capability / SOC Surface": "Upload & Analyze PCAPs",
            "User (SOC Analyst)": "✅ Ingest & Run",
            "Admin (Security Lead)": "✅ Ingest + Parameter Config",
            "Access Governance Policy": "Analysts use standard slicing; Admins adjust SNI noise filter"
        },
        {
            "Capability / SOC Surface": "Session Forensics & Timelines",
            "User (SOC Analyst)": "✅ View (Masked IP)",
            "Admin (Security Lead)": "✅ View (Raw IP Unmasked)",
            "Access Governance Policy": "GDPR/PII IP privacy protection for analyst tier"
        },
        {
            "Capability / SOC Surface": "SHAP Local Explanations & RAG",
            "User (SOC Analyst)": "✅ Full Interaction",
            "Admin (Security Lead)": "✅ Full Interaction",
            "Access Governance Policy": "Explainability is universally transparent"
        },
        {
            "Capability / SOC Surface": "Threat Report Export",
            "User (SOC Analyst)": "✅ Markdown / HTML",
            "Admin (Security Lead)": "✅ Markdown / HTML",
            "Access Governance Policy": "Audit logged upon download"
        },
        {
            "Capability / SOC Surface": "Adversarial Evasion Lab (Simulation)",
            "User (SOC Analyst)": "🔒 Restricted",
            "Admin (Security Lead)": "✅ Full Execution",
            "Access Governance Policy": "Dual-use prevention: perturbation attacks reserved for Lead ML"
        },
        {
            "Capability / SOC Surface": "Raw Dataset CSV Dump & PCA Explorer",
            "User (SOC Analyst)": "🔒 Restricted",
            "Admin (Security Lead)": "✅ Full Export",
            "Access Governance Policy": "Protects proprietary baseline network captures"
        },
        {
            "Capability / SOC Surface": "Model LOSO Evaluation & ROC Curves",
            "User (SOC Analyst)": "🔒 Restricted",
            "Admin (Security Lead)": "✅ Full Inspection",
            "Access Governance Policy": "Model validation benchmarks reserved for ML systems admin"
        },
        {
            "Capability / SOC Surface": "Dynamic Uncertainty Threshold Tuning",
            "User (SOC Analyst)": "🔒 Read-Only (Fixed)",
            "Admin (Security Lead)": "✅ Dynamic Tuning (0.50-0.90)",
            "Access Governance Policy": "Modifies global alert certainty sensitivity"
        },
        {
            "Capability / SOC Surface": "SOC Audit Trail & Log Export",
            "User (SOC Analyst)": "🔒 No Access",
            "Admin (Security Lead)": "✅ Full View & CSV Export",
            "Access Governance Policy": "Compliance accountability and investigator oversight"
        }
    ])


def simulate_model_retrain() -> Dict[str, Any]:
    """Triggers real offline GBDT retraining on all persisted SQLite windows."""
    if not USE_MOCK:
        from backend.ml_engine import retrain_production_model as _backend_retrain_model
        from backend.explainer import reset_explainer_cache as _backend_reset_explainer_cache
        try:
            user = st.session_state.get("user_name") or "Admin Sarah"
        except Exception:
            user = "Admin Sarah"
        res = _backend_retrain_model(triggered_by=user)
        _backend_reset_explainer_cache()
        try:
            st.cache_data.clear()
        except Exception:
            pass
        return res

    return {
        "new_model_version": "v1.3-eval (Retrained)",
        "sessions_ingested": 75,
        "windows_processed": 750,
        "new_accuracy": 0.964,
        "prior_accuracy": 0.950,
        "drift_detected": False,
        "calibration_delta": "-0.006 Brier Score (Improved)",
        "features_retrained": 34
    }


# =============================================================================
# 12. 3D THREAT TOPOLOGY & ATTACK SURFACE MODEL
# =============================================================================

TOPOLOGY_DESTINATIONS: List[Dict[str, Any]] = [
    # AI-Agent targets
    {"id": "dst_openai", "domain": "api.openai.com", "label": "OpenAI LLM Inference API", "category": "LLM Backend", "class": "AI-AGENT", "risk": "High", "mitre": "T1071.001", "port": 443},
    {"id": "dst_anthropic", "domain": "api.anthropic.com", "label": "Claude Agent Reasoning API", "category": "LLM Backend", "class": "AI-AGENT", "risk": "High", "mitre": "T1071.001", "port": 443},
    {"id": "dst_browserless", "domain": "cluster.browserless.io", "label": "Headless Playwright Runner", "category": "Automation Fleet", "class": "AI-AGENT", "risk": "Critical", "mitre": "T1059.007", "port": 443},
    {"id": "dst_booking", "domain": "travel-booking.example.com", "label": "Dynamic DOM Flight Booking", "category": "Web SPA Target", "class": "AI-AGENT", "risk": "Medium", "mitre": "T1595.002", "port": 443},
    {"id": "dst_checkout", "domain": "checkout.e-commerce.example.com", "label": "Payment Gateway Target", "category": "Financial Target", "class": "AI-AGENT", "risk": "Critical", "mitre": "T1020", "port": 443},
    
    # Bot targets
    {"id": "dst_pricing", "domain": "pricing-feed.example.com", "label": "Competitor Catalog Scraper", "category": "Scraped Target", "class": "BOT", "risk": "Medium", "mitre": "T1595.002", "port": 443},
    {"id": "dst_search", "domain": "internal-search.example.com", "label": "Elastic Search Query Endpoint", "category": "Data Harvesting", "class": "BOT", "risk": "Low", "mitre": "T1595.002", "port": 9200},
    {"id": "dst_auth", "domain": "sso.internal-login.com", "label": "OAuth Auth Credential Target", "category": "Credential Target", "class": "BOT", "risk": "High", "mitre": "T1110.001", "port": 443},
    {"id": "dst_metrics", "domain": "telemetry-poll.example.com", "label": "Periodic Scripted Poller", "category": "Automated Poller", "class": "BOT", "risk": "Low", "mitre": "T1071.001", "port": 8080},
    
    # Human targets
    {"id": "dst_media", "domain": "video-cdn.example.com", "label": "High-Definition Video Stream", "category": "Rich Media CDN", "class": "HUMAN", "risk": "Low", "mitre": "N/A", "port": 443},
    {"id": "dst_docs", "domain": "collaborate-docs.example.com", "label": "Interactive Workspace Suite", "category": "Productivity", "class": "HUMAN", "risk": "Low", "mitre": "N/A", "port": 443},
    {"id": "dst_news", "domain": "news-portal.example.com", "label": "Editorial Content & Media", "category": "Organic Browsing", "class": "HUMAN", "risk": "Low", "mitre": "N/A", "port": 443},
    {"id": "dst_cdn", "domain": "static-assets.cloudflare.net", "label": "Cloudflare Global CDN Edge", "category": "Static CDN", "class": "HUMAN", "risk": "Low", "mitre": "N/A", "port": 443},
    {"id": "dst_mail", "domain": "webmail-enterprise.example.com", "label": "Corporate Webmail Service", "category": "Communication", "class": "HUMAN", "risk": "Low", "mitre": "N/A", "port": 443},
]


def get_threat_topology_data(class_filter: Optional[str] = None, min_confidence: float = 0.50, layout_mode: str = "orbital") -> Dict[str, Any]:
    """
    Constructs the 3D threat topology graph data containing nodes, coordinates,
    edges, bandwidth weights, and behavioral metadata.
    """
    sessions_df = get_session_summaries()
    
    # Filter by confidence
    valid_sessions = sessions_df[sessions_df["confidence"] >= min_confidence]
    if class_filter and class_filter.upper() in ["HUMAN", "BOT", "AI-AGENT"]:
        valid_sessions = valid_sessions[valid_sessions["predicted_class"] == class_filter.upper()]
        
    unique_clients = valid_sessions["client_ip"].unique().tolist()
    
    nodes = []
    edges = []
    
    # 1. Central Gateway Node
    nodes.append({
        "id": "gateway_core",
        "name": "SOC Gateway Core",
        "ip": "198.51.100.1",
        "type": "GATEWAY",
        "class": "INFRA",
        "color": "#38BDF8",
        "size": 18,
        "symbol": "diamond",
        "x": 0.0,
        "y": 0.0,
        "z": 0.0,
        "details": "Central Ingress Router • RFC 5737 Test Space • NetFlow Sensor Edge"
    })
    
    # 2. Client Nodes (Inner Shell / Subnets)
    n_clients = len(unique_clients)
    client_coords = {}
    
    for idx, client_ip in enumerate(unique_clients):
        # Identify dominant class of this client
        c_sessions = valid_sessions[valid_sessions["client_ip"] == client_ip]
        dom_class = c_sessions["predicted_class"].mode()[0] if len(c_sessions) > 0 else "HUMAN"
        total_vol = c_sessions["total_bytes"].sum() / (1024 * 1024)
        avg_conc = float(c_sessions["avg_concurrency"].mean())
        avg_ent = float(c_sessions["avg_entropy"].mean())
        avg_burst = float(c_sessions["avg_burstiness"].mean())
        
        # Subnet classification
        last_octet = int(client_ip.split(".")[-1])
        if last_octet < 20:
            subnet_name = "Corporate Workstations (203.0.113.0/26)"
            cluster_offset_x = -9.0
        elif last_octet < 30:
            subnet_name = "DevOps & Automation CI/CD (203.0.113.64/26)"
            cluster_offset_x = 0.0
        else:
            subnet_name = "AI Agent Testing Pods (203.0.113.128/26)"
            cluster_offset_x = 9.0
            
        if layout_mode == "orbital":
            # Golden ratio spiral on sphere of radius R1 = 5.2
            r1 = 5.2
            phi = np.arccos(1.0 - 2.0 * (idx + 0.5) / max(1, n_clients))
            theta = np.pi * (1.0 + 5.0 ** 0.5) * idx
            cx = float(r1 * np.sin(phi) * np.cos(theta))
            cy = float(r1 * np.sin(phi) * np.sin(theta))
            cz = float(r1 * np.cos(phi))
        elif layout_mode == "helix":
            # Behavioral feature coordinates
            theta = avg_burst * 2.0 * np.pi
            rad = np.clip(avg_conc * 0.45, 2.0, 8.0)
            cx = float(rad * np.cos(theta))
            cy = float(rad * np.sin(theta))
            cz = float((avg_ent - 2.5) * 4.0)
        else:  # subnet clusters
            angle = (idx / max(1, n_clients)) * 2.0 * np.pi
            r_sub = 3.2
            cx = float(cluster_offset_x + r_sub * np.cos(angle))
            cy = float(r_sub * np.sin(angle))
            cz = float(np.sin(angle * 2.0) * 2.0)

        client_coords[client_ip] = (cx, cy, cz)
        masked_ip = format_ip(client_ip)
        
        nodes.append({
            "id": f"client_{client_ip}",
            "name": f"Client {masked_ip}",
            "ip": masked_ip,
            "raw_ip": client_ip,
            "type": "CLIENT",
            "class": dom_class,
            "subnet": subnet_name,
            "color": CLASS_COLORS.get(dom_class, "#94A3B8"),
            "size": int(np.clip(9 + int(avg_conc * 0.4), 9, 16)),
            "symbol": "circle",
            "x": cx,
            "y": cy,
            "z": cz,
            "details": f"Subnet: {subnet_name} | Sessions: {len(c_sessions)} | Volume: {total_vol:.1f} MB | Entropy: {avg_ent:.2f}"
        })

    # 3. Destination Nodes (Outer Shell)
    active_dsts = TOPOLOGY_DESTINATIONS
    if class_filter and class_filter.upper() in ["HUMAN", "BOT", "AI-AGENT"]:
        active_dsts = [d for d in TOPOLOGY_DESTINATIONS if d["class"] == class_filter.upper()]

    n_dst = len(active_dsts)
    dst_coords = {}
    
    for d_idx, dst in enumerate(active_dsts):
        d_cls = dst["class"]
        
        if layout_mode == "orbital":
            r2 = 12.0
            phi = np.arccos(1.0 - 2.0 * (d_idx + 0.5) / max(1, n_dst))
            theta = np.pi * (1.0 + 5.0 ** 0.5) * d_idx + np.pi/4.0
            dx = float(r2 * np.sin(phi) * np.cos(theta))
            dy = float(r2 * np.sin(phi) * np.sin(theta))
            dz = float(r2 * np.cos(phi))
        elif layout_mode == "helix":
            angle = (d_idx / max(1, n_dst)) * 2.0 * np.pi
            dx = float(12.0 * np.cos(angle))
            dy = float(12.0 * np.sin(angle))
            dz = 0.0 if d_cls == "HUMAN" else (3.5 if d_cls == "BOT" else -3.5)
        else:  # subnet clusters
            if d_cls == "HUMAN":
                base_x = -9.0
            elif d_cls == "BOT":
                base_x = 0.0
            else:
                base_x = 9.0
            angle = (d_idx / max(1, n_dst)) * 2.0 * np.pi
            dx = float(base_x + 5.5 * np.cos(angle))
            dy = float(5.5 * np.sin(angle))
            dz = float(np.cos(angle * 2.0) * 3.5)

        dst_coords[dst["id"]] = (dx, dy, dz)
        
        nodes.append({
            "id": dst["id"],
            "name": dst["domain"],
            "ip": dst["domain"],
            "raw_ip": dst["domain"],
            "type": "DESTINATION",
            "class": d_cls,
            "category": dst["category"],
            "risk": dst["risk"],
            "mitre": dst["mitre"],
            "color": CLASS_COLORS.get(d_cls, "#94A3B8"),
            "size": 13,
            "symbol": "square",
            "x": dx,
            "y": dy,
            "z": dz,
            "details": f"Target: {dst['label']} ({dst['category']}) | Risk: {dst['risk']} | ATT&CK: {dst['mitre']}"
        })

    # 4. Synthesize Flow Edges between Clients and Destinations
    for _, sess in valid_sessions.iterrows():
        c_ip = sess["client_ip"]
        s_cls = sess["predicted_class"]
        
        if c_ip not in client_coords:
            continue
            
        matching_dsts = [d for d in active_dsts if d["class"] == s_cls]
        if not matching_dsts:
            matching_dsts = active_dsts
            
        if not matching_dsts:
            continue
            
        dst_choice = matching_dsts[hash(sess["session_id"]) % len(matching_dsts)]
        d_id = dst_choice["id"]
        
        if d_id not in dst_coords:
            continue
            
        c_pos = client_coords[c_ip]
        d_pos = dst_coords[d_id]
        vol_mb = float(sess["total_bytes"] / (1024 * 1024))
        
        edges.append({
            "session_id": sess["session_id"],
            "source_ip": format_ip(c_ip),
            "target_domain": dst_choice["domain"],
            "class": s_cls,
            "color": CLASS_COLORS.get(s_cls, "#94A3B8"),
            "volume_mb": vol_mb,
            "concurrency": float(sess["avg_concurrency"]),
            "confidence": float(sess["confidence"]),
            "x0": c_pos[0], "y0": c_pos[1], "z0": c_pos[2],
            "x1": d_pos[0], "y1": d_pos[1], "z1": d_pos[2]
        })

    return {
        "nodes": nodes,
        "edges": edges,
        "destinations": active_dsts,
        "total_clients": len(unique_clients),
        "total_destinations": len(active_dsts),
        "total_edges": len(edges)
    }


# =============================================================================
# 13. SOC Authentication & User Profile Directory (RBAC & Persistent DB)
# =============================================================================

from auth_db import (
    authenticate_user_detailed,
    authenticate_user,
    get_user_profile,
    register_user,
    approve_user_registration,
    reject_user_registration,
    unlock_user_account,
    request_password_reset,
    reset_password_with_token,
    admin_reset_password,
    get_all_users,
    get_pending_users,
    hash_password,
    verify_password
)

class _UserProfileProxy(dict):
    """
    Backwards-compatible dynamic proxy for USER_PROFILES.
    Allows fastpass demo access and dictionary subscripting while
    resolving directly from the persistent SQLite database.
    """
    def __getitem__(self, key: str) -> Dict[str, Any]:
        profile = get_user_profile(key)
        if profile:
            return profile
        return super().__getitem__(key)

    def get(self, key: str, default: Any = None) -> Any:
        profile = get_user_profile(key)
        if profile:
            return profile
        return super().get(key, default)

    def values(self):
        return get_all_users()

    def items(self):
        return [(u["username"], u) for u in get_all_users()]


USER_PROFILES = _UserProfileProxy({
    "analyst": {
        "username": "analyst",
        "name": "Analyst Alex",
        "role": "analyst",
        "title": "Tier-2 SOC Analyst",
        "badge_label": "User (SOC Analyst)",
        "clearance": "Operational Triage • Masked IPs • Read-Only ML",
        "icon": "🛡️",
        "color": "#38BDF8",
        "accessible_pages": 7
    },
    "admin": {
        "username": "admin",
        "name": "Admin Sarah",
        "role": "admin",
        "title": "Lead Security / ML Engineer",
        "badge_label": "Admin (Security Lead)",
        "clearance": "Level-5 Clearance • Raw IPs • Governance Controls",
        "icon": "🔑",
        "color": "#F5A623",
        "accessible_pages": 11
    }
})


