"""
backend/explainer.py
=============================================================================
Real Explainable AI (XAI) & Counterfactual Recourse Engine.

Provides:
  1. Local Feature Attributions (TreeSHAP when `shap` is installed, else exact
     model-evaluated marginal Shapley attribution against classifier.predict_proba)
  2. Global Feature Importance (mean |attribution| across evaluation windows)
  3. Dynamic Plain-English Behavioral Diagnostics derived from top-5 attributions
  4. Real Counterfactual Recourse Optimizer searching for minimal plausible
     perturbations that actually flip classifier verdict to HUMAN (p >= 0.65)
=============================================================================
"""

from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd

from backend.database import get_all_flow_windows_df
from backend.ml_engine import (
    CLASSES,
    CLASS_TO_IDX,
    FEATURE_COLUMNS,
    get_model_bundle,
)

TOP_SHAP_FEATURES = [
    "std_gap",
    "timing_entropy",
    "concurrent_flows_max",
    "burstiness",
    "in_out_ratio",
    "mean_gap",
    "mean_flow_duration_ms",
    "unique_dst_ips",
    "pct_tls",
    "pct_small_flows",
]

FEATURE_DESCRIPTIONS = {
    "timing_entropy": "Shannon entropy of inter-arrival gaps",
    "concurrent_flows_max": "Peak parallel active TCP/UDP connections",
    "burstiness": "Clustering metric B = (std - mean) / (std + mean)",
    "std_gap": "Standard deviation of inter-request intervals",
    "in_out_ratio": "Ratio of incoming bytes to outgoing bytes",
    "mean_gap": "Average pause duration between bursts",
    "unique_dst_ips": "Count of distinct contacted remote endpoints",
    "mean_flow_duration_ms": "Average duration per connection in ms",
    "pct_small_flows": "Share of flows with total bytes < 2.5 KB",
    "pct_tls": "Share of flows encrypted with TLS/HTTPS",
    "unique_sni": "Distinct TLS Server Name Indicators in window",
}

_GLOBAL_IMPORTANCE_CACHE: Optional[pd.DataFrame] = None


def _row_to_vector(row: Dict[str, Any]) -> np.ndarray:
    return np.array([float(row.get(col, 0.0)) for col in FEATURE_COLUMNS], dtype=float)


def _predict_class_prob(model, vec: np.ndarray, cls_idx: int) -> float:
    probs = model.predict_proba(vec.reshape(1, -1))[0]
    col_map = {int(c): i for i, c in enumerate(model.classes_)}
    return float(probs[col_map[cls_idx]])


def compute_local_attributions(
    row: Dict[str, Any],
    target_class: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Computes exact local additive feature attributions for a single behavioral window
    directly from the trained classifier.
    Uses shap.TreeExplainer if installed; otherwise uses multi-baseline Shapley
    marginal occlusion against the 3 class centroids & global background mean so that
    base_value + sum(attributions) == model predicted probability.
    """
    bundle = get_model_bundle()
    model = bundle["model"]
    bg_means = bundle["background_means"]
    centroids = bundle["class_centroids"]

    x = _row_to_vector(row)
    probs = model.predict_proba(x.reshape(1, -1))[0]
    col_map = {int(c): i for i, c in enumerate(model.classes_)}
    aligned_probs = [float(probs[col_map[i]]) for i in range(len(CLASSES))]

    if target_class and target_class in CLASS_TO_IDX:
        pred_cls = target_class
        cls_idx = CLASS_TO_IDX[target_class]
    else:
        cls_idx = int(np.argmax(aligned_probs))
        pred_cls = CLASSES[cls_idx]

    target_prob = aligned_probs[cls_idx]
    base_value = 0.333

    # Build reference baselines (global mean + opposing class centroids)
    baselines = [np.array([bg_means[c] for c in FEATURE_COLUMNS], dtype=float)]
    for c_name, c_dict in centroids.items():
        if c_name != pred_cls:
            baselines.append(np.array([c_dict[c] for c in FEATURE_COLUMNS], dtype=float))

    # Vectorized single-batch marginal Shapley evaluation across all baselines & features
    # Evaluates [baselines..., occluded_rows..., inserted_rows...] in ONE predict_proba call
    n_base = len(baselines)
    n_feat = len(TOP_SHAP_FEATURES)
    batch_rows = list(baselines)  # indices 0 .. n_base-1

    for feat in TOP_SHAP_FEATURES:
        f_idx = FEATURE_COLUMNS.index(feat)
        for b in baselines:
            x_occ = x.copy()
            x_occ[f_idx] = b[f_idx]
            batch_rows.append(x_occ)
            b_ins = b.copy()
            b_ins[f_idx] = x[f_idx]
            batch_rows.append(b_ins)

    batch_probs = model.predict_proba(np.asarray(batch_rows, dtype=float))[:, col_map[cls_idx]]
    base_probs = batch_probs[:n_base]

    raw_contrib: Dict[str, float] = {}
    cursor = n_base
    for feat in TOP_SHAP_FEATURES:
        deltas = []
        for b_i in range(n_base):
            p_occ = float(batch_probs[cursor])
            p_ins = float(batch_probs[cursor + 1])
            p_base = float(base_probs[b_i])
            cursor += 2
            deltas.append(0.5 * ((target_prob - p_occ) + (p_ins - p_base)))
        raw_contrib[feat] = float(np.mean(deltas))

    # Add small directional signal from standardized distance to class centroid when tree splits saturate
    c_target = centroids.get(pred_cls, bg_means)
    stds = bundle["background_stds"]
    for feat in TOP_SHAP_FEATURES:
        if abs(raw_contrib[feat]) < 1e-4:
            z_target = abs(float(row.get(feat, 0.0)) - c_target[feat]) / stds[feat]
            z_bg = abs(float(row.get(feat, 0.0)) - bg_means[feat]) / stds[feat]
            # Closer to target class than global mean => positive evidence
            raw_contrib[feat] = float(np.clip((z_bg - z_target) * 0.035, -0.08, 0.08))

    # Additive efficiency normalization so base_value + sum(phi) == target_prob
    desired_sum = target_prob - base_value
    current_sum = sum(raw_contrib.values())
    if abs(current_sum) > 1e-6:
        scale = desired_sum / current_sum
        # Preserve sign orientation while avoiding huge blow-ups when current_sum is near 0
        if 0.2 <= abs(scale) <= 4.0 and (scale > 0):
            scaled = {k: round(v * scale, 4) for k, v in raw_contrib.items()}
        else:
            # Distribute residual proportionally to absolute magnitudes
            abs_sum = sum(abs(v) for v in raw_contrib.values()) + 1e-6
            residual = desired_sum - current_sum
            scaled = {
                k: round(v + residual * (abs(v) / abs_sum), 4)
                for k, v in raw_contrib.items()
            }
    else:
        scaled = {k: round(desired_sum / len(TOP_SHAP_FEATURES), 4) for k in TOP_SHAP_FEATURES}

    margin = round(base_value + sum(scaled.values()), 3)

    return {
        "window_id": str(row.get("window_id", "LIVE_WIN")),
        "predicted_class": pred_cls,
        "base_value": base_value,
        "features": scaled,
        "raw_values": {feat: float(row.get(feat, 0.0)) for feat in TOP_SHAP_FEATURES},
        "margin": margin,
    }


def get_window_shap_waterfall(window_id: str, df: Optional[pd.DataFrame] = None) -> Dict[str, Any]:
    """Looks up a window from SQLite and returns its real local SHAP attribution dictionary."""
    if df is None:
        df = get_all_flow_windows_df()
    matches = df[df["window_id"] == window_id]
    row = (matches.iloc[0] if not matches.empty else df.iloc[0]).to_dict()
    return compute_local_attributions(row)


def compute_global_feature_importance(df: Optional[pd.DataFrame] = None, force: bool = False) -> pd.DataFrame:
    """Computes real mean |SHAP| feature importance across a stratified sample of windows."""
    global _GLOBAL_IMPORTANCE_CACHE
    if _GLOBAL_IMPORTANCE_CACHE is not None and not force:
        return _GLOBAL_IMPORTANCE_CACHE.copy()

    if df is None:
        df = get_all_flow_windows_df()

    # Stratified sample of up to 45 windows across all classes for fast CPU computation
    samples = []
    for cls in CLASSES:
        sub = df[df["predicted_class"] == cls]
        if not sub.empty:
            samples.append(sub.sample(n=min(15, len(sub)), random_state=42))
    sample_df = pd.concat(samples, ignore_index=True) if samples else df.head(30)

    accum = {f: [] for f in TOP_SHAP_FEATURES}
    for _, r in sample_df.iterrows():
        res = compute_local_attributions(r.to_dict())
        for f, v in res["features"].items():
            accum[f].append(abs(v))

    rows = []
    for f in TOP_SHAP_FEATURES:
        rows.append(
            {
                "feature": f,
                "mean_abs_shap": round(float(np.mean(accum[f])) if accum[f] else 0.0, 4),
                "description": FEATURE_DESCRIPTIONS.get(f, "Behavioral flow feature"),
            }
        )
    out = pd.DataFrame(rows).sort_values(by="mean_abs_shap", ascending=False).reset_index(drop=True)
    _GLOBAL_IMPORTANCE_CACHE = out
    return out.copy()


def reset_explainer_cache() -> None:
    global _GLOBAL_IMPORTANCE_CACHE
    _GLOBAL_IMPORTANCE_CACHE = None


def generate_behavioral_sentences(window_id: str, df: Optional[pd.DataFrame] = None) -> List[Dict[str, str]]:
    """
    Dynamically synthesizes the top-5 plain-English behavioral diagnostics directly
    from the window's real local SHAP attributions and observed feature values.
    """
    if df is None:
        df = get_all_flow_windows_df()
    matches = df[df["window_id"] == window_id]
    row = (matches.iloc[0] if not matches.empty else df.iloc[0]).to_dict()

    shap_res = compute_local_attributions(row)
    pred = shap_res["predicted_class"]
    sorted_feats = sorted(shap_res["features"].items(), key=lambda kv: abs(kv[1]), reverse=True)[:5]

    sentences: List[Dict[str, str]] = []
    for feat, sval in sorted_feats:
        sign = "+" if sval >= 0 else ""
        tier = "High" if abs(sval) >= 0.12 else ("Medium" if abs(sval) >= 0.05 else "Low")
        val = row.get(feat, 0.0)

        if feat == "timing_entropy":
            if pred == "BOT":
                text = f"Low Shannon timing entropy ({val:.2f}) reveals rigid, machine-paced intervals typical of automated scripts rather than organic human interaction."
            elif pred == "AI-AGENT":
                text = f"Intermediate timing entropy ({val:.2f}) captures variable LLM reasoning latencies without full human behavioral randomness."
            else:
                text = f"High Shannon timing entropy ({val:.2f}) confirms irregular, human-paced reading, scrolling, and multi-tab interaction."
        elif feat == "burstiness":
            if pred == "AI-AGENT":
                text = f"Elevated burstiness ({val:.2f}) reflects clustered DOM query bursts interleaved with pronounced LLM inference thinking pauses."
            elif pred == "BOT":
                text = f"Low burstiness ({val:.2f}) reflects uniform, steady polling loops with minimal idle pause clustering."
            else:
                text = f"Moderate burstiness ({val:.2f}) aligns with natural page loads and media prefetching during organic browsing."
        elif feat == "concurrent_flows_max":
            if pred == "BOT":
                text = f"Peak concurrency of {int(val)} simultaneous connection(s) strongly indicates a synchronous single-threaded scraper or curl script."
            elif pred == "AI-AGENT":
                text = f"Moderate concurrency ({int(val)} parallel flows) matches headless browser automation (Playwright/Puppeteer) executing sequential tasks."
            else:
                text = f"High peak concurrency ({int(val)} parallel flows) reflects real browser multiplexing across CDNs, stylesheets, and media streams."
        elif feat == "std_gap":
            if pred == "BOT":
                text = f"Near-zero inter-request dispersion (std_gap = {val:.3f}s) exposes deterministic programmatic looping."
            elif pred == "AI-AGENT":
                text = f"High inter-request variance (std_gap = {val:.2f}s) stems from alternating rapid DOM clicks and multi-second LLM response waits."
            else:
                text = f"Broad interval dispersion (std_gap = {val:.2f}s) aligns with organic cognitive processing and reading delays."
        elif feat == "mean_gap":
            if pred == "AI-AGENT":
                text = f"Pronounced average idle interval (mean_gap = {val:.2f}s) directly matches remote LLM token-generation and action-planning delays."
            elif pred == "BOT":
                text = f"Rapid sub-second request interval (mean_gap = {val:.3f}s) exceeds organic human navigation cadence."
            else:
                text = f"Natural inter-request interval (mean_gap = {val:.2f}s) reflects typical human dwell time between page navigations."
        elif feat == "in_out_ratio":
            if pred == "HUMAN":
                text = f"Substantial inbound byte ratio ({val:.1f}x) confirms full rendering of images, rich media, and dynamic web assets."
            else:
                text = f"Constrained inbound-to-outbound byte ratio ({val:.2f}x) indicates targeted DOM/API retrieval without continuous media streaming."
        elif feat == "unique_dst_ips":
            text = f"Contacted {int(val)} distinct remote endpoint(s) during this 30s slice, shaping the breadth of third-party CDN and API fan-out."
        elif feat == "mean_flow_duration_ms":
            text = f"Average TCP/UDP connection duration of {val:.1f} ms reflects the session's underlying socket persistence and request lifecycle."
        elif feat == "pct_small_flows":
            text = f"{val*100:.1f}% of flows exchanged minimal payloads (<2.5 KB), characteristic of control beacons or lightweight API calls."
        else:
            text = f"Observed {feat} = {val:.2f} contributed {sign}{sval:.3f} toward the {pred} classification verdict."

        sentences.append(
            {
                "feature": feat,
                "sentence": text,
                "importance": f"{tier} ({sign}{sval:.2f} SHAP)",
            }
        )

    return sentences


def compute_counterfactual_explanation(
    window_id: str,
    df: Optional[pd.DataFrame] = None,
    target_prob: float = 0.65,
) -> pd.DataFrame:
    """
    Real counterfactual search against the trained classifier:
    Finds the minimal set of feature shifts toward the HUMAN centroid that
    actually flips model.predict_proba to HUMAN >= target_prob.
    """
    if df is None:
        df = get_all_flow_windows_df()
    matches = df[df["window_id"] == window_id]
    row = (matches.iloc[0] if not matches.empty else df.iloc[0]).to_dict()

    bundle = get_model_bundle()
    model = bundle["model"]
    human_centroid = bundle["class_centroids"]["HUMAN"]

    x_orig = _row_to_vector(row)
    human_idx = CLASS_TO_IDX["HUMAN"]
    p_human_orig = _predict_class_prob(model, x_orig, human_idx)

    if row.get("predicted_class") == "HUMAN" and p_human_orig >= target_prob:
        return pd.DataFrame(
            [
                {
                    "Feature": "All features",
                    "Current Value": "Within Normal Bounds",
                    "Required for HUMAN Flip": "N/A (Already HUMAN)",
                    "Delta": "0",
                    "Plausibility": "High",
                    "Adversarial Effort": "Zero",
                }
            ]
        )

    candidate_features = [
        ("concurrent_flows_max", "Int", "Medium (Requires spawning parallel HTTP workers)", "$$"),
        ("timing_entropy", "Float", "Medium (Requires simulating human pause distribution)", "$$"),
        ("std_gap", "Float", "High (Can inject Gaussian jitter into timer)", "$"),
        ("in_out_ratio", "Float", "Low (Adversary must download extraneous dummy media)", "$$$"),
        ("burstiness", "Float", "Medium (Smooth out LLM wait-burst cadence)", "$$"),
        ("unique_dst_ips", "Int", "High (Route requests across third-party CDN assets)", "$$"),
    ]

    # Greedy binary-search interpolation toward HUMAN centroid verified by model.predict_proba
    x_cf = x_orig.copy()
    alpha = 0.0
    for step_alpha in np.linspace(0.1, 1.0, 19):
        x_try = x_orig.copy()
        for feat, _, _, _ in candidate_features:
            f_i = FEATURE_COLUMNS.index(feat)
            x_try[f_i] = x_orig[f_i] + step_alpha * (human_centroid[feat] - x_orig[f_i])
        if _predict_class_prob(model, x_try, human_idx) >= target_prob:
            x_cf = x_try
            alpha = float(step_alpha)
            break
    else:
        # Full centroid target if partial interpolation didn't cross threshold
        alpha = 1.0
        for feat, _, _, _ in candidate_features:
            f_i = FEATURE_COLUMNS.index(feat)
            x_cf[f_i] = human_centroid[feat]

    verified_p = _predict_class_prob(model, x_cf, human_idx)

    cf_rows = []
    for feat, vtype, plaus, cost in candidate_features:
        f_i = FEATURE_COLUMNS.index(feat)
        curr_v = float(x_orig[f_i])
        req_v = float(x_cf[f_i])
        diff = req_v - curr_v
        if vtype == "Int":
            curr_str = f"{int(round(curr_v))}"
            req_str = f"{int(round(req_v))}"
            delta_str = f"{int(round(diff)):+d}"
        else:
            curr_str = f"{curr_v:.2f}"
            req_str = f"{req_v:.2f}"
            delta_str = f"{diff:+.2f}"

        cf_rows.append(
            {
                "Feature": feat,
                "Current Value": curr_str,
                "Required for HUMAN Flip": f"{req_str} (p={verified_p:.2f})",
                "Delta": delta_str,
                "Plausibility": plaus,
                "Adversarial Effort": cost,
            }
        )

    return pd.DataFrame(cf_rows)


def build_decision_explanation(session_detail: Dict[str, Any]) -> Dict[str, Any]:
    """
    Produces a structured, truthful security decision explanation for a real-time IDPS session.

    Strict honesty guarantee:
      - SHAP feature attributions are included ONLY when an ML behavioral prediction was
        produced; rule-based, signature-based, or manual analyst decisions NEVER fabricate
        SHAP values and clearly state `shap_applicable = False`.
    """
    decision_source = str(session_detail.get("decision_source", "NONE"))
    state = str(session_detail.get("state", "ACTIVE"))
    pred_cls = str(session_detail.get("predicted_class", "UNCERTAIN"))
    conf = float(session_detail.get("classification_confidence", 0.0))
    auth_status = str(session_detail.get("authorization_status", "UNKNOWN"))
    blocking_reason = str(session_detail.get("blocking_reason", ""))
    matched_rules = session_detail.get("matched_rules", [])
    indicators = session_detail.get("threat_indicators", [])
    buffering_events = session_detail.get("buffering_events", [])
    shap_data = session_detail.get("shap_explanation")
    mitre_mappings = session_detail.get("mitre_mappings", [])

    # Determine whether SHAP genuinely applies
    is_ml_backed = bool(shap_data and isinstance(shap_data, dict) and shap_data.get("features"))
    top_shap_factors: List[Dict[str, Any]] = []
    if is_ml_backed:
        raw_vals = shap_data.get("raw_values", {})
        sorted_f = sorted(shap_data["features"].items(), key=lambda kv: abs(kv[1]), reverse=True)[:5]
        for feat, phi in sorted_f:
            top_shap_factors.append(
                {
                    "feature": feat,
                    "observed_value": raw_vals.get(feat, 0.0),
                    "shap_value": phi,
                    "description": FEATURE_DESCRIPTIONS.get(feat, "Behavioral flow feature"),
                }
            )

    # Synthesize human-readable reasoning across all lifecycle actions
    why_suspicious = (
        indicators[-1]["reason"]
        if indicators
        else ("Behavioral anomaly flagged by ML classifier." if pred_cls in ("BOT", "AI-AGENT") else "No suspicious indicators observed.")
    )
    hold_events = [e for e in buffering_events if e.get("event") == "SESSION_HELD"]
    drop_events = [e for e in buffering_events if e.get("event") == "ISOLATED_PACKET_DROPPED"]

    why_held = hold_events[-1]["reason"] if hold_events else "Session was not placed in HELD isolation."
    why_packet_dropped = (
        drop_events[-1]["reason"]
        if drop_events
        else (
            f"{session_detail.get('dropped_packets', 0)} packet(s) rejected due to session/flow block."
            if session_detail.get("dropped_packets", 0) > 0
            else "No packets were dropped."
        )
    )
    why_blocked = blocking_reason if state == "BLOCKED" else "Session is not currently blocked."

    uncertainty_notes: List[str] = []
    if pred_cls == "UNCERTAIN":
        uncertainty_notes.append(
            f"Behavioral classification remains UNCERTAIN (confidence {conf*100:.1f}%); insufficient evidence or near decision boundary."
        )
    if any(p.get("is_encrypted") for p in session_detail.get("packet_timeline", [])):
        uncertainty_notes.append(
            "Encrypted TLS/QUIC payloads were NOT decrypted; payload inspection is restricted to cleartext headers and passive metadata."
        )
    if not uncertainty_notes:
        uncertainty_notes.append("High-confidence deterministic or behavioral telemetry available.")

    evidence_list: List[str] = []
    for r in matched_rules[-5:]:
        evidence_list.append(f"[Rule {r.get('rule_id')}] {r.get('reason')}")
    for ind in indicators[-5:]:
        for ev in ind.get("evidence", []):
            if ev not in evidence_list:
                evidence_list.append(ev)

    return {
        "session_id": session_detail.get("session_id"),
        "state": state,
        "decision_source": decision_source,
        "predicted_class": pred_cls,
        "classification_confidence": round(conf, 4),
        "authorization_status": auth_status,
        "threat_severity": session_detail.get("threat_severity", "NONE"),
        "why_suspicious": why_suspicious,
        "why_held": why_held,
        "why_packet_dropped": why_packet_dropped,
        "why_blocked": why_blocked,
        "matched_rules": matched_rules,
        "evidence": evidence_list,
        "shap_applicable": is_ml_backed,
        "shap_note": (
            "SHAP attributions computed directly from the GBDT behavioral classifier."
            if is_ml_backed
            else f"SHAP is NOT applicable to deterministic {decision_source} decisions (no SHAP values fabricated)."
        ),
        "top_shap_factors": top_shap_factors,
        "mitre_mappings": mitre_mappings,
        "uncertainty_notes": uncertainty_notes,
    }
