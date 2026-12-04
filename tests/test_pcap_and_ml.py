"""
Unit tests for the real offline SOC backend:
  - Pure-Python binary PCAP parser & behavioral feature extractor
  - Real GBDT classifier training, evaluation, and inference
  - Local SHAP attributions, plain-English diagnostics, and counterfactual flip search
  - Offline TF-IDF MITRE ATT&CK RAG engine
  - Adversarial evasion & Spearman explanation stability engine
"""

import os
import tempfile

import pytest

from backend.database import get_all_flow_windows_df, init_backend_db
from backend.evasion_engine import run_adversarial_evasion
from backend.explainer import (
    compute_counterfactual_explanation,
    compute_global_feature_importance,
    generate_behavioral_sentences,
    get_window_shap_waterfall,
)
from backend.ml_engine import (
    MODEL_ARTIFACT_PATH,
    get_evaluation_metrics,
    get_model_bundle,
    predict_feature_dicts,
    train_and_evaluate,
)
from backend.pcap_parser import (
    ensure_reference_pcaps,
    extract_behavioral_windows,
    generate_sample_pcap,
    parse_pcap_bytes,
)
from backend.rag_engine import query_offline_rag


def test_pcap_generation_parsing_and_feature_extraction():
    with tempfile.TemporaryDirectory() as tmpdir:
        for profile in ["HUMAN", "BOT", "AI-AGENT"]:
            pcap_path = os.path.join(tmpdir, f"test_{profile.lower()}.pcap")
            generate_sample_pcap(profile=profile, output_path=pcap_path, num_windows=3, seed=77)
            assert os.path.exists(pcap_path)

            with open(pcap_path, "rb") as f:
                raw = f.read()

            pkts = parse_pcap_bytes(raw)
            assert len(pkts) > 10
            # Verify TLS ClientHello SNI extraction worked passively
            assert any(p.sni is not None for p in pkts)

            windows, summary = extract_behavioral_windows(
                packets=pkts,
                source_file=f"test_{profile.lower()}.pcap",
                session_id=f"SES-TST-{profile[:3]}",
                window_size=30,
                min_flows=1,
            )
            assert len(windows) >= 2
            assert summary["total_packets"] == len(pkts)
            for w in windows:
                assert w["timing_entropy"] >= 0.0
                assert -1.0 <= w["burstiness"] <= 1.0
                assert w["concurrent_flows_max"] >= 1
                assert w["unique_sni"] >= 1


def test_reference_pcaps_created():
    refs = ensure_reference_pcaps()
    assert len(refs) == 5
    for fname, fpath in refs.items():
        assert os.path.exists(fpath)
        assert os.path.getsize(fpath) > 500


def test_ml_training_evaluation_and_inference():
    init_backend_db()
    df = get_all_flow_windows_df()
    assert len(df) >= 600

    bundle = get_model_bundle()
    assert os.path.exists(MODEL_ARTIFACT_PATH)
    assert "model" in bundle

    metrics = get_evaluation_metrics()
    assert metrics["session_accuracy"] >= 0.90
    assert metrics["macro_f1"] >= 0.90
    assert metrics["confusion_matrix"].shape == (3, 3)
    assert metrics["roc"]["auc_bot"] >= 0.95
    assert metrics["latency_ms"] >= 0.0

    # Inference on real rows
    sample_dicts = df.head(5).to_dict(orient="records")
    scored = predict_feature_dicts(sample_dicts)
    assert len(scored) == 5
    for s in scored:
        assert s["predicted_class"] in ["HUMAN", "BOT", "AI-AGENT"]
        assert abs((s["prob_human"] + s["prob_bot"] + s["prob_agent"]) - 1.0) < 0.01


def test_explainer_waterfall_sentences_and_counterfactuals():
    df = get_all_flow_windows_df()
    bot_win = df[df["predicted_class"] == "BOT"]["window_id"].iloc[0]

    wf = get_window_shap_waterfall(bot_win, df=df)
    assert wf["window_id"] == bot_win
    assert len(wf["features"]) == 10
    assert abs((wf["base_value"] + sum(wf["features"].values())) - wf["margin"]) < 0.01

    sents = generate_behavioral_sentences(bot_win, df=df)
    assert len(sents) == 5
    assert all("sentence" in s and "importance" in s for s in sents)

    cf = compute_counterfactual_explanation(bot_win, df=df)
    assert len(cf) >= 4
    assert "Required for HUMAN Flip" in cf.columns

    glob = compute_global_feature_importance(df=df)
    assert len(glob) == 10
    assert glob["mean_abs_shap"].iloc[0] >= glob["mean_abs_shap"].iloc[-1]


def test_evasion_engine_real_model():
    res = run_adversarial_evasion(jitter_strength=0.45, header_shuffle=True, shap_guided=0.50)
    assert res["before"]["verdict"] in ["HUMAN", "BOT", "AI-AGENT"]
    assert res["after"]["verdict"] in ["HUMAN", "BOT", "AI-AGENT"]
    assert 0.0 <= res["explanation_stability"] <= 1.0
    assert len(res["strengths"]) == 11
    assert len(res["classifier_accuracy_curve"]) == 11
    assert len(res["explanation_stability_curve"]) == 11


def test_offline_rag_engine():
    res = query_offline_rag("Why is this an AI agent and not a bot?", session_context="SES-AI--01")
    assert res["grounded"] is True
    assert res["mitre_id"].startswith("T")
    assert "SES-AI--01" in res["answer"]
    assert len(res["evidence_features"]) == 3
