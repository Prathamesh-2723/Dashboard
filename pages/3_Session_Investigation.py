"""
pages/3_Session_Investigation.py
=============================================================================
Page 3: Session Investigation (Core Investigation Page)
Detailed forensic drill-down into individual network capture sessions.
Shows verdict card, probability bars, per-window prediction strip,
traffic bandwidth timeline, and window-level feature snapshot.
=============================================================================
"""

import time
import streamlit as st
import pandas as pd
import plotly.graph_objects as go
from data_layer import get_dataset, get_session_summaries, format_ip, log_audit_event, CLASS_COLORS
from backend.idps import get_idps_engine
from backend.explainer import build_decision_explanation
from components.badges import (
    render_demo_banner,
    render_demo_tag,
    render_pipeline_strip,
    render_class_badge,
    render_role_badge,
    render_privacy_status_chip,
    render_session_state_badge,
)
from components.cards import render_verdict_card, render_kpi_card
from components.charts import (
    plot_window_prediction_strip,
    plot_traffic_bandwidth_timeline,
    plot_feature_comparison_radar_or_bar,
    apply_soc_theme,
)


def _render_live_session_investigation(curr_role: str):
    """Deep-dive live session forensic inspector for real-time IDPS sessions."""
    eng = get_idps_engine(auto_start=True)
    sessions = eng.session_manager.list_sessions()
    if not sessions:
        st.info("No active/recorded live IDPS sessions yet. Start a PCAP replay or test burst in **Command Center** or **Upload & Analyze**.")
        return

    s_ids = [s.session_id for s in sessions]
    default_live = st.session_state.get("selected_live_session_id", s_ids[0])
    idx = s_ids.index(default_live) if default_live in s_ids else 0

    col_sel, col_act = st.columns([3, 2])
    with col_sel:
        chosen_sid = st.selectbox("Select Active / Live IDPS Session:", options=s_ids, index=idx, key="live_inv_picker")
        st.session_state["selected_live_session_id"] = chosen_sid
        st.session_state["selected_session_id"] = chosen_sid

    sess = eng.session_manager.get_session(chosen_sid)
    if sess is None:
        st.warning("Session no longer available.")
        return
    detail = sess.to_detail_dict()
    flows = [f.to_dict() for f in eng.session_manager.get_session_flows(chosen_sid)]
    explanation = build_decision_explanation(detail)
    operator_name = st.session_state.get("user_name", "SOC Analyst")

    with col_act:
        st.markdown("<div style='font-size:0.75rem; color:#94A3B8; margin-bottom:0.25rem;'>Authorized Analyst Enforcement Actions:</div>", unsafe_allow_html=True)
        b1, b2 = st.columns(2)
        with b1:
            if st.button("🚫 Block Session", key="live_btn_block", use_container_width=True, type="primary"):
                eng.manual_block_session(chosen_sid, reason="Manual SOC analyst intervention from Session Investigation", actor=operator_name)
                st.toast(f"Session {chosen_sid} transitioned to BLOCKED.")
                st.rerun()
        with b2:
            if st.button("🔓 Lift Restriction", key="live_btn_unblock", use_container_width=True):
                res = eng.manual_unblock_session(chosen_sid, actor=operator_name, note="Analyst cleared session restriction")
                st.info(res["tcp_notice"])
                st.rerun()

    # Header Verdict & Packet Accounting Card
    st.markdown(
        f'<div class="soc-card" role="region" aria-label="Live Session Summary">'
        f'<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem; margin-bottom:0.75rem;">'
        f'<div><code style="color:#38BDF8; font-size:1rem; font-weight:700;">{detail["session_id"]}</code>'
        f'<span style="color:#94A3B8; font-size:0.82rem; margin-left:0.5rem;">Client: <code>{format_ip(detail["client_ip"], role=curr_role)}</code></span></div>'
        f'<div style="display:flex; gap:0.5rem; align-items:center; flex-wrap:wrap;">'
        f'{render_session_state_badge(detail["state"])}{render_class_badge(detail["predicted_class"], detail["classification_confidence"])}'
        f'</div></div>'
        f'<div class="idps-metric-grid">'
        f'<div class="idps-metric-tile"><div class="idps-metric-label">Observed Packets</div><div class="idps-metric-value idps-tabular">{detail["total_packets"]:,}</div><div class="idps-metric-sub">In: {detail["in_packets"]} • Out: {detail["out_packets"]}</div></div>'
        f'<div class="idps-metric-tile"><div class="idps-metric-label">Forwarded / Released</div><div class="idps-metric-value idps-tabular" style="color:#2ECC71;">{detail["forwarded_packets"]:,}</div><div class="idps-metric-sub">Released from buffer: {detail["released_packets"]:,}</div></div>'
        f'<div class="idps-metric-tile"><div class="idps-metric-label">Buffered / Held</div><div class="idps-metric-value idps-tabular" style="color:#FB923C;">{detail["buffered_packets"]:,}</div><div class="idps-metric-sub">Currently in buffer: {detail["current_buffered_packets"]:,}</div></div>'
        f'<div class="idps-metric-tile"><div class="idps-metric-label">Dropped / Rejected</div><div class="idps-metric-value idps-tabular" style="color:#F43F5E;">{detail["dropped_packets"]:,}</div><div class="idps-metric-sub">Severity: {detail["threat_severity"]} • Auth: {detail["authorization_status"]}</div></div>'
        f'</div></div>',
        unsafe_allow_html=True,
    )

    # Structured Decision Explainability Card (SHAP ONLY for ML; never fabricated for Rules/Signatures)
    st.markdown(
        f'<div class="soc-card" style="border-left: 4px solid #8B5CF6;">'
        f'<div class="soc-card-title"><span>EXPLAINABLE DECISION AUDIT</span><span style="color:#C4B5FD;">Origin: {explanation["decision_source"]}</span></div>'
        f'<div style="font-size:0.84rem; color:#CBD5E1; line-height:1.65;">'
        f'<div>• <strong>Why Suspicious:</strong> {explanation["why_suspicious"]}</div>'
        f'<div>• <strong>Why Held:</strong> {explanation["why_held"]}</div>'
        f'<div>• <strong>Why Packet Dropped:</strong> {explanation["why_packet_dropped"]}</div>'
        f'<div>• <strong>Why Session Blocked:</strong> {explanation["why_blocked"]}</div>'
        f'<div>• <strong>SHAP Applicability:</strong> {explanation["shap_note"]}</div>'
        f'<div>• <strong>Uncertainty / Visibility Notes:</strong> {"; ".join(explanation["uncertainty_notes"])}</div>'
        f'</div></div>',
        unsafe_allow_html=True,
    )

    if explanation["shap_applicable"] and explanation["top_shap_factors"]:
        st.markdown("**Top Behavioral SHAP Attributions (ML Prediction):**")
        st.dataframe(pd.DataFrame(explanation["top_shap_factors"]), use_container_width=True, hide_index=True)

    # Tabs for Deep Live Inspection
    lt1, lt2, lt3, lt4, lt5 = st.tabs([
        "📦 Packet Timeline",
        "🔀 Flow Relationships",
        "📈 Behavioral & Probability History",
        "🔄 State Transitions & Buffer Events",
        "🛡️ Matched Rules & Threat Evidence",
    ])

    with lt1:
        tl = detail.get("packet_timeline", [])
        if tl:
            pkt_rows = []
            for p in reversed(tl[-150:]):
                pkt_rows.append(
                    {
                        "Time": time.strftime("%H:%M:%S", time.localtime(p["timestamp"])),
                        "Packet ID": p["packet_id"],
                        "Source": f"{format_ip(p['src_ip'], role=curr_role)}:{p['src_port']}",
                        "Destination": f"{p['dst_ip']}:{p['dst_port']}",
                        "Proto": p["protocol"],
                        "Flags": p["tcp_flags"] or "—",
                        "Len": p["length"],
                        "SNI": p["sni"] or "—",
                        "Encrypted": "Yes" if p["is_encrypted"] else "No",
                        "Disposition": p["disposition"],
                        "Reason / Note": p.get("disposition_reason") or p.get("note", ""),
                    }
                )
            st.dataframe(pd.DataFrame(pkt_rows), use_container_width=True, hide_index=True)
        else:
            st.caption("No packets recorded yet.")

    with lt2:
        if flows:
            f_rows = [
                {
                    "Flow ID": f["flow_id"],
                    "Client": f"{format_ip(f['client_ip'], role=curr_role)}:{f['client_port']}",
                    "Server": f"{f['server_ip']}:{f['server_port']}",
                    "Proto": f["protocol"],
                    "SNI": f["sni"] or "—",
                    "State": f["state"],
                    "Packets": f["packet_count"],
                    "Forwarded": f["forwarded_packets"],
                    "Dropped": f["dropped_packets"],
                    "Bytes (In/Out)": f"{f['in_bytes']:,} / {f['out_bytes']:,}",
                }
                for f in flows
            ]
            st.dataframe(pd.DataFrame(f_rows), use_container_width=True, hide_index=True)
        else:
            st.caption("No flows registered.")

    with lt3:
        c_hist = detail.get("classification_history", [])
        f_hist = detail.get("feature_history", [])
        if c_hist:
            cdf = pd.DataFrame(c_hist)
            fig_p = go.Figure()
            for col_k, label, clr in [
                ("prob_human", "HUMAN", "#2ECC71"),
                ("prob_bot", "BOT", "#F5A623"),
                ("prob_agent", "AI-AGENT", "#8B5CF6"),
            ]:
                fig_p.add_trace(go.Scatter(x=list(range(len(cdf))), y=cdf[col_k], mode="lines+markers", name=label, line=dict(color=clr, width=2)))
            st.plotly_chart(apply_soc_theme(fig_p, "Classification Probability History"), use_container_width=True, config={"displayModeBar": False})
        if f_hist:
            st.markdown("**Behavioral Feature Window Evolution:**")
            st.dataframe(pd.DataFrame(f_hist), use_container_width=True, hide_index=True)
        if not c_hist and not f_hist:
            st.info("Behavioral ML evaluation has not yet produced a completed window for this session.")

    with lt4:
        col_st, col_bf = st.columns(2)
        with col_st:
            st.markdown("**Session State Transitions:**")
            st_hist = detail.get("state_history", [])
            if st_hist:
                st.dataframe(pd.DataFrame(st_hist), use_container_width=True, hide_index=True)
        with col_bf:
            st.markdown("**Buffering / Hold / Drop Events:**")
            bf_hist = detail.get("buffering_events", [])
            if bf_hist:
                st.dataframe(pd.DataFrame(bf_hist), use_container_width=True, hide_index=True)
            else:
                st.caption("No session hold or buffering events triggered.")

    with lt5:
        if detail.get("matched_rules"):
            st.markdown("**Matched Deterministic Security Rules:**")
            st.dataframe(pd.DataFrame(detail["matched_rules"]), use_container_width=True, hide_index=True)
        if detail.get("threat_indicators"):
            st.markdown("**Detected Threat Indicators & Evidence:**")
            st.dataframe(pd.DataFrame(detail["threat_indicators"]), use_container_width=True, hide_index=True)
        if detail.get("mitre_mappings"):
            st.markdown("**MITRE ATT&CK Mappings:**")
            st.dataframe(pd.DataFrame(detail["mitre_mappings"]), use_container_width=True, hide_index=True)
        if not detail.get("matched_rules") and not detail.get("threat_indicators"):
            st.success("No malicious rules or threat indicators matched for this session.")


def _render_packet_investigation_view(curr_role: str):
    """Inspect ALL recorded packet observations (allowed, held, released, dropped, blocked, malformed) + lifecycle history."""
    from backend.database import get_packet_metadata_db, get_packet_lifecycle_db

    st.markdown(
        '<div class="soc-card"><div class="soc-card-title"><span>MANDATORY PACKET OBSERVATION &amp; LIFECYCLE INSPECTOR</span>'
        '<span style="color:#38BDF8;">Includes Forwarded, Held, Dropped &amp; Blocked Traffic</span></div></div>',
        unsafe_allow_html=True,
    )

    fc1, fc2, fc3, fc4 = st.columns(4)
    with fc1:
        f_outcome = st.selectbox(
            "Final Outcome:",
            ["ALL", "FORWARDED", "RELEASED", "HELD", "DROPPED", "REJECTED_BLOCKED", "PASSIVE_ALERT_ONLY", "FORWARD_FAILED", "OBSERVED"],
            key="pkt_f_outcome",
        )
    with fc2:
        f_parse = st.selectbox("Parsing Status:", ["ALL", "PARSED", "MALFORMED", "DECODE_FAILED"], key="pkt_f_parse")
    with fc3:
        f_proto = st.selectbox("Protocol:", ["ALL", "TCP", "UDP", "ICMP"], key="pkt_f_proto")
    with fc4:
        f_sess = st.text_input("Filter Session ID:", placeholder="SES-RT-...", key="pkt_f_sess")

    fc5, fc6, fc7, fc8 = st.columns(4)
    with fc5:
        f_flow = st.text_input("Filter Flow ID:", placeholder="FLW-...", key="pkt_f_flow")
    with fc6:
        f_src = st.text_input("Filter Source IP:", placeholder="203.0.113.", key="pkt_f_src")
    with fc7:
        f_dst = st.text_input("Filter Destination IP:", placeholder="198.51.100.", key="pkt_f_dst")
    with fc8:
        f_rule = st.text_input("Filter Matched Rule ID:", placeholder="RULE-001", key="pkt_f_rule")

    pkts = get_packet_metadata_db(
        session_id=f_sess.strip() or None,
        flow_id=f_flow.strip() or None,
        disposition=None if f_outcome == "ALL" else f_outcome,
        src_ip=f_src.strip() or None,
        dst_ip=f_dst.strip() or None,
        protocol=f_proto,
        matched_rule_id=f_rule.strip() or None,
        parsing_status=f_parse,
        limit=250,
    )

    if not pkts:
        st.info("No recorded packet observations match the current filters.")
        return

    rows = [
        {
            "Observation ID": p["observation_id"],
            "Time": time.strftime("%H:%M:%S", time.localtime(p["timestamp"])) if p["timestamp"] else "",
            "Mode": p["operating_mode"],
            "Source": f"{format_ip(p['src_ip'], role=curr_role)}:{p['src_port']}",
            "Destination": f"{p['dst_ip']}:{p['dst_port']}",
            "Proto": p["protocol"],
            "Len": p["length"],
            "Parse": p["parsing_status"],
            "Initial": p["initial_inspection_result"],
            "Final Outcome": p["final_outcome"],
            "Rule": p["matched_rule_id"] or "—",
            "Latency (ms)": p["processing_latency_ms"],
            "Hold (ms)": p["hold_duration_ms"],
            "Raw PCAP": f"{p['raw_pcap_file']}@{p['raw_pcap_offset']}" if p["raw_pcap_file"] else "—",
            "Session ID": p["session_id"],
        }
        for p in pkts
    ]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    sel_obs = st.selectbox("Inspect Append-Only Lifecycle History for Observation ID:", [p["observation_id"] for p in pkts], key="pkt_sel_obs")
    events = get_packet_lifecycle_db(sel_obs)
    if events:
        st.markdown(f"**Lifecycle Transition History (`{sel_obs}`):**")
        lc_rows = [
            {
                "Timestamp": time.strftime("%H:%M:%S", time.localtime(e["timestamp"])) + f".{int((e['timestamp']%1)*1000):03d}",
                "State": e["event_state"],
                "Actor": e["actor"],
                "Reason": e["reason"],
            }
            for e in events
        ]
        st.dataframe(pd.DataFrame(lc_rows), use_container_width=True, hide_index=True)


def render_page():
    render_demo_banner()
    render_pipeline_strip()

    curr_role = st.session_state.get("user_role", "analyst")
    is_masking = st.session_state.get("privacy_masking_enabled", True)

    df = get_dataset()
    sessions_df = get_session_summaries()

    # Session Selector
    st.markdown(
        f'<div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 0.8rem;">'
        f'<div><h1 style="font-size: 1.85rem; font-weight: 700; color: #F8FAFC; margin-bottom: 0.2rem;">Session Forensic Investigation</h1>'
        f'<div style="color: #94A3B8; font-size: 0.88rem;">Inspect live stateful IDPS sessions or historical 30-second PCAP behavioral windows.</div></div>'
        f'<div style="display: flex; align-items: center; gap: 0.5rem; margin-top: 0.4rem;">'
        f'{render_role_badge(curr_role)}{render_privacy_status_chip(masked=(curr_role=="analyst" and is_masking))}'
        f'</div></div>',
        unsafe_allow_html=True,
    )

    default_mode = st.session_state.get("investigation_source_mode", "Historical PCAP Session")
    mode_opts = ["Live Real-Time IDPS Session", "Packet Investigation View (All Recorded)", "Historical PCAP Session"]
    inv_mode = st.radio(
        "Investigation Source:",
        mode_opts,
        index=mode_opts.index(default_mode) if default_mode in mode_opts else 2,
        horizontal=True,
        key="inv_source_radio",
    )
    st.session_state["investigation_source_mode"] = inv_mode

    if inv_mode == "Live Real-Time IDPS Session":
        _render_live_session_investigation(curr_role)
        return
    if inv_mode == "Packet Investigation View (All Recorded)":
        _render_packet_investigation_view(curr_role)
        return

    # Manage active session state
    session_list = sessions_df["session_id"].tolist()
    default_idx = 0
    if "selected_session_id" in st.session_state and st.session_state["selected_session_id"] in session_list:
        default_idx = session_list.index(st.session_state["selected_session_id"])

    col_pick, col_quick = st.columns([3, 2])
    with col_pick:
        selected_session = st.selectbox(
            "Select Target Capture Session:",
            options=session_list,
            index=default_idx,
            key="session_inv_picker",
            help="Choose a session to analyze its temporal windows and flow telemetry."
        )
        st.session_state["selected_session_id"] = selected_session

    with col_quick:
        # Filter buttons to quickly find interesting sessions
        st.markdown("<div style='font-size:0.75rem; color:#94A3B8; margin-bottom:0.25rem;'>Quick Filter Archetypes:</div>", unsafe_allow_html=True)
        q1, q2, q3, q4 = st.columns(4)
        with q1:
            if st.button("AI-Agent", use_container_width=True):
                st.session_state["selected_session_id"] = "SES-AI--01"
                st.rerun()
        with q2:
            if st.button("Bot", use_container_width=True):
                st.session_state["selected_session_id"] = "SES-BOT-01"
                st.rerun()
        with q3:
            if st.button("Human", use_container_width=True):
                st.session_state["selected_session_id"] = "SES-HUM-01"
                st.rerun()
        with q4:
            if st.button("⚠️ Uncertain", use_container_width=True, help="Loads a session near the decision boundary"):
                # SES-HUM-01 contains uncertain windows 2 & 3
                st.session_state["selected_session_id"] = "SES-HUM-01"
                st.rerun()

    # Extract session metadata and windows
    sess_summary = sessions_df[sessions_df["session_id"] == selected_session].iloc[0]
    session_windows = df[df["session_id"] == selected_session].sort_values(by="window_idx").copy()

    # Top Verdict Card & Overview Metadata
    col_verdict, col_meta = st.columns([5, 4])
    with col_verdict:
        probs = {
            "HUMAN": sess_summary["prob_human"],
            "BOT": sess_summary["prob_bot"],
            "AI-AGENT": sess_summary["prob_agent"]
        }
        render_verdict_card(
            predicted_class=sess_summary["predicted_class"],
            probabilities=probs,
            confidence=sess_summary["confidence"],
            is_uncertain=bool(sess_summary["is_uncertain"])
        )

    with col_meta:
        st.markdown(f"""
        <div class="soc-card" style="height: 100%;">
            <div class="soc-card-title">
                <span>SESSION CAPTURE TELEMETRY</span>
                <span style="font-family: monospace; color: #38BDF8;">{sess_summary['session_id']}</span>
            </div>
            <div style="font-size: 0.82rem; line-height: 1.8; color: #CBD5E1;">
                <div><strong>Source File:</strong> <code>{sess_summary['source_file']}</code></div>
                <div><strong>Target Endpoint:</strong> <code>{format_ip(sess_summary['client_ip'])}</code></div>
                <div><strong>Total Windows:</strong> {sess_summary['num_windows']} (5.0 min duration)</div>
                <div><strong>Total Data Exchanged:</strong> {sess_summary['total_bytes'] / (1024*1024):.2f} MB</div>
                <div><strong>Ground Truth Label:</strong> {sess_summary['true_class']}</div>
                <div><strong>Average Concurrency:</strong> {sess_summary['avg_concurrency']} parallel flows</div>
                <div><strong>Average Timing Entropy:</strong> {sess_summary['avg_entropy']}</div>
            </div>
            <div class="demo-tag" style="margin-top: 0.8rem;">session metadata log</div>
        </div>
        """, unsafe_allow_html=True)
        st.page_link("pages/12_Threat_Topology_3D.py", label="Inspect in 3D Threat Graph →", icon="🌐")

    st.markdown("<div style='height: 10px;'></div>", unsafe_allow_html=True)

    # Per-Window Prediction Strip
    st.markdown("""
    <h3 style="font-size: 1.15rem; font-weight: 700; color: #F8FAFC; margin-bottom: 0.2rem;">
        Per-Window Prediction Timeline
    </h3>
    <div style="color: #94A3B8; font-size: 0.8rem; margin-bottom: 0.6rem;">
        Each colored block represents a continuous 30-second window. Grey blocks denote windows flagged as Uncertain.
    </div>
    """, unsafe_allow_html=True)

    st.plotly_chart(plot_window_prediction_strip(session_windows), use_container_width=True, config={"displayModeBar": False})
    render_demo_tag()

    # Window Selector for Deep Dive
    st.markdown("<div style='height: 10px;'></div>", unsafe_allow_html=True)
    window_options = session_windows["window_id"].tolist()
    w_labels = [f"Window #{r['window_idx']} ({r['window_idx']*30}-{(r['window_idx']+1)*30}s) — Verdict: {r['predicted_class']} ({r['confidence']*100:.1f}%) {'[UNCERTAIN]' if r['is_uncertain'] else ''}" for _, r in session_windows.iterrows()]

    selected_w_idx = st.selectbox(
        "Select Window to Inspect Detailed Feature Vector:",
        range(len(window_options)),
        format_func=lambda i: w_labels[i],
        key="selected_window_picker"
    )
    active_window = session_windows.iloc[selected_w_idx]
    st.session_state["selected_window_id"] = active_window["window_id"]

    # Visualizations Row: Traffic Timeline & Feature Comparison
    col_traffic, col_feats = st.columns([1, 1])

    with col_traffic:
        st.plotly_chart(plot_traffic_bandwidth_timeline(session_windows), use_container_width=True, config={"displayModeBar": False})
        render_demo_tag()

    with col_feats:
        class_averages = df.groupby("class")[["concurrent_flows_max", "timing_entropy", "burstiness", "in_out_ratio", "std_gap"]].mean()
        st.plotly_chart(
            plot_feature_comparison_radar_or_bar(active_window, class_averages),
            use_container_width=True,
            config={"displayModeBar": False}
        )
        render_demo_tag()

    st.markdown("<div style='height: 12px;'></div>", unsafe_allow_html=True)

    # Detailed Flow Features for Active Window
    with st.expander(f"📋 Raw Feature Vector for {active_window['window_id']}", expanded=True):
        f_cols = st.columns(4)
        with f_cols[0]:
            st.metric("Max Concurrent Flows", active_window["concurrent_flows_max"], help="Peak parallel TCP/UDP connections")
            st.metric("Timing Entropy", f"{active_window['timing_entropy']:.3f}", help="Shannon entropy of inter-request delays")
            st.metric("Burstiness Metric", f"{active_window['burstiness']:.3f}", help="Temporal variance normalized by mean")
        with f_cols[1]:
            st.metric("In/Out Byte Ratio", f"{active_window['in_out_ratio']:.2f}x", help="Ratio of inbound bytes to outbound bytes")
            st.metric("Mean Gap Duration", f"{active_window['mean_gap']:.3f} s", help="Average idle time between bursts")
            st.metric("Std Dev of Gap", f"{active_window['std_gap']:.3f} s", help="Jitter/variance of inter-request gaps")
        with f_cols[2]:
            st.metric("Unique Destination IPs", active_window["unique_dst_ips"], help="Count of distinct remote servers")
            st.metric("Unique SNIs", active_window["unique_sni"], help="Distinct TLS server name indications")
            st.metric("Flow Duration Mean", f"{active_window['mean_flow_duration_ms']:.1f} ms", help="Average flow lifetime")
        with f_cols[3]:
            st.metric("Total Flows", active_window["num_flows"], help="Number of flows in this 30s slice")
            st.metric("Total Bytes", f"{active_window['total_bytes'] / 1024:.1f} KB", help="Total payload exchange")
            st.metric("TLS Flow %", f"{active_window['pct_tls']*100:.1f}%", help="Percentage of encrypted TLS traffic")
        render_demo_tag()

    # Link to Explainability Page
    c_btn1, c_btn2, _ = st.columns([2, 2, 3])
    with c_btn1:
        if st.button("🔬 View SHAP Explainability for this Window", type="primary", use_container_width=True):
            st.info("Window bound. Navigate to **Explainability** in sidebar.")
    with c_btn2:
        if st.button("💬 Ask Analyst Assistant about this Session", use_container_width=True):
            st.info("Session bound. Navigate to **Ask the Analyst** in sidebar.")


if __name__ == "__main__":
    st.set_page_config(page_title="Session Investigation | Explainable AI SOC", layout="wide")
    render_page()
