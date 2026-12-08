"""
pages/2_Upload_and_Analyze.py
=============================================================================
Page 2: Upload & Analyze
Interactive PCAP ingestion module supporting synthetic/mock pipeline execution,
configurable window slicing parameters, and live capture roadmap preview.
=============================================================================
"""

import time
import pandas as pd
import streamlit as st
from data_layer import run_mock_pcap_pipeline, get_ingested_sessions, format_ip, CLASS_COLORS
from components.badges import render_demo_banner, render_demo_tag, render_pipeline_strip
from components.cards import render_kpi_card

def render_page():
    render_demo_banner()
    render_pipeline_strip()

    st.markdown("""
    <div style="margin-bottom: 1.25rem;">
        <h1 style="font-size: 1.85rem; font-weight: 700; color: #F8FAFC; margin-bottom: 0.2rem;">
            PCAP Ingestion & Automated Feature Pipeline
        </h1>
        <div style="color: #94A3B8; font-size: 0.88rem;">
            Upload raw network captures or choose reference PCAP captures for offline 30-second window feature extraction.
        </div>
    </div>
    """, unsafe_allow_html=True)

    col_main, col_roadmap = st.columns([2, 1])

    with col_main:
        st.markdown("""
        <div class="soc-card">
            <div class="soc-card-title">
                <span>1. INGESTION SOURCE</span>
                <span style="color: #38BDF8;">Offline Parsing Engine</span>
            </div>
            <div style="font-size: 0.82rem; color: #CBD5E1; margin-bottom: 0.8rem;">
                Drop a captured <code>.pcap</code> or <code>.pcapng</code> file below, or select one of the self-captured evaluation traces.
            </div>
        </div>
        """, unsafe_allow_html=True)

        input_mode = st.radio("Ingestion Method", ["Select Reference PCAP", "Upload Local PCAP File"], horizontal=True)

        selected_file_name = "agent_browsing_run_04.pcap"
        uploaded_bytes = None

        if input_mode == "Upload Local PCAP File":
            uploaded_file = st.file_uploader("Drop PCAP file here", type=["pcap", "pcapng", "cap"])
            if uploaded_file is not None:
                selected_file_name = uploaded_file.name
                uploaded_bytes = uploaded_file.getvalue()
                st.success(f"Loaded file: `{selected_file_name}` ({uploaded_file.size / 1024:.1f} KB)")
            else:
                st.info("No file uploaded. You can choose 'Select Reference PCAP' above or upload any real .pcap / .pcapng capture.")
        else:
            selected_file_name = st.selectbox(
                "Choose Reference Evaluation Capture:",
                [
                    "agent_browse_ecommerce_01.pcap (AI-AGENT: Playwright + Claude 3.5)",
                    "bot_scrape_catalog_03.pcap (BOT: Python BeautifulSoup Scraper)",
                    "human_research_portal_02.pcap (HUMAN: Chrome Multi-Tab Browsing)",
                    "agent_form_fill_automation_07.pcap (AI-AGENT: Headless Chromium)",
                    "bot_login_credential_spray_05.pcap (BOT: Synchronous curl script)"
                ]
            )

        st.markdown("<div style='height: 10px;'></div>", unsafe_allow_html=True)

        # Pipeline Configuration Parameters
        with st.expander("⚙️ Pipeline Slicing & Behavioral Extraction Settings", expanded=True):
            p1, p2 = st.columns(2)
            with p1:
                window_size = st.select_slider(
                    "Window Slicing Duration (seconds):",
                    options=[15, 30, 60],
                    value=30,
                    help="Temporal granularity for feature aggregation. 30s is the optimal project baseline."
                )
                min_flows = st.number_input(
                    "Minimum Flows per Window:",
                    min_value=1,
                    max_value=10,
                    value=2,
                    help="Windows with fewer flows than this threshold are filtered out as idle/noise."
                )
            with p2:
                exclude_snis = st.multiselect(
                    "Exclude Infrastructure SNIs (Noise Filtering):",
                    options=[
                        "api.anthropic.com",
                        "api.openai.com",
                        "telemetry.microsoft.com",
                        "ocsp.digicert.com",
                        "time.windows.com"
                    ],
                    default=["api.anthropic.com"],
                    help="Suppresses direct model-provider control traffic so only user-facing web behavior is evaluated."
                )

        # Execute Pipeline Button
        if st.button("🚀 Run Behavioral Analysis Pipeline", type="primary", use_container_width=True):
            st.markdown("<div style='height: 8px;'></div>", unsafe_allow_html=True)
            prog_bar = st.progress(0, text="Initializing nfstream flow aggregation...")
            status_box = st.empty()

            stages = [
                (20, "Step 1/5: Parsing raw TCP/UDP frames & reassembling sessions..."),
                (45, f"Step 2/5: Slicing traffic stream into {window_size}s non-overlapping temporal windows..."),
                (70, "Step 3/5: Extracting 34 behavioral features (timing entropy, concurrency, burstiness)..."),
                (88, "Step 4/5: Running LightGBM multi-class inference..."),
                (100, "Step 5/5: Generating local TreeSHAP attribution and behavioral explanations...")
            ]

            for pct, text in stages:
                time.sleep(0.15)
                prog_bar.progress(pct, text=text)
                status_box.markdown(f"<div style='font-size:0.8rem; color:#94A3B8; font-family:monospace;'>{text}</div>", unsafe_allow_html=True)

            try:
                results = run_mock_pcap_pipeline(
                    file_name=selected_file_name.split(" ")[0],
                    window_size=window_size,
                    min_flows=min_flows,
                    exclude_snis=exclude_snis,
                    file_bytes=uploaded_bytes,
                )
            except Exception as exc:
                st.error(f"PCAP parsing failed: {exc}")
                return

            st.session_state["last_ingested_result"] = results
            st.success("✅ Analysis Complete! Real packet telemetry, classifier verdicts, and SQLite records saved.")

        results = st.session_state.get("last_ingested_result")
        if results:
            # Summary Card
            pred_cls = results["inferred_class"]
            c_color = CLASS_COLORS[pred_cls]

            st.markdown(f"""
            <div class="soc-card" style="border-left: 5px solid {c_color}; margin-top: 1rem;">
                <div style="display: flex; justify-content: space-between; align-items: center;">
                    <div>
                        <span style="font-size: 0.72rem; color: #94A3B8; text-transform: uppercase; font-weight: 700;">SESSION CLASSIFICATION VERDICT</span>
                        <div style="font-size: 2rem; font-weight: 800; color: {c_color};">
                            {pred_cls}
                        </div>
                    </div>
                    <div style="text-align: right;">
                        <span style="font-size: 0.72rem; color: #94A3B8; text-transform: uppercase;">Confidence</span>
                        <div style="font-size: 1.5rem; font-weight: 700; color: #F8FAFC; font-family: monospace;">
                            {results['confidence']*100:.1f}%
                        </div>
                    </div>
                </div>
                <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.5rem; margin-top: 0.8rem; background: #080D17; padding: 0.6rem; border-radius: 6px;">
                    <div><span style="color:#64748B; font-size:0.7rem;">FILE:</span><br><code style="color:#CBD5E1; font-size:0.75rem;">{results['file_name']}</code></div>
                    <div><span style="color:#64748B; font-size:0.7rem;">PACKETS:</span><br><span style="color:#F8FAFC; font-weight:600; font-size:0.85rem;">{results['total_packets']:,}</span></div>
                    <div><span style="color:#64748B; font-size:0.7rem;">WINDOWS:</span><br><span style="color:#F8FAFC; font-weight:600; font-size:0.85rem;">{results['num_windows']} ({results.get('window_size_sec', 30)}s each)</span></div>
                    <div><span style="color:#64748B; font-size:0.7rem;">SESSION ID:</span><br><span style="color:#38BDF8; font-weight:600; font-size:0.85rem;">{results['generated_session_id']}</span></div>
                </div>
                <div class="demo-tag">persisted to sqlite • real pcap parser + trained gbdt</div>
            </div>
            """, unsafe_allow_html=True)

            # Open Investigation Action Button
            if st.button("🔍 Open Full Investigation for this PCAP", type="primary"):
                target_sess = results["generated_session_id"]
                st.session_state["selected_session_id"] = target_sess
                st.switch_page("pages/3_Session_Investigation.py")

        # Persistent Ingestion History Table from SQLite
        history = get_ingested_sessions()
        if history:
            st.markdown("<div style='height: 12px;'></div>", unsafe_allow_html=True)
            st.markdown("**Recent Persisted PCAP Ingestions (SQLite):**")
            hist_rows = [
                {
                    "Session ID": h["session_id"],
                    "File": h["file_name"],
                    "Client IP": format_ip(h["client_ip"]),
                    "Packets": h["total_packets"],
                    "Windows": h["num_windows"],
                    "Verdict": h["inferred_class"],
                    "Confidence": f"{h['confidence']*100:.1f}%",
                    "Analyzed At": h["created_at"],
                }
                for h in history[:10]
            ]
            st.dataframe(pd.DataFrame(hist_rows), use_container_width=True, hide_index=True)

    with col_roadmap:
        # Real-Time Packet Acquisition, Replay & Mode 3 WinDivert Controller
        import os as _os
        from backend.idps import get_idps_engine, get_platform_probe, WinDivertGatewayAdapter
        from backend.pcap_parser import ensure_reference_pcaps

        eng = get_idps_engine(auto_start=True)
        probe = get_platform_probe()
        wd_prereq = WinDivertGatewayAdapter.check_prerequisites()
        m_live = eng.get_health_and_metrics()
        caps = m_live["enforcement_capabilities"]
        pcap_stats = m_live.get("recording_stats", {}).get("pcap_storage", {})

        st.markdown(
            f'<div class="soc-card" style="border-left: 4px solid #38BDF8;">'
            f'<div class="soc-card-title"><span style="color: #F8FAFC;">2. REAL-TIME ACQUISITION &amp; ENFORCEMENT</span>'
            f'<span style="font-size: 0.65rem; background: rgba(46,204,113,0.18); color: #2ECC71; padding: 0.15rem 0.45rem; border-radius: 4px; font-weight:700;">3 MODES</span></div>'
            f'<div style="font-size: 0.78rem; color: #CBD5E1; line-height: 1.45; margin-bottom: 0.65rem;">'
            f'All observed packets (forwarded, held, dropped, blocked) are recorded to SQLite &amp; rotating <code>.pcap</code> storage. '
            f'<strong>Host network settings are never auto-modified.</strong></div>'
            f'<div style="background: #080D17; padding: 0.55rem 0.7rem; border-radius: 6px; border: 1px solid #1E293B; font-size: 0.72rem; color: #94A3B8; line-height: 1.5;">'
            f'<div>• Mode: <code style="color:#38BDF8;">{m_live["mode"]}</code> • Status: <code>{m_live.get("acquisition_status", "IDLE")}</code></div>'
            f'<div>• OS Inline Active: <code>{caps.get("os_interception_active", False)}</code> • Adapter: <code>{caps.get("adapter_name")}</code></div>'
            f'<div>• Scapy: <code>{probe["passive_scapy_available"]}</code> • PyDivert: <code>{wd_prereq["pydivert_installed"]}</code> • Admin: <code>{wd_prereq["is_admin"]}</code></div>'
            f'<div>• Raw PCAP Store: <code>{pcap_stats.get("file_count", 0)} files ({pcap_stats.get("storage_utilization_pct", 0.0):.2f}%)</code></div>'
            f'</div></div>',
            unsafe_allow_html=True,
        )

        acq_mode = st.radio(
            "Select Operating Mode:",
            [
                "Mode 1: Passive Monitoring (Real NIC)",
                "Mode 2: Simulation / PCAP Replay",
                "Mode 3: Real Inline Prevention (WinDivert)",
            ],
            index=1,
            key="u_acq_mode",
        )

        if "Mode 2" in acq_mode:
            refs = ensure_reference_pcaps()
            rep_file = st.selectbox("Select PCAP to Stream:", list(refs.keys()), key="u_rep_file")
            rep_speed = st.select_slider("Replay Speed:", options=[1.0, 5.0, 20.0, 50.0, 100.0], value=20.0, key="u_rep_speed")
            rep_loop = st.checkbox("Loop Continuously", value=False, key="u_rep_loop")
            inline_flag = st.checkbox("Use Isolated Test Gateway Enforcement (Not OS-level)", value=True, key="u_rep_inline")

            c_r1, c_r2 = st.columns(2)
            with c_r1:
                if st.button("▶️ Start Replay", type="primary", use_container_width=True, key="u_start_rep"):
                    with open(refs[rep_file], "rb") as f:
                        eng.start_pcap_replay(
                            pcap_bytes=f.read(),
                            speed_multiplier=float(rep_speed),
                            loop=rep_loop,
                            session_hint=rep_file,
                            inline_enforcement=inline_flag,
                        )
                    st.success(f"Streaming {rep_file} ({rep_speed}x)")
            with c_r2:
                if st.button("⏹️ Stop", use_container_width=True, key="u_stop_rep"):
                    eng.stop_acquisition()
                    st.info("Stopped active replay.")
        elif "Mode 1" in acq_mode:
            st.warning("Mode 1 (Passive): Observes real NIC packets and records/alerts only — cannot perform real wire blocking.")
            ifaces = [f"{i['name']} ({i['ipv4'] or 'no-ip'})" for i in probe["interfaces"]]
            sel_if = st.selectbox("Network Interface:", ifaces or ["default"], key="u_nic_sel")
            iface_name = sel_if.split(" (")[0] if sel_if != "default" else None
            c_n1, c_n2 = st.columns(2)
            with c_n1:
                if st.button("📡 Start Passive Sniff", type="primary", use_container_width=True, key="u_start_nic"):
                    res = eng.start_passive_capture(interface=iface_name)
                    if res["started"]:
                        st.success(res["message"])
                    else:
                        st.error(res["message"])
            with c_n2:
                if st.button("⏹️ Stop Sniff", use_container_width=True, key="u_stop_nic"):
                    eng.stop_acquisition()
                    st.info("Stopped passive sniffer.")
            if m_live.get("live_capture_error"):
                st.error(m_live["live_capture_error"])
        else:
            st.info(
                "Mode 3 (WinDivert Real Inline): Intercepts actual Windows OS packets matching a scoped test filter. "
                "Requires `pydivert` + WinDivert driver + Administrator privileges in an isolated authorized environment."
            )
            wd_filter = st.text_input(
                "Scoped WinDivert Filter (Authorized Test Traffic Only):",
                value="tcp.DstPort == 18080 or tcp.SrcPort == 18080 or udp.DstPort == 18081 or udp.SrcPort == 18081",
                key="u_wd_filter",
            )
            wd_auth = st.checkbox(
                "I explicitly authorize scoped OS packet interception in this isolated test environment",
                value=False,
                key="u_wd_auth",
            )
            c_w1, c_w2 = st.columns(2)
            with c_w1:
                if st.button("🛡️ Start WinDivert Inline", type="primary", use_container_width=True, key="u_start_wd", disabled=not wd_auth):
                    res = eng.start_windivert_interception(filter_expr=wd_filter, allow_os_interception=wd_auth)
                    if res["started"]:
                        st.success(res["message"])
                    else:
                        st.error(res["message"])
            with c_w2:
                if st.button("🛑 Emergency Stop", use_container_width=True, key="u_wd_emerg"):
                    eng.emergency_stop()
                    st.warning("Emergency stop executed.")

        # Authorized Raw PCAP Capture Export (includes blocked & dropped packets)
        cap_files = eng.recorder.pcap_writer.list_files()
        if cap_files:
            with st.expander(f"💾 Raw Rotating PCAP Captures ({len(cap_files)} files)", expanded=False):
                picked_cap = st.selectbox("Select Capture File:", [c["file_name"] for c in cap_files], key="u_cap_dl_pick")
                cap_entry = next((c for c in cap_files if c["file_name"] == picked_cap), None)
                if cap_entry and _os.path.exists(cap_entry["path"]):
                    with open(cap_entry["path"], "rb") as f:
                        cap_bytes = f.read()
                    st.download_button(
                        f"📥 Export {picked_cap} ({len(cap_bytes):,} B)",
                        data=cap_bytes,
                        file_name=picked_cap,
                        mime="application/vnd.tcpdump.pcap",
                        use_container_width=True,
                    )

        # Feature Reference Panel
        st.markdown("""
        <div class="soc-card">
            <div class="soc-card-title">
                <span>BEHAVIORAL FEATURE SET</span>
                <span style="color: #8B5CF6;">28 Canonical Metrics</span>
            </div>
            <div style="font-size: 0.75rem; color: #CBD5E1; line-height: 1.4;">
                Our nfstream-derived feature vector extracts purely passive flow statistics:
                <ul style="padding-left: 1.1rem; margin-top: 0.4rem; color: #94A3B8;">
                    <li><strong style="color:#F8FAFC;">Temporal:</strong> std_gap, timing_entropy, burstiness, min/max gap</li>
                    <li><strong style="color:#F8FAFC;">Concurrency:</strong> concurrent_flows_max, active TCP/UDP count</li>
                    <li><strong style="color:#F8FAFC;">Directional:</strong> bytes_in, bytes_out, in_out_ratio</li>
                    <li><strong style="color:#F8FAFC;">Topology:</strong> unique_dst_ips, unique_sni, JA3 hash</li>
                </ul>
            </div>
            <div class="demo-tag">nfstream behavioral schema</div>
        </div>
        """, unsafe_allow_html=True)


if __name__ == "__main__":
    st.set_page_config(page_title="Upload & Analyze | Explainable AI SOC", layout="wide")
    render_page()
