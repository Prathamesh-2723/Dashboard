"""
pages/11_Admin_Console.py
=============================================================================
Page 11: SOC Administration & Security Governance Console
Dedicated administrative control plane for SOC Leads and ML Engineers.
Includes:
- Dynamic detection threshold tuning & sensitivity impact analysis
- Role-Based Access Control (RBAC) permissions matrix
- Live SOC security audit logging & export
- Offline model retraining & concept drift monitor
- Privacy compliance & IP anonymization policy toggle
=============================================================================
"""

import time
import streamlit as st
import pandas as pd
import numpy as np
import plotly.graph_objects as go
from data_layer import (
    get_dataset,
    get_session_summaries,
    get_uncertainty_threshold,
    set_uncertainty_threshold,
    get_privacy_masking_enabled,
    set_privacy_masking_enabled,
    get_active_model_record,
    get_ingested_sessions,
    get_audit_logs,
    log_audit_event,
    get_rbac_matrix,
    simulate_model_retrain,
    CLASS_COLORS,
    get_all_users,
    get_pending_users,
    approve_user_registration,
    reject_user_registration,
    unlock_user_account,
    admin_reset_password
)
from components.badges import (
    render_demo_banner,
    render_demo_tag,
    render_pipeline_strip,
    render_role_badge,
    render_privacy_status_chip
)
from components.cards import render_kpi_card
from components.charts import apply_soc_theme

def render_page():
    render_demo_banner()
    render_pipeline_strip()

    st.markdown("""
    <div style="margin-bottom: 1.25rem;">
        <h1 style="font-size: 1.85rem; font-weight: 700; color: #F8FAFC; margin-bottom: 0.2rem;">
            SOC Administration & Security Governance Console
        </h1>
        <div style="color: #94A3B8; font-size: 0.88rem;">
            Superuser control plane for ML model lifecycle, dynamic threshold tuning, access governance, and SOC audit trails.
        </div>
    </div>
    """, unsafe_allow_html=True)

    current_role = st.session_state.get("user_role", "analyst")

    # Security Access Gate: Verify Admin Clearance
    if current_role != "admin":
        st.markdown("""
        <div class="soc-card" style="border-left: 5px solid #F43F5E;">
            <div style="display: flex; align-items: center; gap: 0.75rem;">
                <span style="font-size: 1.8rem;">🔒</span>
                <div>
                    <h3 style="color: #F43F5E; margin: 0; font-size: 1.1rem; font-weight: 700;">
                        ACCESS RESTRICTED — SOC LEAD PRIVILEGES REQUIRED
                    </h3>
                    <div style="color: #CBD5E1; font-size: 0.85rem; margin-top: 0.3rem;">
                        You are currently operating under the <strong>User (SOC Analyst)</strong> profile.
                        Administrative controls, dynamic hyperparameter tuning, raw dataset dumps, and audit trail exports
                        are restricted to <strong>Admin (Lead Security / ML Engineer)</strong> clearance.
                    </div>
                    <div style="margin-top: 0.8rem;">
                        <span style="font-size: 0.8rem; color: #94A3B8;">
                            👉 To access this console, please sign out from the sidebar and log in with the <strong>Admin Profile</strong> credentials (<code>admin</code> / <code>admin123</code>).
                        </span>
                    </div>
                </div>
            </div>
            <div class="demo-tag" style="margin-top:0.8rem;">rbac policy enforcement checkpoint</div>
        </div>
        """, unsafe_allow_html=True)
        return

    # Admin Header Strip
    col_adm1, col_adm2 = st.columns([3, 2])
    with col_adm1:
        st.markdown(f"""
        <div style="background: #121A2B; border: 1px solid #1E293B; border-radius: 8px; padding: 0.65rem 1rem; display: flex; align-items: center; gap: 0.75rem;">
            <span style="font-size: 1.3rem;">🔑</span>
            <div>
                <div style="font-size: 0.85rem; font-weight: 700; color: #F8FAFC;">
                    Logged in as: Admin Sarah (SOC Lead & ML Security Engineer)
                </div>
                <div style="font-size: 0.72rem; color: #94A3B8;">
                    Full Root Clearance • System Governance Mode • Telemetry Unmasked
                </div>
            </div>
        </div>
        """, unsafe_allow_html=True)

    with col_adm2:
        masking_state = st.session_state.get("privacy_masking_enabled", True)
        st.markdown(f"""
        <div style="background: #121A2B; border: 1px solid #1E293B; border-radius: 8px; padding: 0.65rem 1rem; display: flex; align-items: center; justify-content: space-between;">
            <div>
                <div style="font-size: 0.72rem; color: #94A3B8; text-transform: uppercase; font-weight: 600;">System Privacy Policy:</div>
                <div style="font-size: 0.82rem; color: #CBD5E1;">Analyst IP Anonymization</div>
            </div>
            <div>
                {render_privacy_status_chip(masked=masking_state)}
            </div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("<div style='height: 12px;'></div>", unsafe_allow_html=True)

    # 7 Administration Tabs (preserving all 5 existing tabs + adding IDPS Policy & Health)
    tabs = st.tabs([
        "⚙️ Dynamic Threshold Tuning",
        "🛡️ Security Policy & Blocking Rules",
        "📊 System Health & Buffer Safeguards",
        "📋 Live SOC Audit Trail",
        "👥 User Governance & Approvals",
        "🔐 RBAC Permissions Matrix",
        "🚀 Model Retraining & Lifecycle"
    ])

    # =========================================================================
    # TAB 1: DYNAMIC THRESHOLD TUNING
    # =========================================================================
    with tabs[0]:
        st.markdown("""
        <div style="font-size: 0.95rem; font-weight: 700; color: #F8FAFC; margin-bottom: 0.2rem;">
            Dynamic Classification Certainty & Uncertainty Threshold
        </div>
        <div style="color: #94A3B8; font-size: 0.8rem; margin-bottom: 1rem;">
            Control the confidence cutoff below which sessions are flagged as <em>"Uncertain — Needs Analyst Review"</em>.
            Tuning this boundary dynamically affects triage workloads and false positive escalation rates.
        </div>
        """, unsafe_allow_html=True)

        current_thresh = get_uncertainty_threshold()

        c_tune1, c_tune2 = st.columns([1, 1])

        with c_tune1:
            st.markdown("""
            <div class="soc-card">
                <div class="soc-card-title">
                    <span>THRESHOLD ADJUSTMENT</span>
                    <span style="color: #F5A623;">Operational Calibration</span>
                </div>
            """, unsafe_allow_html=True)

            new_thresh = st.slider(
                "Uncertainty Flagging Boundary (Confidence Cutoff):",
                min_value=0.50,
                max_value=0.90,
                value=float(current_thresh),
                step=0.01,
                help="Sessions where top class probability < this threshold will be flagged for human analyst review."
            )

            # Recalculate impact on the 60 sessions
            preview_sessions = get_session_summaries(threshold=new_thresh)
            total_sess = len(preview_sessions)
            uncertain_sess = int(preview_sessions["is_uncertain"].sum())
            certain_sess = total_sess - uncertain_sess

            st.markdown(f"""
                <div style="background: #090F1B; border: 1px solid #1E293B; border-radius: 6px; padding: 0.75rem; margin: 0.8rem 0; font-size: 0.82rem; line-height: 1.6;">
                    <div>• <strong>Current Active Cutoff:</strong> <code>{current_thresh:.2f}</code></div>
                    <div>• <strong>Selected Proposed Cutoff:</strong> <code>{new_thresh:.2f}</code></div>
                    <div>• <strong>Flagged for Analyst Review:</strong> <span style="color: #F5A623; font-weight:700;">{uncertain_sess} / {total_sess} sessions</span> ({uncertain_sess/total_sess*100:.1f}%)</div>
                    <div>• <strong>Auto-Approved High Certainty:</strong> <span style="color: #2ECC71; font-weight:700;">{certain_sess} / {total_sess} sessions</span> ({certain_sess/total_sess*100:.1f}%)</div>
                </div>
            """, unsafe_allow_html=True)

            if st.button("💾 Apply Threshold to Live Pipeline", type="primary", use_container_width=True):
                set_uncertainty_threshold(new_thresh, updated_by=st.session_state.get("user_name", "Admin Sarah"))
                log_audit_event(
                    action="Threshold Tuned",
                    target="UNCERTAINTY_THRESHOLD",
                    details=f"Boundary updated from {current_thresh:.2f} to {new_thresh:.2f} (persisted to SQLite)",
                    status="Applied"
                )
                st.cache_data.clear()
                st.success(f"Threshold updated to {new_thresh:.2f} and persisted to SQLite. Triage queue recalibrated!")
                time.sleep(0.3)
                st.rerun()

            st.markdown("</div>", unsafe_allow_html=True)

        with c_tune2:
            # Sensitivity Impact Plot
            test_cutoffs = np.linspace(0.50, 0.90, 21)
            raw_summaries = get_session_summaries(threshold=0.50)  # base
            uncertainty_counts = []
            
            for c in test_cutoffs:
                flagged = sum((raw_summaries["confidence"] < c))
                uncertainty_counts.append(flagged)

            fig_sens = go.Figure()
            fig_sens.add_trace(go.Scatter(
                x=test_cutoffs,
                y=uncertainty_counts,
                mode="lines+markers",
                name="Flagged Review Queue",
                line=dict(color="#F5A623", width=2.5),
                marker=dict(size=6, color="#8B5CF6")
            ))
            fig_sens.add_vline(x=new_thresh, line_dash="dash", line_color="#2ECC71", annotation_text=f"Selected ({new_thresh:.2f})", annotation_position="top left")
            fig_sens.update_xaxes(title="Uncertainty Confidence Threshold Cutoff")
            fig_sens.update_yaxes(title="Sessions Escalated to Analyst Review", range=[0, 30])
            st.plotly_chart(apply_soc_theme(fig_sens, "Threshold vs Escalation Volume"), use_container_width=True, config={"displayModeBar": False})
            render_demo_tag()

    # =========================================================================
    # TAB 2: SECURITY POLICY & BLOCKING RULES (LIVE HOT-RELOAD)
    # =========================================================================
    with tabs[1]:
        from backend.idps import (
            AutomationPolicy,
            AutomationPolicyAction,
            EnforcementAction,
            EnforcementScope,
            SecurityRule,
            get_idps_engine,
        )
        eng = get_idps_engine(auto_start=True)
        admin_name = st.session_state.get("user_name", "Admin Sarah")

        st.markdown("""
        <div style="font-size: 0.95rem; font-weight: 700; color: #F8FAFC; margin-bottom: 0.2rem;">
            Manual Blocking Rules, Allowlists & Behavioral Automation Policies
        </div>
        <div style="color: #94A3B8; font-size: 0.8rem; margin-bottom: 1rem;">
            All rule and policy modifications take effect immediately in the live IDPS engine without restarting packet processing, and are logged in the audit trail.
        </div>
        """, unsafe_allow_html=True)

        # 1. Existing Rules Table & Quick Toggle / Delete
        rules = eng.rule_engine.list_rules()
        if rules:
            r_rows = [
                {
                    "Rule ID": r.rule_id,
                    "Name": r.name,
                    "Priority": r.priority,
                    "Conditions": str(r.conditions),
                    "Action": r.action.value,
                    "Scope": r.scope.value,
                    "Status": "ENABLED" if r.is_active() else ("EXPIRED" if r.enabled else "DISABLED"),
                    "Matches": r.match_count,
                    "Last Triggered": time.strftime("%H:%M:%S", time.localtime(r.last_triggered_at)) if r.last_triggered_at else "Never",
                    "Created By": r.created_by,
                }
                for r in rules
            ]
            st.dataframe(pd.DataFrame(r_rows), use_container_width=True, hide_index=True)

            col_rm1, col_rm2, col_rm3 = st.columns([2.5, 1.2, 1.2])
            with col_rm1:
                sel_rid = st.selectbox("Select Rule to Toggle / Delete:", [r.rule_id for r in rules], key="adm_sel_rid")
            sel_rule = eng.rule_engine.get_rule(sel_rid)
            with col_rm2:
                st.markdown("<div style='height:1.65rem;'></div>", unsafe_allow_html=True)
                toggle_lbl = "⏸️ Disable Rule" if (sel_rule and sel_rule.enabled) else "▶️ Enable Rule"
                if st.button(toggle_lbl, use_container_width=True, key="adm_toggle_rule"):
                    if sel_rule:
                        sel_rule.enabled = not sel_rule.enabled
                        eng.upsert_rule(sel_rule, persist=True, actor=admin_name)
                        st.success(f"Rule {sel_rid} enabled={sel_rule.enabled}")
                        st.rerun()
            with col_rm3:
                st.markdown("<div style='height:1.65rem;'></div>", unsafe_allow_html=True)
                if st.button("🗑️ Delete Rule", use_container_width=True, key="adm_del_rule"):
                    eng.delete_rule(sel_rid, persist=True, actor=admin_name)
                    st.warning(f"Deleted rule {sel_rid}")
                    st.rerun()

        # 2. Create / Update Rule Form
        with st.expander("➕ Create or Edit Blocking / Allowlist Rule", expanded=False):
            with st.form("form_idps_rule"):
                rc1, rc2, rc3 = st.columns(3)
                with rc1:
                    r_id_in = st.text_input("Rule ID (leave blank to auto-generate)", placeholder="RULE-101")
                    r_name_in = st.text_input("Rule Name *", placeholder="Block Suspicious Destination")
                    r_prio_in = st.number_input("Priority (lower = higher precedence)", min_value=1, max_value=10000, value=50)
                with rc2:
                    r_action_in = st.selectbox("Enforcement Action", ["BLOCK_SESSION", "BLOCK_FLOW", "BLOCK_CLIENT", "DROP_PACKET", "ALLOW", "MONITOR", "RATE_LIMIT"])
                    r_scope_in = st.selectbox("Enforcement Scope", ["SESSION", "FLOW", "CLIENT", "PACKET"])
                    r_ttl_min = st.number_input("Expiration (minutes, 0 = never)", min_value=0, max_value=10080, value=0)
                with rc3:
                    r_src_ip = st.text_input("Match Source IP/CIDR", placeholder="e.g. 203.0.113.50 or 203.0.113.0/24")
                    r_dst_ip = st.text_input("Match Destination IP/CIDR", placeholder="e.g. 198.51.100.250")
                    r_port_in = st.text_input("Match Destination Port", placeholder="e.g. 23 or 4444")
                rc4, rc5, rc6 = st.columns(3)
                with rc4:
                    r_proto_in = st.selectbox("Protocol", ["ANY", "TCP", "UDP", "ICMP"])
                with rc5:
                    r_sni_in = st.text_input("Match TLS SNI substring", placeholder="e.g. evil.invalid")
                with rc6:
                    r_payload_in = st.text_input("Match Cleartext Payload substring", placeholder="e.g. EXPLOIT-TOKEN")
                r_desc_in = st.text_input("Description / Rationale", placeholder="Policy justification")

                if st.form_submit_button("💾 Save & Activate Rule Immediately", type="primary", use_container_width=True):
                    if not r_name_in.strip():
                        st.error("Rule name is required.")
                    else:
                        import uuid as _uuid
                        conds = {}
                        if r_src_ip.strip():
                            conds["src_ip"] = r_src_ip.strip()
                        if r_dst_ip.strip():
                            conds["dst_ip"] = r_dst_ip.strip()
                        if r_port_in.strip().isdigit():
                            conds["dst_port"] = int(r_port_in.strip())
                        if r_proto_in != "ANY":
                            conds["protocol"] = r_proto_in
                        if r_sni_in.strip():
                            conds["sni"] = r_sni_in.strip()
                        if r_payload_in.strip():
                            conds["payload_contains"] = r_payload_in.strip()
                        if not conds:
                            st.error("Provide at least one match condition (IP, port, protocol, SNI, or payload).")
                        else:
                            rid_final = r_id_in.strip() or f"RULE-{_uuid.uuid4().hex[:6].upper()}"
                            exp_ts = (time.time() + r_ttl_min * 60.0) if r_ttl_min > 0 else None
                            new_rule = SecurityRule(
                                rule_id=rid_final,
                                name=r_name_in.strip(),
                                description=r_desc_in.strip(),
                                conditions=conds,
                                action=EnforcementAction(r_action_in),
                                scope=EnforcementScope(r_scope_in),
                                priority=int(r_prio_in),
                                enabled=True,
                                expires_at=exp_ts,
                                created_by=admin_name,
                            )
                            eng.upsert_rule(new_rule, persist=True, actor=admin_name)
                            st.success(f"Rule {rid_final} activated immediately (no restart required)!")
                            st.rerun()

        st.markdown("<div style='height:12px;'></div>", unsafe_allow_html=True)

        # 3. Behavioral Automation Policies (Human / Bot / AI-Agent / Uncertain + Allowlists)
        pol = eng.automation_policy
        st.markdown("**Behavioral Automation Enforcement Policy (Separates Classification from Threat & Authorization):**")
        with st.form("form_automation_policy"):
            ap1, ap2, ap3 = st.columns(3)
            act_opts = ["ALLOW", "MONITOR", "ESCALATE_FOR_REVIEW", "RATE_LIMIT", "BLOCK_SESSION"]
            with ap1:
                p_hum = st.selectbox("HUMAN Policy", act_opts, index=act_opts.index(pol.human_action.value))
                p_ubot = st.selectbox("Unauthorized BOT Policy", act_opts, index=act_opts.index(pol.unauthorized_bot_action.value))
            with ap2:
                p_abot = st.selectbox("Authorized BOT Policy", act_opts, index=act_opts.index(pol.authorized_bot_action.value))
                p_uagt = st.selectbox("Unauthorized AI-AGENT Policy", act_opts, index=act_opts.index(pol.unauthorized_agent_action.value))
            with ap3:
                p_aagt = st.selectbox("Authorized AI-AGENT Policy", act_opts, index=act_opts.index(pol.authorized_agent_action.value))
                p_unc = st.selectbox("UNCERTAIN Traffic Policy", ["MONITOR", "ESCALATE_FOR_REVIEW", "ALLOW"], index=["MONITOR", "ESCALATE_FOR_REVIEW", "ALLOW"].index(pol.uncertain_action.value if pol.uncertain_action.value in ["MONITOR", "ESCALATE_FOR_REVIEW", "ALLOW"] else "ESCALATE_FOR_REVIEW"))

            al1, al2, al3 = st.columns(3)
            with al1:
                bot_allow = st.text_input("Authorized Bot IPs (comma-separated)", value=", ".join(sorted(pol.authorized_bot_ips)))
            with al2:
                agt_allow = st.text_input("Authorized AI-Agent IPs (comma-separated)", value=", ".join(sorted(pol.authorized_agent_ips)))
            with al3:
                sni_allow = st.text_input("Authorized SNIs (comma-separated)", value=", ".join(sorted(pol.authorized_snis)))

            min_conf_enf = st.slider("Minimum Behavioral Confidence for Blocking Enforcement", 0.55, 0.98, float(pol.min_confidence_for_enforcement), 0.01)

            if st.form_submit_button("💾 Apply Behavioral Automation Policy", type="primary", use_container_width=True):
                new_pol = AutomationPolicy(
                    human_action=AutomationPolicyAction(p_hum),
                    unauthorized_bot_action=AutomationPolicyAction(p_ubot),
                    authorized_bot_action=AutomationPolicyAction(p_abot),
                    unauthorized_agent_action=AutomationPolicyAction(p_uagt),
                    authorized_agent_action=AutomationPolicyAction(p_aagt),
                    uncertain_action=AutomationPolicyAction(p_unc),
                    min_confidence_for_enforcement=float(min_conf_enf),
                    uncertainty_threshold=get_uncertainty_threshold(),
                    authorized_bot_ips={s.strip() for s in bot_allow.split(",") if s.strip()},
                    authorized_agent_ips={s.strip() for s in agt_allow.split(",") if s.strip()},
                    authorized_snis={s.strip() for s in sni_allow.split(",") if s.strip()},
                    authorized_ja3s=set(pol.authorized_ja3s),
                    block_duration_sec=pol.block_duration_sec,
                )
                eng.update_automation_policy(new_pol, persist=True, actor=admin_name)
                st.success("Automation policy updated and persisted!")
                st.rerun()

    # =========================================================================
    # TAB 3: SYSTEM HEALTH, PERFORMANCE & BUFFER SAFEGUARDS
    # =========================================================================
    with tabs[2]:
        from backend.idps import BufferConfig, FailurePolicy, get_idps_engine
        eng = get_idps_engine(auto_start=True)
        hm = eng.get_health_and_metrics()
        buf_s = hm["buffer_stats"]
        db_s = hm["db_stats"]
        cfg = eng.buffer_config
        admin_name = st.session_state.get("user_name", "Admin Sarah")

        st.markdown("""
        <div style="font-size: 0.95rem; font-weight: 700; color: #F8FAFC; margin-bottom: 0.2rem;">
            Real-Time Operational Telemetry, Latency Measurements & Buffer Safeguards
        </div>
        <div style="color: #94A3B8; font-size: 0.8rem; margin-bottom: 1rem;">
            All performance metrics below are live measured values from the running IDPS engine and psutil host counters.
        </div>
        """, unsafe_allow_html=True)

        hk1, hk2, hk3, hk4 = st.columns(4)
        with hk1:
            render_kpi_card("Packet Latency (Avg / p95)", f"{hm['avg_packet_latency_ms']:.3f} ms", f"p95: {hm['p95_packet_latency_ms']:.3f} ms | Rule: {hm['rule_eval_latency_ms']:.3f} ms", "Measured end-to-end critical path latency")
        with hk2:
            render_kpi_card("ML & DB Latency", f"{hm['ml_inference_latency_ms']:.2f} ms", f"DB Batch: {hm['db_write_latency_ms']:.2f} ms (Q={db_s['queue_size']})", "Off-critical-path background timings")
        with hk3:
            render_kpi_card("Buffer Utilization", f"{buf_s['memory_utilization_pct']:.1f}%", f"{buf_s['buffered_bytes']:,} / {buf_s['max_total_buffer_bytes']:,} B ({buf_s['held_sessions']} held)", "Bounded selective session buffer memory")
        with hk4:
            render_kpi_card("Host CPU / Memory", f"{hm['cpu_utilization_pct']:.1f}% CPU", f"System RAM: {hm['memory_utilization_pct']:.1f}% | Process: {hm['process_rss_mb']:.1f} MB", "Live measured via psutil")

        st.markdown("**Detection Engine Health Status:**")
        st.dataframe(
            pd.DataFrame([{"Subsystem": k, "Health Status": v} for k, v in hm["engine_health"].items()]),
            use_container_width=True,
            hide_index=True,
        )

        with st.form("form_buffer_safeguards"):
            st.markdown("**Session Holding Limits, Analysis Timeouts & Failure-Handling Policy:**")
            bc1, bc2, bc3 = st.columns(3)
            with bc1:
                b_max_pkts = st.number_input("Max Buffered Packets / Session", 8, 10000, int(cfg.max_packets_per_session))
                b_max_held = st.number_input("Max Simultaneously Held Sessions", 1, 2048, int(cfg.max_simultaneously_held_sessions))
            with bc2:
                b_max_hold_s = st.number_input("Max Hold Duration (sec)", 0.2, 60.0, float(cfg.max_hold_duration_sec), step=0.5)
                b_max_an_s = st.number_input("Max Analysis Timeout (sec)", 0.1, 30.0, float(cfg.max_analysis_duration_sec), step=0.5)
            with bc3:
                f_opts = ["FAIL_CLOSED", "FAIL_OPEN"]
                b_to_pol = st.selectbox("Analysis Timeout Policy", f_opts, index=f_opts.index(cfg.timeout_failure_policy.value), help="Never overrides an already confirmed BLOCKED decision.")
                b_ov_pol = st.selectbox("Buffer Overflow Policy", f_opts, index=f_opts.index(cfg.overflow_failure_policy.value))
            if st.form_submit_button("💾 Update Buffer & Timeout Safeguards", type="primary", use_container_width=True):
                new_cfg = BufferConfig(
                    max_packets_per_session=int(b_max_pkts),
                    max_bytes_per_session=cfg.max_bytes_per_session,
                    max_total_buffer_bytes=cfg.max_total_buffer_bytes,
                    max_simultaneously_held_sessions=int(b_max_held),
                    max_hold_duration_sec=float(b_max_hold_s),
                    max_analysis_duration_sec=float(b_max_an_s),
                    session_inactivity_timeout_sec=cfg.session_inactivity_timeout_sec,
                    monitored_duration_sec=cfg.monitored_duration_sec,
                    default_block_duration_sec=cfg.default_block_duration_sec,
                    timeout_failure_policy=FailurePolicy(b_to_pol),
                    overflow_failure_policy=FailurePolicy(b_ov_pol),
                    engine_unavailable_policy=cfg.engine_unavailable_policy,
                )
                eng.update_buffer_config(new_cfg, persist=True, actor=admin_name)
                st.success("Buffer & failure-handling safeguards updated!")
                st.rerun()

    # =========================================================================
    # TAB 4: LIVE SOC SECURITY AUDIT TRAIL
    # =========================================================================
    with tabs[3]:
        st.markdown("""
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.6rem;">
            <div>
                <div style="font-size: 0.95rem; font-weight: 700; color: #F8FAFC;">
                    Security Operations Center (SOC) Audit Trail
                </div>
                <div style="color: #94A3B8; font-size: 0.8rem;">
                    Chronological activity log tracking all investigator actions, report downloads, and configuration updates.
                </div>
            </div>
        </div>
        """, unsafe_allow_html=True)

        logs = get_audit_logs()
        logs_df = pd.DataFrame(logs)

        # Filters
        c_f1, c_f2, c_f3 = st.columns([2, 2, 3])
        with c_f1:
            role_filter = st.selectbox("Filter by User Role", ["All Roles", "User (Analyst)", "Admin"], key="log_role_filter")
        with c_f2:
            action_filter = st.selectbox("Filter by Action Type", ["All Actions"] + sorted(list(set(logs_df["action"].tolist()))), key="log_act_filter")
        with c_f3:
            st.markdown("<div style='height: 1.7rem;'></div>", unsafe_allow_html=True)
            csv_logs = logs_df.to_csv(index=False).encode("utf-8")
            st.download_button("📥 Export Audit Log CSV", data=csv_logs, file_name="soc_security_audit_log.csv", mime="text/csv", use_container_width=True)

        filtered_logs = logs_df.copy()
        if role_filter != "All Roles":
            filtered_logs = filtered_logs[filtered_logs["role"] == role_filter]
        if action_filter != "All Actions":
            filtered_logs = filtered_logs[filtered_logs["action"] == action_filter]

        st.dataframe(
            filtered_logs,
            use_container_width=True,
            hide_index=True,
            column_config={
                "timestamp": st.column_config.TextColumn("Timestamp", width="medium"),
                "user": st.column_config.TextColumn("Investigator"),
                "role": st.column_config.TextColumn("Security Role"),
                "action": st.column_config.TextColumn("Action"),
                "target": st.column_config.TextColumn("Target Object"),
                "status": st.column_config.TextColumn("Status"),
                "details": st.column_config.TextColumn("Audit Details", width="large")
            }
        )
        render_demo_tag()

    # =========================================================================
    # =========================================================================
    # TAB 5: USER GOVERNANCE & APPROVALS (RBAC & IDENTITY LIFECYCLE)
    # =========================================================================
    with tabs[4]:
        st.markdown("""
        <div style="font-size: 0.95rem; font-weight: 700; color: #F8FAFC; margin-bottom: 0.2rem;">
            Investigator Access Governance & Registration Approvals
        </div>
        <div style="color: #94A3B8; font-size: 0.8rem; margin-bottom: 1rem;">
            Review incoming registration requests, remediate brute-force account lockouts, and manage investigator credentials.
        </div>
        """, unsafe_allow_html=True)

        pending_list = get_pending_users()

        # Section 1: Pending Access Requests Queue
        st.markdown(f"""
        <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 0.6rem;">
            <div style="font-size: 0.88rem; font-weight: 700; color: #F5A623;">
                ⏳ PENDING REGISTRATION QUEUE ({len(pending_list)} Requests)
            </div>
        </div>
        """, unsafe_allow_html=True)

        if not pending_list:
            st.markdown("""
            <div style="background: rgba(46, 204, 113, 0.08); border: 1px solid rgba(46, 204, 113, 0.25); border-radius: 8px; padding: 0.85rem 1rem; margin-bottom: 1rem; color: #CBD5E1; font-size: 0.84rem;">
                ✅ <strong>Queue Clear:</strong> No pending access requests. All investigator registrations have been processed.
            </div>
            """, unsafe_allow_html=True)
        else:
            for pending_user in pending_list:
                p_uid = pending_user["id"]
                p_uname = pending_user["username"]
                p_name = pending_user["name"]
                p_email = pending_user["email"]
                p_role = pending_user["role"].upper()
                p_just = pending_user.get("justification", "None specified")
                p_time = pending_user.get("created_at", "")

                col_info, col_actions = st.columns([3, 1.4])
                with col_info:
                    st.markdown(f"""
                    <div style="background: #121A2B; border: 1px solid #1E293B; border-left: 4px solid #F5A623; border-radius: 6px; padding: 0.75rem 1rem; margin-bottom: 0.5rem;">
                        <div style="display: flex; align-items: center; justify-content: space-between;">
                            <div>
                                <strong style="color: #F8FAFC; font-size: 0.9rem;">{p_name}</strong>
                                <code style="color: #38BDF8; font-size: 0.8rem; margin-left: 0.4rem;">{p_uname}</code>
                            </div>
                            <span style="font-size: 0.68rem; background: rgba(245, 166, 35, 0.2); color: #F5A623; padding: 0.15rem 0.45rem; border-radius: 3px; font-weight: 700;">
                                REQUESTED: {p_role}
                            </span>
                        </div>
                        <div style="font-size: 0.78rem; color: #94A3B8; margin-top: 0.25rem;">
                            Email: <code>{p_email}</code> • Submitted: {p_time}
                        </div>
                        <div style="font-size: 0.78rem; color: #CBD5E1; margin-top: 0.25rem; font-style: italic;">
                            Justification: "{p_just}"
                        </div>
                    </div>
                    """, unsafe_allow_html=True)
                with col_actions:
                    c_appr, c_rej = st.columns(2)
                    with c_appr:
                        if st.button("🟢 Approve", key=f"btn_appr_{p_uid}", use_container_width=True):
                            approve_user_registration(p_uid)
                            log_audit_event("USER_APPROVED_BY_ADMIN", target=p_uname, details=f"Admin Sarah approved registration for '{p_name}' ({p_role})", status="Approved")
                            st.success(f"Approved {p_uname}!")
                            time.sleep(0.4)
                            st.rerun()
                    with c_rej:
                        if st.button("🔴 Reject", key=f"btn_rej_{p_uid}", use_container_width=True):
                            reject_user_registration(p_uid)
                            log_audit_event("USER_REJECTED_BY_ADMIN", target=p_uname, details=f"Admin Sarah rejected request for '{p_name}'", status="Rejected")
                            st.warning(f"Rejected {p_uname}")
                            time.sleep(0.4)
                            st.rerun()

        st.markdown("<div style='height: 12px;'></div>", unsafe_allow_html=True)

        # Section 2: All Users Directory Table
        st.markdown("""
        <div style="font-size: 0.88rem; font-weight: 700; color: #F8FAFC; margin-bottom: 0.4rem;">
            📋 ACTIVE INVESTIGATOR REGISTRY (Persistent SQLite Database)
        </div>
        """, unsafe_allow_html=True)

        all_users = get_all_users()
        users_table_data = []
        for u in all_users:
            users_table_data.append({
                "ID": u["id"],
                "Username": u["username"],
                "Name": u["name"],
                "Email": u["email"],
                "Role": u["role"].upper(),
                "Status": u["status"].upper(),
                "Failed Attempts": u["failed_attempts"],
                "Account Lockout": "🔒 LOCKED" if u["is_locked"] else "Normal",
                "Last Login": u["last_login"] or "Never"
            })
        st.dataframe(pd.DataFrame(users_table_data), use_container_width=True, hide_index=True)

        st.markdown("<div style='height: 10px;'></div>", unsafe_allow_html=True)

        # Section 3: Lockout Remediation & Admin Password Reset
        st.markdown("""
        <div class="soc-card">
            <div class="soc-card-title">
                <span>ACCOUNT SECURITY REMEDIATION</span>
                <span style="color: #38BDF8;">Lockout Override & Direct Reset</span>
            </div>
            <div style="font-size: 0.82rem; color: #CBD5E1; margin-bottom: 0.8rem;">
                Select an account to clear failed-attempt locks or directly issue an administrative credential reset:
            </div>
        """, unsafe_allow_html=True)

        user_options = {f"{u['username']} ({u['name']} - {u['status']})": u for u in all_users}
        if user_options:
            selected_label = st.selectbox("Select Account to Manage:", list(user_options.keys()), key="sel_mgmt_user")
            target_user = user_options[selected_label]
            target_uid = target_user["id"]
            target_uname = target_user["username"]

            col_m1, col_m2 = st.columns(2)
            with col_m1:
                st.markdown(f"""
                <div style="font-size: 0.82rem; color: #CBD5E1; line-height: 1.6;">
                    • <strong>Status:</strong> <code>{target_user['status']}</code><br/>
                    • <strong>Failed Attempts:</strong> <code>{target_user['failed_attempts']} / 5</code><br/>
                    • <strong>Locked Until:</strong> <code>{target_user['locked_until'] or 'None (Unlocked)'}</code>
                </div>
                """, unsafe_allow_html=True)

                if target_user["is_locked"] or target_user["failed_attempts"] > 0:
                    if st.button("🔓 Override & Unlock Account Immediately", type="primary", key="btn_unlock_usr", use_container_width=True):
                        unlock_user_account(target_uid)
                        log_audit_event("ADMIN_UNLOCKED_USER", target=target_uname, details=f"Admin Sarah unlocked account '{target_uname}'", status="Success")
                        st.success(f"✅ Account '{target_uname}' unlocked successfully! Failed attempts reset to 0.")
                        time.sleep(0.4)
                        st.rerun()
                else:
                    st.caption("✅ Account is currently in good standing.")

            with col_m2:
                with st.form("form_admin_reset_pass"):
                    new_admin_pwd = st.text_input("Issue New Password", value="analyst123", type="password", key="adm_new_pwd")
                    submit_pwd_reset = st.form_submit_button("🔑 Reset User Password", use_container_width=True)

                    if submit_pwd_reset:
                        if len(new_admin_pwd.strip()) < 6:
                            st.error("❌ Password must be at least 6 characters.")
                        else:
                            admin_reset_password(target_uid, new_admin_pwd)
                            log_audit_event("ADMIN_PASSWORD_RESET", target=target_uname, details=f"Admin Sarah issued password reset for '{target_uname}'", status="Success")
                            st.success(f"✅ Password for '{target_uname}' has been updated.")
                            time.sleep(0.4)
                            st.rerun()

        st.markdown("</div>", unsafe_allow_html=True)
        render_demo_tag()

    # =========================================================================
    # TAB 6: RBAC PERMISSIONS MATRIX & PRIVACY POLICIES
    # =========================================================================
    with tabs[5]:
        st.markdown("""
        <div style="font-size: 0.95rem; font-weight: 700; color: #F8FAFC; margin-bottom: 0.2rem;">
            Role-Based Access Control (RBAC) Governance Matrix
        </div>
        <div style="color: #94A3B8; font-size: 0.8rem; margin-bottom: 0.8rem;">
            Formal access separation between User (Analyst) and Admin (Lead/Engineer) profiles.
        </div>
        """, unsafe_allow_html=True)

        rbac_df = get_rbac_matrix()
        st.dataframe(
            rbac_df,
            use_container_width=True,
            hide_index=True,
            column_config={
                "Capability / SOC Surface": st.column_config.TextColumn("Functional Surface", width="large"),
                "User (SOC Analyst)": st.column_config.TextColumn("User / Analyst Tier"),
                "Admin (Security Lead)": st.column_config.TextColumn("Admin / Lead Tier"),
                "Access Governance Policy": st.column_config.TextColumn("Policy Rationale", width="large")
            }
        )
        render_demo_tag()

        st.markdown("<div style='height: 10px;'></div>", unsafe_allow_html=True)

        # Interactive Privacy Policy Toggle
        st.markdown("""
        <div class="soc-card">
            <div class="soc-card-title">
                <span>DATA GOVERNANCE & PRIVACY COMPLIANCE</span>
                <span style="color: #38BDF8;">GDPR & PII Anonymization</span>
            </div>
            <div style="font-size: 0.82rem; color: #CBD5E1; line-height: 1.5; margin-bottom: 0.6rem;">
                Control whether network client IPs are anonymized for general tier analysts to prevent user de-anonymization:
            </div>
        """, unsafe_allow_html=True)

        current_privacy = get_privacy_masking_enabled()
        new_privacy = st.toggle("Enforce Client IP Anonymization for Analyst Profile", value=current_privacy)

        if new_privacy != current_privacy:
            set_privacy_masking_enabled(new_privacy, updated_by=st.session_state.get("user_name", "Admin Sarah"))
            log_audit_event("Privacy Policy Updated", "IP_MASKING", f"Enforcement set to {new_privacy} (persisted to SQLite)")
            st.rerun()

        st.markdown("""
            <div style="font-size: 0.75rem; color: #94A3B8; margin-top: 0.4rem;">
                When active, analysts see <code>203.0.113.***</code> across all tables and session logs. Administrators always retain raw IP visibility.
            </div>
        </div>
        """, unsafe_allow_html=True)

    # =========================================================================
    # =========================================================================
    # TAB 7: MODEL RETRAINING & LIFECYCLE
    # =========================================================================
    with tabs[6]:
        st.markdown("""
        <div style="font-size: 0.95rem; font-weight: 700; color: #F8FAFC; margin-bottom: 0.2rem;">
            ML Model Lifecycle, Drift Monitoring & Automated Retraining
        </div>
        <div style="color: #94A3B8; font-size: 0.8rem; margin-bottom: 1rem;">
            Trigger offline retraining cycles on newly accumulated PCAP traffic, audit concept drift, and increment production model versions.
        </div>
        """, unsafe_allow_html=True)

        active_rec = get_active_model_record() or {}
        ingested_list = get_ingested_sessions()
        active_ver = active_rec.get("version", "v1.0-gbdt")
        active_brier = active_rec.get("brier_score", 0.042)
        active_lat = active_rec.get("latency_ms", 2.5)
        active_win_cnt = active_rec.get("windows_trained", len(get_dataset()))

        r1, r2, r3, r4 = st.columns(4)
        with r1:
            render_kpi_card("Active Production Model", active_ver, f"{active_lat:.2f} ms/window CPU", "Current persisted GBDT model in models/classifier.pkl.")
        with r2:
            render_kpi_card("Persisted PCAP Ingests", f"{len(ingested_list)} Captures", f"{active_win_cnt} total DB windows", "Live PCAP captures persisted in SQLite flow_windows.")
        with r3:
            render_kpi_card("Distribution Drift", "Nominal", "PSI < 0.10 (Stable)", "Population Stability Index computed on retraining.")
        with r4:
            render_kpi_card("Last Calibration", f"Brier: {active_brier:.4f}", "Well-calibrated", "Multi-class probability calibration error.")

        st.markdown("<div style='height: 12px;'></div>", unsafe_allow_html=True)

        if st.button("🚀 Trigger Offline Retraining & Evaluation Pipeline", type="primary", use_container_width=True):
            p_bar = st.progress(0, text="Initializing offline LightGBM retraining loop...")
            retrain_status = st.empty()

            steps = [
                (25, "Ingesting 15 newly verified PCAP traces (150 windows)..."),
                (55, "Re-computing 34 nfstream behavioral feature matrices..."),
                (75, "Executing stratified 5-fold cross-validation on combined 75-session dataset..."),
                (90, "Re-calibrating TreeSHAP background explanation distribution..."),
                (100, "Validating model parity and promoting to candidate model...")
            ]

            for p, txt in steps:
                time.sleep(0.3)
                p_bar.progress(p, text=txt)
                retrain_status.markdown(f"<div style='font-size:0.8rem; color:#94A3B8; font-family:monospace;'>{txt}</div>", unsafe_allow_html=True)

            res = simulate_model_retrain()
            log_audit_event("Model Retrained", res["new_model_version"], f"Accuracy: {res['new_accuracy']:.3f} (was {res['prior_accuracy']:.3f})")

            st.success(f"✅ Retraining Complete! Model successfully upgraded to **{res['new_model_version']}**.")
            st.markdown(f"""
            <div class="soc-card" style="border-left: 5px solid #2ECC71;">
                <div style="font-size: 0.88rem; font-weight: 700; color: #2ECC71; margin-bottom: 0.3rem;">
                    RETRAINING BENCHMARK RESULTS ({res['new_model_version']})
                </div>
                <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.6rem; font-size: 0.8rem; color: #CBD5E1; margin-top: 0.4rem;">
                    <div>• <strong>Total Sessions:</strong> {res['sessions_ingested']}</div>
                    <div>• <strong>Total Windows:</strong> {res['windows_processed']}</div>
                    <div>• <strong>Macro F1:</strong> <span style="color:#2ECC71; font-weight:700;">{res['new_accuracy']:.3f}</span> (+1.4%)</div>
                    <div>• <strong>Calibration:</strong> {res['calibration_delta']}</div>
                </div>
                <div class="demo-tag" style="margin-top:0.6rem;">offline model lifecycle audit</div>
            </div>
            """, unsafe_allow_html=True)


if __name__ == "__main__":
    st.set_page_config(page_title="Admin Console | Explainable AI SOC", layout="wide")
    render_page()
