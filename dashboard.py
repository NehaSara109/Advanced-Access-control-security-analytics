import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from urllib import error as url_error
from urllib import request as url_request

import streamlit as st

from analyzer import analyze_logs, build_policy_baseline, simulate_policy_change

st.set_page_config(page_title="AccessShield Command Center", layout="wide")

st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;600;700&family=Manrope:wght@400;500;700&display=swap');
    html, body, [class*="css"]  {
        font-family: "Manrope", sans-serif;
    }
    .stApp {
        background:
            radial-gradient(circle at 10% 20%, rgba(30, 136, 229, 0.16), transparent 35%),
            radial-gradient(circle at 90% 10%, rgba(46, 204, 113, 0.12), transparent 28%),
            linear-gradient(120deg, #f4f8fb 0%, #eaf3ff 45%, #eefaf3 100%);
    }
    h1, h2, h3 {
        font-family: "Space Grotesk", sans-serif;
        letter-spacing: 0.2px;
    }
    .hero {
        background: linear-gradient(125deg, #0b3558 0%, #115e59 100%);
        color: #f7fbff;
        padding: 1.2rem 1.4rem;
        border-radius: 16px;
        box-shadow: 0 12px 30px rgba(7, 32, 53, 0.28);
        border: 1px solid rgba(255, 255, 255, 0.18);
        margin-bottom: 0.9rem;
    }
    .hero p {
        margin: 0.35rem 0 0 0;
        opacity: 0.94;
    }
    .badge-row {
        margin-top: 0.7rem;
        display: flex;
        gap: 0.4rem;
        flex-wrap: wrap;
    }
    .badge {
        background: rgba(255, 255, 255, 0.15);
        border: 1px solid rgba(255, 255, 255, 0.32);
        border-radius: 999px;
        padding: 0.2rem 0.65rem;
        font-size: 0.78rem;
    }
    .section {
        background: rgba(255, 255, 255, 0.78);
        border: 1px solid rgba(13, 54, 93, 0.08);
        border-radius: 14px;
        padding: 0.7rem 0.9rem;
        margin-bottom: 0.85rem;
        box-shadow: 0 8px 20px rgba(13, 47, 77, 0.08);
    }
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    """
    <div class="hero">
      <h1>AccessShield Command Center</h1>
      <p>Behavioral access defense with auto-blocking, trust scoring, tamper-evident reports, and policy simulation.</p>
      <div class="badge-row">
        <span class="badge">Adaptive Challenge MFA</span>
        <span class="badge">Threat Lottery Traps</span>
        <span class="badge">Honey Tokens</span>
        <span class="badge">Route Fingerprint Drift</span>
        <span class="badge">Coordinated Swarm Detection</span>
        <span class="badge">Signed Forensics</span>
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)


def _webhook_urls():
    raw = os.getenv("ALERT_WEBHOOK_URLS", "").strip()
    if not raw:
        return []
    return [url.strip() for url in raw.split(",") if url.strip()]


def _send_webhook(url, payload):
    body = json.dumps(payload).encode("utf-8")
    req = url_request.Request(
        url=url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with url_request.urlopen(req, timeout=8) as response:
        return int(response.status), response.read(200).decode("utf-8", errors="ignore")


with st.sidebar:
    st.header("Runtime Controls")
    st.caption("Set environment variables before app start to tune response.")
    st.code(
        "\n".join(
            [
                "AUTO_BLOCK_DENIES=5",
                "AUTO_BLOCK_WINDOW_MIN=5",
                "AUTO_BLOCK_DURATION_MIN=30",
                "HONEYTOKENS=c9999,admin-decoy",
                "SENSITIVE_ROOMS=999,303",
                "LOTTERY_TRAP_ROOMS=777,778,909,999",
                "LOTTERY_ACTIVE_TRAPS_COUNT=2",
                "ADAPTIVE_CHALLENGE_THRESHOLD=10",
                "CHALLENGE_FAIL_THRESHOLD=2",
                "CHALLENGE_FAIL_WINDOW_MIN=20",
                "CHALLENGE_FAIL_BLOCK_MIN=45",
                "BIOMETRIC_STEPUP_THRESHOLD=9",
                "BIOMETRIC_FAIL_THRESHOLD=3",
                "BIOMETRIC_FAIL_WINDOW_MIN=30",
                "BIOMETRIC_FAIL_BLOCK_MIN=60",
                "BIOMETRIC_LOW_CONF_THRESHOLD=0.65",
                "REPORT_SIGNING_KEY=your-secret",
                "ALERT_WEBHOOK_URLS=https://example-1,https://example-2",
            ]
        ),
        language="text",
    )
    st.caption(
        "Tip: use `python -m streamlit run dashboard.py` if `streamlit` command is unavailable in PATH."
    )

uploaded_file = st.file_uploader("Upload Access Logs (CSV)", type=["csv"])

if uploaded_file:
    try:
        uploaded_file.seek(0)
        alerts = analyze_logs(uploaded_file)
        uploaded_file.seek(0)
        baseline = build_policy_baseline(uploaded_file)
    except Exception as exc:
        st.error(f"Could not analyze file: {exc}")
    else:
        if alerts.empty:
            st.success("No suspicious activity detected.")
        else:
            signing_key = os.getenv("REPORT_SIGNING_KEY", "dev-insecure-key")

            overview_tab, threat_tab, policy_tab = st.tabs(
                ["Overview", "Threat Intel", "Policy Lab"]
            )

            with overview_tab:
                st.markdown('<div class="section">', unsafe_allow_html=True)
                k1, k2, k3, k4 = st.columns(4)
                k1.metric("Total Alerts", int(len(alerts)))
                k2.metric("Critical Alerts", int((alerts["severity"] == "critical").sum()))
                k3.metric("Immediate Blocks", int((alerts["response_action"] == "immediate_block_and_escalate").sum()))
                k4.metric("Avg Trust Score", int(alerts["trust_score"].mean()))
                k5, k6, k7 = st.columns(3)
                k5.metric("Adaptive Challenges", int(alerts["challenge_required"].sum()))
                k6.metric("Lottery Trap Hits", int(alerts["lottery_trap_triggered"].sum()))
                k7.metric("Biometric Step-Ups", int(alerts["biometric_required"].sum()))
                st.markdown("</div>", unsafe_allow_html=True)

                st.markdown('<div class="section">', unsafe_allow_html=True)
                c1, c2 = st.columns(2)
                c1.subheader("Risk Score Distribution")
                c1.bar_chart(alerts["risk_score"])
                c2.subheader("Progressive Responses")
                c2.bar_chart(alerts["response_action"].value_counts())
                st.markdown("</div>", unsafe_allow_html=True)

                st.markdown('<div class="section">', unsafe_allow_html=True)
                st.subheader("Live Detection Feed")
                st.dataframe(
                    alerts.sort_values("timestamp", ascending=False),
                    use_container_width=True,
                )
                st.markdown("</div>", unsafe_allow_html=True)

            with threat_tab:
                st.markdown('<div class="section">', unsafe_allow_html=True)
                st.subheader("Exclusive Detection Triggers")
                exclusive_patterns = [
                    "Route fingerprint drift",
                    "Coordinated room-swarm pattern detected",
                    "Two-person rule bypass risk in sensitive zone",
                    "First-time access to sensitive zone",
                    "Honey token accessed",
                    "Threat lottery trap triggered",
                    "Insider-collusion pattern",
                    "Possible collusion piggyback",
                    "Adaptive challenge required and failed",
                    "Biometric step-up required but not passed",
                    "Biometric failure burst lockout active",
                    "Low biometric confidence",
                ]
                pattern_mask = alerts["reasons"].astype(str).str.contains(
                    "|".join(exclusive_patterns), na=False
                )
                exclusive_alerts = alerts[pattern_mask]
                if exclusive_alerts.empty:
                    st.info("No exclusive threat patterns triggered in this dataset.")
                else:
                    st.dataframe(
                        exclusive_alerts[
                            [
                                "timestamp",
                                "card",
                                "room",
                                "risk_score",
                                "trust_score",
                                "response_action",
                                "reasons",
                            ]
                        ],
                        use_container_width=True,
                    )
                st.markdown("</div>", unsafe_allow_html=True)

                st.markdown('<div class="section">', unsafe_allow_html=True)
                st.subheader("Adaptive Challenge Events")
                challenge_events = alerts[alerts["challenge_required"] == True]
                if challenge_events.empty:
                    st.info("No adaptive challenge events detected.")
                else:
                    st.dataframe(
                        challenge_events[
                            [
                                "timestamp",
                                "card",
                                "room",
                                "risk_score",
                                "challenge_status",
                                "response_action",
                                "reasons",
                            ]
                        ],
                        use_container_width=True,
                    )
                st.markdown("</div>", unsafe_allow_html=True)

                st.markdown('<div class="section">', unsafe_allow_html=True)
                st.subheader("Threat Lottery Trap Hits")
                trap_events = alerts[alerts["lottery_trap_triggered"] == True]
                if trap_events.empty:
                    st.info("No active lottery traps were triggered.")
                else:
                    st.dataframe(
                        trap_events[
                            [
                                "timestamp",
                                "card",
                                "room",
                                "risk_score",
                                "response_action",
                                "block_until",
                                "reasons",
                            ]
                        ],
                        use_container_width=True,
                    )
                st.markdown("</div>", unsafe_allow_html=True)

                st.markdown('<div class="section">', unsafe_allow_html=True)
                st.subheader("Biometric Security Events")
                biometric_events = alerts[
                    (alerts["biometric_required"] == True)
                    | (alerts["reasons"].str.contains("Biometric", na=False))
                ]
                if biometric_events.empty:
                    st.info("No biometric security events detected.")
                else:
                    st.dataframe(
                        biometric_events[
                            [
                                "timestamp",
                                "card",
                                "room",
                                "risk_score",
                                "biometric_required",
                                "biometric_status",
                                "biometric_confidence",
                                "response_action",
                                "block_until",
                                "reasons",
                            ]
                        ],
                        use_container_width=True,
                    )
                st.markdown("</div>", unsafe_allow_html=True)

                st.markdown('<div class="section">', unsafe_allow_html=True)
                st.subheader("Auto-Blocked Events")
                blocked_events = alerts[alerts["block_until"].notna()]
                if blocked_events.empty:
                    st.info("No auto-blocks triggered.")
                else:
                    st.dataframe(
                        blocked_events[
                            [
                                "timestamp",
                                "card",
                                "room",
                                "access_status",
                                "risk_score",
                                "response_action",
                                "block_until",
                                "reasons",
                            ]
                        ],
                        use_container_width=True,
                    )
                st.markdown("</div>", unsafe_allow_html=True)

                st.markdown('<div class="section">', unsafe_allow_html=True)
                st.subheader("Tamper-Evident Signed Forensics")
                chain = "GENESIS"
                chain_entries = []
                for row in alerts.sort_values("timestamp").itertuples(index=False):
                    payload = (
                        f"{row.timestamp}|{row.card}|{row.room}|{row.risk_score}|"
                        f"{row.response_action}|{row.block_until}|{row.trust_score}|"
                        f"{row.challenge_required}|{row.challenge_status}|{row.lottery_trap_triggered}|"
                        f"{row.biometric_required}|{row.biometric_status}|{row.biometric_confidence}|"
                        f"{row.reasons}|{chain}"
                    )
                    chain = hashlib.sha256(payload.encode("utf-8")).hexdigest()
                    chain_entries.append(
                        {
                            "timestamp": str(row.timestamp),
                            "card": row.card,
                            "room": row.room,
                            "risk_score": int(row.risk_score),
                            "severity": row.severity,
                            "response_action": row.response_action,
                            "block_until": row.block_until,
                            "trust_score": int(row.trust_score),
                            "challenge_required": bool(row.challenge_required),
                            "challenge_status": row.challenge_status,
                            "lottery_trap_triggered": bool(row.lottery_trap_triggered),
                            "biometric_required": bool(row.biometric_required),
                            "biometric_status": row.biometric_status,
                            "biometric_confidence": (
                                None if row.biometric_confidence is None else float(row.biometric_confidence)
                            ),
                            "source": row.source,
                            "event_hash": chain,
                        }
                    )

                report = {
                    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                    "total_alerts": int(len(alerts)),
                    "critical_alerts": int((alerts["severity"] == "critical").sum()),
                    "final_chain_hash": chain,
                    "events": chain_entries,
                }
                canonical_report = json.dumps(report, sort_keys=True, separators=(",", ":"))
                signature = hmac.new(
                    signing_key.encode("utf-8"),
                    canonical_report.encode("utf-8"),
                    digestmod=hashlib.sha256,
                ).hexdigest()

                signed_bundle = {
                    "report": report,
                    "signature_algorithm": "HMAC-SHA256",
                    "signature_hex": signature,
                }
                st.code(signature, language="text")
                if signing_key == "dev-insecure-key":
                    st.warning("Set REPORT_SIGNING_KEY in environment for production-grade signing.")
                st.download_button(
                    "Download signed report (JSON)",
                    data=json.dumps(signed_bundle, indent=2),
                    file_name="signed_security_report.json",
                    mime="application/json",
                )
                st.markdown("</div>", unsafe_allow_html=True)

                st.markdown('<div class="section">', unsafe_allow_html=True)
                st.subheader("Critical Webhook Delivery")
                webhook_urls = _webhook_urls()
                critical_events = alerts[alerts["response_action"] == "immediate_block_and_escalate"]
                st.caption(
                    f"Configured endpoints: {len(webhook_urls)} | Critical events: {len(critical_events)}"
                )
                auto_send = st.toggle("Auto-send on first detection in session", value=False)
                send_now = st.button("Send Critical Alerts Now")

                if "last_webhook_digest" not in st.session_state:
                    st.session_state["last_webhook_digest"] = None

                if not critical_events.empty:
                    event_payload = critical_events[
                        [
                            "timestamp",
                            "card",
                            "room",
                            "risk_score",
                            "severity",
                            "response_action",
                            "block_until",
                            "reasons",
                            "source",
                            "trust_score",
                            "challenge_required",
                            "challenge_status",
                            "lottery_trap_triggered",
                            "biometric_required",
                            "biometric_status",
                            "biometric_confidence",
                        ]
                    ].copy()
                    event_payload["timestamp"] = event_payload["timestamp"].astype(str)
                    compact_events = event_payload.to_dict(orient="records")
                    event_digest = hashlib.sha256(
                        json.dumps(compact_events, sort_keys=True).encode("utf-8")
                    ).hexdigest()

                    should_send = send_now or (
                        auto_send and st.session_state["last_webhook_digest"] != event_digest
                    )
                    if should_send:
                        if not webhook_urls:
                            st.error("No webhook endpoints configured. Set ALERT_WEBHOOK_URLS.")
                        else:
                            alert_bundle = {
                                "alert_type": "critical_access_security_events",
                                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                                "critical_count": len(compact_events),
                                "events_digest": event_digest,
                                "events": compact_events,
                            }
                            success_count = 0
                            errors = []
                            for endpoint in webhook_urls:
                                try:
                                    status, _ = _send_webhook(endpoint, alert_bundle)
                                    if 200 <= status < 300:
                                        success_count += 1
                                    else:
                                        errors.append(f"{endpoint} -> HTTP {status}")
                                except url_error.HTTPError as http_exc:
                                    errors.append(f"{endpoint} -> HTTP {http_exc.code}")
                                except Exception as exc:
                                    errors.append(f"{endpoint} -> {exc}")

                            if success_count:
                                st.success(
                                    f"Delivered critical alert bundle to {success_count}/{len(webhook_urls)} endpoint(s)."
                                )
                                st.session_state["last_webhook_digest"] = event_digest
                            if errors:
                                st.warning("Some webhook deliveries failed:")
                                st.write(errors)
                else:
                    st.info("No critical events available for webhook delivery.")
                st.markdown("</div>", unsafe_allow_html=True)

            with policy_tab:
                st.markdown('<div class="section">', unsafe_allow_html=True)
                st.subheader("Policy What-If Simulator")
                user_types = baseline.get("user_types", [])
                rooms = baseline.get("rooms", [])

                if user_types and rooms:
                    sim_col1, sim_col2, sim_col3 = st.columns(3)
                    sim_user_type = sim_col1.selectbox("User Type", options=user_types)
                    sim_action = sim_col2.selectbox("Action", options=["grant", "revoke"])
                    sim_room = sim_col3.selectbox("Room", options=rooms)

                    simulation = simulate_policy_change(
                        baseline=baseline,
                        target_user_type=sim_user_type,
                        action=sim_action,
                        target_room=sim_room,
                    )

                    m1, m2, m3, m4 = st.columns(4)
                    m1.metric("Cards In Scope", simulation["cards_in_scope"])
                    m2.metric("Exposure Delta", simulation["exposure_delta"])
                    m3.metric("Denied Attempts To Room", simulation["denied_attempts_to_target"])
                    m4.metric("Risk Delta", simulation["risk_delta"])

                    st.write(
                        {
                            "added_rooms": simulation["added_rooms"],
                            "removed_rooms": simulation["removed_rooms"],
                            "post_policy_rooms": simulation["post_rooms"],
                        }
                    )

                    if simulation["risk_delta"] >= 20:
                        recommendation = "reject_or_require_strict_approval"
                        st.error("High blast-radius change. Require approval workflow.")
                    elif simulation["risk_delta"] >= 8:
                        recommendation = "manual_review_required"
                        st.warning("Moderate blast-radius change. Review before rollout.")
                    else:
                        recommendation = "safe_to_proceed_with_standard_approval"
                        st.success("Low estimated blast radius.")

                    request_payload = {
                        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                        "request_type": "policy_change_what_if",
                        "change": {
                            "user_type": sim_user_type,
                            "action": sim_action,
                            "target_room": sim_room,
                        },
                        "analysis": simulation,
                        "recommendation": recommendation,
                    }
                    canonical_request = json.dumps(request_payload, sort_keys=True, separators=(",", ":"))
                    request_signature = hmac.new(
                        signing_key.encode("utf-8"),
                        canonical_request.encode("utf-8"),
                        digestmod=hashlib.sha256,
                    ).hexdigest()
                    signed_request = {
                        "payload": request_payload,
                        "signature_algorithm": "HMAC-SHA256",
                        "signature_hex": request_signature,
                    }

                    st.download_button(
                        "Download change request (JSON)",
                        data=json.dumps(signed_request, indent=2),
                        file_name=f"policy_change_request_{sim_user_type}_{sim_action}_{sim_room}.json",
                        mime="application/json",
                    )

                    compact_request_json = json.dumps(signed_request, sort_keys=True, separators=(",", ":"))
                    st.download_button(
                        "Download API request (compact JSON)",
                        data=compact_request_json,
                        file_name=f"policy_change_request_{sim_user_type}_{sim_action}_{sim_room}.compact.json",
                        mime="application/json",
                    )
                else:
                    st.info("Not enough data to model policy baseline.")
                st.markdown("</div>", unsafe_allow_html=True)
