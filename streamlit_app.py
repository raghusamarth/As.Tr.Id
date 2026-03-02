import time
from collections import defaultdict
import requests  # for Ollama
import numpy as np
import pandas as pd
import streamlit as st
import pickle

# ============================
# CONFIG
# ============================
MODEL_PATH = r"D:\Projects\As.Tr.Id\network_ids_models.pkl"
OLLAMA_MODEL = "llama3.2"     # your local model name

# simple severity mapping
ATTACK_SEVERITY = {
    "DDoS": "Critical",
    "DoS Hulk": "High",
    "DoS GoldenEye": "High",
    "DoS Slowhttptest": "High",
    "DoS slowloris": "High",
    "PortScan": "Medium",
    "Bot": "Medium",
    "SSH-Patator": "Medium",
    "FTP-Patator": "Medium",
    "Web Attack   Brute Force": "Medium",
    "Web Attack   Sql Injection": "Critical",
    "Web Attack   XSS": "Medium",
    "Heartbleed": "Critical",
    "Infiltration": "Critical",
}


# ============================
# LLM (Ollama) INTEGRATION
# ============================

def ask_ollama(prompt: str, model: str = OLLAMA_MODEL) -> str:
    """
    Ask local Ollama model (e.g., llama3.2) running at localhost:11434.
    """
    try:
        res = requests.post(
            "http://localhost:11434/api/generate",
            json={
                "model": model,
                "prompt": prompt,
                "stream": False
            },
            timeout=120,
        )
        res.raise_for_status()
        return res.json().get("response", "")
    except Exception as e:
        return f"[LLM ERROR] {e}"


# ============================
# MODEL & PREPROCESS
# ============================

@st.cache_resource
def load_artifacts():
    with open(MODEL_PATH, "rb") as f:
        artifacts = pickle.load(f)
    return artifacts


def preprocess_df(df: pd.DataFrame, artifacts):
    """Apply the same preprocessing pipeline used in training."""
    feat_cols = artifacts["feature_columns"]
    pre = artifacts["preprocessor"]

    # ensure feature columns exist
    for c in feat_cols:
        if c not in df.columns:
            df[c] = 0

    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.fillna(0)

    X = df[feat_cols]
    X_trans = pre.transform(X)
    return X_trans


# ============================
# RADAR WIDGET
# ============================

def show_radar(threat_level: float):
    """Fake radar animation with threat % text."""
    radar_html = f"""
    <style>
    .radar-wrapper {{
        display: flex;
        justify-content: center;
        align-items: center;
        padding: 20px;
    }}
    .radar {{
        width: 220px;
        height: 220px;
        border-radius: 50%;
        border: 2px solid #00ff00;
        position: relative;
        overflow: hidden;
        box-shadow: 0 0 20px rgba(0, 255, 0, 0.6);
        background: radial-gradient(circle at center,
                    rgba(0,255,0,0.15) 0,
                    rgba(0,255,0,0.05) 40%,
                    rgba(0,255,0,0.01) 70%,
                    transparent 100%);
    }}
    .radar::before {{
        content: "";
        position: absolute;
        width: 200%;
        height: 200%;
        top: -50%;
        left: -50%;
        background: conic-gradient(
            rgba(0,255,0,0.6) 0deg,
            rgba(0,255,0,0.0) 60deg
        );
        animation: sweep 2s linear infinite;
    }}
    .radar-level {{
        position: absolute;
        bottom: 10px;
        width: 100%;
        text-align: center;
        color: #00ff00;
        font-size: 14px;
        font-weight: bold;
        text-shadow: 0 0 5px #000;
    }}
    @keyframes sweep {{
        from {{ transform: rotate(0deg); }}
        to   {{ transform: rotate(360deg); }}
    }}
    </style>
    <div class="radar-wrapper">
      <div class="radar">
        <div class="radar-level">Threat level: {int(threat_level*100)}%</div>
      </div>
    </div>
    """
    st.markdown(radar_html, unsafe_allow_html=True)


# ============================
# STREAMING / SIEM LOGIC
# ============================

def stream_simulation(
    df: pd.DataFrame,
    artifacts,
    delay_sec: float = 0.2,
    update_every: int = 5,
):
    """
    df: already trimmed to max_rows before calling.
    update_every: UI refresh frequency (higher = lighter, lower = smoother).
    Returns a summary dict at the end for LLM analysis.
    """
    iso = artifacts["iso_forest"]
    rf = artifacts["rf_clf"]

    X_trans = preprocess_df(df, artifacts)

    total_events = 0
    anomaly_count = 0
    attack_counts = defaultdict(int)
    severity_counts = defaultdict(int)
    top_src_ip = defaultdict(int)
    recent_events = []
    cumulative_anomalies = []

    # ---------- STATIC LAYOUT (created once) ----------
    top_left, top_right = st.columns([2, 3])
    radar_placeholder = top_left.empty()
    kpi_placeholder = top_right.empty()

    charts_row1_col1, charts_row1_col2 = st.columns(2)
    attack_chart_placeholder = charts_row1_col1.empty()
    timeline_chart_placeholder = charts_row1_col2.empty()

    charts_row2_col1, charts_row2_col2 = st.columns(2)
    severity_chart_placeholder = charts_row2_col1.empty()
    topip_chart_placeholder = charts_row2_col2.empty()

    table_placeholder = st.empty()

    last_label = "BENIGN"

    # ---------- STREAM LOOP ----------
    for i in range(len(df)):
        row = df.iloc[i]
        
        x_row = X_trans[i - 1].reshape(1, -1)
        iso_pred = iso.predict(x_row)[0]          # 1 normal, -1 anomaly
        iso_score = iso.decision_function(x_row)[0]

        total_events += 1
        label = "BENIGN"

        if iso_pred == -1:
            anomaly_count += 1
            label = rf.predict(x_row)[0]
            attack_counts[label] += 1

            # SIEM stats
            sev = ATTACK_SEVERITY.get(label, "Medium")
            severity_counts[sev] += 1

            # column names become Source_IP / Src_IP after itertuples
            src_ip = getattr(row, "Source_IP", getattr(row, "Src_IP", "Unknown"))
            top_src_ip[src_ip] += 1

        last_label = label

        ts = getattr(row, "Timestamp", i)
        src = getattr(row, "Source_IP", getattr(row, "Src_IP", ""))
        dst = getattr(row, "Destination_IP", getattr(row, "Dst_IP", ""))

        recent_events.append({
            "Timestamp": ts,
            "Src IP": src,
            "Dst IP": dst,
            "IF score": iso_score,
            "Predicted": label,
        })
        recent_events = recent_events[-40:]  # keep last 40

        cumulative_anomalies.append(anomaly_count)

        # Throttle UI updates to avoid lag
        if total_events % update_every != 0 and total_events != len(df):
            continue

        window = max(1, min(total_events, 500))
        threat_level = anomaly_count / window

        # ----- RADAR -----
        with radar_placeholder.container():
            show_radar(threat_level)

        # ----- KPIs -----
        with kpi_placeholder.container():
            c1, c2, c3 = st.columns(3)
            c1.metric("Total events", total_events)
            c2.metric("Anomalies", anomaly_count)
            c3.metric("Anomaly rate (%)",
                      f"{(anomaly_count / total_events) * 100:.2f}")

        # ----- Attack distribution -----
        with attack_chart_placeholder.container():
            if attack_counts:
                attacks_df = pd.DataFrame({
                    "Attack": list(attack_counts.keys()),
                    "Count": list(attack_counts.values())
                }).sort_values("Count", ascending=False)
                st.subheader("Detected attack types")
                st.bar_chart(attacks_df.set_index("Attack"))

        # ----- ONE dynamic timeline chart -----
        with timeline_chart_placeholder.container():
            timeline_df = pd.DataFrame(
                {"anomalies": cumulative_anomalies},
                index=pd.RangeIndex(start=1,
                                    stop=len(cumulative_anomalies) + 1)
            )
            st.subheader("Cumulative anomalies over events")
            st.line_chart(timeline_df)

        # ----- Severity distribution (SIEM-style) -----
        with severity_chart_placeholder.container():
            if severity_counts:
                sev_df = pd.DataFrame({
                    "Severity": list(severity_counts.keys()),
                    "Count": list(severity_counts.values())
                }).sort_values("Count", ascending=False)
                st.subheader("Alerts by severity")
                st.bar_chart(sev_df.set_index("Severity"))

        # ----- Top attacking IPs -----
        with topip_chart_placeholder.container():
            if top_src_ip:
                top_df = pd.DataFrame({
                    "Src IP": list(top_src_ip.keys()),
                    "Count": list(top_src_ip.values())
                }).sort_values("Count", ascending=False).head(10)
                st.subheader("Top attacking source IPs")
                st.bar_chart(top_df.set_index("Src IP"))

        # ----- Recent events table -----
        with table_placeholder.container():
            st.subheader("Recent events (SIEM log view)")
            st.dataframe(pd.DataFrame(recent_events),
                         use_container_width=True)

        time.sleep(delay_sec)

    # ---- Return summary for LLM after stream completes ----
    final_window = max(1, min(total_events, 500))
    final_threat = anomaly_count / final_window

    summary = {
        "total_events": total_events,
        "anomaly_count": anomaly_count,
        "threat_level": final_threat,
        "attack_counts": dict(attack_counts),
        "severity_counts": dict(severity_counts),
        "top_src_ip": sorted(top_src_ip.items(), key=lambda x: -x[1])[:5],
        "last_label": last_label,
    }
    return summary


# ============================
# MAIN APP
# ============================

def main():
    st.set_page_config(
        page_title="Network IDS Radar Dashboard",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    st.title("As.Tr.Id (Autonomous Threat and Intrusion Detection System)")

    artifacts = load_artifacts()

    st.sidebar.header("Controls")
    delay = st.sidebar.slider(
        "Delay between events (seconds)",
        min_value=0.05,
        max_value=1.0,
        value=0.15,
        step=0.05,
    )
    max_rows = st.sidebar.number_input(
        "Max rows to simulate (0 = all)",
        min_value=0,
        value=1000,
        step=100,
    )
    update_every = st.sidebar.slider(
        "UI update every N events",
        min_value=1,
        max_value=20,
        value=5,
        step=1,
        help="Higher values = less lag; lower = smoother but heavier.",
    )

    uploaded = st.file_uploader(
        "Upload CICIDS CSV file (any one of the day files)",
        type=["csv"],
    )

    if uploaded is not None:
        df = pd.read_csv(uploaded)
        st.write(
            f"Loaded file with **{df.shape[0]} rows** and "
            f"**{df.shape[1]} columns**"
        )

        # trim for performance
        if 0 < max_rows < len(df):
            df_sim = df.iloc[:max_rows].copy()
            st.info(f"Simulating only first {max_rows} rows to save memory.")
        else:
            df_sim = df

        if st.button("▶ Start radar scan"):
            summary = stream_simulation(
                df_sim,
                artifacts,
                delay_sec=delay,
                update_every=update_every,
            )

            # ===== After stream ends: AI SOC assistant (separate, not in loop) =====
            st.markdown("---")
            st.subheader("AI SOC Assistant (Llama 3.2)")

            summary_text = f"""
Total events: {summary['total_events']}
Total anomalies: {summary['anomaly_count']}
Final threat level: {summary['threat_level']*100:.2f}%

Attack counts: {summary['attack_counts']}
Severity counts: {summary['severity_counts']}
Top attacking IPs (ip, count): {summary['top_src_ip']}
Most recent detected label: {summary['last_label']}
"""

            ai_prompt = f"""
You are an AI SOC Analyst.
Given the final intrusion detection summary below, write:

1) A short situational report (3–5 lines).
2) 3 immediate mitigation actions the SOC team should consider.
3) One suggestion for how to tune IDS rules or network config.

Summary:
{summary_text}
"""

            with st.spinner("Asking Llama 3.2 for SOC analysis..."):
                ai_reply = ask_ollama(ai_prompt)

            st.info(ai_reply)

    else:
        st.info("Upload a CICIDS CSV to start the radar-based intrusion scan.")


if __name__ == "__main__":
    main()
