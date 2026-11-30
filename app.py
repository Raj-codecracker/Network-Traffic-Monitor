from __future__ import annotations

from datetime import datetime
from queue import Empty

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from analytics import append_demo_packets, detect_anomalies, make_demo_packets, summarize_traffic, top_talkers
from capture import CaptureController

st.set_page_config(page_title="Network Traffic Monitor", page_icon="🌐", layout="wide")
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700&display=swap');
.stApp{background:radial-gradient(ellipse at 12% 0%,#132540 0%,#080d18 45%,#080d18 100%);color:#e8f0fb}
html,body,[class*="css"]{font-family:'DM Sans',sans-serif}
[data-testid="stSidebar"]{background:#0c1422;border-right:1px solid #23334b}
.block-container{padding-top:1.5rem;max-width:1600px}
h1,h2,h3{font-family:'Space Grotesk',sans-serif;letter-spacing:-.03em}
.hero-kicker{color:#52d0df;text-transform:uppercase;letter-spacing:.17em;font-size:.72rem;font-weight:700}
.hero-title{font-family:'Space Grotesk',sans-serif;font-size:2.25rem;font-weight:700;color:#f3f7ff;margin:.15rem 0 .3rem}
.hero-sub,.muted{color:#8fa3c0;font-size:.88rem}
.metric-card{background:linear-gradient(145deg,#182a43,#0f192a);border:1px solid #293c57;border-radius:15px;padding:17px 19px;min-height:110px}
.metric-label{color:#91a6c2;font-size:.74rem;font-weight:700;letter-spacing:.08em}
.metric-value{color:#f0f6ff;font-family:'Space Grotesk';font-size:1.8rem;font-weight:700;margin-top:7px}
.metric-foot{color:#6f87a8;font-size:.72rem}
.section-head{color:#edf4ff;font-size:1.08rem;font-weight:700;margin:.4rem 0 .15rem}
.section-note{color:#8298b7;font-size:.76rem;margin-bottom:.6rem}
.status-pill{display:inline-block;border:1px solid #246b60;color:#61dfb7;background:#12352f;border-radius:30px;padding:5px 10px;font-size:.7rem;font-weight:700}
div[data-testid="stDataFrame"]{border:1px solid #293c57;border-radius:10px;overflow:hidden}
.stButton>button,.stDownloadButton>button{border-radius:9px;font-weight:700}
hr{border-color:#26364d}
footer{visibility:hidden}
</style>
""", unsafe_allow_html=True)


def pretty_bytes(value):
    value = float(value or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:,.1f} {unit}"
        value /= 1024
    return f"{value:,.1f} TB"


def style_chart(fig, height=300):
    fig.update_layout(
        height=height, paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#9bb0cc", family="DM Sans"), margin=dict(l=8, r=8, t=12, b=8),
        legend=dict(orientation="h", y=1.02, x=0, font=dict(size=10)),
        hoverlabel=dict(bgcolor="#142137", font_color="#eef5ff"),
    )
    fig.update_xaxes(gridcolor="rgba(143,170,205,.10)")
    fig.update_yaxes(gridcolor="rgba(143,170,205,.10)")
    return fig


if "traffic" not in st.session_state:
    st.session_state.traffic = make_demo_packets()
if "capture" not in st.session_state:
    st.session_state.capture = CaptureController()
if "capture_error" not in st.session_state:
    st.session_state.capture_error = ""
controller = st.session_state.capture

with st.sidebar:
    st.markdown("<div style='font-family:Space Grotesk;font-size:1.3rem;font-weight:700'>🌐 NET<span style='color:#45c6dc'>SCOPE</span></div><div class='muted'>NETWORK TRAFFIC INTELLIGENCE</div>", unsafe_allow_html=True)
    st.divider()
    st.markdown("**DATA SOURCE**")
    mode = st.radio("Traffic source", ["Demo traffic", "Live capture"], help="Live capture reads packets on the machine running this app.")
    interface = "default"
    if mode == "Live capture":
        try:
            import psutil
            options = ["default"] + sorted(psutil.net_if_addrs())
        except Exception:
            options = ["default"]
        interface = st.selectbox("Network interface", options)
        c1, c2 = st.columns(2)
        if c1.button("▶ Start", type="primary", disabled=controller.running, use_container_width=True):
            st.session_state.capture_error = ""
            controller.start(interface)
        if c2.button("■ Stop", disabled=not controller.running, use_container_width=True):
            controller.stop()
    else:
        st.markdown("<span class='status-pill'>● SYNTHETIC DEMO</span>", unsafe_allow_html=True)
        if st.button("↻ Reset demo data", use_container_width=True):
            st.session_state.traffic = make_demo_packets()
    st.divider()
    window = st.selectbox("TIME WINDOW", ["Last 5 minutes", "Last 15 minutes", "Last 30 minutes", "All captured"], index=1)
    st.caption("Hosted demo uses synthetic packets. Live capture requires local capture permissions.")
    st.divider()
    st.markdown("<div class='muted'>Python · Scapy · Streamlit · Pandas · Plotly</div>", unsafe_allow_html=True)

st.markdown("<div class='hero-kicker'>NETWORK OBSERVABILITY / LIVE TELEMETRY</div><div class='hero-title'>Network Traffic Monitor</div><div class='hero-sub'>Packets, protocols, bandwidth and unusual traffic patterns — in one view.</div>", unsafe_allow_html=True)
col1, col2 = st.columns([3, 1])
with col1:
    if mode == "Demo traffic":
        st.markdown("<span class='status-pill'>● DEMO MODE</span> <span class='muted'>Synthetic sample packets · no network is being captured</span>", unsafe_allow_html=True)
    elif controller.running:
        st.markdown("<span class='status-pill'>● CAPTURE RUNNING</span> <span class='muted'>Reading the selected local interface</span>", unsafe_allow_html=True)
    else:
        st.markdown("<span class='muted'>Capture stopped</span>", unsafe_allow_html=True)
with col2:
    st.markdown(f"<div style='text-align:right;color:#8298b7;font-size:.78rem'>UPDATED {datetime.now().strftime('%H:%M:%S')}</div>", unsafe_allow_html=True)
if st.session_state.capture_error:
    st.error(st.session_state.capture_error)


@st.fragment(run_every=2)
def dashboard():
    data = st.session_state.traffic.copy()
    if mode == "Demo traffic":
        data = append_demo_packets(data, 4)
        st.session_state.traffic = data
    else:
        while True:
            try:
                event, payload = controller.events.get_nowait()
            except Empty:
                break
            if event == "packet":
                data = pd.concat([data, pd.DataFrame([payload])], ignore_index=True)
            elif event == "error":
                st.session_state.capture_error = str(payload)
            elif event == "status":
                pass
        data = data.sort_values("timestamp").tail(5000).reset_index(drop=True) if not data.empty else data
        st.session_state.traffic = data
    if data.empty:
        st.info("No packets collected yet. Start a local capture or select Demo traffic.")
        return

    data["timestamp"] = pd.to_datetime(data["timestamp"], errors="coerce")
    data = data.dropna(subset=["timestamp"])
    minutes = {"Last 5 minutes": 5, "Last 15 minutes": 15, "Last 30 minutes": 30}.get(window)
    view = data if minutes is None else data[data.timestamp >= pd.Timestamp.now() - pd.Timedelta(minutes=minutes)]
    if view.empty:
        view = data
    m = summarize_traffic(view)
    cards = [
        ("PACKETS CAPTURED", f"{m['packets']:,}", "Frames in selected time window"),
        ("TOTAL TRAFFIC", pretty_bytes(m["bytes"]), "Combined upload and download"),
        ("UPLOAD / DOWNLOAD", f"{pretty_bytes(m['upload'])} / {pretty_bytes(m['download'])}", "Outbound vs inbound bytes"),
        ("PROTOCOLS SEEN", str(m["protocols"]), f"Average packet size: {m['avg_size']:,} B"),
    ]
    metrics = st.columns(4)
    for c, (label, value, foot) in zip(metrics, cards):
        c.markdown(f"<div class='metric-card'><div class='metric-label'>{label}</div><div class='metric-value'>{value}</div><div class='metric-foot'>{foot}</div></div>", unsafe_allow_html=True)

    left, right = st.columns([1.8, 1])
    with left:
        st.markdown("<div class='section-head'>Traffic over time</div><div class='section-note'>Packet bytes and counts in 30-second windows</div>", unsafe_allow_html=True)
        trend = view.set_index("timestamp").sort_index().resample("30s").agg(bytes=("length", "sum"), packets=("length", "size")).reset_index()
        fig = go.Figure()
        fig.add_trace(go.Scatter(x=trend.timestamp, y=trend.bytes, name="Bytes", mode="lines", line=dict(color="#45c6dc", width=2), fill="tozeroy", fillcolor="rgba(69,198,220,.12)"))
        fig.add_trace(go.Scatter(x=trend.timestamp, y=trend.packets, name="Packets", mode="lines", line=dict(color="#9b8cff", width=2), yaxis="y2"))
        fig.update_layout(yaxis=dict(title="Bytes / 30 sec"), yaxis2=dict(title="Packets", overlaying="y", side="right", showgrid=False))
        st.plotly_chart(style_chart(fig, 310), use_container_width=True, config={"displayModeBar": False})
    with right:
        st.markdown("<div class='section-head'>Protocol distribution</div><div class='section-note'>Share of packets per protocol</div>", unsafe_allow_html=True)
        protocol_counts = view.protocol.value_counts().rename_axis("Protocol").reset_index(name="Packets")
        fig = px.pie(protocol_counts, names="Protocol", values="Packets", hole=.66,
                     color_discrete_sequence=["#45c6dc", "#8b7cf6", "#37c99a", "#f1b85b", "#ed6c86", "#6f91c9", "#8bd7df", "#8793a8"])
        fig.update_traces(textposition="inside", textinfo="percent", marker=dict(line=dict(color="#101a2b", width=2)))
        st.plotly_chart(style_chart(fig, 310), use_container_width=True, config={"displayModeBar": False})

    a, b = st.columns(2)
    with a:
        st.markdown("<div class='section-head'>Top talkers</div><div class='section-note'>Hosts ranked by combined source and destination bytes</div>", unsafe_allow_html=True)
        talkers = top_talkers(view, 7)
        if not talkers.empty:
            fig = px.bar(talkers.sort_values("Bytes"), x="Bytes", y="IP address", orientation="h", color="Bytes", color_continuous_scale=["#1c5975", "#45c6dc"])
            fig.update_layout(coloraxis_showscale=False, xaxis_title="Bytes", yaxis_title="")
            st.plotly_chart(style_chart(fig, 260), use_container_width=True, config={"displayModeBar": False})
    with b:
        st.markdown("<div class='section-head'>Traffic direction</div><div class='section-note'>Upload and download byte distribution</div>", unsafe_allow_html=True)
        direction = view.groupby("direction", as_index=False)["length"].sum().rename(columns={"length": "Bytes"})
        fig = px.bar(direction, x="direction", y="Bytes", color="direction", color_discrete_map={"Upload": "#45c6dc", "Download": "#38c99a", "Other": "#9b8cff"})
        fig.update_layout(showlegend=False, xaxis_title="", yaxis_title="Bytes")
        st.plotly_chart(style_chart(fig, 260), use_container_width=True, config={"displayModeBar": False})

    st.markdown("<div class='section-head'>Traffic signals</div><div class='section-note'>Explainable heuristics for large frames, traffic bursts and destination concentration</div>", unsafe_allow_html=True)
    alerts = detect_anomalies(view)
    alert_cols = st.columns(min(3, len(alerts)))
    for i, alert in enumerate(alerts[:3]):
        alert_cols[i].warning(alert, icon="⚠️")

    st.markdown("<div class='section-head'>Packet explorer</div><div class='section-note'>Filter packet metadata and inspect endpoints, protocol, size and timestamps</div>", unsafe_allow_html=True)
    f1, f2, f3 = st.columns([1, 1, 2])
    protocols = ["All"] + sorted(view.protocol.dropna().unique().tolist())
    directions = ["All"] + sorted(view.direction.dropna().unique().tolist())
    selected_protocol = f1.selectbox("Protocol", protocols, key="protocol_filter")
    selected_direction = f2.selectbox("Direction", directions, key="direction_filter")
    ip_search = f3.text_input("Search IP", placeholder="Source or destination address", key="ip_filter")
    filtered = view.copy()
    if selected_protocol != "All":
        filtered = filtered[filtered.protocol == selected_protocol]
    if selected_direction != "All":
        filtered = filtered[filtered.direction == selected_direction]
    if ip_search.strip():
        query = ip_search.strip().lower()
        filtered = filtered[filtered.source_ip.astype(str).str.lower().str.contains(query) | filtered.destination_ip.astype(str).str.lower().str.contains(query)]
    display = filtered.sort_values("timestamp", ascending=False).copy()
    display["timestamp"] = display.timestamp.dt.strftime("%Y-%m-%d %H:%M:%S")
    display = display.rename(columns={"timestamp":"Time","source_ip":"Source IP","destination_ip":"Destination IP","protocol":"Protocol","length":"Length (B)","direction":"Direction","source_port":"Src Port","destination_port":"Dst Port","info":"Info"})
    st.dataframe(display[["Time","Source IP","Destination IP","Protocol","Length (B)","Direction","Src Port","Dst Port","Info"]], use_container_width=True, hide_index=True, height=330)
    st.download_button("↓ Export filtered packets (CSV)", filtered.to_csv(index=False).encode("utf-8"), "network_traffic_packets.csv", "text/csv")
    st.caption("Privacy: packet payloads are not stored. The explorer retains metadata and a short protocol summary only.")


dashboard()
