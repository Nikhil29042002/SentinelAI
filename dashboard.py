import os

import httpx
import pandas as pd
import plotly.express as px
import streamlit as st

st.set_page_config(page_title="SentinelAI | Security operations", layout="wide")
st.markdown(
    """<style>
.block-container{padding-top:3.5rem;max-width:1450px}
[data-testid=stMetric]{background:#11223b;color:#eef6ff;border:1px solid #26435b;border-radius:14px;padding:16px}
[data-testid=stMetricLabel] p{color:#a7c8dc}
h1{letter-spacing:-1.5px}
</style>""",
    unsafe_allow_html=True,
)
base = os.getenv("API_URL", "http://127.0.0.1:8000")
key = os.getenv("SENTINEL_KEY", "")


def api(path, prompt=None):
    try:
        with httpx.Client(
            base_url=base, headers={"X-API-Key": key}, timeout=190, trust_env=False
        ) as client:
            r = (
                client.get(path)
                if prompt is None
                else client.post(path, json={"prompt": prompt})
            )
            if r.status_code == 403:
                return {
                    "decision": "blocked",
                    "answer": "Blocked by policy",
                    "trace": r.headers.get("x-trace-id"),
                }
            r.raise_for_status()
            data = r.json()
            if prompt is not None:
                data["trace"] = r.headers["x-trace-id"]
            return data
    except httpx.HTTPError:
        st.error("Gateway unavailable or access denied. Check the API and shared key.")
        st.stop()


st.caption("SENTINELAI   /   LOCAL SECURITY OPERATIONS")
left, right = st.columns([5, 1])
left.title("Gateway overview")
right.button("Refresh", width="stretch")
health = api("/health")
st.caption(
    "🟢 API online     •     "
    + (
        "Demo echo"
        if health["mode"] == "echo"
        else health["model"] + (" • connected" if health["connected"] else " • offline")
    )
    + "     •     "
    + ("SQLite available" if health["database"] else "Storage unavailable")
)
with st.container(border=True):
    st.subheader("Secure chat")
    prompt = st.chat_input(
        "Ask a question or try a synthetic email address", max_chars=4096
    )
    if prompt:
        with st.spinner("Checking request and model output…"):
            result = api("/chat", prompt)
        st.caption(result["decision"].upper() + "   /   " + result["trace"])
        st.text(result["answer"])
if not key:
    st.info("Start with start.ps1 to enable protected reports.")
    st.stop()
stats = api("/security/statistics")
st.caption("RETAINED REQUESTS   /   CHAT · ANALYZE · REDACT")
for col, (name, field) in zip(
    st.columns(5),
    [
        ("Requests", "total"),
        ("Allowed incl. redacted", "allowed"),
        ("Blocked", "blocked"),
        ("PII redactions", "redactions"),
        ("Avg latency (ms)", "average_ms"),
    ],
):
    col.metric(name, stats[field])
df = pd.DataFrame(api("/security/events"))
if df.empty:
    st.info("Send a request to populate the event timeline.")
    st.stop()
st.caption("LATEST " + str(len(df)) + " EVENTS   /   UTC")
colors = {
    "allowed": "#35dbac",
    "blocked": "#ff6076",
    "redacted": "#37d5fa",
    "error": "#f7a853",
}


def show(col, title, fig):
    fig.update_layout(
        title=title,
        height=300,
        margin=dict(t=58, b=25, l=25, r=20),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        legend_orientation="h",
    )
    col.plotly_chart(fig, width="stretch", theme=None)


a, b = st.columns(2)
show(
    a,
    "Policy decisions",
    px.pie(
        df, names="decision", color="decision", color_discrete_map=colors, hole=0.68
    ),
)
show(
    b,
    "Threat categories",
    px.histogram(df, x="category", color="decision", color_discrete_map=colors),
)
a, b = st.columns(2)
show(
    a,
    "Event timeline",
    px.scatter(
        df,
        x=pd.to_datetime(df.timestamp, format="ISO8601"),
        y="elapsed_ms",
        color="decision",
        color_discrete_map=colors,
        labels={"x": "UTC", "elapsed_ms": "Latency (ms)"},
    ),
)
show(
    b,
    "Risk distribution",
    px.histogram(
        df,
        x="risk",
        nbins=10,
        color="decision",
        color_discrete_map=colors,
        range_x=[0, 100],
    ),
)
st.subheader("Audit trail")
term = st.text_input("Search by trace, category, route or decision")
filtered = df[
    df.astype(str)
    .apply(lambda s: s.str.contains(term, case=False, regex=False))
    .any(axis=1)
]
st.dataframe(filtered, hide_index=True, width="stretch")
st.download_button(
    "Export filtered CSV",
    filtered.replace(r"^([=+@-])", r"'\1", regex=True).to_csv(index=False),
    "sentinel-events.csv",
    "text/csv",
)
