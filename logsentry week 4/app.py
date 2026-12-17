"""LogSentry dashboard: upload an authentication log and see what it contains."""
from pathlib import Path

import altair as alt
import streamlit as st

import logsentry as ls
from dashboard_data import (
    IP_COLOURS,
    alerts_dataframe,
    failures_by_ip,
    failures_over_time,
    style_alerts,
    summary_numbers,
)

HERE = Path(__file__).parent
SAMPLES = {
    "Linux auth.log sample": ("sample_linux_auth.log", "auth"),
    "Simple format sample": ("sample_auth.log", "simple"),
    "Simple format sample with public IPs": ("sample_mixed_ips.log", "simple"),
}
FORMAT_LABELS = {"auth": "Linux auth.log", "simple": "Simple (Week 1 format)"}

st.set_page_config(page_title="LogSentry Dashboard", page_icon="🛡️", layout="wide")
st.title("🛡️ LogSentry Dashboard")
st.caption(
    "Only analyse logs from systems you own or have written permission to use. "
    "The built-in samples are generated, with made-up users."
)

# ---------- Sidebar: choose the data and the rules ----------
with st.sidebar:
    st.header("Log file")
    source = st.radio("Source", ["Upload a log file", "Use a built-in sample"])
    uploaded = None
    log_format = "auth"
    sample_choice = None

    if source == "Upload a log file":
        log_format = st.selectbox("Log format", list(FORMAT_LABELS), format_func=FORMAT_LABELS.get)
        uploaded = st.file_uploader("Choose a log file", type=["log", "txt"])
    else:
        sample_choice = st.selectbox("Sample", list(SAMPLES))

    st.header("Detection rules")
    threshold = st.slider("Failures needed to flag an IP", 2, 20, ls.FAILURE_THRESHOLD)
    window = st.slider("Time window (seconds)", 30, 600, ls.WINDOW_SECONDS, step=30)
    spray = st.slider("Different usernames for password spraying", 2, 15, ls.SPRAY_USER_THRESHOLD)

# ---------- Load the log ----------
records = None
skipped = 0
try:
    if uploaded is not None:
        text = uploaded.getvalue().decode("utf-8", errors="replace")
        records, skipped = ls.parse_text(text, log_format, f"'{uploaded.name}'")
    elif sample_choice is not None:
        filename, log_format = SAMPLES[sample_choice]
        path = HERE / filename
        records, skipped = ls.parse_log(str(path), log_format)
except ls.LogError as err:
    st.error(str(err))

if records is None:
    if source == "Upload a log file":
        st.info("Upload a log file in the sidebar to begin, or switch to a built-in sample.")
    st.stop()

# ---------- Work out the alerts ----------
alerts = (
    ls.find_bruteforce_alerts(records, threshold, window)
    + ls.find_spraying_alerts(records, spray)
)
alerts.sort(key=lambda a: a["time"])
numbers = summary_numbers(records, alerts, skipped)

# ---------- Summary numbers ----------
st.subheader("Summary")
cols = st.columns(5)
cols[0].metric("Login lines", numbers["login_lines"])
cols[1].metric("Successful logins", numbers["successful"])
cols[2].metric("Failed logins", numbers["failed"])
cols[3].metric("Alerts", numbers["alerts"])
cols[4].metric("Flagged IPs", numbers["flagged_ips"])
if skipped:
    st.caption(f"{skipped} other lines were skipped because they are not login attempts or could not be read.")

# ---------- Chart: failed logins over time ----------
st.subheader("Failed logins over time")
over_time, bucket = failures_over_time(records)
if over_time.empty:
    st.write("There are no failed logins in this file.")
else:
    st.caption(f"Failed logins per {bucket}")
    st.bar_chart(over_time, x="time", y="failures")

# ---------- Chart: failed logins per IP, coloured by type ----------
st.subheader("Failed logins by IP address")
by_ip = failures_by_ip(records)
if not by_ip.empty:
    chart = (
        alt.Chart(by_ip)
        .mark_bar()
        .encode(
            x=alt.X("ip:N", sort="-y", title="IP address"),
            y=alt.Y("failures:Q", title="Failed logins"),
            color=alt.Color(
                "ip_type:N",
                title="IP type",
                scale=alt.Scale(domain=list(IP_COLOURS), range=list(IP_COLOURS.values())),
            ),
            tooltip=["ip", "failures", "ip_type"],
        )
    )
    st.altair_chart(chart, width="stretch")

# ---------- Table: flagged IPs ----------
st.subheader("Flagged IPs")
if alerts:
    table = alerts_dataframe(alerts)
    st.dataframe(style_alerts(table), width="stretch", hide_index=True)
    left, right = st.columns(2)
    left.download_button("Download alerts.csv", table.drop(columns="ip_type").to_csv(index=False),
                         file_name="alerts.csv", mime="text/csv")
    right.download_button("Download alerts.json", ls.json.dumps(alerts, indent=2),
                          file_name="alerts.json", mime="application/json")
else:
    st.success("No alerts with the current rules.")
