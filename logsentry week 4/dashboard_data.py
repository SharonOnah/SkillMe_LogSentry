"""Data preparation for the LogSentry dashboard (kept separate so it can be tested)."""
import ipaddress

import pandas as pd

from logsentry import ALERT_FIELDS, TIME_FORMAT

# Colours used for the private/public IP stretch goal
IP_COLOURS = {
    "private": "#3b82f6",   # blue
    "public": "#f97316",    # orange
    "other": "#9ca3af",     # grey (reserved or unusual ranges)
    "invalid": "#9ca3af",
}


def classify_ip(ip):
    """Return 'private', 'public', 'other' or 'invalid' for an IP address string."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if address.is_private:
        return "private"
    if address.is_global:
        return "public"
    return "other"


def summary_numbers(records, alerts, skipped=0):
    failed = sum(1 for r in records if r["status"] == "FAILED")
    return {
        "login_lines": len(records),
        "successful": len(records) - failed,
        "failed": failed,
        "alerts": len(alerts),
        "flagged_ips": len({a["ip"] for a in alerts}),
        "skipped": skipped,
    }


def failures_over_time(records):
    """Failed logins grouped by minute (or by hour if the log spans more than 12 hours).

    Returns (dataframe with columns time and failures, bucket name).
    """
    stamps = [r["timestamp"] for r in records if r["status"] == "FAILED"]
    if not stamps:
        return pd.DataFrame({"time": [], "failures": []}), "minute"

    times = pd.to_datetime(stamps, format=TIME_FORMAT)
    span = times.max() - times.min()
    freq, bucket = ("min", "minute") if span <= pd.Timedelta(hours=12) else ("h", "hour")
    counts = pd.Series(1, index=times).resample(freq).sum()
    frame = counts.rename("failures").rename_axis("time").reset_index()
    return frame, bucket


def failures_by_ip(records, top=10):
    """The IPs with the most failed logins, with their private/public type."""
    counts = {}
    for r in records:
        if r["status"] == "FAILED":
            counts[r["ip"]] = counts.get(r["ip"], 0) + 1
    rows = [{"ip": ip, "failures": n, "ip_type": classify_ip(ip)} for ip, n in counts.items()]
    frame = pd.DataFrame(rows, columns=["ip", "failures", "ip_type"])
    return frame.sort_values("failures", ascending=False).head(top).reset_index(drop=True)


def alerts_dataframe(alerts):
    """Alerts as a table, with an extra ip_type column."""
    frame = pd.DataFrame(alerts, columns=ALERT_FIELDS)
    frame["ip_type"] = frame["ip"].map(classify_ip)
    return frame


def style_alerts(frame):
    """Colour the ip_type column so private and public addresses stand out."""
    def colour(value):
        return f"background-color: {IP_COLOURS.get(value, '#9ca3af')}; color: white"

    styler = frame.style
    apply_cells = getattr(styler, "map", None) or styler.applymap
    return apply_cells(colour, subset=["ip_type"])
