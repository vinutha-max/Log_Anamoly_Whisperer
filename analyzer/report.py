"""STEP 3 - Summary numbers, charts and downloadable reports."""
import base64
import io
from datetime import datetime
from html import escape

import matplotlib
matplotlib.use("Agg")
from matplotlib.figure import Figure  # noqa: E402

from analyzer.ip_analysis import analyse_ips

LEVEL_COLORS = {"DEBUG": "#94a3b8", "INFO": "#3b82f6", "WARN": "#f59e0b",
                "ERROR": "#ef4444", "CRITICAL": "#7f1d1d"}


def summarise(df, anomalies):
    return {
        "total_lines": int(len(df)),
        "errors": int(df["level"].isin(["ERROR", "CRITICAL"]).sum()),
        "warnings": int((df["level"] == "WARN").sum()),
        "anomalies": int(len(anomalies)),
        "high": int((anomalies["severity"] == "High").sum()),
        "start": f"{df['timestamp'].min():%Y-%m-%d %H:%M:%S}",
        "end": f"{df['timestamp'].max():%Y-%m-%d %H:%M:%S}",
    }


def timeline_chart(df, bucket_minutes=5):
    freq = f"{bucket_minutes}min"
    bucket = df["timestamp"].dt.floor(freq)
    total = bucket.value_counts().sort_index()
    errors = bucket[df["level"].isin(["ERROR", "CRITICAL"])].value_counts()
    errors = errors.reindex(total.index, fill_value=0)
    fig = Figure(figsize=(10, 3.5))
    ax = fig.subplots()
    # Plot only buckets that have events; markers keep gaps and single points visible.
    ax.plot(total.index, total.values, ".-", color="#3b82f6", label="All events")
    ax.plot(errors.index, errors.values, ".-", color="#ef4444", label="Errors")
    ax.set_title(f"Events per {bucket_minutes} minutes")
    ax.legend()
    ax.grid(alpha=0.3)
    fig.autofmt_xdate()
    fig.tight_layout()
    return fig


def level_chart(df):
    counts = df["level"].value_counts()
    fig = Figure(figsize=(5, 3.5))
    ax = fig.subplots()
    ax.bar(counts.index, counts.values, color=[LEVEL_COLORS.get(k, "#64748b") for k in counts.index])
    ax.set_title("Log levels")
    fig.tight_layout()
    return fig


def safe_csv(table):
    """CSV bytes. Log text is untrusted: stop spreadsheet apps running it as a formula."""
    def guard(value):
        if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
            return "'" + value
        return value
    return table.apply(lambda column: column.map(guard)).to_csv(index=False).encode("utf-8")


def anomalies_csv(anomalies):
    table = anomalies.copy()
    table["lines"] = table["lines"].map(lambda ns: " ".join(map(str, ns[:50])))
    return safe_csv(table)


def figure_base64(fig):
    buffer = io.BytesIO()
    fig.savefig(buffer, format="png", dpi=110)
    return base64.b64encode(buffer.getvalue()).decode("ascii")


def html_report(filename, df, anomalies, bucket_minutes=5):
    s = summarise(df, anomalies)
    rows = "".join(
        f"<tr><td>{escape(a.severity)}</td><td>{escape(a.type)}</td><td>{escape(a.description)}</td>"
        f"<td>{a.count}</td><td>{a.first_seen:%Y-%m-%d %H:%M:%S}</td></tr>"
        for a in anomalies.itertuples()
    ) or "<tr><td colspan='5'>No anomalies detected.</td></tr>"
    ip_rows = "".join(
        f"<tr><td>{escape(i.ip)}</td><td>{escape(i.scope)}</td><td>{i.events}</td>"
        f"<td>{i.failed_logins}</td><td>{i.errors}</td><td>{i.risk} ({i.risk_score})</td></tr>"
        for i in analyse_ips(df, anomalies).head(15).itertuples()
    ) or "<tr><td colspan='6'>No IP addresses found.</td></tr>"
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Log Anomaly Report</title>
<style>body{{font-family:Arial,sans-serif;margin:32px;color:#111}}img{{max-width:100%}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:6px;text-align:left;
word-break:break-word}}th{{background:#f1f5f9}}</style></head><body>
<h1>Log Anomaly Whisperer - Summary Report</h1>
<p><b>File:</b> {escape(filename)}<br><b>Generated:</b> {datetime.now():%Y-%m-%d %H:%M}<br>
<b>Log period:</b> {s['start']} to {s['end']}</p>
<p>Lines: {s['total_lines']} | Errors: {s['errors']} | Warnings: {s['warnings']} |
Anomalies: {s['anomalies']} (High: {s['high']})</p>
<img alt="Timeline" src="data:image/png;base64,{figure_base64(timeline_chart(df, bucket_minutes))}">
<h2>Detected anomalies</h2>
<table><tr><th>Severity</th><th>Type</th><th>Description</th><th>Count</th><th>First seen</th></tr>
{rows}</table>
<h2>IP addresses (top 15 by risk)</h2>
<table><tr><th>IP</th><th>Scope</th><th>Events</th><th>Failed logins</th><th>Errors</th><th>Risk</th></tr>
{ip_rows}</table></body></html>""".encode("utf-8")
