"""Analyse one log file: anomalies, IP analysis, charts, entries and reports."""
from pathlib import Path

import streamlit as st

from analyzer import storage
from analyzer.ip_analysis import analyse_ips
from analyzer.report import (anomalies_csv, html_report, level_chart, safe_csv, summarise,
                             timeline_chart)
from views.common import choose_input, load, sidebar_settings


def ip_tab(df, anomalies, stem):
    ips = analyse_ips(df, anomalies)
    if ips.empty:
        st.info("No IP addresses were found in this log.")
        return
    one, two, three = st.columns(3)
    one.metric("Unique IPs", len(ips))
    two.metric("High risk", int((ips["risk"] == "High").sum()))
    three.metric("Public IPs", int((ips["scope"] == "Public").sum()))
    st.dataframe(ips, width="stretch", hide_index=True)
    st.caption("Risk score (0-100): 40 per High finding, 20 per Medium finding, 2 per failed "
               "login (max 20), plus up to 20 for the share of errors. It is a guide, not proof.")
    st.download_button("Download IP table CSV", safe_csv(ips), f"{stem}_ips.csv", "text/csv")

    chosen = st.selectbox("Inspect one IP address", ips["ip"])
    activity = df[df["ip"] == chosen]
    st.caption(f"{len(activity)} entries (showing up to 500)")
    st.dataframe(activity.head(500), width="stretch", hide_index=True)


def analyse_page(owner):
    st.title("🔍 Log Anomaly Whisperer")
    st.caption("Upload system or server logs and find unusual activity - no external log APIs.")
    cfg = sidebar_settings()
    name, data = choose_input("Upload a log file", "analyse")
    if data is None:
        st.info("Upload a TXT, LOG or CSV file, or pick a sample to begin.")
        return
    loaded = load(name, data, cfg)
    if loaded is None:
        return
    df, info, anomalies = loaded
    summary = summarise(df, anomalies)
    stem = Path(name).stem

    st.write(f"Detected format: **{', '.join(info['formats'])}**")
    labels = [("Log lines", "total_lines"), ("Errors", "errors"), ("Warnings", "warnings"),
              ("Anomalies", "anomalies"), ("High severity", "high")]
    for column, (label, key) in zip(st.columns(len(labels)), labels):
        column.metric(label, summary[key])

    tab_anomaly, tab_ip, tab_charts, tab_logs = st.tabs(
        ["Anomalies", "IP analysis", "Charts", "Log entries"])

    with tab_anomaly:
        if anomalies.empty:
            st.success("No anomalies found with the current settings.")
        else:
            st.dataframe(anomalies.drop(columns=["lines", "subject"]),
                         width="stretch", hide_index=True)
            choice = st.selectbox(
                "Inspect the log lines behind an anomaly", range(len(anomalies)),
                format_func=lambda i: f"{i + 1}. {anomalies.at[i, 'type']} - "
                                      f"{anomalies.at[i, 'description'][:80]}")
            rows = df[df["line_no"].isin(anomalies.at[choice, "lines"])]
            st.dataframe(rows.head(500), width="stretch", hide_index=True)

    with tab_ip:
        ip_tab(df, anomalies, stem)

    with tab_charts:
        st.pyplot(timeline_chart(df, cfg.bucket_minutes))
        st.pyplot(level_chart(df), width="content")

    with tab_logs:
        levels = st.multiselect("Levels", sorted(df["level"].unique()))
        query = st.text_input("Search message text")
        view = df[df["level"].isin(levels)] if levels else df
        if query:
            view = view[view["message"].str.contains(query, case=False, regex=False)]
        flagged = {n for lines in anomalies["lines"] for n in lines}
        st.caption(f"{len(view)} matching entries (showing up to 1000). 🚩 = part of an anomaly.")
        shown = view.head(1000).copy()
        shown.insert(0, "flag", ["🚩" if n in flagged else "" for n in shown["line_no"]])
        st.dataframe(shown, width="stretch", hide_index=True)

    st.subheader("Reports")
    one, two, three = st.columns(3)
    one.download_button("Download HTML report",
                        html_report(name, df, anomalies, cfg.bucket_minutes),
                        f"{stem}_report.html", "text/html")
    two.download_button("Download anomalies CSV", anomalies_csv(anomalies),
                        f"{stem}_anomalies.csv", "text/csv")
    if three.button("Save to history"):
        storage.save_analysis(owner, name, summary, anomalies)
        st.success("Saved. Open the History page to view it.")
