"""Compare two uploaded files, or two saved analyses."""
import streamlit as st

from analyzer import storage
from analyzer.compare import (METRICS, compare_anomalies, compare_ips, compare_messages,
                              compare_summaries, level_comparison_chart)
from analyzer.report import safe_csv, summarise
from views.common import choose_input, load, sidebar_settings


def show_metrics(a, b):
    table = compare_summaries(a, b)
    for column, row in zip(st.columns(len(METRICS)), table.itertuples()):
        # More errors or anomalies is bad (red); line count is neutral.
        color = "off" if row.metric == "Log lines" or row.change == 0 else "inverse"
        column.metric(f"{row.metric} (B)", int(row.B), f"{int(row.change):+d}", delta_color=color)
    st.dataframe(table, hide_index=True)


def show_table(title, table, filename):
    st.subheader(title)
    if table.empty:
        st.info("Nothing to compare here.")
        return
    new = int((table["status"] == "New in B").sum())
    gone = int((table["status"] == "Only in A").sum())
    st.caption(f"{new} new in B, {gone} only in A, {len(table) - new - gone} in both")
    st.dataframe(table, width="stretch", hide_index=True)
    st.download_button("Download CSV", safe_csv(table), filename, "text/csv", key=filename)


def compare_files(cfg):
    left, right = st.columns(2)
    with left:
        name_a, data_a = choose_input("Log A (older / baseline)", "a")
    with right:
        name_b, data_b = choose_input("Log B (newer)", "b")
    if data_a is None or data_b is None:
        st.info("Choose both logs to compare them.")
        return
    first, second = load(name_a, data_a, cfg), load(name_b, data_b, cfg)
    if first is None or second is None:
        return
    df_a, info_a, anom_a = first
    df_b, info_b, anom_b = second
    if info_a["formats"] != info_b["formats"]:
        st.warning("The two logs have different formats, so most items will look new or missing.")

    show_metrics(summarise(df_a, anom_a), summarise(df_b, anom_b))
    st.pyplot(level_comparison_chart(df_a, df_b))
    show_table("Anomalies", compare_anomalies(anom_a.to_dict("records"), anom_b.to_dict("records")),
               "compare_anomalies.csv")
    show_table("Warning and error messages", compare_messages(df_a, df_b), "compare_messages.csv")
    show_table("IP addresses", compare_ips(df_a, df_b), "compare_ips.csv")


def compare_saved(owner):
    items = {i["id"]: i for i in storage.list_analyses(owner)}
    if len(items) < 2:
        st.info("Save at least two analyses (Analyse page, 'Save to history') to compare them.")
        return

    def label(i):
        return f"#{i} {items[i]['file']} ({items[i]['saved_at']})"

    ids = list(items)
    left, right = st.columns(2)
    a = left.selectbox("Analysis A (older / baseline)", ids, index=1, format_func=label)
    b = right.selectbox("Analysis B (newer)", ids, index=0, format_func=label)
    if a == b:
        st.warning("Pick two different analyses.")
        return
    show_metrics(items[a], items[b])
    show_table("Anomalies",
               compare_anomalies(storage.get_anomalies(owner, a), storage.get_anomalies(owner, b)),
               "saved_anomalies.csv")
    st.caption("History keeps summaries and anomalies only. For message and IP differences, "
               "compare the two files.")


def compare_page(owner):
    st.title("⚖️ Compare logs")
    cfg = sidebar_settings()
    mode = st.radio("Compare", ["Two files", "Two saved analyses"], horizontal=True)
    if mode == "Two files":
        compare_files(cfg)
    else:
        compare_saved(owner)
