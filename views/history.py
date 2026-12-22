"""The signed-in user's saved analyses."""
import pandas as pd
import streamlit as st

from analyzer import storage


def history_page(owner):
    st.title("📚 Analysis history")
    items = storage.list_analyses(owner)
    if not items:
        st.info("Nothing saved yet. Analyse a file and click 'Save to history'.")
        return
    st.dataframe(pd.DataFrame(items), width="stretch", hide_index=True)
    names = {i["id"]: f"#{i['id']} {i['file']} ({i['saved_at']})" for i in items}
    chosen = st.selectbox("Open a saved analysis", list(names), format_func=names.get)
    saved = storage.get_anomalies(owner, chosen)
    if saved:
        st.dataframe(pd.DataFrame(saved).drop(columns=["lines", "subject"], errors="ignore"),
                     width="stretch", hide_index=True)
    else:
        st.success("That analysis had no anomalies.")
    if st.button("Delete this analysis"):
        storage.delete_analysis(owner, chosen)
        st.rerun()
