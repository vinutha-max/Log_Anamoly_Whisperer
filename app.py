"""The website's entry point. Run with:  streamlit run app.py"""
from functools import partial

import streamlit as st

from auth import require_user
from views.analyse import analyse_page
from views.compare import compare_page
from views.history import history_page
from views.theme import apply_theme

st.set_page_config(page_title="Log Anomaly Whisperer", page_icon="🔍", layout="wide")
apply_theme()

owner = require_user()  # nothing below runs until the user is signed in

st.navigation([
    st.Page(partial(analyse_page, owner), title="Analyse", icon="🔍", url_path="analyse", default=True),
    st.Page(partial(compare_page, owner), title="Compare", icon="⚖️", url_path="compare"),
    st.Page(partial(history_page, owner), title="History", icon="📚", url_path="history"),
]).run()
