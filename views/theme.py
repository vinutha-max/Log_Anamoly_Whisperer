"""White background with blue and purple accents."""
import streamlit as st

CSS = """
<style>
.stApp h1 { color: #3730A3; }
.stApp h2, .stApp h3 { color: #4C1D95; }
[data-testid="stSidebar"] { border-right: 3px solid #7C3AED; }
.stApp button[kind="primary"], .stApp button[kind="primaryFormSubmit"] {
  background: linear-gradient(90deg, #2563EB, #7C3AED); border: none; color: #FFFFFF; }
[data-testid="stForm"] { border: 1px solid #DDD6FE; border-radius: 12px; }
[data-testid="stMetricValue"] { color: #1D4ED8; }
</style>
"""


def apply_theme():
    st.html(CSS)
