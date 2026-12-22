"""Pieces shared by the pages."""
from pathlib import Path

import pandas as pd
import streamlit as st

from analyzer.detector import Settings, detect_all
from analyzer.parser import parse_file

SAMPLES = Path(__file__).resolve().parent.parent / "sample_logs"


def sidebar_settings():
    with st.sidebar.expander("Detection settings"):
        return Settings(
            window_minutes=st.slider("Window (minutes)", 1, 60, 5),
            failed_logins=st.slider("Failed logins per IP", 3, 50, 5),
            client_errors=st.slider("4xx errors per IP", 5, 200, 10),
            repeat_errors=st.slider("Repeated error count", 2, 100, 5),
            z_threshold=st.slider("Spike z-score", 2.0, 10.0, 3.5, 0.5),
            bucket_minutes=st.select_slider("Spike bucket (minutes)", [1, 5, 10, 15, 30, 60], 5),
        )


def choose_input(label, key):
    uploaded = st.file_uploader(label, type=["txt", "log", "csv"], key=f"{key}_upload")
    samples = sorted(p.name for p in SAMPLES.iterdir())
    sample = st.selectbox("...or try a sample", ["None"] + samples, key=f"{key}_sample")
    if uploaded:
        return uploaded.name, uploaded.getvalue()
    if sample != "None":
        return sample, (SAMPLES / sample).read_bytes()
    return None, None


def load(name, data, cfg):
    """Parse and analyse one file; show an error and return None if it cannot be read."""
    try:
        df, info = parse_file(name, data)
    except (ValueError, pd.errors.ParserError) as error:
        st.error(f"{name}: {error}")
        return None
    if info["skipped"]:
        with st.expander(f"⚠️ {name}: {info['skipped']} lines could not be parsed"):
            st.code("\n".join(info["skipped_examples"]), language=None)
    return df, info, detect_all(df, cfg)
