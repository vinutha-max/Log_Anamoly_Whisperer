"""Sign-in screen and session handling. Account logic is in analyzer/users.py."""
import time

import streamlit as st

from analyzer import users

IDLE_TIMEOUT = 30 * 60  # seconds without any action before signing out


def start_session(user):
    st.session_state.clear()  # nothing from a previous user may carry over
    st.session_state["user"] = user
    st.session_state["last_active"] = time.time()


def logout():
    st.session_state.clear()


def login_page():
    _, middle, _ = st.columns([1, 1.6, 1])
    with middle:
        st.title("🔍 Log Anomaly Whisperer")
        st.caption("Sign in to analyse logs, compare them and keep your own history.")
        if notice := st.session_state.pop("notice", None):
            st.info(notice)

        sign_in, sign_up = st.tabs(["Sign in", "Create account"])
        with sign_in, st.form("login"):
            username = st.text_input("Username", max_chars=30, key="login_username")
            password = st.text_input("Password", type="password", max_chars=128,
                                     key="login_password")
            if st.form_submit_button("Sign in", type="primary", width="stretch"):
                user, error = users.authenticate(username, password)
                if user:
                    start_session(user)
                    st.rerun()
                st.error(error)

        with sign_up, st.form("register"):
            new_name = st.text_input("Username", max_chars=30, key="new_username",
                                     help="3-30 characters: letters, numbers, _ . or -")
            new_password = st.text_input("Password", type="password", max_chars=128,
                                         key="new_password",
                                         help="At least 8 characters with a letter and a number")
            confirm = st.text_input("Confirm password", type="password", max_chars=128,
                                    key="confirm_password")
            if st.form_submit_button("Create account", type="primary", width="stretch"):
                problems = users.register(new_name, new_password, confirm)
                for problem in problems:
                    st.error(problem)
                if not problems:
                    st.success("Account created. Open the Sign in tab to continue.")


def require_user():
    """Return the signed-in user's history key, or show the sign-in screen and stop."""
    user = st.session_state.get("user")
    if user and time.time() - st.session_state["last_active"] > IDLE_TIMEOUT:
        logout()
        st.session_state["notice"] = "You were signed out after 30 minutes of inactivity."
        user = None
    if not user:
        login_page()  # called directly, so any page address shows the sign-in screen
        st.stop()
    st.session_state["last_active"] = time.time()
    st.sidebar.write("Signed in as")
    st.sidebar.text(user["username"])
    st.sidebar.button("Log out", on_click=logout)
    return f"user:{user['id']}"
