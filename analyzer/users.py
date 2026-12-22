"""User accounts in SQLite. Passwords are salted and hashed - never stored as text."""
import hashlib
import hmac
import re
import secrets
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from analyzer.storage import DB_PATH

USERNAME_RULE = re.compile(r"[A-Za-z0-9_.-]{3,30}")
ITERATIONS = 600_000        # PBKDF2-HMAC-SHA256 work factor
MAX_ATTEMPTS = 5            # wrong passwords before a temporary lock
LOCK_SECONDS = 300


def connect(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    # COLLATE NOCASE + UNIQUE: "Pavan" and "pavan" cannot both exist.
    conn.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE COLLATE NOCASE,
        password_hash TEXT NOT NULL,
        failed_attempts INTEGER NOT NULL DEFAULT 0,
        locked_until REAL NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
    return conn


def hash_password(password, salt=None, iterations=ITERATIONS):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    _, iterations, salt, _ = stored.split("$")
    candidate = hash_password(password, bytes.fromhex(salt), int(iterations))
    return hmac.compare_digest(candidate, stored)


def validate(username, password, confirm):
    """Return a list of problems; an empty list means the input is acceptable."""
    problems = []
    if not USERNAME_RULE.fullmatch(username):
        problems.append("Username must be 3-30 characters: letters, numbers, _ . or -")
    if not 8 <= len(password) <= 128:
        problems.append("Password must be 8-128 characters.")
    if not (re.search(r"[A-Za-z]", password) and re.search(r"\d", password)):
        problems.append("Password needs at least one letter and one number.")
    if username and password.lower() == username.lower():
        problems.append("Password must be different from the username.")
    if password != confirm:
        problems.append("Passwords do not match.")
    return problems


def register(username, password, confirm, path=DB_PATH):
    """Create an account. Returns a list of problems (empty on success)."""
    username = username.strip()
    problems = validate(username, password, confirm)
    if problems:
        return problems
    try:
        with closing(connect(path)) as conn, conn:
            conn.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                         (username, hash_password(password)))
    except sqlite3.IntegrityError:  # the database enforces uniqueness, even for simultaneous sign-ups
        return ["That username is already taken."]
    return []


def authenticate(username, password, path=DB_PATH, now=None):
    """Return (user, "") on success, or (None, error message)."""
    now = time.time() if now is None else now
    wrong = "Incorrect username or password."
    if not username.strip() or not password or len(password) > 128:
        return None, wrong
    with closing(connect(path)) as conn, conn:
        row = conn.execute(
            "SELECT id, username, password_hash, failed_attempts, locked_until "
            "FROM users WHERE username = ?", (username.strip(),)).fetchone()
        if row is None:
            hash_password(password)  # same delay as a real check, so names are harder to guess
            return None, wrong
        user_id, name, stored, failed, locked_until = row
        if now < locked_until:
            return None, "Too many failed attempts. Try again in a few minutes."
        if not verify_password(password, stored):
            failed += 1
            lock = now + LOCK_SECONDS if failed >= MAX_ATTEMPTS else 0
            conn.execute("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                         (0 if lock else failed, lock, user_id))
            return None, wrong
        conn.execute("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?",
                     (user_id,))
    return {"id": user_id, "username": name}, ""
