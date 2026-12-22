"""STEP 4 - Keep past analysis results in SQLite."""
import json
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "history.db"


def connect(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute("""CREATE TABLE IF NOT EXISTS analyses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at TEXT NOT NULL,
        filename TEXT NOT NULL,
        summary TEXT NOT NULL,
        anomalies TEXT NOT NULL,
        owner TEXT NOT NULL DEFAULT '')""")
    # Upgrade a database created by the first version of the app.
    if "owner" not in [c[1] for c in conn.execute("PRAGMA table_info(analyses)")]:
        conn.execute("ALTER TABLE analyses ADD COLUMN owner TEXT NOT NULL DEFAULT ''")
    return conn


def save_analysis(owner, filename, summary, anomalies, path=DB_PATH):
    records = anomalies.to_json(orient="records", date_format="iso")
    with closing(connect(path)) as conn, conn:  # inner `conn` commits the transaction
        cursor = conn.execute(
            "INSERT INTO analyses (created_at, filename, summary, anomalies, owner) "
            "VALUES (?, ?, ?, ?, ?)",
            (datetime.now().isoformat(sep=" ", timespec="seconds"), filename,
             json.dumps(summary), records, owner))
        return cursor.lastrowid


# Every query filters by owner, so users can only reach their own results.
def list_analyses(owner, path=DB_PATH):
    with closing(connect(path)) as conn:
        rows = conn.execute(
            "SELECT id, created_at, filename, summary FROM analyses WHERE owner = ? "
            "ORDER BY id DESC", (owner,)).fetchall()
    return [{"id": i, "saved_at": at, "file": name, **json.loads(s)} for i, at, name, s in rows]


def get_anomalies(owner, analysis_id, path=DB_PATH):
    with closing(connect(path)) as conn:
        row = conn.execute("SELECT anomalies FROM analyses WHERE id = ? AND owner = ?",
                           (analysis_id, owner)).fetchone()
    return json.loads(row[0]) if row else []


def delete_analysis(owner, analysis_id, path=DB_PATH):
    with closing(connect(path)) as conn, conn:
        conn.execute("DELETE FROM analyses WHERE id = ? AND owner = ?", (analysis_id, owner))
