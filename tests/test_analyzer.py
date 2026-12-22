import sqlite3
from datetime import datetime
from pathlib import Path

import pytest

from analyzer import storage, users
from analyzer.compare import (compare_anomalies, compare_ips, compare_messages,
                              compare_summaries)
from analyzer.detector import detect_all
from analyzer.ip_analysis import analyse_ips, ip_scope
from analyzer.parser import parse_file
from analyzer.report import anomalies_csv, html_report, summarise

SAMPLES = Path(__file__).resolve().parent.parent / "sample_logs"
NOW = datetime(2026, 12, 5)


def run(name):
    df, info = parse_file(name, (SAMPLES / name).read_bytes(), now=NOW)
    return df, info, detect_all(df)


@pytest.mark.parametrize("name, expected", [
    ("general_app.log", {"Error spike", "Repeated error", "Critical entry", "Resource exhaustion"}),
    ("general_app.csv", {"Error spike", "Repeated error", "Critical entry"}),
    ("web_access.log", {"Possible scanning", "Path traversal attempt", "SQL injection attempt",
                        "Sensitive file probe"}),
    ("linux_auth.log", {"Repeated failed logins", "Login succeeded after failures"}),
])
def test_samples_are_detected(name, expected):
    df, info, anomalies = run(name)
    assert info["skipped"] == 0
    assert expected <= set(anomalies["type"])


def test_quiet_log_has_no_anomalies():
    text = "\n".join(f"2026-11-01 10:{m:02d}:00 INFO ok" for m in range(60))
    df, _ = parse_file("quiet.txt", text.encode())
    assert detect_all(df).empty


def test_slow_failures_are_not_brute_force():
    text = "\n".join(f"2026-11-01 {h:02d}:00:00 WARN Failed password from 10.0.0.1" for h in range(10))
    df, _ = parse_file("slow.log", text.encode())
    assert "Repeated failed logins" not in set(detect_all(df)["type"])


def test_syslog_year_rolls_back():
    df, _ = parse_file("a.log", b"Dec 31 23:59:00 host cron[1]: job done", now=datetime(2027, 1, 1))
    assert df["timestamp"].iloc[0].year == 2026


def test_bad_lines_are_counted_and_garbage_is_rejected():
    _, info = parse_file("a.log", b"2026-11-01 10:00:00 INFO ok\nnot a log line")
    assert info["skipped"] == 1
    for bad in (b"", b"hello world"):
        with pytest.raises(ValueError):
            parse_file("a.txt", bad)


def test_reports_escape_untrusted_text():
    df, _ = parse_file("x.log", b"2026-11-01 10:00:00 CRITICAL <script>alert(1)</script>")
    page = html_report("<b>.log", df, detect_all(df)).decode()
    assert "<script>" not in page and "<b>.log" not in page
    df, _ = parse_file("x.log", b"2026-11-01 10:00:00 CRITICAL =cmd()")
    assert "'=cmd()" in anomalies_csv(detect_all(df)).decode()


def test_history_is_private_to_each_user(tmp_path):
    db = tmp_path / "h.db"
    df, _, anomalies = run("linux_auth.log")
    new_id = storage.save_analysis("alice", "linux_auth.log", summarise(df, anomalies), anomalies, db)
    assert storage.list_analyses("alice", db)[0]["anomalies"] == len(anomalies)
    assert storage.list_analyses("bob", db) == []
    assert storage.get_anomalies("bob", new_id, db) == []
    storage.delete_analysis("bob", new_id, db)
    assert len(storage.get_anomalies("alice", new_id, db)) == len(anomalies)
    storage.delete_analysis("alice", new_id, db)
    assert storage.list_analyses("alice", db) == []


def test_old_database_is_upgraded(tmp_path):
    db = tmp_path / "old.db"
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE analyses (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT "
                     "NOT NULL, filename TEXT NOT NULL, summary TEXT NOT NULL, anomalies TEXT NOT NULL)")
    df, _, anomalies = run("linux_auth.log")
    storage.save_analysis("alice", "a.log", summarise(df, anomalies), anomalies, db)
    assert len(storage.list_analyses("alice", db)) == 1


def test_attacker_ip_ranks_first():
    for name, attacker in (("linux_auth.log", "198.51.100.23"), ("web_access.log", "203.0.113.50")):
        df, _, anomalies = run(name)
        ips = analyse_ips(df, anomalies)
        assert ips.iloc[0]["ip"] == attacker and ips.iloc[0]["risk"] == "High"
        assert (ips.iloc[1:]["risk"] == "Low").all()


@pytest.mark.parametrize("ip, scope", [
    ("192.168.1.5", "Private"), ("8.8.8.8", "Public"), ("127.0.0.1", "Loopback"),
    ("203.0.113.9", "Documentation/test"), ("999.1.1.1", "Not an IP"),
])
def test_ip_scope(ip, scope):
    assert ip_scope(ip) == scope


def test_comparison():
    df_a, _, anom_a = run("web_access_previous.log")
    df_b, _, anom_b = run("web_access.log")
    table = compare_anomalies(anom_a.to_dict("records"), anom_b.to_dict("records"))
    assert "Possible scanning" in set(table.loc[table["status"] == "New in B", "type"])
    ips = compare_ips(df_a, df_b).set_index("ip")
    assert ips.loc["203.0.113.50", "status"] == "New in B"
    same = compare_anomalies(anom_b.to_dict("records"), anom_b.to_dict("records"))
    assert set(same["status"]) == {"In both"}
    metrics = compare_summaries(summarise(df_a, anom_a), summarise(df_b, anom_b))
    assert metrics.set_index("metric").loc["Anomalies", "change"] == len(anom_b) - len(anom_a)
    assert len(compare_messages(df_a, df_b)) > 0
    assert compare_anomalies([], []).empty


def test_register_and_sign_in(tmp_path):
    db = tmp_path / "u.db"
    assert users.register("Pavan", "secret123", "secret123", db) == []
    user, error = users.authenticate("pavan", "secret123", db)
    assert user["username"] == "Pavan" and error == ""
    assert users.authenticate("Pavan", "wrong1234", db)[0] is None
    assert users.authenticate("nobody", "secret123", db)[0] is None
    assert users.authenticate("' OR 1=1 --", "x", db)[0] is None


def test_password_is_not_stored_in_plain_text_and_is_salted(tmp_path):
    db = tmp_path / "u.db"
    users.register("alice", "secret123", "secret123", db)
    users.register("bob", "secret123", "secret123", db)
    assert b"secret123" not in db.read_bytes()
    with sqlite3.connect(db) as conn:
        hashes = [r[0] for r in conn.execute("SELECT password_hash FROM users")]
    assert hashes[0] != hashes[1]


def test_duplicate_username_is_rejected(tmp_path):
    db = tmp_path / "u.db"
    users.register("alice", "secret123", "secret123", db)
    assert users.register(" ALICE ", "other1234", "other1234", db) == ["That username is already taken."]


@pytest.mark.parametrize("name, password, confirm", [
    ("ab", "secret123", "secret123"), ("bad name", "secret123", "secret123"),
    ("alice", "short1", "short1"), ("alice", "onlyletters", "onlyletters"),
    ("alice", "12345678", "12345678"), ("alice123", "alice123", "alice123"),
    ("alice", "secret123", "secret124"), ("", "", ""),
])
def test_invalid_registration(tmp_path, name, password, confirm):
    assert users.register(name, password, confirm, tmp_path / "u.db")


def test_lockout_after_repeated_failures(tmp_path):
    db = tmp_path / "u.db"
    users.register("alice", "secret123", "secret123", db)
    for _ in range(users.MAX_ATTEMPTS):
        users.authenticate("alice", "wrong1234", db, now=1000)
    assert "Too many" in users.authenticate("alice", "secret123", db, now=1001)[1]
    assert users.authenticate("alice", "secret123", db, now=1000 + users.LOCK_SECONDS + 1)[0]
