"""STEP 1 - Turn raw TXT/LOG/CSV files into one clean table.

Output columns: line_no, timestamp, level, source, ip, status, message
"""
import io
import re
from datetime import datetime, timedelta

import pandas as pd

COLUMNS = ["line_no", "timestamp", "level", "source", "ip", "status", "message"]

# 2026-11-01 10:15:30 ERROR something   |   [2026-11-01T10:15:30] [WARN]: something
GENERAL = re.compile(
    r"^\[?(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\]?"
    r"[\s\-|]*\[?(?P<level>TRACE|DEBUG|INFO|NOTICE|WARNING|WARN|ERROR|CRITICAL|FATAL)\b\]?"
    r"[\s:\-|]*(?P<msg>.*)$",
    re.IGNORECASE,
)

# Apache / Nginx common and combined formats
WEB = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}) [^\]]*\] '
    r'"(?P<req>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) \S+'
)

# Nov  1 10:15:30 host sshd[123]: msg   |   2026-11-01T10:15:30.1+05:30 host sshd[123]: msg
SYSLOG = re.compile(
    r"^(?:(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})|"
    r"(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+\S+\s+(?P<proc>[^\s:\[]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
LEVEL_ALIASES = {"WARNING": "WARN", "FATAL": "CRITICAL", "NOTICE": "INFO", "TRACE": "DEBUG"}


def normalise_level(level):
    level = str(level).strip().upper()
    return LEVEL_ALIASES.get(level, level) or "INFO"


def infer_level(message):
    """Syslog and some CSVs have no level, so guess it from the wording."""
    text = message.lower()
    if re.search(r"\b(panic|fatal|critical|out of memory|segfault)\b", text):
        return "CRITICAL"
    if re.search(r"\b(error|failure)\b", text):
        return "ERROR"
    if re.search(r"\b(failed|invalid|denied|warning|refused|timeout)\b", text):
        return "WARN"
    return "INFO"


def first_ip(text):
    match = IPV4.search(text)
    return match.group(0) if match else ""


def syslog_time(stamp, now):
    """Classic syslog has no year: use this year, or last year if that is in the future."""
    for year in (now.year, now.year - 1):
        try:
            parsed = datetime.strptime(f"{year} {' '.join(stamp.split())}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue
        if parsed <= now + timedelta(days=1):
            return parsed
    return None


def parse_line(line, now):
    """Return (record, format_name), or None if the line is not recognised."""
    try:
        if m := GENERAL.match(line):
            msg = m["msg"].strip()
            return {
                "timestamp": datetime.fromisoformat(m["ts"].replace(" ", "T")),
                "level": normalise_level(m["level"]),
                "source": "app", "ip": first_ip(msg), "status": 0, "message": msg,
            }, "General"
        if m := WEB.match(line):
            status = int(m["status"])
            return {
                "timestamp": datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S"),
                "level": "ERROR" if status >= 500 else "WARN" if status >= 400 else "INFO",
                "source": "web", "ip": m["ip"], "status": status,
                "message": f"{m['req']} -> {status}",
            }, "Web access"
        if m := SYSLOG.match(line):
            stamp = datetime.fromisoformat(m["iso"]) if m["iso"] else syslog_time(m["ts"], now)
            if stamp is None:
                return None
            msg = m["msg"].strip()
            return {
                "timestamp": stamp, "level": infer_level(msg), "source": m["proc"],
                "ip": first_ip(msg), "status": 0, "message": msg,
            }, "Syslog/auth"
    except ValueError:  # impossible date such as month 13
        return None
    return None


def parse_csv(text):
    raw = pd.read_csv(io.StringIO(text), dtype=str, keep_default_na=False)
    names = {c.strip().lower(): c for c in raw.columns}

    def pick(*options):
        return next((names[o] for o in options if o in names), None)

    ts_col = pick("timestamp", "time", "datetime", "date", "@timestamp")
    msg_col = pick("message", "msg", "event", "description", "log")
    if not ts_col or not msg_col:
        raise ValueError("CSV needs a timestamp column and a message column.")
    level_col = pick("level", "severity", "loglevel", "log_level")
    ip_col = pick("ip", "ip_address", "source_ip", "client_ip")
    status_col = pick("status", "status_code")

    rows, skipped = [], []
    for line_no, (_, row) in enumerate(raw.iterrows(), start=2):
        stamp = pd.to_datetime(row[ts_col], errors="coerce")
        if pd.isna(stamp):
            skipped.append(f"line {line_no}: bad timestamp {row[ts_col]!r}")
            continue
        msg = row[msg_col]
        status = row[status_col] if status_col else ""
        rows.append({
            "line_no": line_no,
            "timestamp": stamp.replace(tzinfo=None),
            "level": normalise_level(row[level_col]) if level_col else infer_level(msg),
            "source": "csv",
            "ip": row[ip_col] if ip_col else first_ip(msg),
            "status": int(status) if status.isdecimal() else 0,
            "message": msg,
        })
    return rows, skipped


def parse_file(filename, data, now=None):
    """Parse uploaded bytes. Returns (dataframe, info)."""
    now = now or datetime.now()
    text = data.decode("utf-8-sig", errors="replace")
    if not text.strip():
        raise ValueError("The file is empty.")

    formats = set()
    if filename.lower().endswith(".csv"):
        rows, skipped = parse_csv(text)
        formats.add("CSV")
    else:
        rows, skipped = [], []
        for line_no, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            result = parse_line(line.rstrip(), now)
            if result is None:
                skipped.append(f"line {line_no}: {line[:200]}")
                continue
            record, name = result
            record["line_no"] = line_no
            rows.append(record)
            formats.add(name)

    if not rows:
        raise ValueError("No recognisable log lines found. See the supported formats in README.md.")

    df = pd.DataFrame(rows, columns=COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values(["timestamp", "line_no"], kind="stable").reset_index(drop=True)
    info = {"formats": sorted(formats), "skipped": len(skipped), "skipped_examples": skipped[:10]}
    return df, info
