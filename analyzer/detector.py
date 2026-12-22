"""STEP 2 - Find anomalies using predefined rules and simple statistics."""
import re
from dataclasses import dataclass

import numpy as np
import pandas as pd

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}
ANOMALY_COLUMNS = ["severity", "type", "subject", "description", "count", "first_seen", "last_seen", "lines"]

FAILED_LOGIN = re.compile(
    r"failed password|authentication failure|login failed|failed login|invalid password", re.I)
GOOD_LOGIN = re.compile(r"accepted (?:password|publickey)|login success|logged in successfully", re.I)

SIGNATURES = [
    ("SQL injection attempt", "High",
     r"union(?:\s|\+|%20)+(?:all(?:\s|\+|%20)+)?select|(?:\'|%27)(?:\s|\+|%20)*or(?:\s|\+|%20)+(?:\'|%27)?1|drop(?:\s|\+|%20)+table"),
    ("Path traversal attempt", "High", r"\.\./|%2e%2e(?:%2f|/)|/etc/passwd"),
    ("Cross-site scripting attempt", "High", r"<script|%3cscript"),
    ("Sensitive file probe", "Medium", r"/\.env\b|/\.git/|/wp-login\.php|/phpmyadmin"),
    ("Resource exhaustion", "High", r"out of memory|outofmemoryerror|no space left|disk full"),
    ("Process crash", "High", r"segfault|segmentation fault|kernel panic|core dumped"),
]


@dataclass
class Settings:
    window_minutes: int = 5      # sliding window for login and scan rules
    failed_logins: int = 5       # failures from one IP inside the window
    client_errors: int = 10      # HTTP 4xx from one IP inside the window
    repeat_errors: int = 5       # same error message this many times
    z_threshold: float = 3.5     # how unusual a time bucket must be
    bucket_minutes: int = 5      # bucket size for spike detection


def make_anomaly(severity, kind, description, rows, subject=""):
    """`subject` (an IP or message pattern) identifies the same problem across two logs."""
    return {
        "severity": severity,
        "type": kind,
        "subject": subject,
        "description": description,
        "count": int(len(rows)),
        "first_seen": rows["timestamp"].min(),
        "last_seen": rows["timestamp"].max(),
        "lines": [int(n) for n in rows["line_no"]],
    }


def bursts(rows, window_minutes, threshold):
    """Yield every group where >= threshold events fall inside one sliding window.
    `rows` must be sorted by time. Overlapping windows are merged into one burst."""
    times = rows["timestamp"].to_numpy()
    window = np.timedelta64(window_minutes, "m")
    start, found = 0, []
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        if end - start + 1 >= threshold:
            if found and start <= found[-1][1]:
                found[-1][1] = end
            else:
                found.append([start, end])
    for first, last in found:
        yield rows.iloc[first:last + 1]


def detect_brute_force(df, cfg):
    results = []
    failed = df[df["message"].str.contains(FAILED_LOGIN) & (df["ip"] != "")]
    success = df[df["message"].str.contains(GOOD_LOGIN)]
    for ip, rows in failed.groupby("ip"):
        for burst in bursts(rows, cfg.window_minutes, cfg.failed_logins):
            results.append(make_anomaly(
                "High", "Repeated failed logins",
                f"{len(burst)} failed logins from {ip}", burst, ip))
            end = burst["timestamp"].max()
            later = success[(success["ip"] == ip) & (success["timestamp"] >= end)
                            & (success["timestamp"] <= end + pd.Timedelta(minutes=cfg.window_minutes))]
            if len(later):
                results.append(make_anomaly(
                    "High", "Login succeeded after failures",
                    f"{ip} logged in right after repeated failures - check this account", later, ip))
    return results


def detect_scanning(df, cfg):
    results = []
    errors = df[df["status"].between(400, 499) & (df["ip"] != "")]
    for ip, rows in errors.groupby("ip"):
        for burst in bursts(rows, cfg.window_minutes, cfg.client_errors):
            results.append(make_anomaly(
                "Medium", "Possible scanning",
                f"{len(burst)} client errors (4xx) from {ip}", burst, ip))
    return results


def message_template(message):
    """Replace changing parts so 'user 12' and 'user 97' count as the same error."""
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "<ip>", message)
    text = re.sub(r"\b0x[0-9a-fA-F]+\b|\b[0-9a-f]{8,}\b", "<hex>", text)
    return re.sub(r"\d+", "<n>", text)


def detect_repeated_errors(df, cfg):
    errors = df[df["level"].isin(["ERROR", "CRITICAL"])]
    results = []
    for template, rows in errors.groupby(errors["message"].map(message_template)):
        if len(rows) >= cfg.repeat_errors:
            results.append(make_anomaly(
                "Medium", "Repeated error", f"Seen {len(rows)} times: {template[:150]}", rows, template))
    return results


def detect_critical(df):
    results = []
    critical = df[df["level"] == "CRITICAL"]
    for template, rows in critical.groupby(critical["message"].map(message_template)):
        results.append(make_anomaly("High", "Critical entry", template[:150], rows, template))
    return results


def detect_signatures(df):
    results = []
    for name, severity, pattern in SIGNATURES:
        rows = df[df["message"].str.contains(pattern, case=False, regex=True)]
        if len(rows):
            results.append(make_anomaly(severity, name, rows["message"].iloc[0][:150], rows))
    return results


def robust_z_scores(counts):
    """Modified z-score based on the median, so one big spike cannot hide itself.
    Falls back to mean absolute deviation when most buckets are identical."""
    values = np.asarray(counts, dtype=float)
    median = np.median(values)
    deviation = np.abs(values - median)
    mad = np.median(deviation)
    if mad > 0:
        return 0.6745 * (values - median) / mad
    mean_ad = deviation.mean()
    if mean_ad > 0:
        return (values - median) / (1.253314 * mean_ad)
    return np.zeros_like(values)


def detect_spikes(df, cfg):
    results = []
    freq = f"{cfg.bucket_minutes}min"
    bucket = df["timestamp"].dt.floor(freq)
    first, last = bucket.min(), bucket.max()
    n_buckets = int((last - first) / pd.Timedelta(freq)) + 1
    # Too few buckets: no baseline. Too many: the file has a stray date.
    if n_buckets < 6 or n_buckets > 200_000:
        return results
    index = pd.date_range(first, last, freq=freq)
    checks = [
        ("Error spike", "High", df["level"].isin(["ERROR", "CRITICAL"])),
        ("Activity spike", "Low", pd.Series(True, index=df.index)),
    ]
    for kind, severity, mask in checks:
        counts = bucket[mask].value_counts().reindex(index, fill_value=0)
        scores = robust_z_scores(counts.values)
        typical = np.median(counts.values)
        for start, count, z in zip(index, counts.values, scores):
            if z > cfg.z_threshold and count >= 5:
                rows = df[mask & (bucket == start)]
                results.append(make_anomaly(
                    severity, kind,
                    f"{count} events in {cfg.bucket_minutes} min from {start:%d %b %H:%M} "
                    f"(typical {typical:g}, z-score {z:.1f})", rows))
    return results


def detect_all(df, cfg=None):
    """Run every rule and return anomalies sorted by severity, then time."""
    cfg = cfg or Settings()
    found = (detect_brute_force(df, cfg) + detect_scanning(df, cfg)
             + detect_repeated_errors(df, cfg) + detect_critical(df)
             + detect_signatures(df) + detect_spikes(df, cfg))
    table = pd.DataFrame(found, columns=ANOMALY_COLUMNS)
    if table.empty:
        return table
    return (table.assign(_rank=table["severity"].map(SEVERITY_ORDER))
            .sort_values(["_rank", "first_seen"]).drop(columns="_rank").reset_index(drop=True))
