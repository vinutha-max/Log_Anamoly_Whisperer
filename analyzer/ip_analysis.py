"""IP address analysis - fully offline, using Python's built-in `ipaddress` module."""
import ipaddress

import pandas as pd

from analyzer.detector import FAILED_LOGIN, GOOD_LOGIN

IP_COLUMNS = ["ip", "scope", "risk", "risk_score", "events", "errors", "failed_logins",
              "successful_logins", "findings", "first_seen", "last_seen"]
POINTS = {"High": 40, "Medium": 20, "Low": 0}

PRIVATE = [ipaddress.ip_network(n) for n in
           ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]
DOCUMENTATION = [ipaddress.ip_network(n) for n in
                 ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def ip_scope(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return "Not an IP"
    if ip.is_loopback:
        return "Loopback"
    if any(ip in net for net in PRIVATE):
        return "Private"
    if any(ip in net for net in DOCUMENTATION):
        return "Documentation/test"
    return "Public" if ip.is_global else "Reserved"


def analyse_ips(df, anomalies):
    """One row per IP with activity counts and a 0-100 risk score.

    Score = 40 per High finding + 20 per Medium finding
          + 2 per failed login (max 20) + 20 x share of events that are errors.
    Spikes are ignored because they cover everyone active at that moment.
    """
    rows = df[df["ip"] != ""]
    if rows.empty:
        return pd.DataFrame(columns=IP_COLUMNS)

    findings = anomalies[~anomalies["type"].str.contains("spike")] if len(anomalies) else anomalies
    flagged = [(a.type, a.severity, set(a.lines)) for a in findings.itertuples()]

    result = []
    for ip, group in rows.groupby("ip"):
        lines = set(group["line_no"])
        # A set, so several bursts of the same kind count once.
        hits = {(kind, severity) for kind, severity, a_lines in flagged if lines & a_lines}
        errors = int((group["level"].isin(["ERROR", "CRITICAL"]) | (group["status"] >= 400)).sum())
        failed = int(group["message"].str.contains(FAILED_LOGIN).sum())
        score = (sum(POINTS[severity] for _, severity in hits)
                 + min(2 * failed, 20) + round(20 * errors / len(group)))
        score = min(score, 100)
        result.append({
            "ip": ip,
            "scope": ip_scope(ip),
            "risk": "High" if score >= 60 else "Medium" if score >= 30 else "Low",
            "risk_score": score,
            "events": len(group),
            "errors": errors,
            "failed_logins": failed,
            "successful_logins": int(group["message"].str.contains(GOOD_LOGIN).sum()),
            "findings": ", ".join(sorted({kind for kind, _ in hits})),
            "first_seen": group["timestamp"].min(),
            "last_seen": group["timestamp"].max(),
        })
    return (pd.DataFrame(result, columns=IP_COLUMNS)
            .sort_values(["risk_score", "events"], ascending=False).reset_index(drop=True))
