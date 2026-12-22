"""Compare two logs. 'A' is the older / baseline log, 'B' is the newer one."""
import pandas as pd
from matplotlib.figure import Figure

from analyzer.detector import message_template

METRICS = [("Log lines", "total_lines"), ("Errors", "errors"), ("Warnings", "warnings"),
           ("Anomalies", "anomalies"), ("High severity", "high")]


def compare_summaries(a, b):
    return pd.DataFrame([{"metric": label, "A": a[key], "B": b[key], "change": b[key] - a[key]}
                         for label, key in METRICS])


def compare_counts(a, b, name):
    """a and b are Series of counts indexed by the thing being compared."""
    table = pd.concat([a.rename("A"), b.rename("B")], axis=1).fillna(0).astype(int)
    table["change"] = table["B"] - table["A"]
    table["status"] = ["New in B" if x == 0 else "Only in A" if y == 0 else "In both"
                       for x, y in zip(table["A"], table["B"])]
    table = table.sort_values("change", key=abs, ascending=False)
    return table.rename_axis(name).reset_index()


def compare_anomalies(a, b):
    """a and b are lists of anomaly dicts (fresh results or loaded from history)."""
    def index(records):
        found = {}
        for item in records:
            key = (item["type"], item.get("subject", ""))
            entry = found.setdefault(key, {"severity": item["severity"], "count": 0})
            entry["count"] += item["count"]
        return found

    old, new = index(a), index(b)
    rows = []
    for key in sorted(set(old) | set(new)):
        status = "New in B" if key not in old else "Only in A" if key not in new else "In both"
        rows.append({
            "status": status,
            "severity": (new.get(key) or old[key])["severity"],
            "type": key[0],
            "subject": key[1],
            "A": old.get(key, {}).get("count", 0),
            "B": new.get(key, {}).get("count", 0),
        })
    table = pd.DataFrame(rows, columns=["status", "severity", "type", "subject", "A", "B"])
    order = {"New in B": 0, "In both": 1, "Only in A": 2}
    return table.sort_values("status", key=lambda s: s.map(order), kind="stable").reset_index(drop=True)


def compare_messages(df_a, df_b):
    def counts(df):
        errors = df[df["level"].isin(["WARN", "ERROR", "CRITICAL"])]
        return errors["message"].map(message_template).value_counts()
    return compare_counts(counts(df_a), counts(df_b), "message_pattern")


def compare_ips(df_a, df_b):
    def counts(df):
        return df.loc[df["ip"] != "", "ip"].value_counts()
    return compare_counts(counts(df_a), counts(df_b), "ip")


def level_comparison_chart(df_a, df_b):
    table = pd.concat([df_a["level"].value_counts().rename("A"),
                       df_b["level"].value_counts().rename("B")], axis=1).fillna(0)
    fig = Figure(figsize=(10, 3.5))
    ax = fig.subplots()
    x = range(len(table))
    ax.bar([i - 0.2 for i in x], table["A"], width=0.4, label="A", color="#7C3AED")
    ax.bar([i + 0.2 for i in x], table["B"], width=0.4, label="B", color="#2563eb")
    ax.set_xticks(list(x), table.index)
    ax.set_title("Log levels: A vs B")
    ax.legend()
    fig.tight_layout()
    return fig
