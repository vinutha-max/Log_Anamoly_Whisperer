"""Re-create the demo files in sample_logs/ (all data is made up)."""
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(7)
OUT = Path(__file__).resolve().parent / "sample_logs"
OUT.mkdir(exist_ok=True)
START = datetime(2026, 11, 20, 9, 0, 0)


def save(name, events, header=None):
    lines = [line for _, line in sorted(events)]
    (OUT / name).write_text("\n".join(([header] if header else []) + lines) + "\n", encoding="utf-8")


def at(minute, second=None):
    return START + timedelta(minutes=minute, seconds=random.randrange(60) if second is None else second)


# 1. General application log with an error spike and a crash
events = []
for m in range(120):
    for _ in range(random.randint(2, 4)):
        t = at(m)
        events.append((t, f"{t:%Y-%m-%d %H:%M:%S} INFO Request {random.randint(1000, 9999)} completed"))
for i in range(30):
    t = at(70 + i % 4)
    events.append((t, f"{t:%Y-%m-%d %H:%M:%S} ERROR Database connection timeout after {random.randint(3, 9)}000 ms"))
t = at(75)
events.append((t, f"{t:%Y-%m-%d %H:%M:%S} CRITICAL Out of memory in worker 3"))
save("general_app.log", events)

# 2. The same style of data as CSV
rows = [(t, "{} {},{},{}".format(*line.split(" ", 3))) for t, line in events]
save("general_app.csv", rows, header="timestamp,level,message")

# 3. Web access log with scanning and injection attempts
events = []


def web(t, ip, path, status):
    events.append((t, f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S} +0530] "GET {path} HTTP/1.1" {status} 512'))


for m in range(60):
    for _ in range(random.randint(3, 6)):
        web(at(m), f"192.0.2.{random.randint(1, 30)}", random.choice(["/", "/about", "/products"]), 200)
for i in range(40):
    web(at(30, i), "203.0.113.50", f"/admin{i}", 404)
web(at(31), "203.0.113.50", "/../../etc/passwd", 400)
web(at(32), "203.0.113.50", "/item?id=1%27%20OR%201=1", 500)
web(at(33), "203.0.113.50", "/.env", 403)
save("web_access.log", events)

# 4. Linux auth log with a brute-force attack that ends in a successful login
events = []
for m in range(0, 60, 4):
    t = at(m)
    events.append((t, f"{t:%b %d %H:%M:%S} server1 sshd[{1000 + m}]: Accepted publickey for deploy "
                      f"from 192.0.2.10 port 52000 ssh2"))
for i in range(12):
    t = at(25, i * 4)
    events.append((t, f"{t:%b %d %H:%M:%S} server1 sshd[2000]: Failed password for root "
                      f"from 198.51.100.23 port {40000 + i} ssh2"))
t = at(26, 10)
events.append((t, f"{t:%b %d %H:%M:%S} server1 sshd[2000]: Accepted password for root "
                  f"from 198.51.100.23 port 40100 ssh2"))
save("linux_auth.log", events)

# 5. A quieter, earlier day of web traffic - use as Log A when comparing with web_access.log
events = []
for m in range(60):
    for _ in range(random.randint(3, 6)):
        web(at(m) - timedelta(days=1), f"192.0.2.{random.randint(1, 30)}",
            random.choice(["/", "/about", "/products"]), 200)
save("web_access_previous.log", events)
print("Sample logs written to", OUT)
