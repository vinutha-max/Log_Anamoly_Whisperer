# Log Anomaly Whisperer

A Streamlit website that reads system and server logs, finds unusual activity with
rules and statistics (no ML libraries, and log data is not sent to any external API), and
produces reports. Features: username and password accounts, anomaly detection, IP address analysis, log
comparison, private per-user history, white theme.

## Part A - Run it on your laptop

1. **Install** Python 3.10 or newer from python.org (on Windows tick *Add Python to PATH*),
   and Visual Studio Code.
2. **Unzip** this folder, open it in VS Code, then open *Terminal > New Terminal*.
3. **Create a virtual environment**

   Windows:

       python -m venv .venv
       .venv\Scripts\activate

   If PowerShell blocks activation, use a *Command Prompt* terminal instead.

   macOS / Linux:

       python3 -m venv .venv
       source .venv/bin/activate

4. **Install libraries**

       pip install -r requirements.txt

5. **Start the website**

       streamlit run app.py

   It opens at http://localhost:8501. Open **Create account**, choose a username and password,
   then sign in. Stop the server with `Ctrl+C`.
6. **Try it**: choose `linux_auth.log` in *...or try a sample*. You should see
   repeated failed logins followed by a successful one. Then try the other samples,
   click *Save to history*, and download the HTML report. Open the *IP analysis* tab. On the
   *Compare* page choose `web_access_previous.log` as A and `web_access.log` as B.
7. **Run the tests** (optional)

       pip install pytest
       python -m pytest -q

## Part B - How the code is built (read in this order)

| Step | File | What it does |
|---|---|---|
| 1 | `analyzer/parser.py` | Recognises each line with regular expressions and builds one table |
| 2 | `analyzer/detector.py` | Applies the anomaly rules and statistics |
| 3 | `analyzer/report.py` | Summary numbers, Matplotlib charts, HTML and CSV reports |
| 4 | `analyzer/storage.py` | Saves results in SQLite (`data/history.db`) |
| 5 | `analyzer/ip_analysis.py` | Per-IP activity, scope and risk score (offline) |
| 6 | `analyzer/compare.py` | Differences between two logs or saved analyses |
| 7 | `analyzer/users.py` and `auth.py` | Accounts, password hashing, sign-in and sessions |
| 8 | `views/` and `app.py` | The web pages and navigation |

Flow: **upload -> parse -> detect -> dashboard -> report / save**

`make_samples.py` re-creates the demo logs. `tests/` checks that the rules work.

### Detection rules

| Anomaly | Rule (defaults, adjustable in the sidebar) |
|---|---|
| Repeated failed logins | 5 or more from one IP within 5 minutes |
| Login succeeded after failures | Same IP succeeds within 5 minutes of such a burst |
| Possible scanning | 10 or more HTTP 4xx from one IP within 5 minutes |
| Repeated error | Same error message (numbers and IPs ignored) 5 or more times |
| Critical entry | Any CRITICAL / FATAL line |
| Attack / system signatures | SQL injection, path traversal, XSS, sensitive files, out of memory, disk full, crash |
| Error spike / Activity spike | A time bucket with at least 5 events and modified z-score above 3.5 |

**The statistics:** the log is cut into 5-minute buckets and events are counted per bucket.
The modified z-score is `0.6745 * (count - median) / MAD`, where MAD is the median distance
from the median. A median is used because one huge spike would inflate an ordinary average
and hide itself. If MAD is 0, the mean absolute deviation is used instead. At least
6 buckets are needed to have a baseline.

### IP address analysis

Each IP gets: scope (private, public, loopback, documentation/test), events, errors, failed and
successful logins, related findings, first and last seen, and a risk score from 0 to 100:
40 per High finding + 20 per Medium finding + 2 per failed login (max 20) + 20 x share of errors.
60 or more is High, 30 or more is Medium. These weights are a chosen heuristic, not a standard.
IPv4 addresses are picked out of message text; IPv6 is only read from the web log client field
or a CSV `ip` column.

### Comparison

*Two files* compares counts, log levels, anomalies, warning/error message patterns and IPs.
*Two saved analyses* compares counts and anomalies only. A is the older log, B the newer.
Anomalies are matched by type plus IP or message pattern, so spikes and signature hits are
matched by type only. Compare logs of the same kind and similar time span.

### Supported formats

    2026-11-01 10:15:30 ERROR Database timeout                         (general)
    192.0.2.1 - - [01/Nov/2026:10:15:30 +0530] "GET / HTTP/1.1" 200 5  (Apache / Nginx access)
    Nov  1 10:15:30 host sshd[12]: Failed password for root from ...   (syslog / auth)
    timestamp,level,message                                            (CSV with header)

### Limitations

- Time zone offsets are ignored; timestamps are compared as written. Do not mix zones in one file.
- Classic syslog has no year, so the current year (or the previous one) is assumed.
- Multi-line stack traces: continuation lines are reported as unparsed.
- Web server *error* logs have a different format and are not supported.
- Rules can raise false alarms or miss attacks. Treat results as leads to check.
- Upload limit is 20 MB (`.streamlit/config.toml`).

## Part C - Accounts and sessions

| Topic | How it works |
|---|---|
| Storage | `users` table in `data/history.db` (SQLite), created automatically |
| Passwords | Only a salted PBKDF2-HMAC-SHA256 hash (600,000 iterations) is stored |
| Usernames | 3-30 characters: letters, numbers, `_ . -`; unique, ignoring upper/lower case |
| Password rules | 8-128 characters with a letter and a number, different from the username |
| Wrong passwords | 5 in a row lock that account for 5 minutes |
| Session | Kept in Streamlit session state. Refreshing the browser, closing the tab or typing an address signs you out, as does acting after 30 idle minutes |
| History | Each account sees and deletes only its own saved analyses |

There is no password reset. For local testing, deleting `data/history.db` removes **all**
accounts and history.

## Part C2 - Put it online (free, Streamlit Community Cloud)

1. Create an empty GitHub repository, for example `log-anomaly-whisperer`.
2. In the project folder (install Git first):

       git init
       git add .
       git commit -m "Log Anomaly Whisperer"
       git branch -M main
       git remote add origin https://github.com/<your-username>/log-anomaly-whisperer.git
       git push -u origin main

3. Go to https://share.streamlit.io, sign in with GitHub, click **Create app**, pick the
   repository, branch `main` and main file `app.py`, then deploy. No secrets are needed.

Notes:

- Anyone with the link can create an account.
- Files written on Community Cloud can be lost on restart or redeploy. That includes **user
  accounts** and history. For permanent accounts, use a hosted database.
- Do not upload real or confidential logs to the public site, and do not reuse an important
  password there.

## Part D - Further steps

1. Test with a real log of your own (locally) and note unparsed lines; add a regex in
   `parser.py` for any new format.
2. Tune thresholds, and record how many alerts are real versus false alarms.
3. Add screenshots, test results and the detection-rule table to your project report.
4. Add password change / reset and an admin who approves new accounts.
5. Move history to a hosted database such as PostgreSQL.
6. Later ideas: live log monitoring, email alerts, custom rules from the UI, country lookup
   for IPs.

## Troubleshooting

| Problem | Fix |
|---|---|
| `streamlit` is not recognised | Activate `.venv`, or run `python -m streamlit run app.py` |
| Port already in use | `streamlit run app.py --server.port 8502` |
| "No recognisable log lines" | Compare your file with *Supported formats* above |
| CSV rejected | The header needs a timestamp column and a message column |
