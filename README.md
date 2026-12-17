<div align="center">

# 🛡️ SQL-Sniffer

### Machine-Learning Intrusion Detection System for SQL Injection Attacks

*Real-time detection · email alerting · live monitoring dashboard*

Built with **Python + scikit-learn** (logistic regression) and a **React** dashboard,
served by **Flask**. Reproduces and **improves on** the bachelor thesis
*"Machine Learning-Based Intrusion Detection System for Detecting SQL Injection
Attacks in Web Applications"* (Alqaiyas Qasim Al Sulaimi, German University of
Technology in Oman).

</div>

---

## ✨ What it does

SQL-Sniffer inspects incoming web requests, classifies each query as **malicious**
or **benign** with a trained logistic-regression model, **records** every
detection, **alerts** administrators by email in real time, and visualizes the
threat landscape on a live **dashboard** — exactly the system described in the
thesis, rebuilt as a modern, runnable product.

- 🧠 **Accurate ML detection** — logistic regression over SQL-aware word + character n-grams.
- ⚡ **Real-time** — inline API detection **and** a thesis-faithful `tail -f` access-log monitor.
- 📧 **Email alerts** — Gmail SMTP alert with timestamp, source IP, **geolocation**, attack type, and payload.
- 📊 **Live dashboard** — KPIs, threat timeline, attack-type breakdown, top source IPs, geographic spread, and a live detection feed.
- 🔬 **Interactive scanner** — paste any query and get an instant verdict + confidence.
- 🍎 **Clone-and-run on macOS** — model and dashboard are pre-built; only `pip install` is required.

---

## 📈 Results — it beats the thesis baseline

| Metric | Thesis Exp 1 | **SQL-Sniffer Exp 1** | Thesis Exp 2 | **SQL-Sniffer Exp 2 (full)** | **SQL-Sniffer Exp 2 (honest unseen)** |
|---|---|---|---|---|---|
| Accuracy | 99.08% | **99.71%** | 84.51% | **92.36%** | **90.35%** |
| Precision | 99.03% | **99.96%** | 79.04% | **98.74%** | **98.49%** |
| Recall | 98.47% | **99.25%** | 95.88% | 86.52% | 84.23% |
| F1 | 98.75% | **99.60%** | 86.65% | **92.23%** | **90.80%** |

- **Experiment 1** = held-out 20% of `Modified_SQL_Dataset.csv` (~30.9k rows).
- **Experiment 2** = generalisation to `clean_sql_dataset.csv` (~148k rows). Because the training set is ~entirely contained in this file, we also report **unseen-only** — the honest generalisation number — which still **beats the thesis's 84.51% by ~6 points**.

> Numbers are produced by `python ml/train_model.py` and stored in
> [`ml/artifacts/metrics.json`](ml/artifacts/metrics.json). See [`docs/MODEL.md`](docs/MODEL.md).

---

## 🚀 Quick start (macOS)

```bash
git clone <your-repo-url> sql-sniffer
cd sql-sniffer

./run.sh           # creates venv, installs deps, starts the server
```

Then open **http://127.0.0.1:5000**.

Generate some live traffic in a second terminal:

```bash
source .venv/bin/activate
python backend/simulate_traffic.py 60 0.35     # 60 requests, ~35% attacks
python backend/simulate_traffic.py loop        # continuous stream
```

> No build step needed: the React dashboard is pre-built into `frontend/dist/`
> and the model is pre-trained in `ml/artifacts/`. Full guide:
> [`docs/DEPLOYMENT_MAC.md`](docs/DEPLOYMENT_MAC.md).

### Run locally on Windows

In PowerShell, from the project root:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe backend/geoip_update.py
.\.venv\Scripts\python.exe backend/app.py
```

Open `http://127.0.0.1:5000`. In a second PowerShell window, run
`.\.venv\Scripts\python.exe backend/simulate_traffic.py 60 0.35` to populate the dashboard.

### Install as a service on Ubuntu

From a complete project copy on Ubuntu 24.04 LTS with systemd:

```bash
sudo bash deploy/ubuntu/sqlsniffer install
sqlsniffer status
sqlsniffer health
```

The installer uses the bundled dashboard and model, creates a virtual environment,
and starts a Gunicorn daemon as the dedicated `sqlsniffer` user. The daemon starts
at boot. The dashboard listens on the server's loopback address by default. From
your computer, run `ssh -N -L 5000:127.0.0.1:5000 user@server`, then open
`http://127.0.0.1:5000/notifications/` for SMTP and Telegram settings.

| Common command | Purpose |
|---|---|
| `sqlsniffer help` | List all commands |
| `sudo sqlsniffer restart` | Restart after editing `/etc/sqlsniffer/sqlsniffer.env` |
| `sudo sqlsniffer logs -f` | Follow service logs |
| `sudo sqlsniffer update-geoip` | Download or refresh the IP location databases |
| `sudo sqlsniffer upgrade /path/to/project` | Install updated code from a local project copy |
| `sudo sqlsniffer uninstall` | Remove the service and code; keep settings and data |

The Ubuntu installer keeps the live SQLite database at
`/var/lib/sqlsniffer/data/sqlsniffer.db`. For custom deployments, set
`SQL_SNIFFER_DB_PATH` to a persistent file and keep `SQL_SNIFFER_AUTH_PATH`
on persistent storage too. Login sessions survive restarts and upgrades until
their original 24-hour expiry or revocation. Sessions from releases that kept
them in memory require one new sign-in. Downloadable application backups do
not contain active sessions.

If you watch an Apache or Nginx log, give the `sqlsniffer` user read access
to the specific log and enough directory access to follow rotation, then start
monitoring from **Log Sources**.

### IP geolocation

`python backend/geoip_update.py` downloads the current [IPLocate country database](https://github.com/iplocate/ip-address-databases)
([CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)), extracts Iranian city and
province ranges from the monthly [DB-IP City Lite database](https://db-ip.com/db/download/ip-to-city-lite)
([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)), and imports Iranian allocations from
[RIPE NCC's delegated statistics](https://ftp.ripe.net/pub/stats/ripencc/).
`./run.sh` checks for updates in the background on startup, and Vercel refreshes the bundled data
on every build. Windows installations can rerun the update command at any time. Lookups use
the downloaded files, so no event IP is sent to a lookup service.

Public IPv4 and IPv6 are supported. Outside Iran, local lookups return a country when known;
Vercel can also supply a city and region for its observed client IP. A location describes the
network, can differ from a user's actual location, and can be unknown for VPNs and private IPs.

### Log sources and Model Lab

In **Log Sources**, select a readable Apache or Nginx combined access log,
optionally enter a query parameter such as `q`, and start monitoring. The collector
follows new lines, including after log rotation, and sends inspected requests
to Recent Events. Standard paths are discovered automatically. For a custom
path, set `ACCESS_LOG_PATH` or list approved file paths in
`SQL_SNIFFER_LOG_SOURCES` (colon on Unix, semicolon on Windows). Give the collector
service user read access rather than running the collector as root. Use a single
persistent collector process. If the log is on another machine, run SQL-Sniffer
there or mount the log read-only. Vercel cannot follow a host's access-log file.
By default, log controls are available on the collector's loopback interface;
set `SQL_SNIFFER_LOG_TOKEN` for authorized remote access over HTTPS, behind
normal application authentication. Logs cover URL query parameters, not request bodies.

In **Model & Preferences → Model Lab**, choose the active detector, compare built-in
benchmarks, or train a named model with a UTF-8 CSV containing `Query,Label`.
Use labels 0 (normal) and 1 (suspicious). Select 1–100% of the file,
and select the first, last, or a reproducibly random slice when using less
than 100%. Evaluate the unused rows or upload a separate CSV. Exact query matches
with training, ignoring case and surrounding space, are excluded from testing.
Files are capped at 16 MiB and 100,000 rows locally, or 2 MiB and 35,000 rows
on the hosted version. Local runs, tests, and the active model use the same SQLite
database as events; on Vercel, they are retained in that site's browser.
To reproduce bundled benchmarks, run `python ml/train_defaults.py`.

### Email alerts (optional)

Edit `.env` (created from `.env.example` on first run) and set `ALERTS_ENABLED=true`
with your Gmail address + a 16-char [App Password](https://myaccount.google.com/apppasswords).
`.env` is **gitignored** — credentials are never committed.

### Monitor a real web server (thesis-faithful)

```bash
python backend/monitor.py /var/log/apache2/access.log
```

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A["🌐 Web request / attacker"] -->|"POST /api/scan"| API["Flask API"]
    A -->|access.log| LOG["📜 Apache access log"]
    LOG -->|"tail -f"| MON["monitor.py"]
    API --> DET["🧠 Detection<br/>vectorizer + LogisticRegression"]
    MON --> DET
    DET -->|malicious?| AL["📧 Email alert + geo"]
    DET --> DB[("🗃️ SQLite events")]
    DB --> DASH["📊 React dashboard"]
    API --> DASH
```

Two detection paths feed one event store and one dashboard:
1. **Inline** — `POST /api/scan` (used by the dashboard scanner & the demo site).
2. **Log monitor** — `backend/monitor.py` tails an access log with `tail -f`, exactly as in the thesis deployment.

Details + the thesis 9-stage mapping: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## 🤖 Built by a multi-agent swarm (ruflo)

This project was implemented as a coordinated **multi-agent swarm** using
[**ruflo**](https://github.com/ruvnet/ruflo) — a Researcher, ML Engineer, Backend
Engineer, Frontend Engineer, Docs Writer, Security Reviewer, and Integrator/QA,
coordinated by an orchestrator, with the Frontend and Docs tracks built **in
parallel** against a frozen API contract.

- 📋 The full plan, topology, agent roster & task DAG: [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md)
- 🛠️ Installing & driving ruflo: [`docs/RUFLO_GUIDE.md`](docs/RUFLO_GUIDE.md)
- ⚙️ Ready-to-run swarm config: [`ruflo/`](ruflo/)

---

## 📁 Project structure

```
sql-sniffer/
├── ml/                     # ML pipeline
│   ├── preprocess.py       #   loader + feature vectorizer
│   ├── train_model.py      #   train + evaluate (exp1 & exp2)
│   └── artifacts/          #   ML_model.pkl, vectorizer.joblib, metrics.json  (committed)
├── backend/                # Flask app
│   ├── app.py              #   API + serves the dashboard
│   ├── detection.py        #   load model, detect(query)
│   ├── database.py         #   SQLite event store + stats
│   ├── monitor.py          #   tail -f log monitor (thesis-faithful)
│   ├── alerts.py           #   SMTP and Telegram alerts
│   ├── geoip.py            #   IP geolocation
│   ├── accesslog.py        #   Apache log write + parse
│   └── simulate_traffic.py #   demo traffic generator
├── frontend/               # React + Vite + TS dashboard  (dist/ committed)
├── data/                   # datasets (Modified_* = train, clean_* = eval)
├── docs/                   # architecture, model, api, dataset, deployment, ruflo plan
├── ruflo/                  # multi-agent swarm config
├── config.py               # central configuration (.env driven)
├── requirements.txt        # pinned Python deps
├── setup.sh / run.sh       # macOS one-command setup & run
└── .env.example            # config template (real .env is gitignored)
```

---

## 📚 Documentation

Open **Notifications** on a running SQL-Sniffer server to configure SMTP and
Telegram independently. For Telegram, create a bot with @BotFather, open its
private chat and press **Start**, then save the token and your numeric user
ID. The bot has no inbound message handler. Use the test button to check
delivery. Credentials stay on the server; protect the database and its backups
with filesystem permissions. For remote administration, set
`SQL_SNIFFER_ADMIN_TOKEN` and use HTTPS or a trusted tunnel.

Under **Model & Preferences → Storage location**, choose browser storage
(IndexedDB) or the server's SQLite database. The default database is
`runtime/sql-sniffer.db`; use `SQL_SNIFFER_DB_PATH` to put it on a persistent
volume. Switching compares events, trainings, results and the selected detector
and asks for a decision only when matching entries disagree. It updates the
destination and leaves the source intact. Server log collection always writes
to SQLite. The Vercel build uses browser storage and does not have a persistent
database or a notification worker.

| Doc | Contents |
|---|---|
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design, data flow, thesis-stage mapping, DB schema |
| [MODEL.md](docs/MODEL.md) | ML pipeline, features, results, comparison vs thesis, retraining |
| [API.md](docs/API.md) | REST endpoint reference with examples |
| [DATASET.md](docs/DATASET.md) | Datasets, labels, overlap finding, sources |
| [DEPLOYMENT_MAC.md](docs/DEPLOYMENT_MAC.md) | Step-by-step macOS deployment |
| [IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) | Multi-agent (ruflo) plan |
| [RUFLO_GUIDE.md](docs/RUFLO_GUIDE.md) | Installing & driving the ruflo swarm |

---

## ⚠️ Scope & ethics

SQL-Sniffer **detects and alerts** — it does not execute SQL or attack anything. It
only *classifies* query strings. Use it to defend your own applications. The
bundled attack payloads exist solely to train and demonstrate the detector.

## 🙏 Credits

Based on the thesis by **Alqaiyas Qasim Al Sulaimi**, supervised by Dr. Waseem
Raja Anwar and Dr. Nabil Sahli, German University of Technology in Oman (2026).
Datasets: Kaggle *biggest-sql-injection-dataset* and the GitHub *SQL-Injection-Detection* corpus.
