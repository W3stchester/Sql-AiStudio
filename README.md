<div align="center">

# SQL-Sniffer

### Machine-Learning SQL Injection Detection, Evaluation & Mitigation Dashboard

*Real-time Node/Express + TypeScript API · React/Vite dashboard · Python `scikit-learn` ML worker*

</div>

---

## Overview

SQL-Sniffer inspects HTTP query strings and web access logs to detect SQL injection attacks using machine learning, explain *why* a query was flagged, benchmark ML detectors rigorously against a traditional Regex/WAF baseline, and provide operational defense-in-depth controls (temporary IP blocking and Nginx/ModSecurity WAF rule export).

> **Important prevention note:** ML detection, IP blocking, and WAF rules act as **defense-in-depth (IDS/IPS)**. True root-cause prevention of SQL injection inside application code always requires **parameterized queries / prepared statements**.

---

## Architecture

```mermaid
flowchart LR
    U["Browser / API Client"] -->|"REST /api/*"| API["Node.js + Express + TypeScript (server/)"]
    LOG["Apache / Nginx Access Log"] -->|"tail / discover"| API
    API -->|"JSONL stdin/stdout"| PY["Python 3.11 + scikit-learn Worker (ml/)"]
    API --> DB[("SQLite via node:sqlite")]
    API --> LAB["Isolated :memory: SQLite E2E Lab"]
    API --> ALERT["SMTP / Telegram Alerts"]
    API --> UI["React + Vite + TypeScript Dashboard (frontend/)"]
```

- **Backend (`server/`)**: Express + TypeScript REST server (`server.ts` / `server/app.ts`) using Node's built-in `node:sqlite`, session authentication with Superadmin/Viewer RBAC, background batch scanning & model training jobs, temporary IP blocklist enforcement, WAF rule generation, and an isolated in-memory E2E lab.
- **ML Engine (`ml/`)**: Persistent Python worker (`ml/engine.py`) backed by **`scikit-learn`** (`LogisticRegression`, `LinearSVC`, `RandomForestClassifier`, `ComplementNB`, `HashingVectorizer`), with a pure-Python fallback if `scikit-learn` is missing.
- **Frontend (`frontend/`)**: React 19 + TypeScript + Vite dashboard featuring live monitoring, Query Scan with token-level explainability, Threat Response with mitigation/WAF export, Model Lab with scientific evaluation curves & threshold tuning, Notifications, and Backups.

---

## Scientific Evaluation Results (`scikit-learn 1.2.1`)

Generated reproducibly on **`Modified_SQL_Dataset.csv`** (`30,917` raw rows, **`30,844` unique rows**, `73` duplicates removed, stratified 80/20 split, `random_state=42`) via:

```bash
python3 ml/research.py
```

### Baseline vs ML Models (threshold = `0.50`)

| Detector | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC | 5-Fold CV (F1) | Latency |
|---|---|---|---|---|---|---|---|---|---|
| Regex / WAF Baseline | 59.52% | 46.98% | 79.99% | 59.19% | 52.34% | 0.7987 | 0.7375 | — | 0.015 ms |
| Logistic Regression | 99.45% | 99.82% | 98.67% | 99.24% | 0.10% | 0.9980 | 0.9978 | 99.28% (±0.17) | 0.077 ms |
| **Linear SVM** | **99.55%** | 99.78% | **98.98%** | **99.38%** | 0.13% | **0.9986** | **0.9986** | **99.46% (±0.12)** | 0.074 ms |
| Complement Naive Bayes | 94.59% | 88.39% | 98.14% | 93.01% | 7.48% | 0.9949 | 0.9930 | 92.98% (±0.26) | 0.075 ms |
| Random Forest | 99.16% | **99.91%** | 97.79% | 98.84% | **0.05%** | 0.9958 | 0.9953 | 98.86% (±0.24) | 0.133 ms |

### Obfuscation Robustness & Normalization Ablation

Evaluated on a balanced suite covering inline SQL comments (`UN/**/ION`), URL/double-URL encoding, mixed case/whitespace tricks, hex/`CHAR()` encoding, and benign lookalikes (e.g., `O'Reilly`):

| Pipeline | Accuracy | Recall | FPR | F1 |
|---|---|---|---|---|
| Regex Baseline (Raw) | 94.44% | 95.83% | 8.33% | 95.83% |
| Regex Baseline (Normalized) | 91.67% | 91.67% | 8.33% | 93.62% |
| Logistic ML (Raw) | 63.89% | 45.83% | 0.00% | 62.86% |
| **Logistic ML (Normalized)** | **94.44%** | **91.67%** | **0.00%** | **95.65%** |

### Key Methodological Disclosures

- **Attack-type labeling (`post-detection-rule-tagging`)**: Primary SQLi detection is binary ML classification. Attack categories (*Tautology*, *Union-based*, *Time-based Blind*, *Stacked Queries*, etc.) are assigned **after detection** via deterministic regex rules — **not** by a multi-class ML model.
- **Explainability (XAI)**: Token & 2-gram contributions (`coef × tf-idf`) are computed from the compact interpretable linear model stored in `ml/artifacts/explain_vocab.json`, alongside query normalization diffs and obfuscation flags.
- **Threshold tuning**: Full threshold sweeps (`0.30`–`0.95`) let operators inspect the Recall vs. False Positive Rate trade-off and pick a low-FPR operating point (`FPR ≤ 1%`).

Artifacts are stored in [`ml/artifacts/research_metrics.json`](ml/artifacts/research_metrics.json) and [`ml/artifacts/explain_vocab.json`](ml/artifacts/explain_vocab.json).

---

## Project Structure

```text
sql-sniffer/
├── server.ts                       # Production/dev Express entry point
├── server/
│   ├── app.ts                      # REST API, auth/RBAC, scan, model lab, mitigation & lab routes
│   ├── auth.ts                     # Password hashing, sessions, rate limiter
│   ├── store.ts                    # SQLite persistence (node:sqlite)
│   ├── ml.ts                       # Shared ML validation, metrics & TS fallback
│   ├── pythonMl.ts                 # Persistent JSONL bridge to Python ML engine
│   ├── mitigation.ts               # Temporary IP blocklist & Nginx/ModSecurity WAF rule generator
│   ├── labDemo.ts                  # Safe isolated :memory: SQLite E2E test lab
│   ├── batchScan.ts / batchJobs.ts # Async CSV batch scanning jobs
│   ├── trainingJobs.ts             # Background model training jobs
│   ├── notifications.ts            # SMTP & Telegram alerts + delivery tracking
│   ├── backups.ts / backupRestore.ts # Manual & scheduled backups
│   └── *.test.ts                   # Backend unit & integration tests
├── ml/
│   ├── engine.py                   # JSONL worker & CLI (info, detect, explain, train, research)
│   ├── model_lab.py                # scikit-learn training, scoring & evaluation
│   ├── preprocess.py               # Tokenization, feature extraction & CSV loaders
│   ├── normalize.py                # Bounded query normalizer & obfuscation benchmark suite
│   ├── research.py                 # Baseline comparison, ROC/PR, 5-fold CV, threshold sweep & XAI
│   ├── requirements.txt            # Python ML dependencies
│   └── artifacts/                  # metrics.json, model_lab.json, research_metrics.json, explain_vocab.json
├── frontend/
│   ├── src/App.tsx                 # Main dashboard shell, Query Scan & Event Details modals
│   ├── src/components/
│   │   ├── ModelLab.tsx            # Model selection, training & testing
│   │   ├── MlResearchPanel.tsx     # Baseline table, ROC/PR SVG charts, threshold tuning, ablation & E2E lab
│   │   ├── ExplainabilityView.tsx  # Token attribution bars & normalized query diff
│   │   ├── Threat.tsx              # Posture gauge, threat timeline & response playbook
│   │   ├── MitigationPanel.tsx     # Temporary IP blocklist & WAF/Nginx rule export
│   │   └── *.test.tsx              # SSR component render tests
│   └── src/lib/                    # API clients, formatting, event filtering & tests
├── data/                           # Modified_SQL_Dataset.csv & runtime SQLite DB
└── docs/                           # Architecture, Model, API, Dataset & Security notes
```

---

## Setup & Commands

### 1. Install dependencies

```bash
npm install
# Python ML stack (Debian/Ubuntu):
apt-get install python3-sklearn python3-numpy python3-scipy python3-pandas python3-joblib
# Or with pip inside a virtual environment:
pip install -r ml/requirements.txt
```

Verify real `scikit-learn` is active:

```bash
python3 ml/engine.py info
```

Expected output includes `"backend": "scikit-learn"` and `"sklearn_available": true`.

### 2. Run in development or production

```bash
npm run dev       # Starts Express + Vite middleware on port 3000
npm run build     # Builds frontend/dist
npm run start     # Runs production server
```

### 3. Regenerate ML research benchmarks & XAI artifact

```bash
python3 ml/research.py
```

### 4. Tests & static checks

```bash
npm test          # Runs backend, frontend lib, and frontend component tests (node:test via tsx)
npm run lint      # Runs TypeScript checks for both frontend and server
```

---

## Security & Scope Notes

- All mutating endpoints (training, benchmark regeneration, temporary IP blocking/unblocking, WAF rule export, isolated E2E lab execution) require **Superadmin** authentication.
- The **End-to-End Lab** runs exclusively against a disposable `:memory:` SQLite database using parameterized queries (`?`) and never reads or modifies the production database.
- Temporary IP blocks strictly validate IPv4/IPv6 addresses, clamp TTL (`1–10,080` minutes), auto-expire stale entries, and strip control/injection characters from generated WAF comments.
- Environment configuration template: `.env.example`. Do not commit secrets or live database files.

---

## Documentation

| Document | Contents |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | System design and data flow |
| [`docs/MODEL.md`](docs/MODEL.md) | ML pipeline, features, and evaluation notes |
| [`docs/API.md`](docs/API.md) | REST endpoint reference |
| [`docs/DATASET.md`](docs/DATASET.md) | Dataset overview and label notes |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Security model and deployment hardening |
