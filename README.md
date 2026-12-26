# CyberThreatX v1.2

[![tests](https://github.com/AbazarAdam/CyberThreatX/actions/workflows/tests.yml/badge.svg)](https://github.com/AbazarAdam/CyberThreatX/actions/workflows/tests.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![SOC-in-a-Box](https://img.shields.io/badge/Capability-SOC--in--a--Box-red.svg)]()

**CyberThreatX** is a lightweight SOC-in-a-Box for real-time threat detection, log ingestion, alert correlation and analyst triage. It combines Sigma rules, MITRE ATT&CK mapping, explainable anomaly scoring and threat-intel enrichment behind a single Flask dashboard that works fully offline.


![CyberThreatX dashboard analysing public sample Windows event logs](docs/images/dashboard.png)

![MITRE ATT&CK coverage matrix](docs/images/attack-matrix.png)

---

## 🚀 Key Features

- 🔍 **Real-time monitoring** – watchdog-based monitoring of EVTX, JSON and CSV logs (recursive), plus optional syslog ingestion. The watched folder is **configurable from the web UI** and the watcher follows changes live.
- 📥 **Ingest page** – drag-and-drop upload and one-click folder scans with live progress. Re-scans never create duplicate alerts (files are tracked by path, size and mtime; alerts are de-duplicated).
- 📜 **Sigma integration** – 88 bundled rules on a custom Python backend, each mapped to a MITRE ATT&CK tactic or technique. Conditions support `and`, `or`, `not`, parentheses and `1 of` / `all of`; field modifiers are `contains`, `startswith`, `endswith` and `re`.
- 🗺️ **MITRE ATT&CK matrix** – live coverage matrix, filter alerts by tactic or technique, correct ATT&CK links.
- 🔗 **Real alert correlation** – event-time clustering producing incidents for *brute force*, *multi-stage attack chains* (≥ 2 tactics on one host) and *detection bursts*. Thresholds are tunable in Settings; incidents have a detail view and triage status.
- 🧠 **Explainable anomaly score** – novelty (how rare is this rule+host), severity and off-hours/weekend factors.
- 🧬 **Threat intel** – IOC extraction (private IPs and file names are ignored) with AlienVault OTX enrichment and a local cache. Only runs when an API key is set.
- 🧰 **Triage workflow** – filters (severity, status, rule, host, tactic, technique, analyst, dates, free-text), sorting, pagination, bulk status changes, assignment, comments, history, response actions with optional webhook, JSON/CSV export that honours your filters.
- ⚙️ **Settings (tabbed)** – General (monitored folder, refresh), API Integrations (OTX key, webhook), Detection Engine (correlation tuning + stale-alert maintenance), Notification Prefs.
- 👤 **Users & RBAC** – Analyst/Admin roles, user management (last-admin protection), profile page with password change, audit log of every sensitive action.
- 🔐 **Security hardening** – CSRF protection on every state-changing request, login rate limiting, safe redirects, persisted random secret key, default-password warning.
- 🎨 **Redesigned dark UI** – consistent design system, high-contrast tables, responsive sidebar, toasts, print styles. Bootstrap, Chart.js, icons and fonts are **vendored locally** (no CDN needed).
- 🐳 **Docker ready**.

---

## 🏗️ Architecture

```mermaid
graph TD
    subgraph "Ingestion Layer"
        W[File Watcher] --> |New Logs| SC[Scanner / Jobs]
        UP[Web Upload] --> SC
        S[Syslog Server] --> |Streams| D
        SC --> |Events| D
    end

    subgraph "Detection Engine"
        D[Detection Engine] --> |Evaluate| SIG[Sigma Rules + MITRE map]
        D --> |Score| ML[ML Engine]
    end

    subgraph "Persistence & Service"
        D --> |Alerts| DB[(SQLite DB)]
        TI[Threat Intel] --> |Enrich| DB
        C[Correlation Engine] --> |Incidents| DB
        SC --> |Finalize| C
    end

    subgraph "Interface"
        DB --> |API/Data| UI[Flask Dashboard]
        UI --> |Triage / Settings| DB
    end
```

---

## 🛠️ Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/AbazarAdam/CyberThreatX.git
   cd CyberThreatX
   ```

2. **Create a virtual environment**
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # Windows PowerShell: .\.venv\Scripts\Activate.ps1
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Create your configuration**
   ```bash
   cp config.example.py config.py  # Windows: copy config.example.py config.py
   # Edit config.py (ports, paths, syslog). API keys can also be set in the web UI.
   ```

---

## 🖥️ Usage

### Unified launch (recommended)
```bash
python run_all.py
```
Starts the dashboard and the file watcher together. Open [http://localhost:5000](http://localhost:5000) and sign in with `admin` / `changeme` — **change the password under Profile straight away**.

On Windows you can also double-click `start_cyberthreatx.bat` (uses the project's `.venv`, starts both services and opens the browser).

Useful environment variables: `CYBERTHREATX_PORT`, `CYBERTHREATX_DB`, `CYBERTHREATX_LOGS`, `CYBERTHREATX_DEBUG=true`.

### Choosing the monitored folder
Default: `monitored_logs/` next to the code. Change it any time in **Settings → General → Monitored log folder** (absolute path). The watcher switches within a few seconds and *Ingest → Scan* uses the same folder. Passing `--watch-dir` to `watcher.py` pins a folder and ignores the UI setting.

### Manual ingestion
```bash
python detect.py monitored_logs/test.evtx --db cyberthreatx.db
```

### Cleaning up old false positives
**Settings → Detection Engine → Maintenance** can preview alerts that no longer match the current Sigma rules and flag them as *false positive* (nothing is ever deleted).

---

## 📂 Project Structure

- `dashboard.py` – Flask web app (routes, API, CSRF, settings, exports).
- `auth.py` – authentication and RBAC helpers.
- `detect.py` – detection engine (Sigma matching, scoring, alert creation).
- `scanner.py` – background scan jobs, de-duplicated file processing, stale-alert re-validation.
- `watcher.py` – real-time file monitoring (follows the UI-configured folder).
- `correlation.py` – incident engine (brute force, attack chain, burst).
- `mitre.py` – ATT&CK tactics/techniques catalogue and helpers.
- `log_ingest.py`, `evtx_parser.py` – log parsing and normalisation.
- `sigma_loader.py`, `sigma_backend.py`, `sigma_condition.py` – rule loading, ATT&CK tag extraction, Sigma-to-Python backend and condition parser.
- `ml_engine.py` – explainable anomaly scoring.
- `db.py` – schema, migrations and data access.
- `threat_intel.py` – IOC extraction and OTX enrichment.
- `templates/`, `static/` – UI (CSS design system, JS, vendored libraries and fonts).
- `config.py` – configuration (copy from `config.example.py`).
- `tests/` – automated tests, run in CI on every push.

### Running the tests
```bash
pip install -r requirements-dev.txt
python -m pytest
```
The tests use a temporary database and check that every bundled rule can fire and that ordinary activity stays quiet.

---

## 📖 Documentation

- [CHANGELOG_v1.2.md](CHANGELOG_v1.2.md) – what changed in v1.2
- [RELEASE_NOTES_v1.2.md](RELEASE_NOTES_v1.2.md) – upgrade and verification guide
- [CHANGELOG_v1.1.md](CHANGELOG_v1.1.md), [RELEASE_NOTES_v1.1.md](RELEASE_NOTES_v1.1.md) – previous release
- [CYBERTHREATX_FINAL_REPORT.md](CYBERTHREATX_FINAL_REPORT.md) – architecture, challenges and implementation notes

---

## 📜 License

Distributed under the MIT License. See `LICENSE` for more information.

## 👤 Author

**Abazar Adam**
- GitHub: [@AbazarAdam](https://github.com/AbazarAdam)
- LinkedIn: [@AbazarAdam](https://www.linkedin.com/in/abazaradam)
