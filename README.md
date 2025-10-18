# Mini‑SIEM — Lightweight Log Monitor & Simple IDS

A small but complete security monitoring project you can demo as a final‑year project. It ingests JSON events, runs easy‑to‑understand detection rules (brute force, port scan, privilege‑escalation failures), and shows alerts on a tiny dashboard.

> **Why this is a strong project:** end‑to‑end pipeline (agent → ingest → storage → analytics → UI), clear mapping to real SOC workflows, deterministic live demo, and lots of room for extensions.

---

## Table of Contents
- [Features](#features)
- [Architecture](#architecture)
- [How It Works](#how-it-works)
- [Tech Stack](#tech-stack)
- [Folder Structure](#folder-structure)
- [Getting Started](#getting-started)
  - [Windows (PowerShell)](#windows-powershell)
  - [macOS/Linux](#macoslinux)
- [Simulating Data](#simulating-data)
- [Web UI](#web-ui)
- [API](#api)
- [Detection Rules](#detection-rules)
- [Database Schema](#database-schema)
- [Demo Script (10–12 min)](#demo-script-10–12-min)
- [Troubleshooting](#troubleshooting)
- [Roadmap / Extensions](#roadmap--extensions)
- [License](#license)

---

## Features
- **Collector API (FastAPI)** — `/ingest` endpoint accepts batches of JSON events.
- **Rule Engine** — scheduled checks for:
  - Brute‑force logins
  - Port scans
  - Privilege‑escalation failures
- **SQLite storage** (easy to ship, zero‑config).
- **Mini Dashboard** — view recent alerts in the browser.
- **Agent/Simulator** — simple Python script that sends realistic test events.

---

## Architecture

```
+-------------+         HTTP POST JSON          +------------------+
|  Endpoint   |  --->  /ingest (FastAPI)  --->  |  SQLite Database |
| (Agent/Sim) |                                   +------------------+
+-------------+
        \                          (every 30s)
         \_____________________  +------------------+
                                |   Rule Engine    |
                                |  (correlation)   |
                                +------------------+
                                           |
                                           v
                                   +---------------+
                                   |   Alerts UI   |
                                   |   (FastAPI)   |
                                   +---------------+
```

---

## How It Works
1. **Events arrive** via `POST /ingest` (batched JSON objects describing auth failures, network connections, sudo failures…).  
2. **Stored** in SQLite with timestamps and key fields (`source_ip`, `username`, `dest_port`, etc.).  
3. **Rules run** every 30 seconds to look for suspicious patterns inside short time windows.  
4. **Alerts** are inserted into the `alerts` table and visible on the home page (`/`).

---

## Tech Stack
- **Python 3.10+**
- **FastAPI** + **Uvicorn**
- **SQLAlchemy** + **SQLite** (Postgres optional)
- **Jinja2** for a minimal HTML dashboard
- **Requests** (agent/simulator)

---

## Folder Structure

```
mini-siem/
  server.py          # FastAPI app (ingest + dashboard + scheduler)
  models.py          # SQLAlchemy models & DB init
  rules.py           # Detection rules (brute force, scan, sudo)
  agent.py           # Simple agent/simulator that posts events
  requirements.txt
  templates/
    index.html       # (Rendered by server.py; can be empty in repo)
```

> The HTML in `server.py` renders a basic dark UI; you can replace it with a file in `templates/index.html` if you prefer.

---

## Getting Started

### Windows (PowerShell)
```powershell
# From the project folder
py -m venv .venv          # If 'py' not found, use: python -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
pip install -r .\requirements.txt

python -m uvicorn server:app --reload
# Open http://127.0.0.1:8000/
```

If script activation is blocked:
```powershell
Set-ExecutionPolicy RemoteSigned -Scope CurrentUser
# restart PowerShell and activate again
.\.venv\Scripts\Activate.ps1
```

### macOS/Linux
```bash
python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
pip install -r requirements.txt

uvicorn server:app --reload
# Open http://127.0.0.1:8000/
```

---

## Simulating Data

### One‑off test (PowerShell)
```powershell
$body = @(
  @{host="lab-host";source_ip="192.168.1.44";event_type="auth_fail";username="student";raw="Failed password"},
  @{host="lab-host";source_ip="192.168.1.44";event_type="auth_fail";username="student";raw="Failed password"},
  @{host="lab-host";source_ip="192.168.1.44";event_type="auth_fail";username="student";raw="Failed password"},
  @{host="lab-host";source_ip="192.168.1.44";event_type="auth_fail";username="student";raw="Failed password"},
  @{host="lab-host";source_ip="192.168.1.44";event_type="auth_fail";username="student";raw="Failed password"}
) | ConvertTo-Json
Invoke-RestMethod -Uri http://127.0.0.1:8000/ingest -Method POST -ContentType "application/json" -Body $body
# Wait ~30s and refresh the dashboard to see 'brute_force' alert
```

### Continuous simulator
```powershell
# In another PowerShell window (venv active)
python .\agent.py
# Refresh the dashboard: you'll see 'brute_force', 'port_scan', and 'priv_esc_fail' over time
```

---

## Web UI
Open `http://127.0.0.1:8000/` to view **Recent Alerts** (time, rule, severity, summary).  
Use `/?minutes=120` to expand the lookback window, e.g., `http://127.0.0.1:8000/?minutes=120`.

---

## API

### `POST /ingest`
- Accepts a **list** of event objects.
- Content‑Type: `application/json`

**Event object fields**
```json
{
  "host": "lab-host",
  "source_ip": "192.168.1.44",
  "event_type": "auth_fail | conn | sudo_fail",
  "username": "student (optional)",
  "dest_port": 22,
  "raw": "Original log line or message (optional)",
  "extra_json": "{... stringified JSON, optional ...}"
}
```

**Example**
```bash
curl -X POST http://127.0.0.1:8000/ingest \
  -H "Content-Type: application/json" \
  -d '[{"host":"lab-host","source_ip":"1.2.3.4","event_type":"auth_fail","username":"student","raw":"Failed password"}]'
```

### `GET /`
- Returns a minimal HTML dashboard with a table of recent alerts.
- Query params: `minutes` (int, default 60) — lookback for alerts.

---

## Detection Rules

1) **Brute‑force login**
   - **Logic:** ≥ 5 `auth_fail` from the **same `source_ip`** to the **same `username`** within **5 minutes**.
   - **Severity:** High  
   - **ATT&CK:** T1110 – Brute Force

2) **Port scan**
   - **Logic:** From one `source_ip`, ≥ 20 **distinct** `dest_port` values in **2 minutes** (event_type = `conn`).
   - **Severity:** Medium  
   - **ATT&CK:** Discovery (Network Service Scanning)

3) **Privilege‑escalation failures**
   - **Logic:** ≥ 3 `sudo_fail` events on the **same `host`** within **5 minutes**.
   - **Severity:** Medium  
   - **ATT&CK:** Privilege Escalation

**Tuning thresholds/windows:** edit `rules.py` (function params) or add new rules in `run_all_rules()`.

**Scheduler frequency:** in `server.py`, change `time.sleep(30)` for faster/slower rule runs.

---

## Database Schema

Tables are defined in `models.py`.

### `events`
| column     | type      | notes                                   |
|------------|-----------|-----------------------------------------|
| id         | integer   | PK                                      |
| ts         | datetime  | default: `utcnow()`                     |
| host       | text      | origin host                             |
| source_ip  | text      | IP of the source                        |
| event_type | text      | `auth_fail`, `conn`, `sudo_fail`, ...   |
| username   | text      | optional                                |
| dest_port  | integer   | optional                                |
| raw        | text      | original message                        |
| extra_json | text      | optional (stringified JSON)             |

### `alerts`
| column     | type      | notes                        |
|------------|-----------|------------------------------|
| id         | integer   | PK                           |
| ts         | datetime  | default: `utcnow()`          |
| rule_name  | text      | e.g., `brute_force`          |
| severity   | text      | `low`, `medium`, `high`      |
| summary    | text      | human‑readable description   |
| details_json | text    | additional context           |

---

## Demo Script (10–12 min)
1. **Problem** (30s): brute force and scans are common; SMEs lack affordable visibility.  
2. **Design** (2m): show the architecture diagram & schema; mention thresholds/windows.  
3. **Live demo** (4m): start server → run `agent.py` → refresh UI to show alerts.  
4. **Results** (2m): mention alert latency (~30s) and event throughput for your laptop.  
5. **Security value** (1m): map rules to **MITRE ATT&CK**.  
6. **Extensions** (1–2m): auth on `/ingest`, YAML rules, webhooks, Postgres, real logs.

---

## Troubleshooting
- **`uvicorn: command not found` / `No module named uvicorn`**  
  Ensure venv is active and install packages:  
  `.\.venv\Scripts\Activate.ps1` then  
  `.\.venv\Scripts\pip.exe install -r .\requirements.txt`  
  Start with: `python -m uvicorn server:app --reload`

- **Port already in use**  
  `python -m uvicorn server:app --reload --port 8001`

- **No alerts appear**  
  - Wait 30–60s (scheduler loop).  
  - Ensure events match rule fields/thresholds.  
  - Delete `mini_siem.db` to reset, then retry.

- **Script execution policy blocks venv activation**  
  `Set-ExecutionPolicy RemoteSigned -Scope CurrentUser` → restart PowerShell.

---

## Roadmap / Extensions
- **YAML/Sigma‑style rules** loader (data‑driven detections).  
- **Auth & API keys** for `/ingest` (JWT).  
- **Webhook/email** notifications for high‑severity alerts.  
- **Postgres** + **Docker Compose** for production feel.  
- **Real log sources**: Linux `auth.log`, Windows Event ID 4625 (failed logon), Zeek `conn.log`.  
- **Enrichment**: GeoIP, private threat intel, asset/user context.  
- **Analytics**: success‑after‑fail rule; distributed brute force (aggregate by username), low‑and‑slow scans.

---

## License
Choose a license (e.g., MIT) and add it as `LICENSE` in the repository.

---

### Author
- Final‑year Mini‑SIEM by **victor** (evzone.app) — based on a minimal FastAPI + SQLite design.
