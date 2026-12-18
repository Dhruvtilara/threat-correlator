<div align="center">

# Adamantine

**AI-powered cyber threat intelligence.**

Correlates scattered web security events into multi-stage incidents, scores their combined risk, and maps them to grounded response playbooks...

<br />

<img src="assets/hero.svg" alt="Adamantine — terminal entity-graph correlation artwork" width="100%" />

<br />
<br />

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-0d1117?style=flat-square&logo=python&logoColor=3fb950&labelColor=161b22&color=238636)](#requirements)
[![FastAPI](https://img.shields.io/badge/FastAPI-Backend-0d1117?style=flat-square&logo=fastapi&logoColor=e6edf3&labelColor=161b22&color=30363d)](#running-it)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-0d1117?style=flat-square&labelColor=161b22&color=d29922)](#threat-intelligence)
[![No LLM](https://img.shields.io/badge/Recommendations-Playbook%20Only%20(No%20LLM)-0d1117?style=flat-square&labelColor=161b22&color=238636)](#response-recommendations)

<br />

[Overview](#project-overview) · [Key Demonstration](#key-demonstration) · [How It Works](#how-it-works) · [Threat Intel](#threat-intelligence) · [Installation](#installation-and-usage) · [Limitations](#limitations-and-dataset)

</div>

---

## Project Overview

Security tools normally generate one alert per suspicious request. A single 404 probe, a failed login, or a request from a cloud provider rarely justifies waking someone up, so teams end up burying real attacks inside thousands of low-priority logs.

**Adamantine** takes a different approach: it collects browser and server telemetry, links related events across time and shared entities into a single **incident**, and calculates risk at the incident level instead of alerting on isolated requests.

---

## The Main Idea

> **One suspicious event might mean nothing. Several related events can reveal an attack.**

Looking at HTTP requests one at a time misses multi-step intrusions by design. A directory probe looks like routine background noise, a failed login looks like a typo, and a request from a datacentre IP looks harmless on its own.

When those signals share a session, IP, subnet, user agent, or targeted vulnerability within decaying time windows, they form a connected attack graph. Grouping them into an incident reveals scope and intent that no single-event classifier can see.

---

## Key Demonstration

On the repository's seeded test corpus, **zero** individual events score high enough to page an analyst on their own. Once correlated into entity-linked clusters, **three** incidents cross into critical/high priority:

| Measurement | Result |
|---|---:|
| Events individually scoring P1/P2 | 0 |
| Correlated incidents scoring P1/P2 | 3 |

```text
EVENT-LEVEL ALERTING (isolated requests)
  Individual P1/P2 events   │  0     [ none ]

INCIDENT-LEVEL CORRELATION (entity graph)
  Correlated P1/P2 clusters │  3     [███]  P1 + P2 multi-stage campaigns
```

### What these numbers mean

- **Why single events stay `0`:** Three of the six risk inputs—**blast radius**, **kill-chain depth**, and **asset spread**—do not exist for an isolated request. Every individual event in the test corpus stays at `P3` or `P4`.
- **Why correlation finds `3`:** Linking those same `P3`/`P4` events across shared sessions, source IPs, user agents, and probed CVEs surfaces multi-tactic campaigns (`Reconnaissance → Initial Access → Credential Access`) that score `P1` and `P2` without changing any event's individual verdict.

> *Note: All traffic in the test corpus is synthetically generated—see [Limitations and dataset](#limitations-and-dataset) before citing any metric.*

---

## How It Works

```text
Events  →  Threat Intelligence  →  Correlation  →  Incident Creation  →  Risk Scoring  →  Recommendations
```

```mermaid
flowchart LR
    A["Browser Sensor (16)<br/>+ Middleware (30)"] --> B["Fuse & Detect<br/>(detect.py)"]
    C["Threat Feeds<br/>KEV · EPSS · Feodo"] --> D["Enrich<br/>(enrich.py)"]
    B --> D
    D --> E["Weighted Entity Graph<br/>(correlate.py)"]
    E --> F["Incident + Kill Chain<br/>(MITRE ATT&CK)"]
    F --> G["6-Term Risk Score<br/>(prioritize.py)"]
    G --> H["YAML Playbooks<br/>(recommend.py)"]
    H --> I["SOC Dashboard"]
```

1. **Collect & Fuse (`widget/adamantine-sensor.js` + `middleware.py`)** — Joins 16 browser interaction signals (mouse entropy, keystroke intervals, paste events, form-fill timing) with 30 server-side HTTP counters via session cookies. Scripted attacks never execute the browser sensor, making `browser_telemetry_present = 0` a strong separator.
2. **Enrich (`services/enrich.py`)** — Maps probed paths to CVEs, checks CISA KEV and EPSS scores, flags hosting/botnet IPs, and cross-references against `backend/app/data/assets.csv` so exploitability only spikes when an asset actually runs the affected software.
3. **Detect (`services/detect.py`)** — Classifies each request across 7 traffic classes (`normal` plus 6 attack classes) with plain-English evidence and MITRE ATT&CK technique tags.
4. **Correlate (`services/correlate.py`)** — Connects non-normal events into a weighted graph using shared entities (`session`, `ip`, `user`, `subnet`, `cve`, `ua_hash`, `asn`, `asset`) with exponential time decay and high-fanout caps so slow attackers don't bypass fixed windows and noisy shared ASNs don't over-merge.
5. **Score (`services/prioritize.py`)** — Computes a transparent 6-term risk score (0–100) stored as a full breakdown for the UI.
6. **Recommend (`services/recommend.py`)** — Looks up deterministic response steps from `backend/app/data/playbooks.yaml` by MITRE ATT&CK technique ID.

---

## Threat Intelligence

Adamantine caches public threat intelligence locally in `backend/app/data/feeds/` via `backend/scripts/fetch_feeds.py` and degrades gracefully when offline:

| Source | Label | Role in Pipeline |
|---|---|---|
| **CISA KEV** | `KEV` | Confirms whether a probed CVE is actively exploited in the wild |
| **EPSS** | `EPSS` | Weights vulnerability exploitation probability (`0.0–1.0`) |
| **Feodo Tracker** | `FEODO` | Flags known botnet C2 source IPs during enrichment |
| **MITRE ATT&CK** | `ATT&CK` | Orders incident events into tactic stages (`attack_map.yaml`) and selects playbooks |

<p>
  <img src="https://img.shields.io/badge/Feed-CISA%20KEV-161b22?style=flat-square&color=3fb950" alt="CISA KEV" />
  <img src="https://img.shields.io/badge/Feed-EPSS-161b22?style=flat-square&color=3fb950" alt="EPSS" />
  <img src="https://img.shields.io/badge/Feed-Feodo%20Tracker-161b22?style=flat-square&color=d29922" alt="Feodo Tracker" />
  <img src="https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-161b22?style=flat-square&color=e6edf3" alt="MITRE ATT&CK" />
</p>

*(A Tor exit-node feed fetch is also attempted; if the upstream endpoint refuses or times out, enrichment continues with `Tor 0`.)*

---

## Risk Assessment

Instead of a black-box score, incident risk is a weighted sum of six explicit terms (`0–100`), all editable live in **Dashboard → Settings**:

```text
risk = 20% model_confidence
     + 20% asset_criticality
     + 20% exploitability
     + 15% blast_radius
     + 15% kill_chain_depth
     + 10% recency
```

Three of these terms only make sense once events are grouped into an incident:

- **Blast radius (`15%`)** — Measures `log1p(distinct_assets + distinct_users)` across the cluster. A single request touches at most one asset and one user; correlated clusters expose lateral movement or broad scanning across accounts and endpoints.
- **Kill-chain depth (`15%`)** — Uses a non-linear step curve (`0 → 0.0`, `1 → 0.05`, `2 → 0.45`, `3 → 0.80`, `4 → 0.92`, `5+ → 1.0`) over distinct MITRE ATT&CK tactics observed in the incident. A single event can only hold one tactic (`0.05`); multi-stage progression jumps sharply.
- **Asset spread (`asset_criticality`, `20%`)** — Combines peak target criticality with multi-asset exposure across the correlated cluster rather than treating each endpoint in isolation.

Every term's exact contribution (`raw × weight = points`) is stored on the incident and rendered as a segmented breakdown bar in the SOC dashboard.

---

## Response Recommendations

Recommendations are **deterministic and human-authored**. There is **no LLM anywhere in the recommendation system** (and no OpenAI/Anthropic/external model dependency in `requirements.txt`).

- `backend/app/services/recommend.py` selects actions directly from `backend/app/data/playbooks.yaml` using the MITRE ATT&CK technique IDs present in the incident.
- Each action includes an explicit playbook ID (for example `PB-C-024`), phase (`containment`, `eradication`, `recovery`, `hunt`), owner, ETA in minutes, and rollback note.
- Incident narratives use fixed string templates populated strictly with computed pipeline values—nothing is generated freeform.
- Adamantine **recommends only**; it never auto-blocks IPs or modifies firewall state automatically.

---

## Installation and Usage

### Requirements

- **Python 3.10+**
- ~500 MB free disk space (the seeded SQLite database is ~80–110 MB)
- No GPU, Docker, cloud account, or external API keys

### 1. Clone and install dependencies

```bash
git clone https://github.com/Dhruvtilara/threat-correlator.git
cd threat-correlator
python -m venv .venv
```

Activate the virtual environment:

```powershell
# Windows (PowerShell)
.venv\Scripts\activate
```

```bash
# macOS / Linux
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

### 2. Seed the database, fetch threat feeds, and train (optional)

```bash
# 1. Seed demo store products, test accounts, asset inventory, and 30 days of synthetic traffic
python -m backend.scripts.seed

# 2. Download public threat-intel feeds (only step requiring internet access)
python backend/scripts/fetch_feeds.py

# 3. Optional: train the HistGradientBoostingClassifier model (~45s)
# Without it, detection falls back cleanly to the rule layer over the same 47 features.
python -m backend.ml.train
```

### 3. Start the server

```bash
python -m uvicorn backend.app.main:app --port 8000
```

| Surface | URL |
|---|---|
| Sample Store (target web app) | http://localhost:8000/ |
| SOC Dashboard | http://localhost:8000/dashboard/ |
| OpenAPI / Swagger Docs | http://localhost:8000/docs |

`frontend/static/api.js` ships with `const USE_MOCKS = false;` so the dashboard reads live data from the backend out of the box. Background correlation runs automatically every 15 seconds, or on demand:

```powershell
# PowerShell
Invoke-RestMethod -Uri http://localhost:8000/api/v1/correlate -Method Post
```

```bash
# Bash
curl -X POST http://localhost:8000/api/v1/correlate
```

### 4. Run the demo sequence

**Test store accounts** (password `demo1234`):

| Email | User ID |
|---|---|
| `alice@samplestore.test` | `u_8f2a1c` |
| `bob@samplestore.test` | `u_3b71ef` |
| `carol@samplestore.test` | `u_c04d92` |

1. **Human baseline:** Browse `http://localhost:8000/`, add an item to the cart, and log in as Alice. `widget/adamantine-sensor.js` records mouse/keystroke timing signals (never key values), so requests score as `normal`.
2. **Drive an attack:** Run `python backend/scripts/verify_live.py`, or simulate brute-force logins and path probing directly:

```powershell
# PowerShell
1..15 | ForEach-Object { try { Invoke-RestMethod -Uri http://localhost:8000/login -Method Post -ContentType 'application/json' -Body '{"email":"alice@samplestore.test","password":"wrong"}' | Out-Null } catch {} }
'/.env','/.git/config','/wp-admin/','/phpmyadmin/','/backup.sql','/config.json','/server-status','/actuator/env' | ForEach-Object { try { Invoke-WebRequest -Uri "http://localhost:8000$_" -UseBasicParsing | Out-Null } catch {} }
```

<details>
<summary>Bash equivalents (macOS / Linux)</summary>

```bash
for i in $(seq 1 15); do curl -s -o /dev/null -X POST localhost:8000/login -H "Content-Type: application/json" -d '{"email":"alice@samplestore.test","password":"wrong"}'; done
for p in /.env /.git/config /wp-admin/ /phpmyadmin/ /backup.sql /config.json /server-status /actuator/env; do curl -s -o /dev/null localhost:8000$p; done
```

</details>

3. **Inspect the dashboard:** Within ~15 seconds, open `http://localhost:8000/dashboard/` to inspect the incident queue, entity graph, ATT&CK kill chain, risk breakdown bar, and playbook recommendations. *(Note: `/actuator/env` intentionally returns HTTP 200 on the demo store as a planted Spring4Shell / `CVE-2022-22965` honeypot.)*

### 5. Verify installation

```bash
# Intelligence layer checks against a freshly seeded DB
python backend/scripts/verify_intelligence.py

# Live HTTP end-to-end checks (with uvicorn running on port 8000)
python backend/scripts/verify_live.py

# FastAPI smoke test suite
pytest -v
```

### Configuration & Integration Modes

Optional environment variables (defaults work with no `.env` file; see `.env.example`):

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | `sqlite:///./adamantine.db` | Database connection URL |
| `API_KEY` | `adm_live_demo` | Sensor key (`X-Adamantine-Key`) |
| `CORRELATE_INTERVAL_SECONDS` | `15` | Background correlation interval |
| `OFFLINE` | `0` | Set `1` to disable outbound feed requests |

For integrating with your own web app:
- **Mode A (Sensor only, 16/47 features):** Embed `<script src="http://localhost:8000/adamantine-sensor.js" data-key="adm_live_demo" data-endpoint="http://localhost:8000/api/v1/telemetry" defer></script>` and add your origin in `backend/app/main.py`. Evaluates browser behavior only (no server-side IP/rate counters).
- **Mode B (Reverse proxy / ASGI middleware, all 47 features):** Attach `TelemetryMiddleware` from `backend/app/middleware.py`, map routes in `backend/app/services/detect.py` (`_ASSET_ROUTES`), and define assets in `backend/app/data/assets.csv` (using bare `cpe_product` tokens matching `path_cve_map.yaml`).
- **Mode C (Log ingestion):** Validate pre-computed 47-feature vectors via `from backend.ml.features import FEATURE_NAMES, validate`.

<details>
<summary>Troubleshooting</summary>

- **`ValueError: password cannot be longer than 72 bytes`:** `passlib 1.7.4` breaks with `bcrypt >= 4.1`. Keep `bcrypt<4.1` (`pip install "bcrypt<4.1"`).
- **`ModuleNotFoundError: email_validator`:** Run `pip install email-validator` (required by Pydantic `EmailStr`).
- **Dashboard shows static data:** Check that `USE_MOCKS` is `false` in `frontend/static/api.js`.
- **Every visitor looks like a bot:** Verify `/adamantine-sensor.js` returns HTTP 200 and your origin is allowed in `CORSMiddleware`.
- **Threat intel shows zeros:** Run `python backend/scripts/fetch_feeds.py`.
- **`correlate()` returns 0 on an older seeded DB:** `correlate()` uses a 30-day lookback (`lookback_days=30`); re-run `python -m backend.scripts.seed` to generate fresh timestamps.

</details>

---

## Limitations and Dataset

Stated plainly so results are not misinterpreted:

- **Synthetic traffic only:** All events and labels in this repository are synthetically generated by `backend/scripts/generate_events.py`. Adamantine has **never been evaluated against real production traffic**.
- **Accuracy figures are not real-world measurements:** Any precision, recall, F1, or PR-AUC numbers come from data produced by our own traffic generators and represent an upper bound on synthetic data only. In particular, `PR-AUC = 1.0` reflects disjoint synthetic generators and should not be cited as generalization performance.
- **The `99.99%` noise-reduction figure is arithmetic:** It is calculated simply as `1 - (incidents / events)` in `GET /api/v1/metrics`. Because benign requests outnumber attack requests in the corpus, any grouping method produces a similar ratio—it reflects the traffic mix, not detection accuracy.
- **Correlation is deterministic:** `correlate.py` uses fixed entity weights and time decay rather than learning from data.
- **Architectural constraints:** Residential proxy rotation breaks IP/subnet correlation; `slow_recon` has low per-event recall (by design, relying on cluster correlation); SQLite and in-memory deques are single-node only; uvicorn terminates TLS without exposing JA3/JA4 handshakes; and the system only recommends actions rather than auto-remediating.

---

## Collaborators

- [Garvit Dalakoti](https://github.com/skysoart)
- [Dhruv Tilara](https://github.com/Dhruvtilara)
- [Khushal Jangid](https://github.com/khushal123supreme)
- [Yashika Gahlaut](https://github.com/CLUGLYF)
