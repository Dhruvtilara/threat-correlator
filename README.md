<div align="center">

# Adamantine

**Cyber threat event correlation and risk scoring.**

Correlates scattered web security events into multi-stage incidents, scores their combined risk, and maps them to deterministic response playbooks.

<br />

[Overview](#project-overview) · [The Main Idea](#the-main-idea) · [Screenshots](#screenshots) · [Installation and Usage](#installation-and-usage) · [Limitations](#limitations)

<br />
<br />

<img src="screenshotssih/01-overview.png" alt="Adamantine SOC Dashboard Overview" width="100%" />

</div>

---

## Project Overview

Security tools normally generate one alert per suspicious request. A single 404 probe, a failed login, or a request from a cloud provider rarely justifies waking someone up, so teams end up burying real attacks inside thousands of low-priority logs.

**Adamantine** takes a different approach: it collects browser and server telemetry, links related events across shared entities (`session`, `ip`, `user`, `subnet`, `cve`, `ua_hash`, `asn`, `asset`) with exponential time decay inside per-entity windows into a single **incident**, and calculates risk at the incident level instead of alerting on isolated requests.

---

## The Main Idea

> **One suspicious event might mean nothing. Several related events can reveal an attack.**

Looking at HTTP requests one at a time misses multi-step intrusions by design. A directory probe looks like routine background noise, a failed login looks like a typo, and a request from a datacentre IP looks harmless on its own.

When those signals share a session, IP, subnet, user agent, or targeted vulnerability within decaying time windows, they form a connected attack graph. Grouping them into an incident reveals scope and intent that no single-event classifier can see.

---

## Screenshots

Captured from the live local server (`uvicorn backend.app.main:app --port 8000`) running against the seeded dataset (`52,964` events correlated into `7` incidents, `3` actionable):

### Prioritized Incident Queue (`http://localhost:8000/dashboard/incidents.html`)
Ranks correlated incidents by combined risk score with color-coded breakdown bars and affected assets.

![Incident Queue](screenshotssih/02-incidents.png)

### Incident Detail & Correlation (`http://localhost:8000/dashboard/incident.html?id=INC-0007`)
Shows individual event priorities alongside the correlated incident priority, the 6-term risk breakdown, MITRE ATT&CK kill chain, entity co-occurrence graph, and CISA KEV / EPSS enrichment.

![Incident Detail](screenshotssih/03-incident-detail.png)

### Platform Metrics (`http://localhost:8000/dashboard/metrics.html`)
Displays the alert reduction funnel (`52,964` raw events → `3,034` candidate alerts → `7` incidents → `3` actionable), precision-recall curve, and correlation value metrics.

![Platform Metrics](screenshotssih/04-metrics.png)

### Sample Store Target App (`http://localhost:8000/`)
The built-in demo e-commerce app protected by Adamantine's middleware and browser telemetry sensor.

![Sample Store](screenshotssih/05-sample-store.png)

---

## Installation and Usage

### 1. Clone and set up the environment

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

### 2. Seed the database and fetch threat feeds

```bash
# Seed demo store products, test accounts, assets, and 30 days of synthetic traffic
python -m backend.scripts.seed

# Download public threat-intel feeds (CISA KEV, EPSS, Feodo)
python backend/scripts/fetch_feeds.py
```

### 3. Run the server

```bash
python -m uvicorn backend.app.main:app --port 8000
```

Open in your browser:
- **Sample Store:** `http://localhost:8000/`
- **SOC Dashboard:** `http://localhost:8000/dashboard/`
- **API Docs:** `http://localhost:8000/docs`

### 4. Test a live attack

You can run the built-in verification scripts or send simulated brute-force logins and path probes directly:

```powershell
# Windows (PowerShell)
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

Background correlation runs every 15 seconds (or trigger it immediately with `POST http://localhost:8000/api/v1/correlate`), and the new incident appears in the dashboard queue.

### 5. Automated tests and verification scripts

```bash
# Unit and API smoke/integration tests (isolated temporary DB)
pytest -v

# Seeded intelligence verification script (against freshly seeded adamantine.db)
python backend/scripts/verify_intelligence.py

# Live HTTP delta verification script (against running uvicorn server on port 8000)
python backend/scripts/verify_live.py
```

---

## Limitations

- **Synthetic dataset:** Historical events and ground-truth labels are generated by `backend/scripts/generate_events.py`. Adamantine has not been evaluated on real production traffic, so any classifier metrics reflect synthetic data only.
- **Noise-reduction ratio:** The `99.99%` figure shown in the overview is `1 - (incidents / events)` and depends on the benign-to-attack traffic ratio in the dataset rather than detection accuracy.
- **Live network fields:** Local live requests populate IP reputation and Tor flags from cached feeds when present, but `asn` and `country` remain `None` in live mode because no GeoIP/ASN database is bundled.
- **Baseline assumptions & architecture:** Triage-time comparison values (`900 s` manual vs `38 s` grouped) are illustrative benchmark assumptions rather than user-trial timings. Correlation uses deterministic weighted links with hard per-entity maximum windows, SQLite and in-process deques are single-node, recommendations are playbook-only (no LLM and no auto-blocking), and `widget/adamantine-sensor.js` uses a public demo token (`adm_live_demo`) intended only for local/demo telemetry.
