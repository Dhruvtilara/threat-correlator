# Adamantine — Backend Specification

Reference specification for backend modules, schemas, features, routes, and configuration. Companion to [api-contract.md](api-contract.md).

---

## 1. Repository Layout

```text
backend/
├── app/
│   ├── main.py                 FastAPI app, CORS, static mounts, background correlation loop
│   ├── middleware.py           Server feature extraction, live classification, event persistence
│   ├── counters.py             In-memory rolling IP/session rate counters
│   ├── database.py             SQLAlchemy engine and session factory
│   ├── schemas.py              Pydantic request/response schemas
│   ├── core/config.py          Pydantic settings (env / .env)
│   ├── models/
│   │   ├── constants.py        Enumerations, priority bands, risk terms, default weights
│   │   ├── tables.py           Core store and security tables (SQLAlchemy)
│   │   └── security_tables.py  Feedback, ModelVersion, IncidentFingerprint
│   ├── api/
│   │   ├── telemetry.py        POST /api/v1/telemetry
│   │   ├── store.py            Sample Store auth, catalogue, checkout routes
│   │   └── dashboard.py        /api/v1/* dashboard endpoints
│   ├── services/
│   │   ├── engine.py           ThreatEngine facade and SVG entity co-occurrence graph
│   │   ├── enrich.py           Offline asset, CVE, KEV/EPSS, Feodo/Tor enrichment
│   │   ├── detect.py           Session fusion, route-to-asset mapping, rule/model detection
│   │   ├── correlate.py        Entity-graph clustering and campaign fingerprint matching
│   │   ├── prioritize.py       Six-term risk scoring
│   │   └── recommend.py        MITRE ATT&CK playbook lookup and template narrative
│   └── data/
│       ├── assets.csv          Asset inventory and criticality weights
│       ├── path_cve_map.yaml   Probed path -> CVE and expected exposure status
│       ├── attack_map.yaml     Class/feature -> MITRE ATT&CK tactic & technique mapping
│       ├── playbooks.yaml      Human-authored response steps by technique ID
│       └── feeds/              Cached threat-intel feeds (gitignored)
├── ml/
│   ├── features.py             FEATURE_NAMES (47 features) and vector validation
│   ├── train.py                Grouped holdout training, calibration, promotion gate
│   └── artifacts/              Saved .joblib models and holdout_ids.json (gitignored)
└── scripts/
    ├── seed.py                 Seeds products, demo accounts, assets, and synthetic events
    ├── generate_events.py      30-day synthetic traffic generator
    ├── fetch_feeds.py          Downloads public KEV, EPSS, Feodo, Tor feeds
    ├── attack_sim.py           Localhost attack traffic generator
    ├── verify_intelligence.py  Checks against freshly seeded DB
    └── verify_live.py          End-to-end HTTP verification against running server

widget/adamantine-sensor.js     Browser telemetry script
tests/                          Pytest unit and integration tests
```

---

## 2. Core `Event` Schema (SQLAlchemy)

Declared in `backend/app/models/tables.py`:

- Identity & timing: `id`, `tenant_id` (`"sample-store"`), `ts` (UTC `DateTime`), `session_id` (`s_<8 hex>` or `None`), `source` (`widget | server | firewall | email_gw | edr`)
- Network & target: `src_ip`, `asn` (`None` in live mode without GeoIP DB), `country` (`None` in live mode without GeoIP DB), `user_id` (`u_<6 hex>`), `asset_id` (FK to `assets.asset_id`), `url_path`, `http_status`
- Payloads: `raw_json`, `features_json` (47-feature dict)
- Detector outputs (populated by `middleware.py` on live requests and by `generate_events.py` on seeded rows): `pred_class`, `pred_confidence`, `evidence_json`, `attack_technique`, `individual_priority`
- Ground truth: `ground_truth` (populated on synthetic seeded rows only; `None` for live requests)
- Incident link: `incident_id` (FK to `incidents.id`)

`backend/ml/train.py` (`load_dataset()`) reads `Event.ground_truth` plus explicit analyst rows from `Feedback` — it never trains on `Event.pred_class`.

---

## 3. Feature Vector (`backend/ml/features.py`)

`FEATURE_NAMES = SERVER_FEATURES (30) + BROWSER_FEATURES (16) + FUSION_FEATURES (1)` = 47 features.

- **`SERVER_FEATURES` (30):** Computed in `backend/app/counters.py` using rolling `collections.deque` windows (`10s`, `60s`, `300s`).
  - `session_age_s` and `requests_this_session` track per-`session_id` state when a session/telemetry cookie is present, defaulting to `0.0` / `1` for stateless requests.
  - `header_order_hash_known` is fixed at `0` (not implemented in uvicorn/ASGI).
  - `ip_reputation_hit` and `is_tor_exit` are populated live via `enrich.py` from cached `feodo_ips.txt` and `tor_exits.txt` when present.
- **`BROWSER_FEATURES` (16):** Collected by `widget/adamantine-sensor.js` (timings and counts only; key identities and form values are never read). Missing browser telemetry leaves all 16 fields as `None` (mapped to `NaN`), never `0`.
- **`FUSION_FEATURES` (1):** `browser_telemetry_present` (`1` when browser telemetry is fused via `session_id` or `adamantine_sid`, else `0`).

---

## 4. Enumerations (`backend/app/models/constants.py`)

- **`CLASSES` (7):** `normal`, `brute_force`, `credential_stuffing`, `dir_scan`, `flood`, `scraper`, `slow_recon`
- **`SOURCES`:** `widget`, `server`, `firewall`, `email_gw`, `edr`
- **Priority bands:** `P1 >= 80`, `P2 >= 60`, `P3 >= 35`, `P4 < 35`
- **`ENTITY_KINDS`:** `ip`, `subnet`, `asn`, `user`, `ua_hash`, `asset`, `session`, `cve`
- **`FEEDBACK_LABELS`:** `confirmed_threat`, `false_positive`, `reclassify`
- **`INCIDENT_STATUSES`:** `open`, `confirmed`, `false_positive`, `closed`

---

## 5. `ThreatEngine` (`backend/app/services/engine.py`)

Primary service methods:
- `score_event(event_id)` / `score_all_unscored()`
- `correlate(lookback_days=30, now=None)` — clusters non-normal events, preserves `INC-XXXX` IDs and analyst status by event-overlap matching, updates `IncidentFingerprint` records
- `get_overview()`, `get_incidents(...)`, `get_incident(incident_id)`
- `submit_feedback(...)`, `get_review_queue(limit=25)`, `submit_event_feedback(...)`
- `get_model()`, `retrain()`, `rollback(version)`
- `get_metrics()`, `get_weights()`, `set_weights(weights)`

---

## 6. Routes and Auth

- **Store routes (`backend/app/api/store.py` & `main.py`):** `/`, `/products`, `/products/{id}`, `/cart`, `/checkout`, `/login`, `/register`, `/account`, `/admin`, `/actuator/env` (returns 200 demo exposure), `/sitemap.xml`, `/robots.txt`, `/adamantine-sensor.js`, plus 404 honeypot paths (`/.env`, `/.git/config`, `/wp-admin/`, `/phpmyadmin/`).
- **Dashboard & telemetry API (`backend/app/api/dashboard.py` & `telemetry.py`):** `POST /api/v1/telemetry` (`X-Adamantine-Key`), `/api/v1/overview`, `/api/v1/incidents`, `/api/v1/incidents/{id}`, `/api/v1/incidents/{id}/feedback`, `POST /api/v1/correlate`, `/api/v1/model`, `/api/v1/model/retrain`, `/api/v1/model/rollback`, `/api/v1/review-queue`, `/api/v1/review-queue/label`, `/api/v1/metrics`, `/api/v1/settings/weights`.
- **CORS:** `http://localhost:8000` and `http://127.0.0.1:8000`.

Demo store accounts (password `demo1234`):
- `alice@samplestore.test` (`u_8f2a1c`)
- `bob@samplestore.test` (`u_3b71ef`)
- `carol@samplestore.test` (`u_c04d92`)

---

## 7. Configuration and Correlation Tuning

`backend/app/core/config.py`:
- `DATABASE_URL = "sqlite:///./adamantine.db"`
- `API_KEY = "adm_live_demo"` (local demo sensor key, not an external secret)
- `OFFLINE = 0`
- `TRUSTED_PROXIES = ""`
- `MODEL_PATH = "backend/ml/artifacts/current.joblib"`
- `EDGE_CUT_THRESHOLD = 0.9`
- `SIMILARITY_THRESHOLD = 0.88`
- `MAX_CLUSTER_EVENTS = 250`

`backend/app/services/correlate.py` links events using exponential decay `base * exp(-gap_hours / tau)` up to a hard maximum `window` in hours:

| Entity | Base Weight | Tau (h) | Hard Window (h) | Cap |
|---|---:|---:|---:|---:|
| `session` | 1.00 | 24.0 | 48.0 | 400 |
| `ip` | 1.00 | 1.5 | 6.0 | 400 |
| `user` | 0.80 | 3.0 | 12.0 | 120 |
| `subnet` | 0.70 | 3.0 | 12.0 | 300 |
| `cve` | 0.50 | 12.0 | 24.0 | 200 |
| `ua_hash` | 0.55 | 8.0 | 24.0 | 200 |
| `asn` | 0.40 | 8.0 | 24.0 | 250 |
| `asset` | 0.25 | 4.0 | 12.0 | 150 |
