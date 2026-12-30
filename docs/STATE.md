# Adamantine — Development Overview

## What This Project Does

Adamantine collects browser and server HTTP telemetry from a demo web application (`demo-site/`, Sample Store), enriches requests against local threat-intelligence feeds, classifies individual events, and correlates related events across shared entities and decaying time windows into prioritised security incidents with playbook-backed response actions.

## Architecture and Data Flow

```text
widget/adamantine-sensor.js (16 browser timing/count features)
        │ POST /api/v1/telemetry
        ▼
backend/app/middleware.py (30 server counter features + session fusion)
        │
        ▼
enrich.py (assets.csv, path_cve_map.yaml, local CISA KEV / EPSS / Feodo / Tor cache)
        │
        ▼
detect.py (deterministic rules + optional calibrated HistGradientBoostingClassifier)
        │
        ▼
correlate.py (weighted entity graph, exponential decay within per-entity windows, Louvain split)
        │
        ▼
prioritize.py (6-term weighted risk score) ──▶ recommend.py (playbooks.yaml by ATT&CK ID)
        │
        ▼
frontend/ (6-screen SOC dashboard served at /dashboard/)
```

- **Database:** SQLite (`adamantine.db` by default) managed via SQLAlchemy models in `backend/app/models/tables.py` and `backend/app/models/security_tables.py`.
- **Training labels vs predictions:** `Event.ground_truth` stores synthetic or verified training labels; `Event.pred_class` stores runtime detector predictions and is not used by `load_dataset()`. Analyst labels in `Feedback` support both event-level (`event_id`) and incident-level (`incident_id`) retraining.
- **Session counters:** `backend/app/counters.py` tracks `session_age_s` and `requests_this_session` per session key when present (`session_id` or `adamantine_sid`) rather than mixing users behind the same IP. `header_order_hash_known` is fixed at `0` (not implemented in this ASGI stack).
- **Live enrichment:** Cached Feodo/Tor IP reputation flags run live in `middleware.py`. Live `asn` and `country` fields remain `None` unless an external GeoIP/ASN lookup is added.
- **No LLM:** Recommendations and summaries are deterministic template/YAML lookups in `backend/app/services/recommend.py` mapped by MITRE ATT&CK technique ID.

## Setup, Run, and Test Commands

```bash
pip install -r requirements.txt
python -m backend.scripts.seed
python backend/scripts/fetch_feeds.py
python -m backend.ml.train                  # optional; rules run without an artifact
```

Start the server:

```bash
python -m uvicorn backend.app.main:app --port 8000
```

Verification:

```bash
pytest -v                                   # isolated unit & API tests
python backend/scripts/verify_intelligence.py   # 31 checks against freshly seeded DB
python backend/scripts/verify_live.py           # end-to-end HTTP delta checks (server running)
```

## Current Status and Known Limitations

- **Synthetic dataset:** `backend/scripts/generate_events.py` generates synthetic benign and attack traffic. Accuracy, F1, and PR-AUC metrics are upper bounds on synthetic data and have not been measured on real production traffic.
- **Noise-reduction ratio:** `1 - (incidents / events)` reflects the benign-to-attack ratio in the corpus rather than detection accuracy.
- **Network/TLS limits:** `uvicorn` terminates TLS and does not expose JA3/JA4 fingerprints; `TRUSTED_PROXIES` must be configured if running behind a reverse proxy.
- **Single-node state:** SQLite and in-memory `deque` rate counters are single-process only.
- **Advisory only:** Playbook recommendations are surfaced for analyst review and never auto-execute blocking rules.

## Related Documents

- [API Contract](api-contract.md) — Dashboard and telemetry HTTP payloads
- [Backend Specification](backend-contract.md) — Module layout, feature definitions, and configuration
- [Test Suite](../tests/) — Unit and integration tests
