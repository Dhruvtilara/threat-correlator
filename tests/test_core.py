import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request

from backend.app.counters import RateCounter
from backend.app.core.config import settings
from backend.app.middleware import client_ip_for
from backend.app.models.constants import priority_for
from backend.app.models.security_tables import Feedback, IncidentFingerprint, ModelVersion
from backend.app.models.tables import Asset, Base, Event, Incident
from backend.app.services import correlate as corr
from backend.app.services import detect, enrich as enr, prioritize as prio, recommend as rec
from backend.app.services.engine import ThreatEngine, entity_graph_svg
from backend.ml import features as feat_mod
from backend.ml import train as ml_train


def _make_session_factory(tmp_path):
    db_path = tmp_path / "test_adamantine.db"
    eng = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=eng)
    return sessionmaker(autocommit=False, autoflush=False, bind=eng)


def _ev(
    eid: int,
    ts: datetime,
    *,
    src_ip: str = "198.51.100.10",
    pred_class: str = "slow_recon",
    pred_confidence: float = 0.85,
    url_path: str = "/.env",
    http_status: int = 404,
    asset_id: str = "cdn-edge",
    session_id: str | None = None,
    user_id: str | None = None,
    asn: int | None = 14061,
    technique: str = "T1595.002",
    prio_band: str = "P4",
    ua: str | None = None,
    features: dict | None = None,
):
    raw = json.dumps({"user_agent": ua}) if ua else "{}"
    return SimpleNamespace(
        id=eid,
        ts=ts,
        src_ip=src_ip,
        pred_class=pred_class,
        pred_confidence=pred_confidence,
        url_path=url_path,
        http_status=http_status,
        asset_id=asset_id,
        session_id=session_id,
        user_id=user_id,
        asn=asn,
        country="NL",
        attack_technique=technique,
        individual_priority=prio_band,
        raw_json=raw,
        features_json=json.dumps(features or {"browser_telemetry_present": 0, "req_rate_60s": 2}),
    )


# ------------------------------------------------------------------ Risk & Priority

def test_priority_boundaries():
    assert priority_for(80.0) == "P1"
    assert priority_for(79.9) == "P2"
    assert priority_for(60.0) == "P2"
    assert priority_for(59.9) == "P3"
    assert priority_for(35.0) == "P3"
    assert priority_for(34.9) == "P4"


def test_score_incident_sums_without_flooring():
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    events = [
        _ev(1, now - timedelta(minutes=10), technique="T1595.002", pred_confidence=0.4),
        _ev(2, now - timedelta(minutes=5), technique="T1110.004", pred_confidence=0.4),
        _ev(3, now - timedelta(minutes=1), technique="T1078", pred_confidence=0.4),
    ]
    cluster = corr.Cluster(
        event_ids=[1, 2, 3],
        events=events,
        techniques=["T1595.002", "T1110.004", "T1078"],
        tactics=["Reconnaissance", "Credential Access", "Initial Access"],
        assets=["cdn-edge"],
        users={"u_1"},
        opened_at=events[0].ts,
        last_seen_at=events[-1].ts,
    )
    enrichments = {
        1: enr.Enrichment(asset_criticality=0.2, exploitability=0.0),
        2: enr.Enrichment(asset_criticality=0.2, exploitability=0.0),
        3: enr.Enrichment(asset_criticality=0.2, exploitability=0.0),
    }
    res = prio.score_incident(cluster, enrichments, now=now)
    pts_sum = sum(v["points"] for v in res["risk_breakdown"].values())
    assert abs(pts_sum - res["risk_score"]) < 0.2
    assert res["escalated_by_kill_chain"] is True
    assert res["risk_score"] < 80.0
    assert res["priority"] == priority_for(res["risk_score"])


def test_validate_weights():
    assert prio.validate_weights({
        "model_confidence": 0.2,
        "asset_criticality": 0.2,
        "exploitability": 0.2,
        "blast_radius": 0.15,
        "kill_chain_depth": 0.15,
        "recency": 0.10,
    }) is None
    assert prio.validate_weights({"model_confidence": 1.0}) is not None
    assert prio.validate_weights({
        "model_confidence": 0.5,
        "asset_criticality": 0.2,
        "exploitability": 0.2,
        "blast_radius": 0.15,
        "kill_chain_depth": 0.15,
        "recency": 0.10,
    }) is not None


# ------------------------------------------------------------------ Correlation

def test_correlation_window_cutoff_and_ua_hash():
    t0 = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
    # Within IP window (6h): links strongly
    e1 = _ev(1, t0, src_ip="203.0.113.5", ua="CustomScanner/1.0")
    e2 = _ev(2, t0 + timedelta(minutes=20), src_ip="203.0.113.5", ua="CustomScanner/1.0")
    clusters = corr.build_clusters([e1, e2])
    assert len(clusters) == 1
    assert any(ent["kind"] == "ua_hash" for ent in clusters[0].entities)

    # Beyond all entity windows (>48h apart): does not merge
    e3 = _ev(3, t0 + timedelta(hours=60), src_ip="203.0.113.5", ua="CustomScanner/1.0")
    clusters_far = corr.build_clusters([e1, e3])
    assert len(clusters_far) == 0  # singletons below P1/P2 are not incidents


def test_correlation_high_fanout_and_single_source_burst():
    t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    # 450 events from 1 IP (> cap=400 and > MAX_COMPONENT=250) should stay 1 cluster
    burst = [
        _ev(i + 1, t0 + timedelta(seconds=i), src_ip="198.51.100.77", pred_class="flood", technique="T1498")
        for i in range(450)
    ]
    clusters = corr.build_clusters(burst)
    assert len(clusters) == 1
    assert len(clusters[0].event_ids) == 450


def test_match_campaign_prevents_self_match_and_future_match():
    t0 = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    fp = {
        "techniques": ["T1595.002", "T1110.004"],
        "tactics": ["Reconnaissance", "Credential Access"],
        "asns": ["14061"],
        "timing_bucket": "steady",
        "asset_tier": 0.9,
        "hour_profile": [1.0 if h == 12 else 0.0 for h in range(24)],
        "event_count_log": 2.3,
    }
    history = [
        {"incident_id": "INC-0001", "fingerprint": fp, "status": "open", "opened_at": t0},
        {"incident_id": "INC-0002", "fingerprint": fp, "status": "confirmed", "opened_at": t0 + timedelta(hours=1)},
    ]
    # Same opened_at / later opened_at must not match
    assert corr.match_campaign(fp, history, before=t0, exclude_id="INC-0001") is None
    # Strictly earlier incident with overlapping technique matches
    matched = corr.match_campaign(fp, history, before=t0 + timedelta(days=1), exclude_id="INC-0003")
    assert matched is not None
    assert matched["id"] in ("INC-0001", "INC-0002")


# ------------------------------------------------------------------ Narrative & Enrichment

def test_narrative_factual_guards():
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    events = [
        _ev(
            1, t0, src_ip="198.51.100.10", url_path="/actuator/env", http_status=404,
            features={"browser_telemetry_present": 0, "req_rate_60s": 40, "auth_fail_user_60s": 8},
        ),
        _ev(
            2, t0 + timedelta(minutes=5), src_ip="203.0.113.20", url_path="/login", http_status=401,
            features={"browser_telemetry_present": 0, "req_rate_60s": 40, "auth_fail_user_60s": 8},
        ),
    ]
    cluster = corr.Cluster(
        event_ids=[1, 2],
        events=events,
        techniques=["T1595.002", "T1110.004", "T1078"],
        tactics=["Reconnaissance", "Credential Access", "Initial Access"],
        kill_chain=[
            {"tactic": "Reconnaissance", "technique_id": "T1595.002", "technique": "Scanning", "first_seen": t0, "event_count": 1},
            {"tactic": "Credential Access", "technique_id": "T1110.004", "technique": "Stuffing", "first_seen": t0, "event_count": 1},
        ],
        assets=["metrics-agent", "auth-service"],
        users={"u_1"},
        top_asn=14061,
        opened_at=t0,
        last_seen_at=t0 + timedelta(minutes=5),
        max_individual_priority="P4",
    )
    enrichments = {
        1: enr.Enrichment(
            cve="CVE-2022-22965",
            cve_name="Spring4Shell",
            in_kev=True,
            matched_asset="metrics-agent",
            matched_software="Spring Boot Actuator",
            probe_succeeded=False,
        ),
        2: enr.Enrichment(),
    }
    scoring = {
        "risk_score": 65.0,
        "priority": "P2",
        "kill_chain_depth": 3,
        "escalated_by_kill_chain": True,
    }
    text = rec.narrative(cluster, scoring, enrichments)
    assert "floored at P1" not in text
    assert "direct API access" not in text
    assert "inside normal bounds" not in text
    assert "across 2 /24 subnets" in text
    assert "did not return the configured success status" in text
    assert "unavailable" in text


def test_enrichment_degrades_gracefully_and_checks_status(monkeypatch, tmp_path):
    monkeypatch.setattr(enr, "FEEDS", tmp_path / "missing_feeds")
    enr.load_kev.cache_clear()
    enr.load_epss.cache_clear()
    enr.load_ip_blocklists.cache_clear()
    try:
        hit_200 = enr.enrich("/actuator/env", 200, "metrics-agent", "198.51.100.1", None, None)
        miss_404 = enr.enrich("/actuator/env", 404, "metrics-agent", "198.51.100.1", None, None)
        assert hit_200.cve == "CVE-2022-22965"
        assert hit_200.probe_succeeded is True
        assert miss_404.probe_succeeded is False
        assert hit_200.exploitability > miss_404.exploitability
    finally:
        enr.load_kev.cache_clear()
        enr.load_epss.cache_clear()
        enr.load_ip_blocklists.cache_clear()


# ------------------------------------------------------------------ Counters, Fusion & Proxy IP

def test_session_counters_isolated_and_header_order_zero():
    rc = RateCounter()
    rc.record_request("192.0.2.10", "/a", 0, session_id="s_aaaa1111")
    rc.record_request("192.0.2.10", "/b", 0, session_id="s_aaaa1111")
    rc.record_request("192.0.2.10", "/c", 0, session_id="s_bbbb2222")

    f1 = rc.get_features("192.0.2.10", "/b", 0, "Mozilla/5.0", "en-US", 10, session_id="s_aaaa1111")
    f2 = rc.get_features("192.0.2.10", "/c", 0, "Mozilla/5.0", "en-US", 10, session_id="s_bbbb2222")
    f_stateless = rc.get_features("192.0.2.10", "/d", 0, "Mozilla/5.0", "en-US", 10, session_id=None)

    assert f1["requests_this_session"] == 2
    assert f2["requests_this_session"] == 1
    assert f_stateless["requests_this_session"] == 1
    assert f_stateless["session_age_s"] == 0.0
    assert f1["header_order_hash_known"] == 0


def test_sensor_fusion_preserves_none_when_absent():
    rc = RateCounter()
    rc.record_request("192.0.2.50", "/login", 100, session_id="s_cccc3333")
    srv = rc.get_features("192.0.2.50", "/login", 100, "Mozilla/5.0", "en-US", 10, session_id="s_cccc3333")

    absent = detect.fuse(srv, "s_unseen_session")
    assert absent["browser_telemetry_present"] == 0
    assert all(absent[k] is None for k in feat_mod.BROWSER_FEATURES)
    assert feat_mod.validate(absent) == []

    detect.remember_browser("s_cccc3333", {"mouse_move_count": 42, "mouse_path_entropy": 4.2})
    present = detect.fuse(srv, "s_cccc3333")
    assert present["browser_telemetry_present"] == 1
    assert present["mouse_move_count"] == 42


def test_trusted_proxy_ip_resolution(monkeypatch):
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": [(b"x-forwarded-for", b"203.0.113.99, 10.0.0.5")],
        "client": ("10.0.0.5", 12345),
    }
    req = Request(scope)

    monkeypatch.setattr(settings, "TRUSTED_PROXIES", "")
    assert client_ip_for(req) == "10.0.0.5"

    monkeypatch.setattr(settings, "TRUSTED_PROXIES", "10.0.0.5")
    assert client_ip_for(req) == "203.0.113.99"


# ------------------------------------------------------------------ ML Labels & Feedback

def test_ml_dataset_ignores_pred_class_without_ground_truth_and_scopes_event_feedback(tmp_path):
    sf = _make_session_factory(tmp_path)
    db = sf()
    try:
        # 1) Seeded-style row with ground_truth
        db.add(Event(
            ts=datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
            src_ip="198.51.100.1",
            url_path="/",
            http_status=200,
            features_json=json.dumps({"req_rate_60s": 5}),
            pred_class="normal",
            ground_truth="normal",
        ))
        # 2) Live middleware row: pred_class set, ground_truth is None -> MUST be excluded
        live_ev = Event(
            ts=datetime(2026, 12, 1, 10, 5, tzinfo=timezone.utc),
            src_ip="198.51.100.2",
            url_path="/login",
            http_status=401,
            features_json=json.dumps({"req_rate_60s": 99}),
            pred_class="brute_force",
            ground_truth=None,
            incident_id="INC-0001",
        )
        other_inc_ev = Event(
            ts=datetime(2026, 12, 1, 10, 6, tzinfo=timezone.utc),
            src_ip="198.51.100.2",
            url_path="/login",
            http_status=401,
            features_json=json.dumps({"req_rate_60s": 88}),
            pred_class="brute_force",
            ground_truth=None,
            incident_id="INC-0001",
        )
        db.add_all([live_ev, other_inc_ev])
        db.commit()
        db.refresh(live_ev)
        live_ev_id = live_ev.id

        ds = ml_train.load_dataset(sf)
        assert len(ds["ids"]) == 1

        # Event-level feedback with incident_id also present must ONLY include live_ev
        db.add(Feedback(
            event_id=live_ev_id,
            incident_id="INC-0001",
            label="false_positive",
            analyst="tester",
        ))
        db.commit()
    finally:
        db.close()

    # Verify retrain_with_feedback scopes strictly to live_ev (1 row, not 2)
    captured = {}

    def fake_train(session_factory, promote=True, extra=None):
        captured["extra"] = extra
        return {
            "candidate_version": "v1.0.1",
            "promoted": False,
            "rejection_reason": "test",
            "before": {},
            "after": {},
            "n_feedback_used": 0,
            "duration_ms": 1,
        }

    orig_train = ml_train.train
    ml_train.train = fake_train
    try:
        ml_train.retrain_with_feedback(sf)
    finally:
        ml_train.train = orig_train

    fb_ids, fb_X, fb_y = captured["extra"]
    assert list(fb_ids) == [live_ev_id]
    assert list(fb_y) == ["normal"]

    # Gate rejected -> feedback remains unconsumed
    db = sf()
    try:
        fb = db.query(Feedback).first()
        assert fb.consumed_by_version is None
    finally:
        db.close()


# ------------------------------------------------------------------ Repeated Correlation & SVG

def test_repeated_correlation_preserves_incident_ids_and_status(tmp_path):
    sf = _make_session_factory(tmp_path)
    now = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
    db = sf()
    try:
        db.add(Asset(asset_id="auth-service", name="Auth", kind="service", criticality=0.9, software="Node 20"))
        db.add_all([
            Event(
                ts=now - timedelta(hours=2),
                src_ip="198.51.100.10",
                asset_id="auth-service",
                url_path="/login",
                http_status=401,
                pred_class="brute_force",
                pred_confidence=0.9,
                individual_priority="P4",
                attack_technique="T1110.001",
                features_json=json.dumps({"browser_telemetry_present": 0}),
            ),
            Event(
                ts=now - timedelta(hours=2) + timedelta(seconds=10),
                src_ip="198.51.100.10",
                asset_id="auth-service",
                url_path="/login",
                http_status=401,
                pred_class="brute_force",
                pred_confidence=0.9,
                individual_priority="P4",
                attack_technique="T1110.001",
                features_json=json.dumps({"browser_telemetry_present": 0}),
            ),
        ])
        db.commit()
    finally:
        db.close()

    eng = ThreatEngine(session_factory=sf)
    assert eng.correlate(now=now) == 1
    eng.submit_feedback("INC-0001", "confirmed_threat", analyst="tester")

    # Insert an EARLIER cluster so chronological order changes; INC-0001 must stay confirmed!
    db = sf()
    try:
        db.add_all([
            Event(
                ts=now - timedelta(days=5),
                src_ip="203.0.113.55",
                asset_id="auth-service",
                url_path="/.env",
                http_status=404,
                pred_class="dir_scan",
                pred_confidence=0.9,
                individual_priority="P4",
                attack_technique="T1595.002",
                features_json=json.dumps({"browser_telemetry_present": 0}),
            ),
            Event(
                ts=now - timedelta(days=5, seconds=-5),
                src_ip="203.0.113.55",
                asset_id="auth-service",
                url_path="/.git/config",
                http_status=404,
                pred_class="dir_scan",
                pred_confidence=0.9,
                individual_priority="P4",
                attack_technique="T1595.002",
                features_json=json.dumps({"browser_telemetry_present": 0}),
            ),
        ])
        db.commit()
    finally:
        db.close()

    assert eng.correlate(now=now) == 2
    incs = {i["id"]: i for i in eng.get_incidents()["incidents"]}
    assert incs["INC-0001"]["status"] == "confirmed"
    assert incs["INC-0002"]["status"] == "open"


def test_entity_graph_svg_reflects_cooccurrence_and_escapes():
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    c = corr.build_clusters([
        _ev(1, t0, src_ip="198.51.100.1", asset_id="cdn-edge", user_id="u_<xss>", asn=None),
        _ev(2, t0 + timedelta(seconds=5), src_ip="198.51.100.1", asset_id="auth-service", user_id=None, asn=None),
    ])[0]
    svg = entity_graph_svg(c)
    assert "<xss>" not in svg
    assert "&lt;xss&gt;" in svg


def test_detect_does_not_misclassify_dir_scan_as_credential_stuffing():
    feats = {
        "browser_telemetry_present": 0,
        "distinct_users_tried_60s": 10,
        "auth_fail_ip_60s": 20,
        "auth_fail_user_60s": 1,
        "unique_paths_60s": 8,
        "p404_ratio_60s": 0.30,
        "sensitive_path_hit": 1,
        "req_rate_60s": 30,
        "req_rate_10s": 10,
    }
    pred_cls, _, _, _ = detect.classify(feats, "/wp-admin/", 404)
    assert pred_cls == "dir_scan"

    # Even with low p404 ratio (diluted by preceding login requests), rapid sensitive 404 probes
    # should classify as dir_scan rather than scraper.
    feats_diluted = dict(feats, p404_ratio_60s=0.10)
    pred_cls2, _, _, _ = detect.classify(feats_diluted, "/.env", 404)
    assert pred_cls2 == "dir_scan"
