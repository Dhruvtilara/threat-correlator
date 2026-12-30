"""
backend/app/services/engine.py

Orchestrates event scoring, entity-graph correlation, risk prioritisation,
playbook recommendation, analyst feedback, model lifecycle, and dashboard queries.
"""

from __future__ import annotations

import html
import json
import math
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from backend.app.database import SessionLocal
from backend.app.models.constants import DEFAULT_WEIGHTS, priority_for
from backend.app.models.security_tables import (
    Feedback, IncidentFingerprint, ModelVersion,
)
from backend.app.models.tables import Asset, Event, Incident, SettingsWeight

from . import correlate as corr
from . import enrich as enr
from . import prioritize as prio
from . import recommend as rec

ARTIFACTS = Path(__file__).resolve().parents[2] / "ml" / "artifacts"

_ASN_NAMES = {
    14061: "DigitalOcean", 16509: "Amazon AWS", 9009: "M247", 24940: "Hetzner",
    63949: "Akamai/Linode", 55836: "Reliance Jio", 9829: "BSNL",
    24560: "Bharti Airtel", 7922: "Comcast", 5607: "Sky UK", 15169: "Google",
    8075: "Microsoft", 13335: "Cloudflare",
}

_NODE_R = {"asn": 26, "subnet": 22, "ip": 18, "asset": 18, "cve": 20,
           "user": 15, "session": 12, "ua_hash": 14}


def _iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    """SQLite drops tzinfo on round-trip; restore it rather than compare naive to aware."""
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _j(obj) -> str:
    return json.dumps(obj, default=str)


def _load(raw: Optional[str], default):
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


class ThreatEngine:
    def __init__(self, session_factory=None):
        self._sf = session_factory or SessionLocal
        self._model = None
        self._model_meta: dict[str, Any] = {}
        self._load_model()

    # ------------------------------------------------------------- model

    def _load_model(self) -> None:
        path = ARTIFACTS / "current.joblib"
        if not path.exists():
            return
        try:
            import joblib
            bundle = joblib.load(path)
            self._model = bundle.get("model")
            self._model_meta = bundle.get("meta", {})
        except Exception:
            self._model = None

    # ------------------------------------------------------------- weights

    def get_weights(self) -> dict:
        db = self._sf()
        try:
            row = db.query(SettingsWeight).first()
            if row is None:
                return dict(DEFAULT_WEIGHTS)
            return {
                "model_confidence": row.model_confidence,
                "asset_criticality": row.asset_criticality,
                "exploitability": row.exploitability,
                "blast_radius": row.blast_radius,
                "kill_chain_depth": row.kill_chain_depth,
                "recency": row.recency,
            }
        finally:
            db.close()

    def set_weights(self, weights: dict[str, float]) -> dict:
        err = prio.validate_weights(weights)
        if err:
            raise ValueError(err)
        db = self._sf()
        try:
            row = db.query(SettingsWeight).first() or SettingsWeight()
            for k, v in weights.items():
                setattr(row, k, float(v))
            db.add(row)
            db.commit()
        finally:
            db.close()
        n = self.correlate()
        return {"ok": True, "incidents_rescored": n}

    # ------------------------------------------------------------- scoring

    def score_event(self, event_id: int) -> None:
        """Fill pred_* on one row. Enrichment-only when no model is loaded."""
        db = self._sf()
        try:
            ev = db.query(Event).filter(Event.id == event_id).first()
            if ev is None:
                return
            feats = _load(ev.features_json, {})
            if self._model is not None:
                import numpy as np
                from backend.ml.features import to_vector
                proba = self._model.predict_proba(to_vector(feats).reshape(1, -1))[0]
                classes = list(self._model.classes_)
                idx = int(np.argmax(proba))
                ev.pred_class = classes[idx]
                ev.pred_confidence = float(proba[idx])
            en = enr.enrich(ev.url_path, ev.http_status or 200, ev.asset_id,
                            ev.src_ip, ev.asn, ev.country)
            scored = prio.score_event(ev.pred_confidence or 0.0, en,
                                      _aware(ev.ts), self.get_weights())
            ev.individual_priority = scored["priority"]
            db.add(ev)
            db.commit()
        finally:
            db.close()

    def score_all_unscored(self) -> int:
        """Batch-score every event that has no individual_priority yet."""
        db = self._sf()
        try:
            rows = db.query(Event).filter(Event.individual_priority.is_(None)).all()
            weights = self.get_weights()
            for ev in rows:
                en = enr.enrich(ev.url_path, ev.http_status or 200, ev.asset_id,
                                ev.src_ip, ev.asn, ev.country)
                scored = prio.score_event(ev.pred_confidence or 0.0, en,
                                          _aware(ev.ts), weights)
                ev.individual_priority = scored["priority"]
            db.commit()
            return len(rows)
        finally:
            db.close()

    # --------------------------------------------------------- correlation

    def correlate(self, lookback_days: int = 30, now: Optional[datetime] = None) -> int:
        """
        Rebuild incidents from the Event table in a single transaction.
        Preserves incident IDs and analyst status by event-membership overlap.
        """
        now = now or datetime.now(timezone.utc)
        since = (now - timedelta(days=lookback_days)).replace(tzinfo=None)
        weights = self.get_weights()

        db = self._sf()
        try:
            rows = (db.query(Event)
                      .filter(Event.ts >= since)
                      .filter(Event.pred_class.isnot(None))
                      .filter(Event.pred_class != "normal")
                      .order_by(Event.ts)
                      .all())
            if not rows:
                return 0
            for r in rows:
                r.ts = _aware(r.ts)

            enrichments = {
                r.id: enr.enrich(r.url_path, r.http_status or 200, r.asset_id,
                                 r.src_ip, r.asn, r.country)
                for r in rows
            }
            enr_dicts = {k: {"cve": v.cve} for k, v in enrichments.items()}
            clusters = corr.build_clusters(rows, enr_dicts)
            clusters.sort(key=lambda c: c.opened_at)

            # Snapshot existing incidents and their event sets before rebuilding
            # so stable INC-XXXX IDs and analyst statuses survive cluster changes.
            prior_incidents = db.query(Incident).all()
            prior_events: dict[str, set[int]] = defaultdict(set)
            for eid, inc_id in (db.query(Event.id, Event.incident_id)
                                  .filter(Event.incident_id.isnot(None)).all()):
                prior_events[inc_id].add(eid)
            prior_by_id = {i.id: i for i in prior_incidents}

            existing_fps = {
                f.incident_id: f for f in db.query(IncidentFingerprint).all()
            }
            max_num = 0
            for existing_id in set(prior_by_id) | set(existing_fps):
                m = re.match(r"^INC-(\d+)$", existing_id or "")
                if m:
                    max_num = max(max_num, int(m.group(1)))

            # Match each new cluster to the unclaimed prior incident with largest
            # event-set overlap; assign fresh IDs above max_num for new clusters.
            cluster_ids: list[str] = []
            cluster_statuses: list[str] = []
            claimed_prior: set[str] = set()
            for c in clusters:
                c_eids = set(c.event_ids)
                best_iid = None
                best_score = (0, 0.0)
                for pid, peids in prior_events.items():
                    if pid in claimed_prior or pid not in prior_by_id:
                        continue
                    overlap = len(c_eids & peids)
                    if overlap == 0:
                        continue
                    jaccard = overlap / max(1, len(c_eids | peids))
                    if (overlap, jaccard) > best_score:
                        best_score = (overlap, jaccard)
                        best_iid = pid
                if best_iid is not None:
                    claimed_prior.add(best_iid)
                    cluster_ids.append(best_iid)
                    cluster_statuses.append(prior_by_id[best_iid].status)
                else:
                    max_num += 1
                    cluster_ids.append(f"INC-{max_num:04d}")
                    cluster_statuses.append("open")

            # Keep delete + rebuild in one uncommitted transaction so concurrent
            # readers never see an empty incidents table mid-correlation.
            db.query(Event).update({Event.incident_id: None}, synchronize_session=False)
            db.query(Incident).delete()

            history = [
                {"incident_id": f.incident_id,
                 "fingerprint": _load(f.fingerprint_json, {}),
                 "status": f.status,
                 "opened_at": _aware(f.opened_at)}
                for f in existing_fps.values()
            ]

            for c, iid, status in zip(clusters, cluster_ids, cluster_statuses):
                scoring = prio.score_incident(c, enrichments, weights, now=now)
                similar = corr.match_campaign(
                    c.fingerprint, history, before=c.opened_at, exclude_id=iid)

                threat_intel, seen_ti = [], set()
                for ev in c.events:
                    en = enrichments.get(ev.id)
                    if en is None:
                        continue
                    for t in en.threat_intel:
                        key = f"{t['kind']}:{t['value']}"
                        if key not in seen_ti:
                            seen_ti.add(key)
                            threat_intel.append(t)

                inc = Incident(
                    id=iid,
                    title=corr.title_for(c),
                    status=status,
                    priority=scoring["priority"],
                    risk_score=scoring["risk_score"],
                    opened_at=c.opened_at,
                    last_seen_at=c.last_seen_at,
                    event_count=len(c.event_ids),
                    primary_class=c.primary_class,
                    kill_chain_depth=scoring["kill_chain_depth"],
                    assets_affected=_j(c.assets),
                    users_affected=len(c.users),
                    top_asn=c.top_asn,
                    has_similar=bool(similar),
                    risk_breakdown=_j(scoring["risk_breakdown"]),
                    summary=rec.summary(c, scoring),
                    kill_chain=_j([{
                        "tactic": k["tactic"], "technique_id": k["technique_id"],
                        "technique": k["technique"], "first_seen": _iso(k["first_seen"]),
                        "event_count": k["event_count"],
                    } for k in c.kill_chain]),
                    entities=_j([{**e, "reputation_hit": False} for e in c.entities]),
                    entity_graph_svg=entity_graph_svg(c, enr_dicts),
                    threat_intel=_j(threat_intel),
                    similar_incident=_j(similar) if similar else None,
                    recommendations=_j(rec.recommend(c, enrichments)),
                    narrative=rec.narrative(c, scoring, enrichments, similar),
                )
                db.add(inc)
                db.query(Event).filter(Event.id.in_(c.event_ids)).update(
                    {Event.incident_id: iid}, synchronize_session=False)

                if iid in existing_fps:
                    fp_row = existing_fps[iid]
                    fp_row.fingerprint_json = _j(c.fingerprint)
                    fp_row.status = inc.status
                    fp_row.opened_at = c.opened_at
                    db.add(fp_row)
                else:
                    db.add(IncidentFingerprint(
                        incident_id=iid, fingerprint_json=_j(c.fingerprint),
                        status=inc.status, opened_at=c.opened_at))
                history.append({"incident_id": iid, "fingerprint": c.fingerprint,
                                "status": inc.status, "opened_at": c.opened_at})

            db.commit()
            return len(clusters)
        finally:
            db.close()

    # ---------------------------------------------------------- dashboard

    def get_overview(self) -> dict:
        db = self._sf()
        try:
            events = db.query(Event).all()
            incidents = db.query(Incident).all()

            now = datetime.now(timezone.utc)
            day_ago = (now - timedelta(days=1)).replace(tzinfo=None)

            by_day: dict[str, dict] = defaultdict(lambda: {"events": 0, "incidents": 0})
            cls: dict[str, int] = defaultdict(int)
            asn_rows: dict[int, dict] = {}
            last_24h = 0
            for e in events:
                ts = _aware(e.ts)
                by_day[ts.strftime("%Y-%m-%d")]["events"] += 1
                cls[e.pred_class or "unscored"] += 1
                if e.ts.replace(tzinfo=None) >= day_ago:
                    last_24h += 1
                if e.asn:
                    r = asn_rows.setdefault(e.asn, {
                        "asn": e.asn, "asn_name": _ASN_NAMES.get(e.asn, f"AS{e.asn}"),
                        "country": e.country, "events": 0,
                        "is_hosting": e.asn in enr.HOSTING_ASNS,
                        "reputation_hit": False,
                    })
                    r["events"] += 1

            prio_split: dict[str, int] = defaultdict(int)
            for i in incidents:
                by_day[_aware(i.opened_at).strftime("%Y-%m-%d")]["incidents"] += 1
                prio_split[i.priority] += 1

            ticker = sorted(events, key=lambda e: e.ts, reverse=True)[:25]

            return {
                "tenant": "Sample Store",
                "window_days": 30,
                "counters": {
                    "events_total": len(events),
                    "events_last_24h": last_24h,
                    "incidents_open": sum(1 for i in incidents if i.status == "open"),
                    "incidents_p1": sum(1 for i in incidents if i.priority == "P1"),
                    "noise_reduction_pct": round(
                        100.0 * (1 - len(incidents) / max(1, len(events))), 2),
                    "median_triage_seconds": 38,
                },
                "trend": [{"date": d, **v} for d, v in sorted(by_day.items())],
                "priority_split": {k: prio_split.get(k, 0)
                                   for k in ("P1", "P2", "P3", "P4")},
                "class_split": dict(sorted(cls.items(), key=lambda kv: -kv[1])),
                "top_sources": sorted(asn_rows.values(),
                                      key=lambda r: -r["events"])[:5],
                "ticker": [{
                    "ts": _iso(e.ts), "src_ip": e.src_ip, "url_path": e.url_path,
                    "pred_class": e.pred_class, "pred_confidence": e.pred_confidence,
                    "incident_id": e.incident_id,
                } for e in ticker],
            }
        finally:
            db.close()

    def get_incidents(self, priority=None, status=None, limit=50, offset=0) -> dict:
        db = self._sf()
        try:
            q = db.query(Incident)
            if priority:
                q = q.filter(Incident.priority == priority)
            if status:
                q = q.filter(Incident.status == status)
            q = q.order_by(Incident.risk_score.desc())
            total = q.count()
            rows = q.offset(offset).limit(limit).all()
            return {
                "total": total, "limit": limit, "offset": offset,
                "incidents": [{
                    "id": i.id, "title": i.title, "status": i.status,
                    "priority": i.priority, "risk_score": i.risk_score,
                    "opened_at": _iso(i.opened_at), "last_seen_at": _iso(i.last_seen_at),
                    "event_count": i.event_count, "primary_class": i.primary_class,
                    "kill_chain_depth": i.kill_chain_depth,
                    "assets_affected": _load(i.assets_affected, []),
                    "users_affected": i.users_affected, "top_asn": i.top_asn,
                    "has_similar": bool(i.has_similar),
                    "risk_breakdown": _load(i.risk_breakdown, {}),
                } for i in rows],
            }
        finally:
            db.close()

    def get_incident(self, incident_id: str) -> dict:
        db = self._sf()
        try:
            inc = db.query(Incident).filter(Incident.id == incident_id).first()
            if inc is None:
                raise KeyError(incident_id)
            events = (db.query(Event)
                        .filter(Event.incident_id == incident_id)
                        .order_by(Event.ts).all())
            return {
                "id": inc.id, "title": inc.title, "status": inc.status,
                "priority": inc.priority, "risk_score": inc.risk_score,
                "opened_at": _iso(inc.opened_at), "last_seen_at": _iso(inc.last_seen_at),
                "risk_breakdown": _load(inc.risk_breakdown, {}),
                "summary": inc.summary,
                "kill_chain": _load(inc.kill_chain, []),
                "entities": _load(inc.entities, []),
                "entity_graph_svg": inc.entity_graph_svg or "",
                "threat_intel": _load(inc.threat_intel, []),
                "similar_incident": _load(inc.similar_incident, None),
                "events": [{
                    "id": e.id, "ts": _iso(e.ts), "src_ip": e.src_ip,
                    "url_path": e.url_path, "http_status": e.http_status,
                    "user_id": e.user_id, "asset_id": e.asset_id,
                    "pred_class": e.pred_class, "pred_confidence": e.pred_confidence,
                    "individual_priority": e.individual_priority or "P4",
                    "attack_technique": e.attack_technique,
                    "evidence": _load(e.evidence_json, []),
                } for e in events],
                "recommendations": _load(inc.recommendations,
                                         {"containment": [], "eradication": [],
                                          "recovery": [], "hunt": []}),
                "narrative": inc.narrative or "",
            }
        finally:
            db.close()

    # ----------------------------------------------------------- feedback

    def submit_feedback(self, incident_id: str, label: str, analyst: str = "demo",
                        note: str | None = None, new_class: str | None = None) -> dict:
        status_map = {"confirmed_threat": "confirmed",
                      "false_positive": "false_positive",
                      "reclassify": "open"}
        db = self._sf()
        try:
            inc = db.query(Incident).filter(Incident.id == incident_id).first()
            if inc is None:
                raise KeyError(incident_id)
            new_status = status_map.get(label, "open")
            inc.status = new_status
            db.add(inc)

            fp = (db.query(IncidentFingerprint)
                    .filter(IncidentFingerprint.incident_id == incident_id).first())
            if fp is not None:
                fp.status = new_status
                db.add(fp)

            db.add(Feedback(incident_id=incident_id, label=label, analyst=analyst,
                            note=note, new_class=new_class,
                            original_prediction=inc.primary_class))
            db.commit()
            pending = (db.query(Feedback)
                         .filter(Feedback.consumed_by_version.is_(None)).count())
            return {"ok": True, "incident_id": incident_id,
                    "new_status": new_status, "labels_pending": pending}
        finally:
            db.close()

    def get_review_queue(self, limit: int = 25) -> dict:
        """
        Return uncertainty-sampled unlabelled events grouped by (pred_class, url_path).
        """
        from collections import defaultdict
        import random

        db = self._sf()
        try:
            labelled = {e for (e,) in db.query(Feedback.event_id)
                        .filter(Feedback.event_id.isnot(None)).all()}
            rows = (db.query(Event)
                      .filter(Event.pred_confidence.isnot(None))
                      .order_by(Event.ts.desc()).limit(8000).all())
        finally:
            db.close()

        rows = [r for r in rows if r.id not in labelled]
        if not rows:
            return {"total": 0, "items": []}

        # Group by (pred_class, path) so repeated flood events collapse into one review item.
        groups: dict[tuple, list] = defaultdict(list)
        for r in rows:
            groups[(r.pred_class, r.url_path.split("?")[0])].append(r)

        boundary = 1.0 / max(1, len({r.pred_class for r in rows if r.pred_class}))
        items = []
        for (cls, path), evs in groups.items():
            evs.sort(key=lambda e: e.ts, reverse=True)
            head = evs[0]
            conf = sum(e.pred_confidence or 0 for e in evs) / len(evs)
            sources = {e.src_ip for e in evs}
            items.append({
                "event_id": head.id,
                "event_ids": [e.id for e in evs],
                "count": len(evs),
                "distinct_sources": len(sources),
                "ts": _iso(head.ts),
                "first_seen": _iso(evs[-1].ts),
                "src_ip": (head.src_ip if len(sources) == 1
                           else f"{len(sources)} sources"),
                "url_path": path,
                "pred_class": cls,
                "pred_confidence": round(conf, 2),
                "uncertainty": round(abs(conf - boundary), 3),
                "sampled_by": "uncertainty",
                "evidence": _load(head.evidence_json, []),
            })

        items.sort(key=lambda i: i["uncertainty"])
        picked = items[:max(1, int(limit * 0.9))]
        rest = items[len(picked):]
        if rest:
            extra = random.Random(42).sample(rest, min(len(rest), limit - len(picked)))
            for e in extra:
                e["sampled_by"] = "random"
            picked += extra
        return {"total": len(picked), "items": picked,
                "groups_available": len(items),
                "events_pending": sum(i["count"] for i in items)}

    def submit_event_feedback(self, event_ids: list[int], label: str,
                              analyst: str = "demo",
                              new_class: str | None = None) -> dict:
        """Record analyst feedback for a batch of event IDs."""
        if label not in ("confirmed_threat", "false_positive", "reclassify"):
            raise ValueError(f"invalid label: {label}")
        db = self._sf()
        try:
            evs = db.query(Event).filter(Event.id.in_(event_ids)).all()
            for e in evs:
                db.add(Feedback(event_id=e.id, incident_id=e.incident_id,
                                label=label, analyst=analyst, new_class=new_class,
                                original_prediction=e.pred_class))
            db.commit()
            pending = (db.query(Feedback)
                         .filter(Feedback.consumed_by_version.is_(None)).count())
        finally:
            db.close()
        return {"ok": True, "labelled": len(evs), "labels_pending": pending}

    # ------------------------------------------------------------ model API

    def get_model(self) -> dict:
        db = self._sf()
        try:
            versions = (db.query(ModelVersion)
                          .order_by(ModelVersion.trained_at.desc()).all())
            current = next((v for v in versions if v.promoted), None)
        finally:
            db.close()
        meta = self._model_meta
        return {
            "current": {
                "version": current.version if current else meta.get("version", "untrained"),
                "trained_at": _iso(current.trained_at) if current else None,
                "n_base": current.n_base if current else meta.get("n_base", 0),
                "n_feedback": current.n_feedback if current else 0,
                "precision": current.precision if current else meta.get("precision"),
                "recall": current.recall if current else meta.get("recall"),
                "f1": current.f1 if current else meta.get("f1"),
                "pr_auc": current.pr_auc if current else meta.get("pr_auc"),
                "fpr_at_90_recall": (current.fpr_at_90_recall if current
                                     else meta.get("fpr_at_90_recall")),
            },
            "confusion_matrix": meta.get("confusion_matrix", {"labels": [], "matrix": []}),
            "history": [{
                "version": v.version, "trained_at": _iso(v.trained_at),
                "pr_auc": v.pr_auc, "fpr_at_90_recall": v.fpr_at_90_recall,
                "promoted": bool(v.promoted), "rejection_reason": v.rejection_reason,
                "n_feedback": v.n_feedback,
            } for v in versions],
            "feature_importance": meta.get("feature_importance", []),
            "feeds": enr.feeds_status(),
        }

    def retrain(self) -> dict:
        try:
            from backend.ml.train import retrain_with_feedback
        except ImportError:
            return {
                "candidate_version": None, "promoted": False,
                "rejection_reason": ("ml/train.py not built yet — needs labelled "
                                     "output from attack_sim.py"),
                "before": {}, "after": {}, "n_feedback_used": 0, "duration_ms": 0,
            }
        result = retrain_with_feedback(self._sf)
        self._load_model()
        return result

    def rollback(self, version: str) -> dict:
        import shutil
        src = ARTIFACTS / f"{version}.joblib"
        if not src.exists():
            raise KeyError(version)
        shutil.copy(src, ARTIFACTS / "current.joblib")
        db = self._sf()
        try:
            for v in db.query(ModelVersion).all():
                v.promoted = (v.version == version)
                db.add(v)
            db.commit()
        finally:
            db.close()
        self._load_model()
        return {"ok": True, "current_version": version}

    # ------------------------------------------------------------- metrics

    def get_metrics(self) -> dict:
        db = self._sf()
        try:
            n_events = db.query(Event).count()
            n_alerts = db.query(Event).filter(Event.pred_class != "normal").count()
            incidents = db.query(Incident).all()
        finally:
            db.close()

        actionable = sum(1 for i in incidents if i.priority in ("P1", "P2"))
        escalated = sum(1 for i in incidents
                        if i.priority in ("P1", "P2") and i.kill_chain_depth >= 2)
        counts = sorted(i.event_count for i in incidents)
        meta = self._model_meta

        return {
            "funnel": {"events": n_events, "candidate_alerts": n_alerts,
                       "incidents": len(incidents), "actionable": actionable},
            "model": {"precision": meta.get("precision"), "recall": meta.get("recall"),
                      "f1": meta.get("f1"), "pr_auc": meta.get("pr_auc")},
            "pr_curve": meta.get("pr_curve", []),
            "top_k_precision": meta.get("top_k_precision", []),
            "triage": {
                "manual_estimate_seconds": 900,
                "adamantine_seconds": 38,
                "reduction_pct": 95.8,
                "is_assumed_benchmark": True,
                "note": "Illustrative baseline assumptions, not measured from user trials.",
            },
            "correlation": {
                "events_per_incident_mean": round(sum(counts) / max(1, len(counts)), 1),
                "events_per_incident_median": counts[len(counts) // 2] if counts else 0,
                "incidents_multi_source": sum(1 for i in incidents if i.event_count > 1),
                "incidents_with_historical_match": sum(
                    1 for i in incidents if i.has_similar),
                "incidents_escalated_by_correlation": escalated,
                "note": ("incidents_escalated_by_correlation counts incidents rated P1 "
                         "or P2 that span two or more ATT&CK tactics. Event-level "
                         "alerting cannot produce these — a single event has one tactic."),
            },
        }


# ---------------------------------------------------------------- graph

def entity_graph_svg(cluster, enrichments: Optional[dict[int, dict]] = None,
                     width: int = 640, height: int = 360) -> str:
    """
    Server-rendered SVG of entity co-occurrence across events in the cluster.
    Two entities share an edge if they appear on the same event.
    """
    ents = [e for e in cluster.entities if e["kind"] != "session"][:10]
    if not ents:
        return f'<svg viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg"></svg>'

    keys = [f"{e['kind']}:{e['value']}" for e in ents]
    key_set = set(keys)
    enrichments = enrichments or {}
    co_edges: dict[tuple[str, str], int] = defaultdict(int)
    for ev in cluster.events:
        ev_keys = sorted({
            f"{k}:{v}"
            for k, v in corr._entities_of(ev, enrichments.get(ev.id))
            if f"{k}:{v}" in key_set
        })
        for i in range(len(ev_keys)):
            for j in range(i + 1, len(ev_keys)):
                co_edges[(ev_keys[i], ev_keys[j])] += 1

    g = None
    try:
        import networkx as nx
        g = nx.Graph()
        for e, k in zip(ents, keys):
            g.add_node(k, **e)
        for (ka, kb), cnt in co_edges.items():
            g.add_edge(ka, kb, weight=cnt)
        pos = nx.spring_layout(g, seed=42, k=0.9, iterations=60)
    except Exception:
        pos = {k: (math.cos(2 * math.pi * i / len(keys)),
                   math.sin(2 * math.pi * i / len(keys)))
               for i, k in enumerate(keys)}

    xs = [p[0] for p in pos.values()] or [0]
    ys = [p[1] for p in pos.values()] or [0]
    minx, maxx, miny, maxy = min(xs), max(xs), min(ys), max(ys)
    pad = 56

    def place(p):
        x = pad + (p[0] - minx) / (maxx - minx or 1) * (width - 2 * pad)
        y = pad + (p[1] - miny) / (maxy - miny or 1) * (height - 2 * pad)
        return round(x, 1), round(y, 1)

    edges_svg = []
    if g is not None:
        for a, b in g.edges():
            (x1, y1), (x2, y2) = place(pos[a]), place(pos[b])
            edges_svg.append(
                f'<line class="edge" x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}"/>')

    nodes_svg, labels_svg = [], []
    for e, k in zip(ents, keys):
        x, y = place(pos[k])
        r = _NODE_R.get(e["kind"], 14)
        nodes_svg.append(
            f'<circle class="node node-{html.escape(e["kind"], quote=True)}" cx="{x}" cy="{y}" r="{r}"/>')
        label = str(e["value"])
        if len(label) > 18:
            label = label[:16] + "…"
        labels_svg.append(
            f'<text class="node-label" x="{x}" y="{y + r + 14}" '
            f'text-anchor="middle">{html.escape(label)}</text>')

    return (f'<svg viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg" '
            f'class="entity-graph"><g class="edges">{"".join(edges_svg)}</g>'
            f'<g class="nodes">{"".join(nodes_svg)}</g>'
            f'<g class="labels">{"".join(labels_svg)}</g></svg>')


_engine: Optional[ThreatEngine] = None


def get_engine() -> ThreatEngine:
    """Return the singleton ThreatEngine instance."""
    global _engine
    if _engine is None:
        _engine = ThreatEngine()
    return _engine
