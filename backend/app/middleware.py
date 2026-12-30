"""
backend/app/middleware.py
HTTP telemetry middleware: extracts server features, fuses browser telemetry,
classifies requests, enriches with local feeds, and persists Event rows.
"""
import json
import logging
import time
from datetime import datetime, timezone

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from backend.app.core.config import settings
from backend.app.counters import ip_counter
from backend.app.database import SessionLocal
from backend.app.models.tables import Event
from backend.app.services import detect, enrich as enr, prioritize as prio

logger = logging.getLogger(__name__)

# Skip static assets, dashboard polling, API docs, and sensor script fetches.
_SKIP_PREFIXES = (
    "/static/", "/mocks/", "/dashboard-static/", "/favicon",
    "/api/v1/", "/dashboard", "/docs", "/openapi.json", "/redoc",
    "/adamantine-sensor.js", "/widget/",
)

# Paths that must return 404 probe responses
_PROBE_404_PATHS = frozenset([
    "/.env", "/.git/config", "/wp-admin/", "/wp-admin",
    "/phpmyadmin/", "/phpmyadmin",
])


def client_ip_for(request: Request) -> str:
    """Resolve client IP, honouring X-Forwarded-For only from configured trusted proxies."""
    peer_ip = request.client.host if request.client else "127.0.0.1"
    trusted = settings.trusted_proxy_set()
    if trusted and peer_ip in trusted:
        xff = request.headers.get("x-forwarded-for", "")
        hops = [h.strip() for h in xff.split(",") if h.strip()]
        for hop in reversed(hops):
            if hop not in trusted:
                return hop
        if hops:
            return hops[0]
    return peer_ip


class TelemetryMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        start = time.monotonic()
        path = request.url.path
        src_ip = client_ip_for(request)
        payload_bytes = int(request.headers.get("content-length", 0))
        user_agent = request.headers.get("user-agent")
        accept_lang = request.headers.get("accept-language")
        header_count = len(request.headers)
        session_id: str | None = request.cookies.get("session_id")
        # Fall back to adamantine_sid for pre-login browser fusion while keeping
        # Event.session_id reserved for authenticated sessions.
        telemetry_key: str | None = (session_id
                                     or request.cookies.get("adamantine_sid"))

        ip_counter.record_request(
            ip=src_ip,
            path=path,
            payload_bytes=payload_bytes,
            session_id=telemetry_key,
        )

        response = await call_next(request)

        duration_ms = int((time.monotonic() - start) * 1000)
        resp_bytes = int(response.headers.get("content-length", 0))

        ip_counter.record_response(src_ip, response.status_code, resp_bytes)

        if any(path.startswith(p) for p in _SKIP_PREFIXES):
            return response

        asset_id = detect.asset_for(path)

        # Enrich first so IP reputation and Tor flags from cached feeds are
        # included in the live feature vector. ASN and country remain None in
        # live mode because no local GeoIP/ASN database is bundled.
        enrichment = enr.enrich(path, response.status_code, asset_id,
                                src_ip, None, None)

        server_feats = ip_counter.get_features(
            ip=src_ip,
            path=path,
            payload_bytes=payload_bytes,
            user_agent=user_agent,
            accept_lang=accept_lang,
            header_count=header_count,
            session_id=telemetry_key,
            ip_reputation_hit=enrichment.ip_reputation_hit,
            is_tor_exit=enrichment.is_tor_exit,
            asn_is_hosting=enrichment.asn_is_hosting,
            country_risk=enrichment.country_risk,
        )

        features = detect.fuse(server_feats, telemetry_key)
        pred_class, pred_conf, evidence, technique = detect.classify(
            features, path, response.status_code)
        scored = prio.score_event(pred_conf, enrichment,
                                  datetime.now(timezone.utc))

        raw = {
            "method": request.method,
            "path": path,
            "query": str(request.url.query),
            "user_agent": user_agent,
            "referrer": request.headers.get("referer"),
            "duration_ms": duration_ms,
            "status_code": response.status_code,
        }

        db = SessionLocal()
        try:
            event = Event(
                tenant_id="sample-store",
                ts=datetime.now(timezone.utc),
                session_id=session_id,
                source="server",
                src_ip=src_ip,
                asn=None,        # unavailable live without a local GeoIP/ASN DB
                country=None,    # unavailable live without a local GeoIP/ASN DB
                user_id=ip_counter.last_user_for(src_ip),
                asset_id=asset_id,
                url_path=path,
                http_status=response.status_code,
                raw_json=json.dumps(raw),
                features_json=json.dumps(features),
                pred_class=pred_class,
                pred_confidence=pred_conf,
                evidence_json=json.dumps(evidence),
                attack_technique=technique,
                individual_priority=scored["priority"],
            )
            db.add(event)
            db.commit()
        except Exception as exc:
            db.rollback()
            logger.warning("Event insert failed: %s", exc)
        finally:
            db.close()

        return response
