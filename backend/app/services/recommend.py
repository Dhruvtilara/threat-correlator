"""
backend/app/services/recommend.py

Deterministic response recommendations and template-based incident summaries.
Actions are selected from backend/app/data/playbooks.yaml by MITRE ATT&CK
technique ID and formatted with computed cluster context (no LLM generation).
"""

from __future__ import annotations

import ipaddress
import json
from functools import lru_cache
from pathlib import Path
from typing import Optional

import yaml

DATA = Path(__file__).resolve().parents[1] / "data"
SECTIONS = ["containment", "eradication", "recovery", "hunt"]


@lru_cache(maxsize=1)
def load_playbooks() -> dict:
    p = DATA / "playbooks.yaml"
    if not p.exists():
        return {}
    return yaml.safe_load(p.read_text(encoding="utf-8")) or {}


def _subnet24(ip: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    except ValueError:
        return None


def _context(cluster, enrichments: dict) -> dict[str, str]:
    """Build placeholder values strictly from observed cluster and enrichment data."""
    top_ip = cluster.events[0].src_ip if cluster.events else ""
    try:
        subnet = str(ipaddress.ip_network(f"{top_ip}/24", strict=False)).rsplit(".", 1)[0]
    except ValueError:
        subnet = top_ip

    cve = matched_asset = None
    for ev in cluster.events:
        en = enrichments.get(ev.id)
        if en is not None and getattr(en, "cve", None):
            cve = en.cve
            matched_asset = getattr(en, "matched_asset", None) or (ev.asset_id or "")
            if getattr(en, "probe_succeeded", False):
                break

    return {
        "top_asn": str(cluster.top_asn or "unknown"),
        "n_users": str(len(cluster.users)),
        "assets": ", ".join(cluster.assets) or "the affected assets",
        "cve": cve or "the identified vulnerability",
        "matched_asset": matched_asset or (cluster.assets[0] if cluster.assets else "the affected asset"),
        "top_ip": top_ip,
        "subnet": subnet,
    }


def _fill(text: str, ctx: dict[str, str]) -> str:
    for k, v in ctx.items():
        text = text.replace("{" + k + "}", v)
    return text


def recommend(cluster, enrichments: dict) -> dict[str, list[dict]]:
    """Map incident technique IDs to deduplicated playbook actions by section."""
    books = load_playbooks()
    ctx = _context(cluster, enrichments)

    techniques = [t for t in cluster.techniques if t in books] or ["default"]
    out: dict[str, list[dict]] = {s: [] for s in SECTIONS}
    seen: set[str] = set()

    for tech in techniques:
        book = books.get(tech) or {}
        for section in SECTIONS:
            for action in book.get(section) or []:
                aid = action.get("id")
                if not aid or aid in seen:
                    continue
                seen.add(aid)
                entry = {
                    "id": aid,
                    "action": _fill(str(action.get("action", "")), ctx),
                    "owner": action.get("owner", "SOC"),
                    "eta_min": action.get("eta_min", 15),
                    "rollback": _fill(str(action.get("rollback", "N/A")), ctx),
                    "technique_id": tech,
                }
                if action.get("query"):
                    entry["query"] = _fill(str(action["query"]), ctx)
                out[section].append(entry)

    return out


def _parsed_features(events: list) -> list[dict]:
    out = []
    for e in events:
        try:
            out.append(json.loads(getattr(e, "features_json", None) or "{}"))
        except (TypeError, ValueError):
            out.append({})
    return out


def narrative(cluster, scoring: dict, enrichments: dict,
              similar: Optional[dict] = None) -> str:
    """Render a template-based incident narrative strictly from computed cluster facts."""
    ctx = _context(cluster, enrichments)
    ev = cluster.events
    n = len(ev)
    span_min = int((cluster.last_seen_at - cluster.opened_at).total_seconds() // 60)
    ips = sorted({e.src_ip for e in ev})
    subnets = sorted({sn for ip in ips if (sn := _subnet24(ip))})
    depth = scoring.get("kill_chain_depth", len(set(cluster.tactics)))
    feats_list = _parsed_features(ev)

    paras: list[str] = []

    where = f"{len(ips)} address{'es' if len(ips) != 1 else ''}"
    if len(ips) > 1:
        if len(subnets) == 1:
            where += f" inside {subnets[0]}"
        elif len(subnets) > 1:
            listed = ", ".join(subnets[:3])
            suffix = ", ..." if len(subnets) > 3 else ""
            where += f" across {len(subnets)} /24 subnets ({listed}{suffix})"
    paras.append(
        f"Between {cluster.opened_at:%H:%M} and {cluster.last_seen_at:%H:%M} UTC, "
        f"{n} event{'s' if n != 1 else ''} reached Sample Store from {where} "
        f"(AS{ctx['top_asn']}), over {span_min} minutes."
    )

    if cluster.max_individual_priority in ("P3", "P4"):
        max_rate_60 = max((float(f.get("req_rate_60s") or 0) for f in feats_list), default=0.0)
        max_fail_user = max((float(f.get("auth_fail_user_60s") or 0) for f in feats_list), default=0.0)
        line = (
            f"Individual event severity remained low: the highest single-event priority "
            f"in this cluster was {cluster.max_individual_priority}."
        )
        if feats_list and max_rate_60 <= 12 and max_fail_user < 4:
            line += (
                f" Observed per-IP request rates stayed at most {int(max_rate_60)}/60s and "
                f"per-account authentication failures stayed at most {int(max_fail_user)}/60s."
            )
        paras.append(line)

    if depth >= 2:
        stages = " -> ".join(f"{s['tactic']} ({s['technique_id']})" for s in cluster.kill_chain)
        paras.append(
            f"Correlated on shared entities within the window, the cluster spans "
            f"{depth} distinct ATT&CK tactic{'s' if depth != 1 else ''}: {stages}."
        )

    # Prefer a KEV hit with confirmed probe response and matched asset.
    ti = None
    for e in ev:
        en = enrichments.get(e.id)
        if en is not None and getattr(en, "in_kev", False):
            if getattr(en, "probe_succeeded", False) and getattr(en, "matched_asset", None):
                ti = en
                break
            if ti is None or (getattr(en, "matched_asset", None) and not getattr(ti, "matched_asset", None)):
                ti = en
    if ti is not None:
        if ti.matched_asset and ti.probe_succeeded:
            probe_line = (
                f"A probe matching {ti.cve} ({ti.cve_name}) returned the configured "
                f"exposure status on {ti.matched_asset} ({ti.matched_software})."
            )
        elif ti.matched_asset:
            probe_line = (
                f"A probe matching {ti.cve} ({ti.cve_name}) targeted {ti.matched_asset} "
                f"({ti.matched_software}), though it did not return the configured success status."
            )
        else:
            probe_line = (
                f"A probe matching {ti.cve} ({ti.cve_name}) was observed, with no "
                f"matching software inventory entry confirmed."
            )
        kev_details = "It is listed in the CISA Known Exploited Vulnerabilities catalogue"
        if ti.kev_added:
            kev_details += f" (added {ti.kev_added})"
        if ti.epss:
            kev_details += f" with an EPSS score of {ti.epss:.3f}"
        paras.append(f"{probe_line} {kev_details}.")

    no_js = sum(1 for f in feats_list if f.get("browser_telemetry_present") == 0)
    if no_js == n and n > 1:
        paras.append(
            "Browser telemetry from the Adamantine sensor was unavailable for all "
            f"{n} requests (which occurs with direct API calls, scripts, or blocked client-side scripts)."
        )

    if similar:
        paras.append(
            f"This incident shares {', '.join(similar['shared'][:4])} with "
            f"{similar['id']}"
            + (f" ({similar['days_ago']} days ago)" if similar.get("days_ago") is not None else "")
            + f" at {int(similar['similarity'] * 100)}% similarity"
            + (", which was analyst-confirmed malicious."
               if similar.get("verdict") == "confirmed_malicious" else ".")
        )

    if scoring.get("escalated_by_kill_chain"):
        paras.append(
            f"Kill-chain escalation flag set: the cluster spans {depth} distinct "
            f"ATT&CK tactics (>= 3), contributing to the elevated kill-chain depth "
            f"term in the {scoring['risk_score']} risk score."
        )

    return "\n\n".join(paras)


def summary(cluster, scoring: dict) -> str:
    """Short one-paragraph incident summary."""
    n = len(cluster.events)
    span = int((cluster.last_seen_at - cluster.opened_at).total_seconds() // 60)
    depth = scoring.get("kill_chain_depth", 0)
    return (
        f"{n} event{'s' if n != 1 else ''} over {span} minutes from "
        f"AS{cluster.top_asn or 'unknown'}. "
        f"Highest individual event priority: {cluster.max_individual_priority}. "
        f"Correlated: {scoring['priority']} at risk {scoring['risk_score']}, "
        f"spanning {depth} ATT&CK tactic{'s' if depth != 1 else ''}."
    )
