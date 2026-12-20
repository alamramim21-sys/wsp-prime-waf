"""WSP PRIME v5 — Project AEGIS WAF application."""
from __future__ import annotations

import ipaddress
import json
import logging
import secrets
import time
import uuid
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request, Depends, HTTPException
from fastapi.responses import JSONResponse, Response, HTMLResponse
from pythonjsonlogger import jsonlogger

from . import __version__
from .engine.rules import init_engine, get_engine
from .observability.audit import AuditLog
from .observability.metrics import (
    REQUESTS, LATENCY, UPSTREAM, ACTIVE, ANOMALY, BOT, RISK, RULE_HITS, CHALLENGES, metrics_payload,
)
from .parsers.body import parse_body
from .protection.bot import score_bot, check_honeypot
from .protection.challenge import ChallengeManager, render_challenge_page
from .protection.credential import CredentialGuard
from .protection.fingerprint import analyze_headers, BROWSER_FP_SCRIPT
from .protection.tls_ja3 import (
    ja3_from_header_value,
    fingerprint_from_client_hello,
    fingerprint_from_b64_client_hello,
    extract_client_hello_from_headers,
)
from .protection.geoasn import GeoASN
from .protection.goodbot import verify_good_bot
from .protection.ml_bot import load_model, predict as ml_predict
from .protection.ratelimit import RateLimiter, IPManager
from .protection.reputation import Reputation
from .protection.response_inspect import inspect_response, apply_response_patches
from .protection.risk import compute_risk
from .protection.session import SessionTracker
from .protection.structural import check_structural
from .protection.upload import inspect_uploads
from .protection.behavioral import analyze_behavioral, BEHAVIORAL_JS
from .protection.api.schema import get_schema_validator, init_schema_validator
from .settings import settings
from .production import validate_runtime_settings
from .mail import init_mail_backend
from .tenant.store import init_tenant_store, get_tenant_store
from .control.api import router as control_router
from .control.metering import Metering
from .observability.masking import mask_dict
from .ai.prompt_shield import check_prompt_injection
from .ai.biometrics import analyze_biometrics
from .ai.llm_explain import explain_locally
from .web3.shield import check_web3_payload
from .zerotrust.identity import verify_spiffe_header, verify_device_posture
from .edge.functions import get_edge_runtime, EdgeRuntime
from .crypto.pq import probe as pq_probe
from .protection.intel.shared import SharedIntel

handler = logging.StreamHandler()
handler.setFormatter(jsonlogger.JsonFormatter(
    "%(asctime)s %(levelname)s %(name)s %(message)s",
    rename_fields={"asctime": "ts", "levelname": "level"},
))
root = logging.getLogger()
root.handlers.clear()
root.addHandler(handler)
root.setLevel(settings.log_level.upper())
log = logging.getLogger("wsp-prime")

limiter = ip_manager = audit = challenge_mgr = http_client = None
shared_intel = None
geoasn = session_tracker = cred_guard = reputation = None
_redis = None
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
       "te", "trailers", "transfer-encoding", "upgrade", "host"}


@asynccontextmanager
async def lifespan(app: FastAPI):
    global limiter, ip_manager, audit, challenge_mgr, http_client
    global geoasn, session_tracker, cred_guard, reputation, _redis, shared_intel
    validate_runtime_settings(settings)
    _rulesets = [x.strip() for x in settings.enabled_rulesets.split(",") if x.strip()]
    init_engine(
        settings.config_dir,
        settings.paranoia_level,
        settings.regex_timeout_ms,
        enabled_rulesets=_rulesets or ["core"],
    )
    from redis.asyncio import Redis
    _redis = Redis.from_url(settings.redis_url, decode_responses=True)
    app.state.redis = _redis
    limiter = RateLimiter(_redis)
    ip_manager = IPManager(_redis)
    audit = AuditLog(_redis, settings.audit_ttl_seconds)
    challenge_mgr = ChallengeManager(
        _redis, settings.admin_token or secrets.token_hex(16),
        settings.challenge_difficulty, settings.challenge_ttl_seconds,
    )
    geoasn = GeoASN(_redis, settings.geoip_db_path)
    session_tracker = SessionTracker(_redis)
    cred_guard = CredentialGuard(_redis)
    reputation = Reputation(
        _redis,
        abuseipdb_key=settings.abuseipdb_api_key,
        abuse_min_confidence=settings.abuseipdb_min_confidence,
        enable_spamhaus_dnsbl=settings.enable_spamhaus_dnsbl,
        enable_spamhaus_drop=settings.enable_spamhaus_drop,
    )
    if settings.enable_ml_bot:
        load_model()
    shared_intel = SharedIntel(_redis, opt_in=settings.shared_intel_opt_in, feed_url=getattr(settings, 'shared_intel_feed_url', '') or '')
    if getattr(settings, "enable_api_schema", False) and getattr(settings, "api_schema_path", ""):
        ok = init_schema_validator(settings.api_schema_path)
        log.info("API schema init path=%s loaded=%s", settings.api_schema_path, ok)
    http_client = httpx.AsyncClient(
        timeout=httpx.Timeout(25.0, connect=5.0), follow_redirects=False,
        limits=httpx.Limits(max_connections=300, max_keepalive_connections=50),
    )
    init_tenant_store(
        "config/tenants",
        database_url=getattr(settings, "database_url", "") or None,
    )
    init_mail_backend(settings)
    try:
        import yaml as _yaml
        from pathlib import Path as _P
        _ef = _P("config/edge/functions.yaml")
        if _ef.is_file():
            _data = _yaml.safe_load(_ef.read_text(encoding="utf-8")) or {}
            get_edge_runtime().load_list(_data.get("functions") or [])
            log.info("edge functions loaded: %d", len(get_edge_runtime().functions))
        log.info("pq status: %s", pq_probe().backend)
    except Exception as _exc:
        log.warning("edge/pq init: %s", _exc)
    log.info("WSP PRIME %s mode=%s rules=%d", __version__, settings.mode, len(get_engine().rules))
    yield
    await http_client.aclose()
    await _redis.aclose()



def _req_path(request: Request) -> str:
    """Decoded request path straight from the ASGI scope.

    ``request.url.path`` rebuilds a URL string and re-parses it, which cuts the path at the
    first ``#`` (and ``?``) of a percent-decoded payload, hiding everything after it from the
    rules (e.g. ``/<!--#exec cmd=ls -->`` was seen as ``/<!--``).
    """
    return request.scope.get("path") or "/"


def _req_raw_path(request: Request) -> str:
    """Wire-level path from ASGI raw_path (percent-encoded when available).

    Decoded path may be truncated at CR/LF; raw_path keeps %0d/%0a for CRLF detection.
    """
    raw = request.scope.get("raw_path")
    if isinstance(raw, (bytes, bytearray)):
        return raw.decode("latin-1", errors="replace")
    return str(raw) if raw else (request.scope.get("path") or "/")


app = FastAPI(title="WSP PRIME", version=__version__, lifespan=lifespan)
app.include_router(control_router)



def _is_trusted_proxy(request: Request) -> bool:
    """Trust edge-injected headers only from explicitly configured proxies."""
    from .protection.client_ip import is_trusted_proxy
    peer = request.client.host if request.client else ""
    return is_trusted_proxy(peer, settings.trusted_proxy_cidrs)

def client_ip(request: Request) -> str:
    from .protection.client_ip import resolve_client_ip
    peer = request.client.host if request.client else "unknown"
    return resolve_client_ip(
        peer,
        request.headers.get("x-forwarded-for", ""),
        settings.trusted_proxy_cidrs,
    )


def require_admin(request: Request) -> None:
    if not settings.admin_token:
        raise HTTPException(403, "admin_disabled")
    tok = request.headers.get("x-admin-token", "")
    if not secrets.compare_digest(tok, settings.admin_token):
        raise HTTPException(401, "unauthorized")


def _allowed_methods():
    return {m.strip().upper() for m in settings.allowed_methods.split(",") if m.strip()}


def _allowed_cts():
    return {c.strip().lower() for c in settings.allowed_content_types.split(",") if c.strip()}


def _blocked_exts():
    return [e.strip() for e in settings.blocked_upload_extensions.split(",") if e.strip()]


@app.get("/healthz")
async def health(request: Request):
    if settings.health_token and not secrets.compare_digest(request.headers.get("x-health-token", ""), settings.health_token):
        return JSONResponse({"ok": False}, status_code=401)
    if settings.wsp_env == "production":
        return {"ok": True}
    return {"ok": True, "service": "WSP PRIME", "version": __version__, "mode": settings.mode, "rules": len(get_engine().rules)}


@app.get("/readyz")
async def ready():
    try:
        await limiter.redis.ping()
        return {"ok": True}
    except Exception:
        if settings.redis_fail_policy == "fail_open":
            return {"ok": True, "redis": "degraded"}
        return JSONResponse({"ok": False}, status_code=503)


@app.get("/metrics")
async def metrics(request: Request):
    if settings.wsp_env == "production":
        supplied = request.headers.get("x-metrics-token", "")
        if not settings.metrics_token or not secrets.compare_digest(supplied, settings.metrics_token):
            return JSONResponse({"ok": False}, status_code=401)
    data, ct = metrics_payload()
    return Response(content=data, media_type=ct)


@app.get("/__wsp/fp.js")
async def fp_js():
    return Response(content=BROWSER_FP_SCRIPT, media_type="application/javascript")


@app.post("/__wsp/challenge/verify")
async def challenge_verify(request: Request):
    body = await request.json()
    ip = client_ip(request)
    ok = await challenge_mgr.verify_pow(
        body.get("challenge_id", ""), int(body.get("ts", 0)), ip,
        body.get("sig", ""), body.get("solution", ""),
    )
    if not ok:
        CHALLENGES.labels(result="fail").inc()
        return JSONResponse({"ok": False}, status_code=400)
    cookie = await challenge_mgr.mark_passed(ip)
    CHALLENGES.labels(result="pass").inc()
    resp = JSONResponse({"ok": True})
    resp.set_cookie("wsp_chal", cookie, max_age=settings.challenge_ttl_seconds * 4, httponly=True, samesite="lax")
    return resp


@app.post("/admin/feedback")
async def admin_feedback(request: Request, _: None = Depends(require_admin)):
    """False-positive feedback for risk tuning."""
    body = await request.json()
    rid = body.get("request_id", "")
    label = body.get("label", "false_positive")  # false_positive | true_positive
    if rid:
        await limiter.redis.lpush("wsp:feedback", f"{rid}:{label}")
        await limiter.redis.ltrim("wsp:feedback", 0, 999)
    return {"ok": True}


@app.get("/admin/status")
async def admin_status(_: None = Depends(require_admin)):
    eng = get_engine()
    return {
        "version": __version__, "mode": settings.mode, "paranoia": settings.paranoia_level,
        "rules": len(eng.rules), "rule_version": eng.version,
        "features": {
            "geoasn": settings.enable_geoasn, "fingerprint": settings.enable_fingerprint,
            "goodbot": settings.enable_goodbot, "credential": settings.enable_credential,
            "reputation": settings.enable_reputation, "response_inspect": settings.enable_response_inspect,
            "ml_bot": settings.enable_ml_bot, "shared_intel": settings.shared_intel_opt_in,
        },
        "origin": settings.origin_url,
    }


@app.get("/admin/decisions")
async def admin_decisions(limit: int = 50, _: None = Depends(require_admin)):
    return await audit.recent(max(1, min(limit, 200)))


@app.get("/admin/decisions/{rid}")
async def admin_decision(rid: str, _: None = Depends(require_admin)):
    d = await audit.get(rid)
    if not d:
        raise HTTPException(404)
    return d


@app.get("/admin/stats")
async def admin_stats(_: None = Depends(require_admin)):
    return await audit.stats()


@app.get("/admin/iplist")
async def admin_iplist(_: None = Depends(require_admin)):
    return await ip_manager.lists()


@app.post("/admin/iplist/allow")
async def admin_allow(request: Request, _: None = Depends(require_admin)):
    ip = (await request.json()).get("ip", "").strip()
    ipaddress.ip_address(ip)
    await ip_manager.add_allow(ip)
    return {"ok": True, "ip": ip}


@app.post("/admin/iplist/block")
async def admin_block(request: Request, _: None = Depends(require_admin)):
    ip = (await request.json()).get("ip", "").strip()
    ipaddress.ip_address(ip)
    await ip_manager.add_block(ip)
    return {"ok": True, "ip": ip}


@app.post("/admin/iplist/remove")
async def admin_remove(request: Request, _: None = Depends(require_admin)):
    ip = (await request.json()).get("ip", "").strip()
    await ip_manager.remove(ip)
    return {"ok": True, "ip": ip}


@app.get("/admin/rules")
async def admin_rules(
    severity: str | None = None,
    ruleset: str | None = None,
    enabled: bool | None = None,
    q: str | None = None,
    limit: int = 200,
    offset: int = 0,
    _: None = Depends(require_admin),
):
    """Paginated, filterable rule inventory; never returns raw regex/expression text."""
    eng = get_engine()
    rows = []
    query = (q or "").strip().lower()[:100]
    for r in eng.rules:
        if severity and r.severity.upper() != severity.upper():
            continue
        if ruleset and r.ruleset.lower() != ruleset.lower():
            continue
        if enabled is not None and bool(r.enabled) is not enabled:
            continue
        if query and query not in r.id.lower() and query not in r.msg.lower() and not any(query in t.lower() for t in r.tags):
            continue
        rows.append({"id": r.id, "msg": r.msg, "severity": r.severity,
                     "score": r.score, "phase": r.phase, "tags": list(r.tags),
                     "paranoia": r.paranoia, "ruleset": r.ruleset, "enabled": r.enabled})
    total = len(rows)
    offset = max(0, min(int(offset), 100000))
    limit = max(1, min(int(limit), 500))
    return {"items": rows[offset:offset + limit], "total": total,
            "limit": limit, "offset": offset, "version": eng.version}


@app.get("/admin/rule/{rule_id}")
async def admin_rule_detail(rule_id: str, _: None = Depends(require_admin)):
    """Return safe metadata for a single loaded rule."""
    for r in get_engine().rules:
        if secrets.compare_digest(r.id, rule_id):
            return {"id": r.id, "msg": r.msg, "severity": r.severity,
                    "score": r.score, "phase": r.phase, "targets": list(r.targets),
                    "tags": list(r.tags), "paranoia": r.paranoia,
                    "ruleset": r.ruleset, "enabled": r.enabled,
                    "has_pattern": bool(r.pattern), "has_expression": bool(r.expression)}
    raise HTTPException(404, "rule_not_found")


@app.get("/admin/policy")
async def admin_policy_status(_: None = Depends(require_admin)):
    """Expose policy rollout state without leaking secrets or changing enforcement."""
    from .policy.decision import ThresholdPolicy
    return {"policy_version": ThresholdPolicy().policy_version,
            "mode": str(getattr(settings, "v5_policy_mode", "observe")).lower(),
            "shadow_enabled": bool(settings.enable_v5_shadow_policy),
            "legacy_critical_block": bool(settings.force_block_critical),
            "note": "Policy preview is non-enforcing; use staging and observe mode before rollout."}


@app.post("/admin/policy/preview")
async def admin_policy_preview(request: Request, _: None = Depends(require_admin)):
    """Evaluate a bounded synthetic finding set; this endpoint never changes live policy."""
    from .contracts.models import DetectionFinding
    from .policy.decision import ConfigurablePolicy
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError("JSON object required")
        raw_findings = body.get("findings", [])
        if not isinstance(raw_findings, list) or len(raw_findings) > 100:
            raise ValueError("findings must be a list of at most 100 items")
        policy_data = body.get("policy", {})
        if not isinstance(policy_data, dict):
            raise ValueError("policy must be an object")
        policy = ConfigurablePolicy.from_mapping(policy_data)
        findings = []
        for i, item in enumerate(raw_findings):
            if not isinstance(item, dict):
                raise ValueError(f"finding {i} must be an object")
            findings.append(DetectionFinding(
                request_id="preview", detector_id=str(item.get("detector_id", "preview"))[:80],
                category=str(item.get("category", "test"))[:80],
                severity=str(item.get("severity", "LOW")).upper(),
                confidence=float(item.get("confidence", 1.0)),
                reason_code=str(item.get("reason_code", "preview"))[:100],
                rule_id=(str(item["rule_id"])[:100] if item.get("rule_id") else None),
            ))
        result = policy.decide("preview", findings)
        return {"ok": True, "enforcing": False, "action": result.action.value,
                "policy_version": result.policy_version,
                "reason_codes": list(result.reason_codes),
                "contributing_findings": list(result.contributing_findings)}
    except (ValueError, TypeError, KeyError) as exc:
        raise HTTPException(400, f"invalid_policy_preview: {str(exc)[:160]}") from exc


@app.post("/admin/feeds/update")
async def admin_feeds_update(_: None = Depends(require_admin)):
    from .jobs.feeds import update_all
    stats = await update_all(settings.redis_url)
    # Spamhaus DROP/EDROP
    try:
        sh_stats = await reputation.spamhaus.refresh_drop_lists()
        stats["spamhaus_drop"] = sh_stats
    except Exception as exc:
        stats["spamhaus_drop_error"] = str(exc)
    if shared_intel is not None:
        try:
            stats["shared_intel"] = await shared_intel.pull_feed()
        except Exception as exc:
            stats["shared_intel_error"] = str(exc)
    return {"ok": True, "stats": stats}


@app.get("/admin/rulesets")
async def admin_rulesets(_: None = Depends(require_admin)):
    eng = get_engine()
    return {
        "enabled": sorted(eng.enabled_rulesets),
        "counts": eng.list_rulesets(),
        "total_rules": len(eng.rules),
        "version": eng.version,
    }


@app.post("/admin/virtual-patches/reload")
async def admin_vp_reload(_: None = Depends(require_admin)):
    eng = get_engine()
    added = eng.reload_virtual_patches(settings.config_dir, settings.paranoia_level)
    return {"ok": True, "added": added, "total_rules": len(eng.rules), "version": eng.version}



@app.get("/__wsp/behavioral.js")
async def behavioral_js():
    from pathlib import Path as _P
    disk = _P("static/js/behavioral.js")
    content = disk.read_text(encoding="utf-8") if disk.is_file() else BEHAVIORAL_JS
    return Response(content=content, media_type="application/javascript")


@app.post("/__wsp/behavioral")
async def behavioral_collect(request: Request):
    """Collect browser behavioral signals and cache score in Redis."""
    try:
        payload = await request.json()
    except Exception:
        try:
            raw = await request.body()
            payload = json.loads(raw) if raw else {}
        except Exception:
            payload = {}
    result = analyze_behavioral(payload)
    ip = client_ip(request)
    # Key by IP + soft session id (cookie) to reduce NAT collision
    sid = (
        request.cookies.get("wsp_sid")
        or request.cookies.get("session")
        or request.cookies.get("sessionid")
        or request.headers.get("x-request-id", "")[:16]
        or "na"
    )
    try:
        if _redis is not None:
            key = f"wsp:beh:{ip}:{sid}"
            await _redis.setex(key, 300, str(result.score))
            # also store IP-only max as fallback (highest bot score wins)
            ip_key = f"wsp:beh:ip:{ip}"
            prev = await _redis.get(ip_key)
            if prev is None or int(prev) < result.score:
                await _redis.setex(ip_key, 300, str(result.score))
    except Exception:
        pass
    return {"ok": True, "score": result.score, "signals": result.signals, "sid": sid}



@app.post("/admin/explain")
async def admin_explain(request: Request, _: None = Depends(require_admin)):
    body = await request.json()
    matches = body.get("matches") or []
    exp = explain_locally(
        str(body.get("path") or "/"),
        str(body.get("query") or ""),
        str(body.get("body") or ""),
        matches if isinstance(matches, list) else [],
    )
    return {
        "summary": exp.summary,
        "attack_family": exp.attack_family,
        "confidence": exp.confidence,
        "suggested_rule": exp.suggested_rule,
        "source": exp.source,
    }

@app.get("/admin/analytics")
async def admin_analytics(_: None = Depends(require_admin)):
    """Aggregated analytics for dashboard."""
    stats = await audit.stats()
    recent = await audit.recent(100)
    top_paths: dict[str, int] = {}
    top_ips: dict[str, int] = {}
    top_rules: dict[str, int] = {}
    by_country: dict[str, int] = {}
    for d in recent:
        p = str(d.get("path") or "/")[:80]
        top_paths[p] = top_paths.get(p, 0) + 1
        ip = str(d.get("client_ip") or "?")
        top_ips[ip] = top_ips.get(ip, 0) + 1
        for m in d.get("matches") or []:
            rid = m.get("id") or "?"
            top_rules[rid] = top_rules.get(rid, 0) + 1
        geo = d.get("geo") or {}
        c = geo.get("country") or "??"
        by_country[c] = by_country.get(c, 0) + 1
    return {
        "stats": stats,
        "top_paths": sorted(top_paths.items(), key=lambda x: -x[1])[:15],
        "top_ips": sorted(top_ips.items(), key=lambda x: -x[1])[:15],
        "top_rules": sorted(top_rules.items(), key=lambda x: -x[1])[:15],
        "by_country": sorted(by_country.items(), key=lambda x: -x[1])[:15],
        "rulesets": get_engine().list_rulesets(),
        "total_rules": len(get_engine().rules),
    }


@app.get("/admin/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    require_admin(request)
    stats = await audit.stats()
    recent = await audit.recent(20)
    rows = ""
    for d in recent:
        v = d.get("effective_verdict") or d.get("verdict")
        color = {"BLOCK": "#f87171", "CHALLENGE": "#fbbf24", "LOG": "#60a5fa", "ALLOW": "#34d399"}.get(v, "#94a3b8")
        explain = ", ".join(m.get("id", "") for m in (d.get("matches") or [])[:3]) or d.get("reason", "")
        rid = str(d.get("request_id", ""))
        rows += f"""<tr>
<td style="font-family:monospace;font-size:11px">{rid[:8]}</td>
<td>{d.get('client_ip')}</td><td>{d.get('method')} {str(d.get('path',''))[:32]}</td>
<td style="color:{color};font-weight:600">{v}</td>
<td>{d.get('risk_score',0)}</td><td>{d.get('anomaly_score',0)}</td><td>{d.get('bot_score',0)}</td>
<td style="font-size:11px">{explain}</td>
<td><button onclick="fb('{rid}')" style="font-size:10px">FP</button></td></tr>"""
    return HTMLResponse(f"""<!DOCTYPE html><html><head><meta charset=utf-8><title>WSP PRIME</title>
<style>
body{{margin:0;font-family:system-ui;background:#0b1220;color:#e2e8f0}}
header{{padding:1rem 1.5rem;background:#111827;border-bottom:1px solid #1f2937}}
.badge{{background:#1e3a5f;color:#93c5fd;padding:.2rem .55rem;border-radius:999px;font-size:.75rem;margin-left:.35rem}}
main{{padding:1.5rem;max-width:1280px;margin:0 auto}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:1rem;margin-bottom:1.5rem}}
.card{{background:#151d2e;border:1px solid #243049;border-radius:10px;padding:1rem}}
.n{{font-size:1.4rem;font-weight:700}}.l{{color:#94a3b8;font-size:.75rem}}
table{{width:100%;border-collapse:collapse;font-size:.8rem}}
th,td{{padding:.45rem .55rem;border-bottom:1px solid #1f2937;text-align:left}}th{{color:#94a3b8}}
button{{background:#1e3a5f;color:#93c5fd;border:0;border-radius:4px;padding:2px 6px;cursor:pointer}}
</style></head><body>
<header><strong>WSP PRIME</strong><span class="badge">v{__version__}</span>
<span class="badge">{settings.mode}</span><span class="badge">rules:{len(get_engine().rules)}</span><a href="/admin/analytics" style="color:#93c5fd;margin-left:1rem;font-size:.85rem">Analytics API</a></header>
<main>
<div class="grid">
<div class="card"><div class="n">{stats.get('sample_size',0)}</div><div class="l">Sample</div></div>
<div class="card"><div class="n">{stats.get('by_verdict',{{}}).get('ALLOW',0)}</div><div class="l">ALLOW</div></div>
<div class="card"><div class="n">{stats.get('by_verdict',{{}}).get('BLOCK',0)}</div><div class="l">BLOCK</div></div>
<div class="card"><div class="n">{stats.get('by_verdict',{{}}).get('CHALLENGE',0)}</div><div class="l">CHALLENGE</div></div>
</div>
<div class="card"><h3 style="margin-top:0">Decisions + FP feedback</h3>
<table><thead><tr><th>ID</th><th>IP</th><th>Request</th><th>Verdict</th><th>Risk</th><th>Anomaly</th><th>Bot</th><th>Why</th><th></th></tr></thead>
<tbody>{rows or '<tr><td colspan=9>No data</td></tr>'}</tbody></table></div>
</main>
<script>
async function fb(rid){{
  await fetch('/admin/feedback',{{method:'POST',headers:{{'Content-Type':'application/json','X-Admin-Token':document.cookie}},
    body:JSON.stringify({{request_id:rid,label:'false_positive'}})}});
  alert('Feedback recorded for '+rid.slice(0,8));
}}
</script>
</body></html>""")


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
async def proxy(path: str, request: Request):
    start = time.perf_counter()
    ACTIVE.inc()
    rid = request.headers.get("x-request-id") or str(uuid.uuid4())
    ip = client_ip(request)
    method = request.method
    query = request.url.query or ""
    headers = dict(request.headers)
    ua = headers.get("user-agent", headers.get("User-Agent", ""))
    decision = {"request_id": rid, "client_ip": ip, "method": method, "path": _req_path(request)[:300], "mode": settings.mode}
    host = (headers.get("host") or headers.get("Host") or "").split(":")[0].lower()
    binding = get_tenant_store().resolve_host(host)
    # Only route to tenant origin when domain ownership verified
    origin_override = None
    domain_rulesets = None
    domain_paranoia = None
    if binding and getattr(binding, "verified", False):
        origin_override = binding.origin_url
        domain_rulesets = list(binding.rulesets or [])
        domain_paranoia = int(binding.paranoia or settings.paranoia_level)
        decision["rulesets"] = domain_rulesets
        decision["paranoia"] = domain_paranoia
        if binding.feature_flags:
            decision["feature_flags"] = dict(binding.feature_flags)
    elif binding and not getattr(binding, "verified", False):
        decision["domain_unverified"] = True
    # Per-domain mode overrides global settings.mode when binding exists
    request_mode = (binding.mode if binding and binding.mode else settings.mode)
    decision["mode"] = request_mode
    if binding:
        decision["tenant_id"] = binding.tenant_id
        decision["domain"] = binding.host

    try:
        # Tenant IP blocklist — early
        if binding and ip in (binding.blocklist_ips or []):
            decision.update(verdict="BLOCK", reason="tenant-blocklist", risk_score=100)
            await _finish(decision, start)
            return JSONResponse({"error": "blocked", "reason": "tenant-blocklist"}, status_code=403)
        if binding and getattr(binding, "verified", False) and binding.allowlist_ips:
            if ip not in binding.allowlist_ips:
                decision.update(verdict="BLOCK", reason="tenant-allowlist", risk_score=100)
                await _finish(decision, start)
                return JSONResponse({"error": "blocked", "reason": "tenant-allowlist"}, status_code=403)

        # Plan quota (soft block when over monthly requests)
        if binding and getattr(binding, "verified", False):
            try:
                from .control.billing import plan_limits, usage_over_limit
                from .control.metering import Metering as _M
                tenant = get_tenant_store().tenants.get(binding.tenant_id)
                if tenant:
                    usage = await _M(_redis).snapshot(binding.tenant_id)
                    over = usage_over_limit(tenant.plan, usage)
                    if "requests" in over and request_mode == "enforce":
                        decision.update(verdict="BLOCK", reason="plan-quota-exceeded", risk_score=50)
                        await _finish(decision, start)
                        return JSONResponse({"error": "blocked", "reason": "plan-quota-exceeded"}, status_code=429)
                    decision["plan_over"] = over
            except Exception:
                pass

        body = await request.body()
        if len(body) > settings.max_body_bytes:
            decision.update(verdict="BLOCK", reason="body-too-large", risk_score=80)
            await _finish(decision, start)
            return JSONResponse({"error": "request_too_large"}, status_code=413)

        structural = check_structural(
            method, _req_path(request), query, headers, body,
            max_body=settings.max_body_bytes, max_headers=settings.max_header_count,
            max_header_value=settings.max_header_value_length, max_path=settings.max_path_length,
            max_query=settings.max_query_length, allowed_methods=_allowed_methods(),
            allowed_content_types=_allowed_cts(), enable_smuggling=settings.enable_smuggling_checks,
            raw_path=_req_raw_path(request),
        )
        if structural.block:
            decision.update(verdict="BLOCK", reason=structural.reason, risk_score=90, anomaly_score=0, bot_score=0)
            await _finish(decision, start)
            return JSONResponse({"error": "blocked", "reason": structural.reason, "request_id": rid}, status_code=403)

        try:
            opinion = await ip_manager.opinion(ip)
            banned = await limiter.is_banned(ip)
        except Exception:
            if settings.redis_fail_policy == "fail_closed":
                return JSONResponse({"error": "security_backend_unavailable"}, status_code=503)
            opinion, banned = None, False

        if opinion is False:
            decision.update(verdict="BLOCK", reason="ip-blocklist", risk_score=100)
            await _finish(decision, start)
            return JSONResponse({"error": "blocked", "reason": "ip-blocklist"}, status_code=403)
        if banned:
            decision.update(verdict="BLOCK", reason="temporary-ban", risk_score=100)
            await _finish(decision, start)
            return JSONResponse({"error": "blocked", "reason": "temporary-ban"}, status_code=403)

        # Good bot short-circuit
        if settings.enable_goodbot:
            gb = await verify_good_bot(ip, ua)
            if gb.verified:
                decision.update(verdict="ALLOW", reason="good-bot-verified", risk_score=0, good_bot=gb.candidate)
                # still proxy
                return await _forward(request, path, query, body, headers, rid, ip, decision, start, eng_verdict="ALLOW", origin_override=origin_override)

        ct = headers.get("content-type", headers.get("Content-Type", ""))
        parsed = parse_body(ct, body, settings.max_upload_bytes) if settings.enable_body_parsing else None
        body_text = parsed.text if parsed else body[:500_000].decode("utf-8", "replace")
        param_names = set(parsed.params.keys()) if parsed else set()
        if parsed and parsed.param_count > settings.max_param_count:
            decision.update(verdict="BLOCK", reason="too-many-params", risk_score=70)
            await _finish(decision, start)
            return JSONResponse({"error": "blocked", "reason": "too-many-params"}, status_code=403)

        upload_findings = []
        if settings.enable_upload_inspect and parsed and parsed.files:
            upload_findings = inspect_uploads(parsed.files, _blocked_exts(), settings.max_upload_bytes)
            if any(f.severity == "CRITICAL" for f in upload_findings):
                decision.update(verdict="BLOCK", reason="malicious-upload", risk_score=95)
                await _finish(decision, start)
                return JSONResponse({"error": "blocked", "reason": "malicious-upload"}, status_code=403)

        
        # API Schema validation
        if settings.enable_api_schema:
            schema_res = get_schema_validator().validate(method, _req_path(request), headers, query, body_text)
            if schema_res.findings:
                decision["schema"] = [{"severity": f.severity, "reason": f.reason, "score": f.score} for f in schema_res.findings]
                decision["anomaly_score"] = decision.get("anomaly_score", 0) + min(10, schema_res.score)
                # enforce: block on schema ok=False; shadow: keep as signal only
                if not schema_res.ok and request_mode == "enforce":
                    decision.update(verdict="BLOCK", reason="api-schema-violation", risk_score=max(70, schema_res.score * 5))
                    await _finish(decision, start)
                    return JSONResponse({"error": "blocked", "reason": "api-schema-violation", "findings": decision["schema"]}, status_code=403)

        hp = check_honeypot(parsed.params if parsed else {}, _req_path(request)) if settings.enable_honeypot else []


        # Phase 2 signals
        geo_score = fp_score = session_score = cred_score = rep_score = ml_score = 0
        geo_signals = fp_signals = []

        if settings.enable_geoasn:
            geo = await geoasn.lookup(ip)
            geo_score = geo.score
            geo_signals = geo.signals
            decision["geo"] = {"country": geo.country, "asn": geo.asn, "tor": geo.is_tor, "vpn": geo.is_vpn, "dc": geo.is_datacenter}

        if settings.enable_fingerprint:
            # --- Native JA3 / JA4 capture (ClientHello bytes) ---
            native_ja3 = native_ja4 = native_ja3_string = ""
            try:
                ch_bytes = extract_client_hello_from_headers(headers)
                tls_fp = None
                if ch_bytes:
                    tls_fp = fingerprint_from_client_hello(ch_bytes)
                if tls_fp is None or not tls_fp.ok:
                    # Also accept explicit base64 header via helper
                    b64 = (
                        headers.get("x-client-hello")
                        or headers.get("X-Client-Hello")
                        or headers.get("x-tls-client-hello")
                        or headers.get("X-TLS-Client-Hello")
                        or ""
                    )
                    if b64:
                        tls_fp = fingerprint_from_b64_client_hello(b64)
                if tls_fp is not None and tls_fp.ok:
                    native_ja3 = tls_fp.ja3.ja3_hash or ""
                    native_ja3_string = tls_fp.ja3.ja3_string or ""
                    native_ja4 = tls_fp.ja4.ja4 or ""
                    decision["ja3_native"] = {
                        "hash": native_ja3,
                        "string": native_ja3_string,
                        "source": tls_fp.source,
                        "cipher_count": tls_fp.ja3.cipher_count,
                        "extension_count": tls_fp.ja3.extension_count,
                    }
                    decision["ja4_native"] = {
                        "ja4": native_ja4,
                        "ja4_r": tls_fp.ja4.ja4_r,
                        "tls_version": tls_fp.ja4.tls_version,
                        "sni": tls_fp.ja4.sni,
                        "alpn": tls_fp.ja4.alpn,
                        "source": tls_fp.source,
                    }
            except Exception:
                pass

            fp = analyze_headers(
                headers,
                from_trusted_proxy=_is_trusted_proxy(request),
                native_ja3=native_ja3,
                native_ja4=native_ja4,
                native_ja3_string=native_ja3_string,
            )
            decision["ja3"] = fp.ja3 or native_ja3 or ""
            fp_score = fp.score
            fp_signals = fp.signals
            decision["fingerprint"] = {
                "ja3": fp.ja3 or native_ja3,
                "ja4": fp.ja4 or native_ja4,
                "ja3_string": native_ja3_string,
                "signals": fp.signals,
                "native": bool(native_ja3 or native_ja4),
            }

        if settings.enable_session_consistency:
            sid = request.cookies.get("session") or request.cookies.get("sessionid") or request.cookies.get("wsp_sid")
            sess = await session_tracker.check(sid, ip, ua)
            session_score = sess.score
            decision["session"] = {"suspicious": sess.suspicious, "signals": sess.signals}

        if settings.enable_credential:
            cred = await cred_guard.inspect(_req_path(request), body_text, parsed.params if parsed else {}, ip)
            cred_score = cred.score
            decision["credential"] = {"signals": cred.signals, "disposable_email": cred.disposable_email}

        if settings.enable_reputation:
            rep = await reputation.check(ip)
            rep_score = rep.score
            decision["reputation"] = {"listed": rep.listed, "sources": rep.sources}

        # Behavioral score from Redis (set by /__wsp/behavioral)
        beh_score = 0
        try:
            if _redis is not None:
                sid = (
                    request.cookies.get("wsp_sid")
                    or request.cookies.get("session")
                    or request.cookies.get("sessionid")
                    or "na"
                )
                raw_beh = await _redis.get(f"wsp:beh:{ip}:{sid}")
                if raw_beh is None:
                    raw_beh = await _redis.get(f"wsp:beh:ip:{ip}")
                if raw_beh:
                    beh_score = int(raw_beh)
        except Exception:
            pass

        bot = score_bot(method, headers, _req_path(request))

        BOT.observe(bot.score)
        decision["behavioral"] = {"score": beh_score}
        if beh_score:
            bot.score = min(100, bot.score + beh_score // 3)

        # Prompt injection shield (AI API protection)
        try:
            _ff = (binding.feature_flags if binding else {}) or {}
            if _ff.get("prompt_shield", True) is not False:
                ps = check_prompt_injection((body_text or "") + "\n" + (query or ""))
                if ps.signals:
                    decision["prompt_shield"] = {"score": ps.score, "signals": ps.signals}
                    if ps.block and request_mode == "enforce":
                        decision.update(verdict="BLOCK", reason="prompt-injection", risk_score=min(100, 60 + ps.score))
                        await _finish(decision, start)
                        return JSONResponse({"error": "blocked", "reason": "prompt-injection", "signals": ps.signals}, status_code=403)
        except Exception:
            pass

        # Web3 / calldata patterns
        try:
            w3 = check_web3_payload(body_text or "")
            if w3.signals:
                decision["web3"] = {"score": w3.score, "signals": w3.signals}
                if w3.block and request_mode == "enforce":
                    decision.update(verdict="BLOCK", reason="web3-threat", risk_score=min(100, 50 + w3.score))
                    await _finish(decision, start)
                    return JSONResponse({"error": "blocked", "reason": "web3-threat"}, status_code=403)
        except Exception:
            pass

        # Zero-trust: only trust identity/posture headers from trusted edge/proxy
        try:
            if _is_trusted_proxy(request):
                zt = verify_spiffe_header(headers)
                # Require posture HMAC when secret configured
                dp = verify_device_posture(headers, shared_secret=getattr(settings, "device_posture_secret", "") or "")
                decision["zero_trust"] = {"spiffe": zt.spiffe_id, "zt_signals": zt.signals, "device": dp.signals, "trusted_edge": True}
                if (not zt.allow or not dp.allow) and request_mode == "enforce":
                    decision.update(verdict="BLOCK", reason="zero-trust-deny", risk_score=90)
                    await _finish(decision, start)
                    return JSONResponse({"error": "blocked", "reason": "zero-trust-deny"}, status_code=403)
            else:
                # Strip client-supplied ZT headers from decision surface
                decision["zero_trust"] = {"trusted_edge": False}
        except Exception:
            pass

        # Edge functions
        try:
            er = get_edge_runtime().run(_req_path(request), {
                "path": _req_path(request), "method": method, "ua": ua,
                "query": query, "body": (body_text or "")[:2000], "ip": ip,
            })
            if er.headers:
                decision.setdefault("edge_headers", {}).update(er.headers)
            if er.block and request_mode == "enforce":
                decision.update(verdict="BLOCK", reason=er.reason or "edge-function", risk_score=80)
                await _finish(decision, start)
                return JSONResponse({"error": "blocked", "reason": er.reason or "edge-function"}, status_code=403)
            if er.challenge:
                decision["edge_challenge"] = True
        except Exception:
            pass

        _rs = set(domain_rulesets) if domain_rulesets else None
        _par = domain_paranoia if domain_paranoia is not None else settings.paranoia_level
        eng_result = get_engine().evaluate(
            method, _req_path(request), query, headers, body_text, param_names,
            settings.anomaly_threshold, settings.critical_score,
            allowed_rulesets=_rs,
            paranoia_level=_par,
        )
        # v5 policy path: always observe when enabled; may enforce when v5_policy_mode=enforce
        v5_summary = None
        if settings.enable_v5_shadow_policy:
            try:
                from .shadow.pipeline import evaluate_shadow_policy
                v5_summary = evaluate_shadow_policy(
                    request_id=rid,
                    tenant_id=getattr(binding, "tenant_id", "default") if binding else "default",
                    asset_id=getattr(binding, "host", host or "default") if binding else (host or "default"),
                    method=method,
                    normalized_path=_req_path(request),
                    headers=headers,
                    body=body,
                    content_type=ct,
                    correlation_id=request.headers.get("x-correlation-id"),
                    engine_result=eng_result,
                    legacy_verdict=eng_result.verdict,
                )
                decision["v5_shadow_policy"] = v5_summary
                if v5_summary.get("mismatch"):
                    log.info("v5_shadow_policy_mismatch", extra={
                        "request_id": rid,
                        "policy_version": v5_summary["policy_version"],
                        "legacy_action": v5_summary["legacy_action"],
                        "shadow_action": v5_summary["action"],
                        "finding_count": v5_summary["finding_count"],
                    })
                # Optional live enforcement of v5 policy (operator opt-in)
                if (
                    str(getattr(settings, "v5_policy_mode", "observe")).lower() == "enforce"
                    and str(v5_summary.get("action", "")).upper() == "BLOCK"
                    and request_mode == "enforce"
                ):
                    eng_result.verdict = "BLOCK"
                    if not getattr(eng_result, "reason", None):
                        eng_result.reason = "v5-policy-block"
                    decision["v5_enforced"] = True
            except Exception as shadow_exc:
                # v5 failures are fail-open with respect to the legacy path.
                log.warning("v5_shadow_policy_error request_id=%s error=%s", rid, type(shadow_exc).__name__)
        ANOMALY.observe(eng_result.anomaly_score)
        for m in eng_result.matches:
            RULE_HITS.labels(rule_id=m.rule_id, severity=m.severity).inc()

        if settings.enable_ml_bot:
            ml = ml_predict({
                "bot_score": bot.score, "header_count": len(headers),
                "path_len": len(_req_path(request)), "is_dc": 1 if geo_score else 0,
                "anomaly": eng_result.anomaly_score, "ua_len": len(ua),
            })
            ml_score = ml.score

        shared_score = 0
        try:
            if shared_intel is not None and settings.shared_intel_opt_in:
                shared_score = await shared_intel.score_request(
                    ja3=str(decision.get("ja3") or ""),
                    path=_req_path(request),
                    body_hash="",
                )
                if shared_score:
                    decision["shared_intel_score"] = shared_score
        except Exception:
            pass

        risk = compute_risk(
            eng_result.anomaly_score, bot.score, structural.score, hp, eng_result.max_severity,
            geo_score, fp_score, session_score, cred_score, rep_score, ml_score, shared_score,
            challenge_threshold=settings.risk_challenge_threshold,
            block_threshold=settings.risk_block_threshold,
        )
        RISK.observe(risk.score)

        decision.update({
            "anomaly_score": eng_result.anomaly_score, "bot_score": bot.score, "bot_signals": bot.signals,
            "risk_score": risk.score, "risk_reasons": risk.reasons, "max_severity": eng_result.max_severity,
            "matches": [{"id": m.rule_id, "msg": m.msg, "severity": m.severity, "score": m.score} for m in eng_result.matches],
            "excluded_rules": eng_result.excluded, "honeypot": hp,
        })

        verdict, reason = eng_result.verdict, eng_result.reason
        if risk.action == "block":
            verdict, reason = "BLOCK", "risk-score"
        elif risk.action == "challenge" and verdict in ("ALLOW", "LOG"):
            verdict, reason = "CHALLENGE", "risk-score"

        if settings.debug_capture and verdict in ("ALLOW", "LOG"):
            log.info("allowed_sample", extra={
                "method": method, "path": _req_path(request)[:300], "ct": ct[:80],
                "query": query[:400], "body": (body_text or "")[:400],
                "hdr_names": sorted(headers.keys())[:25],
                "ua": ua[:120], "anomaly": eng_result.anomaly_score,
            })

        chal_cookie = request.cookies.get("wsp_chal")
        try:
            passed = await challenge_mgr.has_passed(ip, chal_cookie)
        except Exception:
            passed = False

        if opinion is not True and not passed:
            try:
                base = settings.rate_limit_per_min
                if settings.adaptive_rate_limit:
                    base = await limiter.adaptive_limit(base, ip)
                cnt = await limiter.count(ip)
                pcnt = await limiter.count(f"{ip}:{_req_path(request)[:80]}")
                if cnt > base or pcnt > settings.rate_limit_path_per_min:
                    banned_now = await limiter.record_violation(ip, settings.ban_after_violations, settings.ban_seconds)
                    verdict = "BLOCK" if banned_now else "CHALLENGE"
                    reason = "temporary-ban" if banned_now else "rate-limit"
            except Exception:
                if settings.redis_fail_policy == "fail_closed":
                    return JSONResponse({"error": "security_backend_unavailable"}, status_code=503)

        decision["verdict"] = verdict
        decision["reason"] = reason

        effective = verdict
        if request_mode == "simulate":
            effective = "ALLOW"
        elif request_mode == "shadow":
            if verdict == "BLOCK" and settings.force_block_critical and eng_result.max_severity == "CRITICAL":
                effective = "BLOCK"
            elif verdict == "CHALLENGE" and settings.challenge_enabled:
                effective = "CHALLENGE"
            elif verdict == "BLOCK":
                effective = "ALLOW"
            else:
                effective = "ALLOW" if verdict != "CHALLENGE" else verdict
        # enforce: keep verdict as-is
        decision["effective_verdict"] = effective

        if effective == "CHALLENGE" and settings.challenge_enabled:
            CHALLENGES.labels(result="issued").inc()
            page = render_challenge_page(challenge_mgr.issue(ip))
            await _finish(decision, start)
            return HTMLResponse(page, status_code=403)

        if effective == "BLOCK":
            await _finish(decision, start)
            return JSONResponse({
                "error": "blocked", "reason": reason, "request_id": rid,
                "risk_score": risk.score, "anomaly_score": eng_result.anomaly_score,
            }, status_code=403)

        # Meter allowed traffic for tenant
        if binding:
            try:
                await Metering(_redis).record(
                    binding.tenant_id,
                    requests=1,
                    bytes_in=len(body or b""),
                    blocked=0,
                )
            except Exception:
                pass
        return await _forward(request, path, query, body, headers, rid, ip, decision, start, eng_verdict=verdict, origin_override=origin_override)

    finally:
        ACTIVE.dec()


async def _forward(request, path, query, body, headers, rid, ip, decision, start, eng_verdict="ALLOW", origin_override: str | None = None):
    base = (origin_override or settings.origin_url).rstrip("/")
    # Re-check origin at forward time (mitigate DNS rebinding)
    if origin_override:
        try:
            from .control.ssrf import validate_origin_url
            base = validate_origin_url(origin_override).rstrip("/")
        except Exception as exc:
            decision.update(verdict="BLOCK", reason="origin-ssrf-recheck", risk_score=100)
            await _finish(decision, start)
            return JSONResponse({"error": "blocked", "reason": "origin-ssrf-recheck", "detail": str(exc)}, status_code=403)
    target = base + "/" + path
    if query:
        target += "?" + query
    fwd = {k: v for k, v in headers.items() if k.lower() not in HOP}
    fwd["x-request-id"] = rid
    fwd["x-forwarded-for"] = ip
    fwd["x-wsp-version"] = __version__
    fwd["x-wsp-risk"] = str(decision.get("risk_score", 0))

    t0 = time.perf_counter()
    try:
        up = await http_client.request(request.method, target, headers=fwd, content=body)
    except httpx.RequestError as exc:
        log.error("upstream_error rid=%s err=%s", rid, exc)
        decision.update(verdict="ERROR", reason="upstream_unreachable")
        await _finish(decision, start)
        return JSONResponse({"error": "origin_unreachable"}, status_code=502)
    UPSTREAM.observe(time.perf_counter() - t0)

    rh = {k: v for k, v in up.headers.items() if k.lower() not in HOP}
    if settings.enable_response_inspect:
        ri = inspect_response(up.status_code, dict(up.headers), up.content)
        rh = apply_response_patches(rh, ri)
        if ri.findings:
            decision["response_findings"] = ri.findings
    rh["x-request-id"] = rid
    rh["x-wsp-verdict"] = eng_verdict
    rh["x-wsp-risk"] = str(decision.get("risk_score", 0))
    decision["upstream_status"] = up.status_code
    await _finish(decision, start)
    return Response(content=up.content, status_code=up.status_code, headers=rh)


async def _finish(decision: dict, start: float) -> None:
    elapsed = time.perf_counter() - start
    LATENCY.observe(elapsed)
    v = decision.get("effective_verdict") or decision.get("verdict", "UNKNOWN")
    REQUESTS.labels(method=decision.get("method", "-"), verdict=v, reason=decision.get("reason", "-")).inc()
    log.info("decision", extra={
        "request_id": decision.get("request_id"), "client_ip": decision.get("client_ip"),
        "method": decision.get("method"), "path": decision.get("path"),
        "verdict": v, "reason": decision.get("reason"),
        "risk_score": decision.get("risk_score"), "anomaly_score": decision.get("anomaly_score"),
        "bot_score": decision.get("bot_score"), "duration_ms": round(elapsed * 1000, 2),
    })
    try:
        await audit.record(mask_dict(decision))
    except Exception as exc:
        log.warning("audit_failed: %s", exc)
    # Per-tenant metering for blocks (allows metered on forward path)
    try:
        tid = decision.get("tenant_id")
        if tid and v == "BLOCK" and _redis is not None:
            await Metering(_redis).record(tid, requests=1, blocked=1)
    except Exception:
        pass
