from datetime import datetime, timezone
import os
import re
import requests
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session
from backend.app.auth import require_analyst
from backend.app.public_mode import public_mode, public_query, PUBLIC_SOURCES
from typing import Literal
from backend.app.database import get_db
from backend.app.models import Threat, HoneypotLog, FeedStatus
from backend.app.repositories.threat_repository import ThreatRepository
from backend.app.schemas import ThreatOut, ThreatStatsOut, HeatmapCountryOut
from backend.app.ingestion.runner import normalize_indicator
from backend.app.services.geoip_service import COUNTRY_DB_PATH, ASN_DB_PATH

router = APIRouter(prefix="/api", dependencies=[Depends(require_analyst)])
RANK = {"low": 25, "medium": 50, "high": 75, "critical": 100}

@router.get("/threats/live", response_model=list[ThreatOut])
def live(countries: str | None = None, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0, le=10000), severity: Literal['low','medium','high','critical'] | None = None, db: Session = Depends(get_db)):
    codes = [c.strip().upper() for c in countries.split(",")] if countries else None
    if codes and (len(codes) > 50 or any(not re.fullmatch(r"[A-Z]{2}", c) for c in codes)):
        raise HTTPException(422, "Invalid country filter")
    return ThreatRepository(db).list_live(codes, limit, offset, severity)

@router.get("/threats/stats", response_model=ThreatStatsOut)
def stats(db: Session = Depends(get_db)):
    repo = ThreatRepository(db)
    return {"by_type": repo.count_by_field("type"), "by_severity": repo.count_by_field("severity")}

@router.get("/map/heatmap-data", response_model=list[HeatmapCountryOut])
def heatmap(db: Session = Depends(get_db)):
    return ThreatRepository(db).count_by_country()

@router.get("/search", response_model=ThreatOut)
def search(q: str = Query(min_length=1, max_length=2000), db: Session = Depends(get_db)):
    normalized = next((v for k in ("ip", "url", "domain") if (v := normalize_indicator(q, k))), q.strip())
    found = public_query(db.query(Threat), Threat).filter(Threat.indicator == normalized).first()
    if not found:
        raise HTTPException(404, "Indicator not found")
    return found

@router.get("/sa/threats", response_model=list[ThreatOut])
def sa_threats(db: Session = Depends(get_db)):
    return ThreatRepository(db).list_by_country("ZA")

@router.get("/sa/stats")
def sa_stats(db: Session = Depends(get_db)):
    if public_mode():
        return {"top_countries": ThreatRepository(db).count_by_country(), "top_ports": []}
    rows = db.query(HoneypotLog.port, func.count(HoneypotLog.id)).group_by(HoneypotLog.port).order_by(func.count(HoneypotLog.id).desc()).limit(20).all()
    return {"top_countries": ThreatRepository(db).count_by_country(), "top_ports": [{"port": p, "count": c} for p,c in rows]}

@router.get("/countries/{code}/profile")
def country_profile(code: str, db: Session = Depends(get_db)):
    code = code.upper()
    if not re.fullmatch(r"[A-Z]{2}", code):
        raise HTTPException(422, "Invalid country")
    query = public_query(db.query(Threat), Threat).filter(func.upper(Threat.country) == code)
    groups = dict(query.with_entities(Threat.severity, func.count(Threat.id)).group_by(Threat.severity).all())
    sample = query.order_by(func.coalesce(Threat.last_seen, Threat.created_at).desc()).limit(10).all()
    severity = max(groups, key=lambda s: RANK.get(s, 0)) if groups else "low"
    last = sample[0].last_seen or sample[0].created_at if sample else None
    return {"code": code, "name": code, "region": "IP / feed country context", "severity": severity, "score": RANK.get(severity, 0) if groups else 0, "signals": sum(groups.values()), "critical": groups.get("critical", 0), "last_seen": last, "posture": "Highest recorded severity", "summary": "Country association is not attacker attribution or evidence of an attack destination.", "sources": sorted({r[0] for r in query.with_entities(Threat.source).distinct()}), "indicators": [t.indicator for t in sample], "tags": ["Recorded indicators", "Review first"]}

@router.get("/countries/{code}/routes")
def country_routes(code: str):
    # Public IOC feeds do not establish source-to-destination attack paths.
    return []

@router.get("/status")
def status(db: Session = Depends(get_db)):
    rows = db.query(FeedStatus).order_by(FeedStatus.source).all()
    geo = {f.source: f.state == "ok" for f in rows if f.source.startswith("GeoIP ")}
    return {"feeds": [{"source": f.source, "state": f.state, "checked_at": f.checked_at, "last_success": f.last_success, "accepted": f.accepted} for f in rows if not f.source.startswith("GeoIP ") and (not public_mode() or f.source in PUBLIC_SOURCES)], "geoip": {"country": geo.get("GeoIP country", COUNTRY_DB_PATH.exists()), "asn": geo.get("GeoIP ASN", ASN_DB_PATH.exists())}}

@router.post("/discord/test")
def discord_test():
    if public_mode():
        raise HTTPException(403, "Relay disabled on public instance")
    url = os.getenv("DISCORD_WEBHOOK_URL", "")
    if not re.fullmatch(r"https://discord\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+", url):
        raise HTTPException(503, "Configure DISCORD_WEBHOOK_URL on the server")
    try:
        response = requests.post(url, json={"content":"NullTrace operator test: relay is connected.", "allowed_mentions":{"parse":[]}}, timeout=(5, 10), allow_redirects=False)
        if not 200 <= response.status_code < 300:
            raise HTTPException(502, "Discord rejected the request")
    except requests.RequestException:
        raise HTTPException(502, "Discord delivery failed") from None
    return {"status":"sent"}
