"""Fetch public intelligence only; never resolve or visit reported URLs."""
import ipaddress
import logging
import os
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit
from sqlalchemy import select
from backend.app.database import SessionLocal
from backend.app.models import Threat, FeedStatus
from backend.app.processing.scorer import SeverityScorer
from backend.app.processing.enricher import ThreatEnricher
from backend.app.core.ingestors import AbuseIPIngestor, AlienVaultIngestor, URLhausIngestor, PhishTankIngestor, BlocklistDeIngestor
from backend.app.services.geoip_service import ensure_geoip_databases, COUNTRY_DB_PATH, ASN_DB_PATH
from backend.app.migrate import upgrade
from backend.app.public_mode import public_mode
from backend.app.core.public_feed import CarpathianIngestor

LOG = logging.getLogger(__name__)
RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

def normalize_indicator(value, kind):
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value.encode("utf-8", errors="replace")) > 2000 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        return None
    try:
        if kind == "ip":
            return str(ipaddress.ip_address(value))
        if kind == "domain":
            host = value.rstrip(".").encode("idna").decode("ascii").lower()
            return host if len(host) <= 253 and re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host) else None
        if kind == "url":
            parts = urlsplit(value)
            if parts.scheme.lower() not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
                return None
            return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, parts.query, ""))
    except (ValueError, UnicodeError):
        return None
    return None

def ingest_rows(db, rows):
    now = datetime.now(timezone.utc)
    normalized = {}
    scorer, enricher = SeverityScorer(), ThreatEnricher()
    for row in rows:
        kind = row.get("type")
        indicator = normalize_indicator(row.get("indicator"), kind)
        if not indicator or not row.get("source"):
            continue
        severity = scorer.normalize(row.get("severity"), row["source"])
        country = row.get("country")
        country = country.upper() if isinstance(country, str) and re.fullmatch(r"[A-Za-z]{2}", country) else None
        data = enricher.enrich({"indicator": indicator, "type": kind, "source": row["source"], "severity": severity, "country": country})
        data["country"] = data.get("country_code") or country
        old = normalized.get(indicator)
        if not old or RANK[severity] > RANK[old["severity"]]:
            normalized[indicator] = data
    values = list(normalized)
    for offset in range(0, len(values), 400):
        batch = values[offset:offset+400]
        existing = {t.indicator: t for t in db.scalars(select(Threat).where(Threat.indicator.in_(batch)))}
        for indicator in batch:
            row = normalized[indicator]
            threat = existing.get(indicator)
            if threat is None:
                db.add(Threat(indicator=indicator, type=row["type"], source=row["source"], severity=row["severity"], country=row["country"], isp=row.get("isp"), last_seen=now))
            else:
                threat.last_seen = now
                if RANK[row["severity"]] >= RANK.get(threat.severity, 0):
                    threat.severity, threat.source = row["severity"], row["source"]
                threat.country = row["country"] or threat.country
                threat.isp = row.get("isp") or threat.isp
    return len(values)

def feeds():
    if public_mode():
        return [(CarpathianIngestor(), True)]
    abuse = os.getenv("ABUSEIPDB_API_KEY")
    otx = os.getenv("ALIENVAULT_API_KEY") or os.getenv("OTX_API_KEY")
    urlhaus = os.getenv("URLHAUS_AUTH_KEY")
    return [(AbuseIPIngestor(abuse), bool(abuse)), (AlienVaultIngestor(otx), bool(otx)), (URLhausIngestor(), bool(urlhaus)), (PhishTankIngestor(), True), (BlocklistDeIngestor(), True)]

def run_once():
    for feed, enabled in feeds():
        now = datetime.now(timezone.utc)
        with SessionLocal() as db:
            status = db.get(FeedStatus, feed.feed_name) or FeedStatus(source=feed.feed_name, checked_at=now, state="pending", accepted=0)
            if feed.feed_name == "PhishTank" and not os.getenv("PHISHTANK_APP_KEY") and status.checked_at and status.state != "pending":
                checked = status.checked_at
                if checked.tzinfo is None:
                    checked = checked.replace(tzinfo=timezone.utc)
                if (now - checked).total_seconds() < 6 * 3600:
                    continue
            try:
                if enabled:
                    raw = feed.fetch()
                    if isinstance(raw, dict) and raw.get("query_status") not in (None, "ok", "no_results"):
                        raise ValueError("Feed returned unsuccessful status")
                    status.accepted = ingest_rows(db, feed.parse(raw))
                    if public_mode():
                        # This feed is a current snapshot: drop entries removed by its publisher.
                        db.flush()
                        db.query(Threat).filter(Threat.source == feed.feed_name, Threat.last_seen < now).delete(synchronize_session=False)
                    LOG.info('%s: %s valid indicators stored', feed.feed_name, status.accepted)
                    status.last_success = now
                    status.state = "ok"
                else:
                    status.state = "unconfigured"
                status.checked_at = now
                db.add(status)
                db.commit()
            except Exception as exc:
                db.rollback()
                LOG.warning("%s failed (%s)", feed.feed_name, type(exc).__name__)
                status = db.get(FeedStatus, feed.feed_name) or FeedStatus(source=feed.feed_name, accepted=0)
                status.state, status.checked_at = "error", now
                db.add(status)
                db.commit()

def report_geoip():
    """Persist worker-side availability for deployments without a shared filesystem."""
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        for source, path in (("GeoIP country", COUNTRY_DB_PATH), ("GeoIP ASN", ASN_DB_PATH)):
            status = db.get(FeedStatus, source) or FeedStatus(source=source, accepted=0)
            status.checked_at = now
            status.state = "ok" if path.is_file() else "unconfigured"
            if status.state == "ok":
                status.last_success = now
            db.add(status)
        db.commit()

def main():
    logging.basicConfig(level=logging.INFO)
    upgrade()
    while True:
        ensure_geoip_databases()
        report_geoip()
        run_once()
        if "--once" in __import__("sys").argv:
            break
        # Keep the default interval at one hour; anonymous PhishTank is separately throttled.
        try:
            hours = max(1, int(os.getenv("INGESTION_INTERVAL") or "1"))
        except ValueError:
            hours = 1
        time.sleep(hours * 3600)

if __name__ == "__main__":
    main()
