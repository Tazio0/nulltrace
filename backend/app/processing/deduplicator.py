from datetime import datetime, timezone
from sqlalchemy import func
from backend.app.models import Threat

class ThreatDeduplicator:
    def is_duplicate(self, indicator: str, session) -> bool:
        if not indicator or not indicator.strip():
            return False
        row = session.query(Threat).filter(func.lower(Threat.indicator) == indicator.strip().lower()).first()
        if not row or not row.created_at:
            return False
        seen = row.created_at
        if seen.tzinfo is None:
            return seen.date() == datetime.now().date()
        return seen.astimezone(timezone.utc).date() == datetime.now(timezone.utc).date()
