from sqlalchemy import func
from backend.app.models import Threat
from backend.app.public_mode import public_query

class ThreatRepository:
    def __init__(self, session):
        self.session = session

    #Method that will list live new threats
    def list_live(self, countries = None, limit = 100, offset=0, severity=None):
        query = public_query(self.session.query(Threat), Threat)

        if countries :
            query = query.filter(Threat.country.in_(countries))

        if severity:
            query = query.filter(Threat.severity == severity)
        return query.order_by(func.coalesce(Threat.last_seen, Threat.created_at).desc(), Threat.id.desc()).offset(offset).limit(limit).all()

    def count_by_field(self, field_name):
        columns = {
            "type": Threat.type,
            "severity": Threat.severity,
            "source": Threat.source,
            "country": Threat.country,
        }

        column = columns.get(field_name)
        if column is None:
            raise ValueError(f"Unsupported threat count field: {field_name}")

        rows = (
            public_query(self.session.query(column, func.count(Threat.id)), Threat)
            .filter(column.isnot(None))
            .group_by(column)
            .all()
        )

        return {value: count for value, count in rows}

    def get_by_indicator(self, indicator):
        normalized = (indicator or "").strip().lower()

        if not normalized:
            return None

        return (
            public_query(self.session.query(Threat), Threat)
            .filter(func.lower(Threat.indicator) == normalized)
            .first()
        )

    def count_by_country(self):
        country = func.upper(Threat.country)
        count = func.count(Threat.id)

        rows = (
            public_query(self.session.query(country.label("country"), count.label("count")), Threat)
            .filter(Threat.country.isnot(None))
            .group_by(country)
            .order_by(count.desc())
            .all()
        )

        return [{"country": row.country, "count": row.count} for row in rows]

    def list_by_country(self, country_code, limit=100):
        normalized = (country_code or "").strip().upper()

        if not normalized:
            return []

        return (
            self.session.query(Threat)
            .filter(func.upper(Threat.country) == normalized)
            .order_by(func.coalesce(Threat.last_seen, Threat.created_at).desc())
            .limit(limit)
            .all()
        )
