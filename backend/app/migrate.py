"""Idempotent schema upgrade, serialized between web and worker on PostgreSQL."""
from sqlalchemy import inspect, text
from backend.app.database import Base, engine
from backend.app import models

def upgrade():
    with engine.begin() as conn:
        if engine.dialect.name == "postgresql":
            conn.execute(text("SELECT pg_advisory_xact_lock(874139022)"))
        Base.metadata.create_all(conn)
        existing = {col["name"]: col for col in inspect(conn).get_columns("threats")}
        columns = set(existing)
        if engine.dialect.name == "postgresql" and str(existing["indicator"]["type"]).upper() != "TEXT":
            conn.execute(text("ALTER TABLE threats ALTER COLUMN indicator TYPE TEXT"))
        if "isp" not in columns:
            conn.execute(text("ALTER TABLE threats ADD COLUMN isp VARCHAR(255)"))
        if "last_seen" not in columns:
            kind = "TIMESTAMP WITH TIME ZONE" if engine.dialect.name == "postgresql" else "DATETIME"
            conn.execute(text("ALTER TABLE threats ADD COLUMN last_seen " + kind))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_threats_country ON threats (country)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_threats_created_at ON threats (created_at)"))

if __name__ == "__main__":
    upgrade()
