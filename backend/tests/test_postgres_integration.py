"""Integration smoke against a disposable PostgreSQL service, not a developer database."""
import os
import pytest
from fastapi.testclient import TestClient
from backend.app.database import engine, SessionLocal
from backend.app.models import Threat
from backend.app.migrate import upgrade
from backend.app.main import app
from backend.app.ingestion.runner import ingest_rows

pytestmark = pytest.mark.skipif(os.getenv("NULLTRACE_POSTGRES_TEST") != "1", reason="Requires disposable PostgreSQL CI service")

def test_postgres_ingestion_and_authenticated_api(monkeypatch):
    assert engine.dialect.name == "postgresql"
    monkeypatch.setenv("NULLTRACE_USERNAME", "analyst")
    monkeypatch.setenv("NULLTRACE_PASSWORD", "integration-password-123")
    upgrade()
    row = {"indicator":"https://example.invalid/"+"a"*400, "type":"url", "source":"URLhaus", "severity":"malware_download", "country":"ZA"}
    with SessionLocal() as db:
        try:
            assert ingest_rows(db,[row,row]) == 1
            db.commit()
            assert ingest_rows(db,[row]) == 1
            db.commit()
            assert db.query(Threat).filter_by(indicator=row["indicator"]).count() == 1
            with TestClient(app) as client:
                auth=("analyst","integration-password-123")
                assert client.get("/api/threats/live").status_code == 401
                assert client.get("/api/search",params={"q":row["indicator"]},auth=auth).json()["severity"] == "critical"
                assert any(c["country"]=="ZA" for c in client.get("/api/map/heatmap-data",auth=auth).json())
                assert client.get("/api/countries/ZA/profile",auth=auth).json()["critical"] >= 1
        finally:
            db.query(Threat).filter_by(indicator=row["indicator"]).delete()
            db.commit()
