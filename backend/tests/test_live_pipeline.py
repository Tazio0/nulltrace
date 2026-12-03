from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from backend.app.database import Base
from backend.app.models import Threat
from backend.app.main import app
from backend.app.ingestion.runner import ingest_rows, normalize_indicator

def test_url_paths_are_case_sensitive():
    assert normalize_indicator("HTTPS://Example.COM/Path#x", "url") == "https://example.com/Path"
    assert normalize_indicator("https://example.com/path", "url") != normalize_indicator("https://example.com/Path", "url")
    assert normalize_indicator("file:///etc/passwd", "url") is None

def test_ingestion_upserts_without_duplicate_rows():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    row = {"indicator":"8.8.8.8", "type":"ip", "source":"AbuseIPDB", "severity":90, "country":"US"}
    with Session(engine) as db:
        assert ingest_rows(db, [row, row]) == 1
        db.commit()
        ingest_rows(db, [row])
        db.commit()
        assert db.query(Threat).count() == 1
        assert db.query(Threat).one().severity == "critical"

def test_auth_fails_closed(monkeypatch):
    monkeypatch.delenv("NULLTRACE_PASSWORD", raising=False)
    assert TestClient(app).get("/api/status").status_code == 503
    monkeypatch.setenv("NULLTRACE_USERNAME", "analyst")
    monkeypatch.setenv("NULLTRACE_PASSWORD", "test-password-long")
    assert TestClient(app).get("/api/status").status_code == 401
    assert TestClient(app).get("/api/status", auth=("analyst", "incorrect")).status_code == 401

def test_auth_throttles_password_guesses(monkeypatch):
    from backend.app import auth
    monkeypatch.setenv("NULLTRACE_USERNAME", "analyst")
    monkeypatch.setenv("NULLTRACE_PASSWORD", "test-password-long")
    auth._failures.clear()
    try:
        client = TestClient(app)
        for _ in range(auth.MAX_FAILURES):
            assert client.get("/api/status", auth=("analyst","incorrect")).status_code == 401
        assert client.get("/api/status", auth=("analyst","incorrect")).status_code == 429
    finally:
        auth._failures.clear()
