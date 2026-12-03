from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool
from backend.app.main import app
from backend.app.database import Base, get_db
from backend.app.models import Threat
from backend.app.core.public_feed import CarpathianIngestor

def test_parser_rejects_invalid_and_private_addresses():
    rows=CarpathianIngestor().parse({"entries":[{"ip_address":"8.8.8.8","country_code":"US"},{"ip_address":"127.0.0.1"},{"ip_address":"invalid"}]})
    assert len(rows)==1 and rows[0]["source"]=="Carpathian"

def test_public_reads_never_leak_private_feeds(monkeypatch):
    monkeypatch.setenv("NULLTRACE_PUBLIC","1")
    monkeypatch.delenv("NULLTRACE_PASSWORD",raising=False)
    engine=create_engine("sqlite://",connect_args={"check_same_thread":False},poolclass=StaticPool)
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        db.add_all([Threat(indicator="192.0.2.1",type="ip",source="Carpathian",severity="medium",country="ZA"),Threat(indicator="192.0.2.2",type="ip",source="AbuseIPDB",severity="critical",country="US")])
        db.commit()
        app.dependency_overrides[get_db]=lambda:db
        try:
            client=TestClient(app)
            assert client.get("/api/access").json()["public"]
            assert len(client.get("/api/threats/live").json())==1
            assert client.get("/api/search",params={"q":"192.0.2.2"}).status_code==404
            assert client.get("/api/threats/stats").json()["by_type"]=={"ip":1}
            assert client.get("/api/map/heatmap-data").json()==[{"country":"ZA","count":1}]
            assert client.get("/api/countries/US/profile").json()["signals"]==0
            assert client.post("/api/discord/test").status_code in (401,403,503)
        finally:
            app.dependency_overrides.clear()
