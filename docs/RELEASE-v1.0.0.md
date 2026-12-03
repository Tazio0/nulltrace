# NullTrace v1.0.0

First stable public version of NullTrace, a defensive threat intelligence dashboard.

- Public read-only intelligence with source attribution; no shared visitor password.
- Hourly ingestion from Carpathian's CC BY 4.0 public IP observations.
- Local country and ASN enrichment with DB-IP Lite, with optional MaxMind for private deployments.
- Search, severity and country filtering, geographic visualization, source health and JSON export.
- FastAPI, PostgreSQL, React and Three.js, Docker packaging, backend and PostgreSQL integration tests, frontend build and dependency audit.
- Private self-hosting mode retains optional authenticated provider integrations and operator-only Discord relay.

[Public dashboard](https://nulltrace-web-production.up.railway.app/) · [Data provider](https://carpathian.ai/threat-intelligence) · [GeoIP provider](https://db-ip.com)

Recorded infrastructure association is not attacker attribution. A match is not proof of malicious intent and an absent indicator is not a safety verdict. Provider coverage and freshness are limited. No automatic blocking is performed.
