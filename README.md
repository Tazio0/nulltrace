<div align="center">
  <img src="frontend/assets/nulltrace-mark.svg" alt="NullTrace mark" width="90" />
  <h1>NullTrace</h1>
  <p><strong>Threat intelligence. Without the noise.</strong></p>
  <p>Defensive threat-feed aggregation, indicator review and geographic context.</p>
  <a href="https://github.com/Tazio0/nulltrace/actions/workflows/ci.yml"><img src="https://github.com/Tazio0/nulltrace/actions/workflows/ci.yml/badge.svg" alt="CI status" /></a>
  <img src="https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white" alt="Python 3.13" />
  <img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white" alt="PostgreSQL 16" />
  <img src="https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white" alt="Docker ready" />
</div>

---

## Live service

[Open NullTrace](https://nulltrace-web-production.up.railway.app/) · [API documentation](https://nulltrace-web-production.up.railway.app/docs) · [Releases](https://github.com/Tazio0/nulltrace/releases)

The public instance uses licensed sources, without visitor login. Data and coverage depend on successful source updates; check the dashboard's feed health before drawing conclusions.

## Overview

**v1.0.0** — Public read-only mode uses redistribution-licensed threat observations from [Carpathian](https://carpathian.ai/threat-intelligence) (CC BY 4.0) and [DB-IP Lite](https://db-ip.com) (CC BY 4.0) for local country/ASN enrichment. Set `NULLTRACE_PUBLIC=1` on both web and worker; other providers remain available for private self-hosted deployments. No account is needed for public reading. Public mode never exposes private-provider rows and disables Discord delivery. A feed match is not proof of malicious intent; absence is not proof of safety.

NullTrace is a defensive cybersecurity dashboard that collects public threat intelligence, normalizes indicators of compromise (IOCs), enriches IP addresses with geographic and ASN context, and presents the results through a React interface. It is designed to help analysts inspect recorded indicators before deciding what to do with them, rather than automatically block traffic.

## Interface

The project combines a monochrome 3D globe with a focused analyst console, searchable threat feed, country profiles, feed-health reporting, Discord relay testing, and JSON exports.

<p align="center">
  <img src="docs/screenshots/globe.jpg" width="100%" alt="NullTrace geographic intelligence globe" />
</p>
<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/monitor.jpg" alt="NullTrace monitor with indicator counts and country observations" /></td>
    <td width="50%"><img src="docs/screenshots/feed.jpg" alt="NullTrace searchable threat feed" /></td>
  </tr>
  <tr><td align="center"><sub>Analyst monitor</sub></td><td align="center"><sub>Indicator review</sub></td></tr>
</table>

<sub>Actual browser captures of the application running against an isolated database seeded with illustrative, non-live indicators.</sub>

## Tech stack

<div align="center">
  <img src="https://skillicons.dev/icons?i=python,fastapi,react,vite,threejs,postgres,docker,githubactions,js&perline=9" alt="Python, FastAPI, React, Vite, Three.js, PostgreSQL, Docker, GitHub Actions, JavaScript" />
</div>

| Layer | Technologies |
|---|---|
| Frontend | React, Vite, JavaScript, Three.js, GSAP, D3 Geo, TopoJSON |
| API | Python, FastAPI, Pydantic, Uvicorn |
| Data | PostgreSQL, SQLAlchemy, SQLite for local development |
| Intelligence | AbuseIPDB, AlienVault OTX, URLhaus, PhishTank, Blocklist.de |
| Enrichment | MaxMind GeoLite2 Country & ASN |
| Quality and delivery | Pytest, Docker, GitHub Actions, GHCR |

## Architecture

```mermaid
flowchart LR
  A[Public threat feeds] --> B[Ingestion worker]
  B --> C[Normalize and score]
  M[MaxMind GeoLite2] --> D[IP enrichment]
  C --> D --> E[(PostgreSQL)]
  E --> F[FastAPI]
  F --> G[React and Three.js dashboard]
  F --> H[Discord test relay]
  G --> I[JSON export]
```

The worker operates independently of the web process. It stores normalized indicators, updates repeat observations and reports feed failures. The browser fetches authenticated API responses and refreshes every minute. Geographic counts describe recorded infrastructure associations, **not attack origins, destinations, or real-time attack paths**.

## Getting started

**Requirements:** Docker with Compose, or Python 3.13 and Node.js 22 for development.

```bash
git clone https://github.com/Tazio0/nulltrace.git
cd nulltrace
cp .env.example .env
```

Set a strong URL-safe `POSTGRES_PASSWORD` and `DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@db:5432/nulltrace`. Set `NULLTRACE_USERNAME` and a unique `NULLTRACE_PASSWORD` of at least 16 characters; add provider credentials if available. Never commit `.env`. Back up and verify the name of any existing database before upgrading.

```bash
docker compose up --build -d
docker compose logs -f worker
```

Open **http://localhost:8000** and sign in. The worker starts collecting observations; empty or unconfigured data is shown explicitly.

### Development

```bash
python -m venv .venv
# bash/zsh: source .venv/bin/activate
# fish: source .venv/bin/activate.fish
pip install -r requirements.txt -r requirements-dev.txt
uvicorn backend.app.main:app --reload
```

In a second terminal run `python -m backend.app.ingestion.runner --once`. In a third terminal run `cd frontend && npm ci && npm run dev`. Without a database URL the backend uses a local SQLite file.

## API

| Method | Route | Purpose |
|---|---|---|
| GET | `/health` | Public liveness |
| GET | `/api/threats/live` | Recent recorded indicators; optional country filter |
| GET | `/api/threats/stats` | Counts by type and severity |
| GET | `/api/map/heatmap-data` | Country counts |
| GET | `/api/search?q=...` | Indicator lookup |
| GET | `/api/countries/{code}/profile` | Country profile |
| GET | `/api/countries/{code}/routes` | Empty by design without verified route telemetry |
| GET | `/api/sa/threats`, `/api/sa/stats` | South Africa context |
| GET | `/api/status` | Feed and GeoIP status |
| POST | `/api/discord/test` | Operator-triggered relay test |

Private mode requires operator authentication except for access discovery and health. Public mode permits read-only licensed intelligence; Discord delivery is disabled.

## Testing and delivery

```bash
python -m pytest backend/tests -q
cd frontend && npm ci && npm run build
```

GitHub Actions runs backend tests, PostgreSQL integration tests, the frontend build and npm audit, and a Docker smoke test. Successful main-branch builds publish a container image to GitHub Container Registry. See [CI](https://github.com/Tazio0/nulltrace/actions/workflows/ci.yml).

## Deployment

The repository includes a Dockerfile, Compose stack and Railway infrastructure configuration and a Render Blueprint. See [deployment and provider setup](docs/DEPLOYMENT.md) for secret configuration, database setup and hosting instructions. A public deployment is not included automatically; the operator must authorize hosting resources and configure provider access.

## Responsible use

- Severity is a source-specific heuristic, not a calibrated probability of harm.
- Repeated indicators are upserted; first/last observation and strongest recorded severity are retained, not complete source history.
- GeoIP describes infrastructure association, not attacker identity.
- Reported URLs are never opened by the ingestion worker. Exports are for human review, not automatic blocking.
- Check feed access, redistribution terms and licensing before exposing data.
- Single-operator HTTP Basic authentication requires HTTPS and additional reverse-proxy rate limiting for public hosting.

See [DISCLAIMER.md](DISCLAIMER.md) and [LICENSE](LICENSE).

---

<div align="center">
  <sub>Built for defensive research, backend engineering and threat-intelligence review.</sub>
</div>
