# NullTrace

Defensive public-feed intelligence dashboard. React/Vite/Three.js frontend, FastAPI API, SQLAlchemy/PostgreSQL storage and a separate ingestion worker. No fabricated live routes: country data describes reported infrastructure, not attack origins or destinations.

## Run locally with Docker

Copy `.env.example` to `.env`. Set a strong, URL-safe `POSTGRES_PASSWORD`, then set `DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@db:5432/nulltrace`, `NULLTRACE_USERNAME` and a unique `NULLTRACE_PASSWORD` of at least 16 characters. Do not commit credentials. If reusing an existing database, back it up first and verify its name and credentials.

```sh
docker compose up --build -d
docker compose logs -f worker
```

Open http://localhost:8000, sign in and review the feed status. Empty data is shown honestly until the worker ingests observations. The dashboard polls once per minute; the worker polls hourly by default (`INGESTION_INTERVAL` in hours). Feed access depends on provider terms and rate limits. Configure keys for AbuseIPDB, AlienVault OTX and URLhaus; a PhishTank application key is recommended; keyless downloads are limited to every six hours. Blocklist.de uses its published text feed. MaxMind requires an account ID and license key or locally installed Country/ASN databases. Without GeoIP, country fields from feeds are retained where supplied. The worker does not visit malicious URLs.

## Developer setup

Python 3.13 and Node 22 are used in CI. Install `requirements.txt` and `requirements-dev.txt`. Start the API with `uvicorn backend.app.main:app --reload`, the worker with `python -m backend.app.ingestion.runner --once`, and run `npm ci && npm run dev` inside frontend. Without DATABASE_URL the API defaults to a local SQLite file. Tests: `python -m pytest backend/tests -q`.

## API

Authenticated endpoints: `/api/threats/live`, `/api/threats/stats`, `/api/map/heatmap-data`, `/api/search?q=...`, `/api/sa/threats`, `/api/sa/stats`, `/api/countries/{code}/profile`, `/api/countries/{code}/routes` (empty by design), `/api/status`, and POST `/api/discord/test`. Public liveness endpoint: `/health`.

## Deployment

The Docker image serves the built frontend and API on port 8000. Deploy with a managed PostgreSQL instance and one separate worker using the same image and database. Set all credentials through the hosting secret manager. Use HTTPS at a trusted reverse proxy; keep the database private, enforce rate limits on authenticated endpoints, back up the database and run one schema-upgrading web instance before scaling. Operator authentication is HTTP Basic; it is not a multi-user identity system. Set the optional Discord webhook server-side. CI checks backend tests, frontend dependency advisories and build, PostgreSQL integration and container smoke tests. Successful main-branch runs publish a versioned OCI image and a latest tag to GitHub Container Registry (subject to repository package permissions). Actual hosting requires a configured provider and secrets. The operator login includes bounded per-client failure throttling; apply a reverse-proxy rate limit as well. The globe shades recorded country counts; countries without matching map geometry remain visible in the country list.

## Data and limitations

Severity is a source-specific heuristic, not a calibrated risk probability. Repeated indicators are upserted; first observation and last observation are tracked. Only the strongest recorded source/severity is retained, not full multi-source history. Public-feed and GeoIP availability varies; source errors are reported. Country lookup does not infer attribution. Exports are JSON for human review, not automated blocking. This is a defensive learning and portfolio product, not an enterprise SOC.
