# Deployment

## Render

The root `render.yaml` creates a Docker web service, a single ingestion worker, a private managed PostgreSQL database and a small persistent GeoIP disk. **These are paid resources.** Review the cost and region before approving the Blueprint; no resources are created by committing this file.

1. In the [Render dashboard](https://dashboard.render.com/), create a Blueprint from this repository and its main branch.
2. Review the services, region, costs, and required environment variables. Grant repository access only to NullTrace.
3. Enter provider credentials directly in Render's secret fields. Do not paste them into the repository, screenshots, or README.
4. Render generates a random operator password and provisions the database connection string. Retrieve the password from the web service's environment settings and save it in a password manager; sign in with username `analyst`.
5. Open the web service HTTPS URL and verify `/health`, sign in, and inspect feed health. Check ingestion worker logs for failed/unconfigured feeds. Do not expose the database publicly.

## Provider credentials

| Provider | Where to get access | Environment variables |
|---|---|---|
| AbuseIPDB | [Register](https://www.abuseipdb.com/register), create API key in account | `ABUSEIPDB_API_KEY` |
| AlienVault OTX | [OTX](https://otx.alienvault.com/), account API key | `ALIENVAULT_API_KEY` |
| URLhaus | [API access](https://urlhaus.abuse.ch/api/), create Auth-Key | `URLHAUS_AUTH_KEY` |
| PhishTank | [Developer information](https://phishtank.org/developer_info.php), application key | `PHISHTANK_APP_KEY` |
| MaxMind | [Account setup](https://support.maxmind.com/knowledge-base/articles/create-a-maxmind-account), [license key](https://support.maxmind.com/knowledge-base/articles/generate-a-maxmind-license-key), [account ID](https://support.maxmind.com/knowledge-base/articles/find-your-maxmind-account-id) | `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY` |
| Blocklist.de | Public text feed | None |

The feeds are independent. Unconfigured or unavailable providers are reported in the dashboard; no synthetic records are inserted into production. Confirm provider terms and any usage limits before enabling ingestion or redistributing feed data. MaxMind's Country and ASN databases are downloaded by the worker and updated periodically. The API reads worker-reported GeoIP availability.

Discord is optional; configure a server-side webhook under `DISCORD_WEBHOOK_URL` on the web service.

## Alternative deployment

Any container host with persistent PostgreSQL and one always-on worker can use the image at `ghcr.io/tazio0/nulltrace:latest` (private registry access may be required). Use the Dockerfile or pinned image digest, HTTPS termination, private database networking, database backups and external rate limiting. Set `DATABASE_URL` on both services. Start the web service with the image's default command and the worker with `python -m backend.app.ingestion.runner`. Give only the web service operator and Discord credentials, and only the worker feed/MaxMind credentials. Use a persistent writable directory at `/app/data` for GeoIP.
