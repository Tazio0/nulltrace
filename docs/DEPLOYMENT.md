# Deployment

## Railway (preferred alternative)

Use a new dedicated project in the [Railway dashboard](https://railway.com/dashboard). Grant Railway access to this private GitHub repository. The `.railway/railway.ts` infrastructure definition declares a PostgreSQL service, a single web service and a single ingestion worker. It references shared variables; no credentials are embedded in code. Costs depend on your Railway plan and usage, so review the plan before applying.

1. Create a dedicated project and add shared variables in its production environment for `NULLTRACE_PASSWORD` and the six feed/MaxMind variables in the provider table (use empty values for optional unavailable feeds). Generate a unique operator password locally with `python -c 'import secrets; print(secrets.token_urlsafe(32))'` and put it directly into Railway's secret field. Never share it in chat or commit it.
2. From the repository root, install the Railway CLI and IaC SDK (`npm install --no-save --package-lock=false railway`), then run `railway login`, `railway link` and select only the new NullTrace project. Run `railway config plan` and inspect the changes and costs, followed by `railway config apply` if acceptable. Do not apply this whole-project definition to a project containing unrelated services. Alternatively create the three services in the dashboard using the root Dockerfile and the start commands shown in the definition.
3. Generate a public HTTPS domain only for `nulltrace-web` (target port 8000 if not auto-detected). Leave the worker and PostgreSQL private. Configure database backups. Sign in with `analyst` and the generated password. Inspect `/health` and authenticated feed status after the first ingestion run.
4. The worker downloads GeoIP databases into its writable data directory. For persistence, configure a volume at `/app/data` and ensure it is writable by UID 10001, or allow the worker to re-download the databases after restarts. The web service reports availability from the database, not its local filesystem. Do not expose the database TCP proxy publicly.

References: [Railway infrastructure as code](https://docs.railway.com/infrastructure-as-code), [PostgreSQL](https://docs.railway.com/databases/postgresql), [start commands](https://docs.railway.com/deployments/start-command).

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
