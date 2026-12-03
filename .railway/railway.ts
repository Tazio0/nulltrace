import { defineRailway, github, postgres, project, service } from "railway/iac";

// Apply only to a new, dedicated NullTrace Railway project.
// Create the referenced shared secrets in Railway before applying.
export default defineRailway((ctx) => {
  const db = postgres("Postgres");
  const source = github("Tazio0/nulltrace", { branch: "main" });
  const web = service("nulltrace-web", {
    source,
    start: 'sh -c \'exec uvicorn backend.app.main:app --host 0.0.0.0 --port "${PORT:-8000}"\'',
    healthcheck: "/health",
    healthcheckTimeout: 120,
    replicas: 1,
    env: {
      DATABASE_URL: db.env.DATABASE_URL,
      NULLTRACE_USERNAME: "analyst",
      NULLTRACE_PASSWORD: ctx.shared.NULLTRACE_PASSWORD,
    },
  });
  const worker = service("nulltrace-worker", {
    source,
    start: "python -m backend.app.ingestion.runner",
    replicas: 1,
    env: {
      DATABASE_URL: db.env.DATABASE_URL,
      INGESTION_INTERVAL: "1",
      ABUSEIPDB_API_KEY: ctx.shared.ABUSEIPDB_API_KEY,
      ALIENVAULT_API_KEY: ctx.shared.ALIENVAULT_API_KEY,
      URLHAUS_AUTH_KEY: ctx.shared.URLHAUS_AUTH_KEY,
      PHISHTANK_APP_KEY: ctx.shared.PHISHTANK_APP_KEY,
      MAXMIND_ACCOUNT_ID: ctx.shared.MAXMIND_ACCOUNT_ID,
      MAXMIND_LICENSE_KEY: ctx.shared.MAXMIND_LICENSE_KEY,
    },
  });
  return project("NullTrace", { resources: [db, web, worker] });
});
