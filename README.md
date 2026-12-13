# Nexus Watch

**Review cross-border work patterns before payroll closes.** Nexus Watch turns sign-in events into a daily presence ledger, flags records for review and exports a workpaper for your tax team.

[![Verification](https://github.com/SativusCrocus/nexus-watch/actions/workflows/ci.yml/badge.svg)](https://github.com/SativusCrocus/nexus-watch/actions/workflows/ci.yml)
![Node 22](https://img.shields.io/badge/Node-22-112335?style=flat-square)
![TypeScript](https://img.shields.io/badge/TypeScript-Worker%20%2B%20CLI-166788?style=flat-square)

[Run locally](#run-locally) · [Architecture](#architecture) · [Data handling](#data-handling) · [Mobile preview](docs/overview-390.jpg) · [Verification](#verification)

![Nexus Watch dashboard with a map, review queue and sample presence ledger](docs/overview-1440.jpg)

## Run locally

### Explore the dashboard

Open [web/index.html](web/index.html) from a local checkout, or serve the static files on loopback.

```sh
git clone https://github.com/SativusCrocus/nexus-watch.git
cd nexus-watch
python3 -m http.server 8080 --bind 127.0.0.1 --directory web
```

Visit [localhost:8080](http://127.0.0.1:8080). No API token or account is needed.

1. Search for **Spain**. The sample includes 16 confirmed workdays and six inferred days.
2. Select the record and choose **Disputed VPN**. The included total changes from 31 to nine. Pending records still count.
3. Export CSV or JSON to inspect the original days, decision and adjusted count. Reload to reset the session.

The browser uses six synthetic records. **Inspect logs** counts local fixture events separately. The simulator has its own simplified rules. Neither feature writes to the Worker, and plan previews do not collect payments.

### Run the TypeScript engine

Use Node.js 22 and npm from the repository root. Leave `IPINFO_TOKEN` unset to use offline fixture lookups. The CLI has demo-only fallback secrets. Use synthetic data for this walkthrough.

```sh
npm ci
npm run build
node dist/cli.js init --db demo.db --employees fixtures/sample_employees.csv
node dist/cli.js audit --db demo.db --last-90d --source fixtures/sample_okta_logs.json --as-of 2026-12-12
node dist/cli.js export-cpa --db demo.db --year 2026 --format csv --out cpa_workpaper_2026.csv
```

The supplied Okta fixture contains 34 entries. One proxy event is removed before ingestion. The browser and CLI use different sample records.

## Architecture

![Events pass through in-memory checks into daily presence, then through rule evaluation and review to CPA export](web/workflow.svg)

| Stage | Implementation | What to inspect |
| --- | --- | --- |
| Collect | [Connectors](src/connectors) | Okta, Google Workspace, Microsoft Entra ID and Cloudflare Access adapters |
| Filter | [Sieve](src/sieve.ts) · [IP lookup](src/ipinfo.ts) | Notice acknowledgement, duplicate events, carrier noise, consecutive days and inferred gaps |
| Persist | [Schema](migrations/0001_initial_schema.sql) · [Database](src/db.ts) | Employees, daily presence and alert history in SQLite or D1 |
| Evaluate | [Evaluator](src/evaluator.ts) · [Rule catalogue](rules/rules.v2026-12.json) | Calendar-year and rolling windows, employer location and role |
| Review | [Alerts](src/alerts.ts) · [Worker](src/worker.ts) | Webhooks, signed employee responses and workpaper export |

The [Worker configuration](wrangler.toml) schedules a run every six hours. It contains placeholder deployment values. Before a pilot, configure D1, apply the migration, set the public base URL and provision independent Worker secrets for `TENANT_PEPPER`, `ATTESTATION_SECRET` and `CPA_EXPORT_API_KEY`. Configure only the connectors needed. Validate Worker bundling and bindings separately from the Node build.

| HTTP route | Purpose |
| --- | --- |
| `GET /health` | Service and ruleset metadata |
| `GET /attest` | Read-only confirmation page for a signed link. Treat the URL as sensitive; previews never record a decision. |
| `POST /attest` | Records the submitted decision once. Use the latest issued link; superseded or already-used links do not change records. |
| `GET /api/export/cpa` | Bearer-authenticated export with year and format parameters |

## Data handling

- **Storage boundary.** The schema omits raw IPs. The runtime checks selected payloads for address patterns. Source files, provider records and infrastructure logs have separate retention policies.
- **External processing.** Live IPinfo lookups transmit the address to IPinfo. Review vendor terms, access logs, webhook destinations and token handling before using real records.
- **Sensitive outputs.** Employee identifiers are pseudonymous. The database can include salary, employer, dates and locations. Restrict access to the database and exports.
- **Human review.** Network location can be misleading. Inferred presence is an estimate. The [privacy drafts](docs/privacy-legal-kit) and rules need jurisdiction-specific validation before operational use.

## Verification

```sh
npm run typecheck
npm test
npm run build
node --check web/app.js
node --check web/model.js
```

The [test suite](tests/nexus_watch.test.ts) covers SQLite persistence, notice gating, routing noise, gap interpolation, rule examples, attestation and connector behaviour. These tests do not certify legal compliance or a deployed D1 environment.

The dashboard globe uses Natural Earth land geometry via [world-atlas](web/world-atlas-LICENSE.txt). Routes are illustrative. Motion respects the browser’s reduced-motion preference.
