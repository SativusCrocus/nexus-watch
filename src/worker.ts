import type {
  D1Database,
  ExecutionContext,
  ScheduledEvent
} from '@cloudflare/workers-types';
import rulesJson from '../rules/rules.v2026-12.json' with { type: 'json' };
import {
  formatCpaWorkpaperCsv,
  generateCpaWorkpaper,
  handleAttestationCallback,
  persistAndDispatchAlerts
} from './alerts.js';
import {
  pollCloudflareAccessLogs,
  pollEntraIdLogs,
  pollGoogleWorkspaceLogs,
  pollOktaLogs
} from './connectors/index.js';
import { D1NexusDatabase } from './db.js';
import { evaluateAllEmployees } from './evaluator.js';
import { FixtureIpInfoProvider, LiveIpInfoCoreProvider } from './ipinfo.js';
import { parseRuleset } from './rules.js';
import { runVolatileRamSieve } from './sieve.js';
import type { RawAuthEvent } from './types.js';

export interface WorkerEnv {
  DB: D1Database;
  TENANT_PEPPER: string;
  ATTESTATION_SECRET: string;
  CPA_EXPORT_API_KEY: string;
  PUBLIC_BASE_URL: string;
  IPINFO_TOKEN?: string;
  SLACK_WEBHOOK_URL?: string;
  OKTA_ORG_URL?: string;
  OKTA_API_TOKEN?: string;
  GOOGLE_ADMIN_ACCESS_TOKEN?: string;
  ENTRA_ACCESS_TOKEN?: string;
  CF_ACCOUNT_ID?: string;
  CF_ACCESS_API_TOKEN?: string;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderAttestationHtml(ok: boolean, message: string, decision?: string): string {
  const badgeColor = ok ? '#0f766e' : '#b91c1c';
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>nexus-watch Self-Attestation</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; display: grid; place-items: center; min-height: 100vh; margin: 0; padding: 1.5rem; }
    .card { max-width: 480px; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 2rem; box-shadow: 0 20px 40px rgba(0,0,0,0.35); }
    .badge { display: inline-block; background: ${badgeColor}; color: #fff; font-size: 0.75rem; font-weight: 700; padding: 0.25rem 0.65rem; border-radius: 999px; letter-spacing: 0.04em; text-transform: uppercase; }
    h1 { font-size: 1.35rem; margin: 0.75rem 0 0.5rem; }
    p { color: #cbd5e1; line-height: 1.55; margin: 0.5rem 0; }
    .foot { margin-top: 1.25rem; font-size: 0.8rem; color: #94a3b8; border-top: 1px solid #334155; padding-top: 0.75rem; }
  </style>
</head>
<body>
  <main class="card">
    <span class="badge">${ok ? escapeHtml(decision ?? 'RECORDED') : 'ERROR'}</span>
    <h1>nexus-watch Employee Self-Attestation</h1>
    <p>${escapeHtml(message)}</p>
    <p class="foot">Zero-IP-Persistence Guarantee: No IP address, user agent, or precise location was logged or stored during this attestation.</p>
  </main>
</body>
</html>`;
}

export default {
  /**
   * Cloudflare Worker Scheduled Cron Handler:
   * Polls configured read-only IdP/Access connectors, runs the 4-stage Volatile-RAM Sieve,
   * evaluates late-2026 statutory rules against D1, and dispatches signed Slack/Webhook alerts.
   */
  async scheduled(
    _event: ScheduledEvent,
    env: WorkerEnv,
    _ctx: ExecutionContext
  ): Promise<void> {
    const now = new Date();
    const untilIso = now.toISOString();
    const sinceIso = new Date(now.getTime() - 12 * 3600 * 1000).toISOString();
    const pollOpts = { sinceIso, untilIso };

    const rawEvents: RawAuthEvent[] = [];

    if (env.OKTA_ORG_URL && env.OKTA_API_TOKEN) {
      const res = await pollOktaLogs(
        { orgUrl: env.OKTA_ORG_URL, apiToken: env.OKTA_API_TOKEN },
        pollOpts
      );
      rawEvents.push(...res.events);
    }

    if (env.GOOGLE_ADMIN_ACCESS_TOKEN) {
      const res = await pollGoogleWorkspaceLogs(
        { accessToken: env.GOOGLE_ADMIN_ACCESS_TOKEN },
        pollOpts
      );
      rawEvents.push(...res.events);
    }

    if (env.ENTRA_ACCESS_TOKEN) {
      const res = await pollEntraIdLogs(
        { accessToken: env.ENTRA_ACCESS_TOKEN },
        pollOpts
      );
      rawEvents.push(...res.events);
    }

    if (env.CF_ACCOUNT_ID && env.CF_ACCESS_API_TOKEN) {
      const res = await pollCloudflareAccessLogs(
        { accountId: env.CF_ACCOUNT_ID, apiToken: env.CF_ACCESS_API_TOKEN },
        pollOpts
      );
      rawEvents.push(...res.events);
    }

    const db = new D1NexusDatabase(env.DB);
    const ipProvider = env.IPINFO_TOKEN
      ? new LiveIpInfoCoreProvider(env.IPINFO_TOKEN)
      : new FixtureIpInfoProvider();

    await runVolatileRamSieve(rawEvents, {
      tenantPepper: env.TENANT_PEPPER,
      db,
      ipInfoProvider: ipProvider,
      nowIso: untilIso
    });

    const ruleset = parseRuleset(rulesJson);
    const findings = await evaluateAllEmployees({
      db,
      ruleset,
      asOfDate: untilIso.slice(0, 10),
      nowIso: untilIso
    });

    await persistAndDispatchAlerts({
      db,
      findings,
      attestationSecret: env.ATTESTATION_SECRET,
      publicBaseUrl: env.PUBLIC_BASE_URL,
      webhookUrl: env.SLACK_WEBHOOK_URL,
      nowIso: untilIso
    });
  },

  /**
   * Cloudflare Worker HTTP Handler:
   * - GET /health
   * - GET /attest?token=...&action=CONFIRM|PERSONAL_LEAVE|DISPUTED_VPN
   * - GET /api/export/cpa?format=csv|json&year=2026 (Bearer CPA_EXPORT_API_KEY)
   */
  async fetch(
    request: Request,
    env: WorkerEnv,
    _ctx: ExecutionContext
  ): Promise<Response> {
    const url = new URL(request.url);
    const db = new D1NexusDatabase(env.DB);

    if (url.pathname === '/health') {
      return Response.json({
        service: 'nexus-watch',
        status: 'ok',
        zero_ip_persistence: true,
        ruleset_version: rulesJson.version
      });
    }

    if (url.pathname === '/attest' && request.method === 'GET') {
      const token = url.searchParams.get('token') ?? '';
      const action = url.searchParams.get('action') ?? '';
      const result = await handleAttestationCallback(
        db,
        env.ATTESTATION_SECRET,
        token,
        action
      );

      const wantsJson = (request.headers.get('accept') ?? '').includes('application/json');
      if (wantsJson) {
        return Response.json(result, { status: result.status_code });
      }
      return new Response(
        renderAttestationHtml(result.ok, result.message, result.decision),
        {
          status: result.status_code,
          headers: { 'Content-Type': 'text/html; charset=utf-8' }
        }
      );
    }

    if (url.pathname === '/api/export/cpa' && request.method === 'GET') {
      const auth = request.headers.get('authorization') ?? '';
      if (!env.CPA_EXPORT_API_KEY || auth !== `Bearer ${env.CPA_EXPORT_API_KEY}`) {
        return Response.json({ error: 'Unauthorized' }, { status: 401 });
      }
      const year = Number(url.searchParams.get('year') ?? new Date().getUTCFullYear());
      const format = (url.searchParams.get('format') ?? 'csv').toLowerCase();
      const rows = await generateCpaWorkpaper(db, year);

      if (format === 'json') {
        return Response.json({
          year,
          zero_ip_verified: true,
          generated_at: new Date().toISOString(),
          rows
        });
      }

      const csv = formatCpaWorkpaperCsv(rows);
      return new Response(csv, {
        status: 200,
        headers: {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': `attachment; filename="nexus-watch-cpa-${year}.csv"`
        }
      });
    }

    return Response.json({ error: 'Not Found' }, { status: 404 });
  }
};
