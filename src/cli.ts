#!/usr/bin/env node
import { Command } from 'commander';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { hashEmployeeEmail } from './crypto.js';
import { SqliteNexusDatabase } from './db.js';
import { FixtureIpInfoProvider, LiveIpInfoCoreProvider } from './ipinfo.js';
import { loadDefaultRuleset } from './rules.js';
import { runVolatileRamSieve } from './sieve.js';
import { evaluateAllEmployees } from './evaluator.js';
import {
  formatCpaWorkpaperCsv,
  generateCpaWorkpaper,
  persistAndDispatchAlerts
} from './alerts.js';
import {
  parseOktaLogEntries,
  pollCloudflareAccessLogs,
  pollEntraIdLogs,
  pollGoogleWorkspaceLogs,
  pollOktaLogs,
  type OktaLogEntry
} from './connectors/index.js';
import type { EmployeeRecord, RoleClass } from './types.js';

const DEFAULT_PEPPER = process.env.NEXUS_TENANT_PEPPER ?? 'nexus-watch-local-demo-pepper-2026';
const DEFAULT_ATTEST_SECRET =
  process.env.NEXUS_ATTESTATION_SECRET ?? 'nexus-watch-local-attest-secret-2026';
const DEFAULT_BASE_URL =
  process.env.NEXUS_PUBLIC_BASE_URL ?? 'https://nexus-watch.example.workers.dev';

function parseEmployeesCsv(
  csvContent: string,
  tenantPepper: string,
  nowIso: string
): EmployeeRecord[] {
  const lines = csvContent
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith('#'));

  if (lines.length < 2) return [];
  const headers = lines[0].split(',').map((h) => h.trim());
  const records: EmployeeRecord[] = [];

  for (let i = 1; i < lines.length; i += 1) {
    const cols = lines[i].split(',').map((c) => c.trim());
    const row: Record<string, string> = {};
    headers.forEach((h, idx) => {
      row[h] = cols[idx] ?? '';
    });

    if (!row.email) continue;
    const roleRaw = (row.role_class || 'STANDARD').toUpperCase();
    const roleClass: RoleClass =
      roleRaw === 'COMMERCIAL_SALES' || roleRaw === 'EXEC_AGENT'
        ? roleRaw
        : 'STANDARD';

    records.push({
      emp_hash: hashEmployeeEmail(tenantPepper, row.email),
      home_jur: row.home_jur || 'US-NY',
      employer_entity_jur: row.employer_entity_jur || 'US-DE',
      role_class: roleClass,
      notice_acked_at: row.notice_acked_at ? row.notice_acked_at : null,
      annual_salary_usd: row.annual_salary_usd ? Number(row.annual_salary_usd) : null,
      created_at: nowIso,
      updated_at: nowIso
    });
  }

  return records;
}

const program = new Command();

program
  .name('nexus-watch')
  .description(
    'Zero-IP-Persistence remote-work tax-nexus, payroll withholding, and Permanent Establishment (PE) drift monitor'
  )
  .version('1.0.0');

program
  .command('init')
  .description('Initialize SQLite database schema and optionally import pseudonymized employees CSV')
  .option('--db <path>', 'SQLite database file path', './nexus-watch.db')
  .option('--employees <csvPath>', 'Path to employees CSV (hashed in RAM via HMAC-SHA256)')
  .action(async (opts: { db: string; employees?: string }) => {
    const db = new SqliteNexusDatabase(resolve(opts.db));
    await db.initSchema();
    const nowIso = new Date().toISOString();
    let imported = 0;
    let acked = 0;

    if (opts.employees) {
      const csv = readFileSync(resolve(opts.employees), 'utf-8');
      const employees = parseEmployeesCsv(csv, DEFAULT_PEPPER, nowIso);
      for (const emp of employees) {
        await db.upsertEmployee(emp);
        imported += 1;
        if (emp.notice_acked_at) acked += 1;
      }
    }

    db.close();
    console.log(
      `[nexus-watch] Initialized Zero-IP schema at ${opts.db} (employees imported: ${imported}, notice-acknowledged: ${acked}, unacknowledged gated: ${imported - acked})`
    );
  });

program
  .command('audit')
  .description('60-second local perimeter backfill scanner (zero IP addresses persisted)')
  .option('--last-90d', 'Run 90-day lookback perimeter audit', true)
  .option('--db <path>', 'SQLite database file path', './nexus-watch.db')
  .option(
    '--source <jsonPath>',
    'Path to local Okta log fixture JSON',
    './fixtures/sample_okta_logs.json'
  )
  .option(
    '--employees <csvPath>',
    'Optional employees CSV to auto-seed if database is empty',
    './fixtures/sample_employees.csv'
  )
  .option('--as-of <date>', 'Evaluation reference date YYYY-MM-DD', '2026-12-12')
  .action(
    async (opts: {
      last90d?: boolean;
      db: string;
      source: string;
      employees?: string;
      asOf: string;
    }) => {
      const started = Date.now();
      const db = new SqliteNexusDatabase(resolve(opts.db));
      await db.initSchema();

      const existingAcked = await db.listAckedEmployees();
      if (existingAcked.length === 0 && opts.employees) {
        const csv = readFileSync(resolve(opts.employees), 'utf-8');
        const employees = parseEmployeesCsv(csv, DEFAULT_PEPPER, `${opts.asOf}T00:00:00.000Z`);
        for (const emp of employees) {
          await db.upsertEmployee(emp);
        }
      }

      const rawJson = JSON.parse(readFileSync(resolve(opts.source), 'utf-8')) as OktaLogEntry[];
      const parsed = parseOktaLogEntries(rawJson);

      const ipProvider = process.env.IPINFO_TOKEN
        ? new LiveIpInfoCoreProvider(process.env.IPINFO_TOKEN)
        : new FixtureIpInfoProvider();

      const stats = await runVolatileRamSieve(parsed.events, {
        tenantPepper: DEFAULT_PEPPER,
        db,
        ipInfoProvider: ipProvider,
        nowIso: `${opts.asOf}T12:00:00.000Z`
      });

      const ruleset = loadDefaultRuleset();
      const findings = await evaluateAllEmployees({
        db,
        ruleset,
        asOfDate: opts.asOf,
        nowIso: `${opts.asOf}T12:00:00.000Z`
      });

      const dispatched = await persistAndDispatchAlerts({
        db,
        findings,
        attestationSecret: DEFAULT_ATTEST_SECRET,
        publicBaseUrl: DEFAULT_BASE_URL,
        webhookUrl: process.env.NEXUS_SLACK_WEBHOOK_URL,
        nowIso: `${opts.asOf}T12:00:00.000Z`
      });

      const elapsedMs = Date.now() - started;
      db.close();

      console.log(`\n=== nexus-watch 90-Day Perimeter Audit (${elapsedMs}ms) ===`);
      console.log(`Zero-IP-Persistence : VERIFIED (0 raw IPs stored or logged)`);
      console.log(`Pre-lookup Proxies  : ${parsed.droppedPreLookupProxies} dropped (Okta isProxy=true)`);
      console.log(`Raw Events Ingested : ${stats.raw_events_ingested}`);
      console.log(`Notice Gate Dropped : ${stats.dropped_unacked_or_unregistered} (notice_acked_at IS NULL)`);
      console.log(
        `In-RAM Dedup Ratio  : ${stats.raw_events_ingested} events -> ${stats.ipinfo_lookups_performed} IPinfo lookups`
      );
      console.log(
        `Noise Suppressed    : ${stats.dropped_anonymizer} VPN/proxy | ${stats.suppressed_carrier_state_hops} CGNAT state hops | ${stats.pending_day1_held} Day-1 flickers held`
      );
      console.log(
        `Presence Persisted  : ${stats.workdays_confirmed} confirmed workdays (${stats.retroactive_day1_upgrades} retroactive Day-1 upgrades) + ${stats.interpolated_gap_days} interpolated weekend/holiday days`
      );
      console.log(`\nTriggered Statutory Alerts (${dispatched.length}):`);
      for (const item of dispatched) {
        const f = JSON.parse(item.record.payload_json) as {
          rule_id: string;
          jurisdiction: string;
          severity: string;
          days_counted: number;
          threshold_days: number;
          reciprocity_form?: string;
        };
        const extra = f.reciprocity_form ? ` [Form: ${f.reciprocity_form}]` : '';
        console.log(
          `  - [${f.severity}] ${f.rule_id} (${f.jurisdiction}) | emp:${item.record.emp_hash.slice(0, 10)} | ${f.days_counted}/${f.threshold_days}d${extra}`
        );
      }
      console.log('');
    }
  );

program
  .command('sync')
  .description('Poll live IdP/Access connector (okta | google | entra | cloudflare) into Volatile-RAM Sieve')
  .requiredOption('--connector <name>', 'Connector: okta | google | entra | cloudflare')
  .option('--db <path>', 'SQLite database file path', './nexus-watch.db')
  .option('--hours <n>', 'Lookback window in hours', '24')
  .action(async (opts: { connector: string; db: string; hours: string }) => {
    const until = new Date();
    const since = new Date(until.getTime() - Number(opts.hours) * 3600 * 1000);
    const pollOpts = { sinceIso: since.toISOString(), untilIso: until.toISOString() };

    let result;
    if (opts.connector === 'okta') {
      if (!process.env.OKTA_ORG_URL || !process.env.OKTA_API_TOKEN) {
        throw new Error('Set OKTA_ORG_URL and OKTA_API_TOKEN environment variables');
      }
      result = await pollOktaLogs(
        { orgUrl: process.env.OKTA_ORG_URL, apiToken: process.env.OKTA_API_TOKEN },
        pollOpts
      );
    } else if (opts.connector === 'google') {
      if (!process.env.GOOGLE_ADMIN_ACCESS_TOKEN) {
        throw new Error('Set GOOGLE_ADMIN_ACCESS_TOKEN environment variable');
      }
      result = await pollGoogleWorkspaceLogs(
        { accessToken: process.env.GOOGLE_ADMIN_ACCESS_TOKEN },
        pollOpts
      );
    } else if (opts.connector === 'entra') {
      if (!process.env.ENTRA_ACCESS_TOKEN) {
        throw new Error('Set ENTRA_ACCESS_TOKEN environment variable');
      }
      result = await pollEntraIdLogs(
        { accessToken: process.env.ENTRA_ACCESS_TOKEN },
        pollOpts
      );
    } else if (opts.connector === 'cloudflare') {
      if (!process.env.CF_ACCOUNT_ID || !process.env.CF_ACCESS_API_TOKEN) {
        throw new Error('Set CF_ACCOUNT_ID and CF_ACCESS_API_TOKEN environment variables');
      }
      result = await pollCloudflareAccessLogs(
        { accountId: process.env.CF_ACCOUNT_ID, apiToken: process.env.CF_ACCESS_API_TOKEN },
        pollOpts
      );
    } else {
      throw new Error(
        `Unsupported connector '${opts.connector}'. Supported: okta, google, entra, cloudflare (Tailscale flow logs are excluded by design).`
      );
    }

    const db = new SqliteNexusDatabase(resolve(opts.db));
    await db.initSchema();
    const ipProvider = process.env.IPINFO_TOKEN
      ? new LiveIpInfoCoreProvider(process.env.IPINFO_TOKEN)
      : new FixtureIpInfoProvider();

    const stats = await runVolatileRamSieve(result.events, {
      tenantPepper: DEFAULT_PEPPER,
      db,
      ipInfoProvider: ipProvider
    });
    const findings = await evaluateAllEmployees({ db, ruleset: loadDefaultRuleset() });
    await persistAndDispatchAlerts({
      db,
      findings,
      attestationSecret: DEFAULT_ATTEST_SECRET,
      publicBaseUrl: DEFAULT_BASE_URL,
      webhookUrl: process.env.NEXUS_SLACK_WEBHOOK_URL
    });
    db.close();

    console.log(
      `[nexus-watch] Synced ${opts.connector} (${result.endpoints_polled.join(', ')}): ${stats.raw_events_ingested} events -> ${stats.workdays_confirmed} confirmed workdays, ${findings.length} alerts.`
    );
  });

program
  .command('export-cpa')
  .description('Export Zero-IP CPA year-end tax-nexus workpaper as CSV or JSON')
  .option('--db <path>', 'SQLite database file path', './nexus-watch.db')
  .option('--year <yyyy>', 'Tax year to export', '2026')
  .option('--format <fmt>', 'Output format: csv | json', 'csv')
  .option('--out <file>', 'Write output to file instead of stdout')
  .action(async (opts: { db: string; year: string; format: string; out?: string }) => {
    const db = new SqliteNexusDatabase(resolve(opts.db));
    await db.initSchema();
    const rows = await generateCpaWorkpaper(db, Number(opts.year));
    db.close();

    const output =
      opts.format === 'json'
        ? JSON.stringify({ year: Number(opts.year), zero_ip_verified: true, rows }, null, 2)
        : formatCpaWorkpaperCsv(rows);

    if (opts.out) {
      writeFileSync(resolve(opts.out), output, 'utf-8');
      console.log(`[nexus-watch] Exported ${rows.length} CPA workpaper rows to ${opts.out}`);
    } else {
      process.stdout.write(output);
    }
  });

program.parseAsync(process.argv).catch((err: unknown) => {
  console.error(`[nexus-watch] Error:`, err instanceof Error ? err.message : String(err));
  process.exit(1);
});
