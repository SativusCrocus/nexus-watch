import { describe, it, expect, afterEach } from 'vitest';
import { readFileSync, unlinkSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import worker, { type WorkerEnv } from '../src/worker.js';
import type { ExecutionContext } from '@cloudflare/workers-types';
import { tmpdir } from 'node:os';
import {
  FixtureIpInfoProvider,
  SqliteNexusDatabase,
  evaluateAllEmployees,
  hashEmployeeEmail,
  loadDefaultRuleset,
  parseOktaLogEntries,
  persistAndDispatchAlerts,
  pollCloudflareAccessLogs,
  pollEntraIdLogs,
  pollGoogleWorkspaceLogs,
  pollOktaLogs,
  runVolatileRamSieve,
  EXCLUDED_CONNECTORS,
  type RawAuthEvent
} from '../src/index.js';

const TEST_PEPPER = 'vitest-zero-ip-pepper-2026-secret';
const TEST_ATTEST_SECRET = 'vitest-attestation-hmac-secret-2026';
const NOW_ISO = '2026-12-12T12:00:00.000Z';

const tempFiles: string[] = [];

function createTempDbPath(name: string): string {
  const p = join(tmpdir(), `nexus-watch-${name}-${Date.now()}-${Math.random().toString(16).slice(2)}.db`);
  tempFiles.push(p, `${p}-wal`, `${p}-shm`);
  return p;
}

afterEach(() => {
  while (tempFiles.length > 0) {
    const f = tempFiles.pop()!;
    if (existsSync(f)) {
      try {
        unlinkSync(f);
      } catch {
        // ignore cleanup race
      }
    }
  }
});

describe('nexus-watch Zero-IP-Persistence & Statutory Compliance Suite', () => {
  it('1. Proves raw IPs, user agents, and exact timestamps NEVER hit SQLite/D1 (including raw disk bytes)', async () => {
    const dbPath = createTempDbPath('zero-ip');
    const db = new SqliteNexusDatabase(dbPath);
    await db.initSchema();

    const empHash = hashEmployeeEmail(TEST_PEPPER, 'alex.nj@acme.example');
    await db.upsertEmployee({
      emp_hash: empHash,
      home_jur: 'US-NJ',
      employer_entity_jur: 'US-DE',
      role_class: 'STANDARD',
      notice_acked_at: '2026-01-10T00:00:00Z',
      annual_salary_usd: 180000,
      created_at: NOW_ISO,
      updated_at: NOW_ISO
    });

    const events: RawAuthEvent[] = [
      {
        email: 'alex.nj@acme.example',
        raw_ip: '198.51.100.30',
        timestamp_utc: '2026-10-12T15:42:19.123Z',
        source_connector: 'okta',
        user_agent: 'Mozilla/5.0 SecretUserAgent/99.1'
      },
      {
        email: 'alex.nj@acme.example',
        raw_ip: '198.51.100.30',
        timestamp_utc: '2026-10-13T09:11:04.456Z',
        source_connector: 'okta',
        user_agent: 'Mozilla/5.0 SecretUserAgent/99.1'
      }
    ];

    await runVolatileRamSieve(events, {
      tenantPepper: TEST_PEPPER,
      db,
      ipInfoProvider: new FixtureIpInfoProvider(),
      nowIso: NOW_ISO
    });

    const findings = await evaluateAllEmployees({
      db,
      ruleset: loadDefaultRuleset(),
      asOfDate: '2026-12-12',
      nowIso: NOW_ISO
    });

    await persistAndDispatchAlerts({
      db,
      findings,
      attestationSecret: TEST_ATTEST_SECRET,
      publicBaseUrl: 'https://nexus-watch.example.workers.dev',
      nowIso: NOW_ISO
    });

    // Check all rows across all 3 tables
    const allEmployees = db.raw.prepare('SELECT * FROM employees').all();
    const allPresence = db.raw.prepare('SELECT * FROM daily_presence').all();
    const allAlerts = db.raw.prepare('SELECT * FROM alerts_audit').all();
    const serializedAll = JSON.stringify({ allEmployees, allPresence, allAlerts });

    expect(serializedAll).not.toContain('198.51.100.30');
    expect(serializedAll).not.toContain('SecretUserAgent');
    expect(serializedAll).not.toContain('15:42:19');
    expect(serializedAll).not.toContain('alex.nj@acme.example');

    // Flush WAL and scan raw SQLite binary file bytes on disk
    db.raw.pragma('wal_checkpoint(TRUNCATE)');
    db.close();
    const diskBytes = readFileSync(dbPath).toString('latin1');
    expect(diskBytes).not.toContain('198.51.100.30');
    expect(diskBytes).not.toContain('SecretUserAgent');
    expect(diskBytes).not.toContain('alex.nj@acme.example');
  });

  it('2. Strictly drops unacknowledged (notice_acked_at = NULL) employees at Stage 1', async () => {
    const db = new SqliteNexusDatabase(':memory:');
    await db.initSchema();

    const unackedHash = hashEmployeeEmail(TEST_PEPPER, 'unacked@acme.example');
    await db.upsertEmployee({
      emp_hash: unackedHash,
      home_jur: 'US-NJ',
      employer_entity_jur: 'US-DE',
      role_class: 'STANDARD',
      notice_acked_at: null,
      annual_salary_usd: 150000,
      created_at: NOW_ISO,
      updated_at: NOW_ISO
    });

    const stats = await runVolatileRamSieve(
      [
        {
          email: 'unacked@acme.example',
          raw_ip: '198.51.100.30',
          timestamp_utc: '2026-10-12T10:00:00Z',
          source_connector: 'okta'
        },
        {
          email: 'unacked@acme.example',
          raw_ip: '198.51.100.30',
          timestamp_utc: '2026-10-13T10:00:00Z',
          source_connector: 'okta'
        }
      ],
      {
        tenantPepper: TEST_PEPPER,
        db,
        ipInfoProvider: new FixtureIpInfoProvider(),
        nowIso: NOW_ISO
      }
    );

    expect(stats.dropped_unacked_or_unregistered).toBe(2);
    expect(stats.ipinfo_lookups_performed).toBe(0);
    const presence = await db.getDailyPresenceForEmployee(unackedHash);
    expect(presence).toHaveLength(0);
    db.close();
  });

  it('3. Suppresses NJ->NY 1-day routing flicker while 2-day persistence retroactively confirms BOTH days', async () => {
    const db = new SqliteNexusDatabase(':memory:');
    await db.initSchema();

    const empHash = hashEmployeeEmail(TEST_PEPPER, 'commuter@acme.example');
    await db.upsertEmployee({
      emp_hash: empHash,
      home_jur: 'US-NJ',
      employer_entity_jur: 'US-DE',
      role_class: 'STANDARD',
      notice_acked_at: '2026-01-01T00:00:00Z',
      annual_salary_usd: 160000,
      created_at: NOW_ISO,
      updated_at: NOW_ISO
    });

    // Single isolated day in US-NY -> held in PENDING_DAY1, NOT counted
    await runVolatileRamSieve(
      [
        {
          email: 'commuter@acme.example',
          raw_ip: '198.51.100.20', // US-NY residential
          timestamp_utc: '2026-10-06T14:00:00Z',
          source_connector: 'okta'
        },
        {
          email: 'commuter@acme.example',
          raw_ip: '198.51.100.10', // Back in US-NJ next day
          timestamp_utc: '2026-10-07T14:00:00Z',
          source_connector: 'okta'
        }
      ],
      {
        tenantPepper: TEST_PEPPER,
        db,
        ipInfoProvider: new FixtureIpInfoProvider(),
        nowIso: NOW_ISO
      }
    );

    let nyRows = (await db.getDailyPresenceForEmployee(empHash)).filter(
      (r) => r.region_iso === 'US-NY'
    );
    expect(nyRows).toHaveLength(1);
    expect(nyRows[0].status).toBe('PENDING_DAY1');

    let findings = await evaluateAllEmployees({
      db,
      ruleset: loadDefaultRuleset(),
      asOfDate: '2026-12-12'
    });
    expect(findings.filter((f) => f.jurisdiction === 'US-NY')).toHaveLength(0);

    // Now 2 consecutive workdays in US-NY (Fri Oct 9 + Mon Oct 12 bridging weekend!)
    const stats2 = await runVolatileRamSieve(
      [
        {
          email: 'commuter@acme.example',
          raw_ip: '198.51.100.20',
          timestamp_utc: '2026-10-09T14:00:00Z', // Friday
          source_connector: 'okta'
        },
        {
          email: 'commuter@acme.example',
          raw_ip: '198.51.100.20',
          timestamp_utc: '2026-10-12T14:00:00Z', // Monday
          source_connector: 'okta'
        }
      ],
      {
        tenantPepper: TEST_PEPPER,
        db,
        ipInfoProvider: new FixtureIpInfoProvider(),
        nowIso: NOW_ISO
      }
    );

    expect(stats2.retroactive_day1_upgrades).toBe(1);
    nyRows = (await db.getDailyPresenceForEmployee(empHash)).filter(
      (r) => r.region_iso === 'US-NY'
    );
    const confirmedNy = nyRows.filter((r) => r.status === 'WORKDAY_CONFIRMED');
    expect(confirmedNy.map((r) => r.utc_date)).toEqual(['2026-10-09', '2026-10-12']);
    db.close();
  });

  it('4. Suppresses mobile CGNAT US state hops, allows international Starlink, drops commercial VPN (>15d flag), retains iCloud Private Relay', async () => {
    const db = new SqliteNexusDatabase(':memory:');
    await db.initSchema();

    const empHash = hashEmployeeEmail(TEST_PEPPER, 'nomad@acme.example');
    await db.upsertEmployee({
      emp_hash: empHash,
      home_jur: 'US-NJ',
      employer_entity_jur: 'US-DE',
      role_class: 'STANDARD',
      notice_acked_at: '2026-01-01T00:00:00Z',
      annual_salary_usd: 150000,
      created_at: NOW_ISO,
      updated_at: NOW_ISO
    });

    const events: RawAuthEvent[] = [
      // Mobile CGNAT US-NY hop -> suppressed
      {
        email: 'nomad@acme.example',
        raw_ip: '198.51.100.21',
        timestamp_utc: '2026-09-01T12:00:00Z',
        source_connector: 'okta'
      },
      // Starlink in Spain (international transition) -> allowed!
      {
        email: 'nomad@acme.example',
        raw_ip: '203.0.113.11',
        timestamp_utc: '2026-09-02T12:00:00Z',
        source_connector: 'okta'
      },
      // Apple iCloud Private Relay in US-CA (2 consecutive days) -> retained!
      {
        email: 'nomad@acme.example',
        raw_ip: '203.0.113.95',
        timestamp_utc: '2026-09-10T12:00:00Z',
        source_connector: 'okta'
      },
      {
        email: 'nomad@acme.example',
        raw_ip: '203.0.113.95',
        timestamp_utc: '2026-09-11T12:00:00Z',
        source_connector: 'okta'
      }
    ];

    // 16 consecutive commercial VPN days -> triggers OPAQUE_VPN_FLAG (>15)
    for (let day = 1; day <= 16; day += 1) {
      const dd = String(day).padStart(2, '0');
      events.push({
        email: 'nomad@acme.example',
        raw_ip: '203.0.113.90',
        timestamp_utc: `2026-10-${dd}T12:00:00Z`,
        source_connector: 'okta'
      });
    }

    const stats = await runVolatileRamSieve(events, {
      tenantPepper: TEST_PEPPER,
      db,
      ipInfoProvider: new FixtureIpInfoProvider(),
      nowIso: NOW_ISO
    });

    expect(stats.suppressed_carrier_state_hops).toBe(1);
    expect(stats.dropped_anonymizer).toBe(16);
    expect(stats.opaque_vpn_flags).toBe(1);

    const presence = await db.getDailyPresenceForEmployee(empHash);
    expect(presence.some((r) => r.region_iso === 'US-NY')).toBe(false);
    expect(presence.some((r) => r.country_iso === 'ES' && r.asn_class === 'STARLINK')).toBe(true);
    expect(
      presence.filter(
        (r) =>
          r.region_iso === 'US-CA' &&
          r.asn_class === 'ICLOUD_PRIVATE_RELAY' &&
          r.status === 'WORKDAY_CONFIRMED'
      )
    ).toHaveLength(2);

    const findings = await evaluateAllEmployees({
      db,
      ruleset: loadDefaultRuleset(),
      asOfDate: '2026-12-12'
    });
    expect(findings.some((f) => f.severity === 'OPAQUE_VPN_FLAG')).toBe(true);
    db.close();
  });

  it('5. 60-day Spain stay interpolates exactly 18 weekend/holiday calendar days', async () => {
    const db = new SqliteNexusDatabase(':memory:');
    await db.initSchema();

    const empHash = hashEmployeeEmail(TEST_PEPPER, 'spain.stay@acme.example');
    await db.upsertEmployee({
      emp_hash: empHash,
      home_jur: 'US-NJ',
      employer_entity_jur: 'US-DE',
      role_class: 'STANDARD',
      notice_acked_at: '2026-01-01T00:00:00Z',
      annual_salary_usd: 150000,
      created_at: NOW_ISO,
      updated_at: NOW_ISO
    });

    // 60 calendar days from 2026-09-07 (Mon) through 2026-11-05 (Thu):
    // Mon-Fri workdays = 44 days; remove 2 Spanish/US holidays (Oct 12 Mon + Nov 2 Mon) ->
    // 42 confirmed workday logins + 18 weekend/holiday gap days = 60 total calendar days!
    const holidays = new Set(['2026-10-12', '2026-11-02']);
    const events: RawAuthEvent[] = [];
    const start = new Date('2026-09-07T00:00:00Z');
    for (let i = 0; i < 60; i += 1) {
      const d = new Date(start.getTime() + i * 86_400_000);
      const iso = d.toISOString().slice(0, 10);
      const dow = d.getUTCDay();
      if (dow !== 0 && dow !== 6 && !holidays.has(iso)) {
        events.push({
          email: 'spain.stay@acme.example',
          raw_ip: '203.0.113.10', // Spain ES
          timestamp_utc: `${iso}T09:00:00Z`,
          source_connector: 'okta'
        });
      }
    }

    const stats = await runVolatileRamSieve(events, {
      tenantPepper: TEST_PEPPER,
      db,
      ipInfoProvider: new FixtureIpInfoProvider(),
      nowIso: NOW_ISO
    });

    expect(events).toHaveLength(42);
    expect(stats.interpolated_gap_days).toBe(18);

    const rows = await db.getDailyPresenceForEmployee(empHash);
    const confirmed = rows.filter((r) => r.status === 'WORKDAY_CONFIRMED');
    const interpolated = rows.filter((r) => r.status === 'INTERPOLATED_PRESENCE');
    expect(confirmed).toHaveLength(42);
    expect(interpolated).toHaveLength(18);
    expect(confirmed.length + interpolated.length).toBe(60);
    db.close();
  });

  it('6. Accurately triggers NY COTE override, AL Act 2025-334 mutuality check, PA reciprocity, EU Telework, and OECD PE early review', async () => {
    const db = new SqliteNexusDatabase(':memory:');
    await db.initSchema();

    const coteHash = hashEmployeeEmail(TEST_PEPPER, 'cote@acme.example');
    const alNonMutualHash = hashEmployeeEmail(TEST_PEPPER, 'al.ca@acme.example');
    const alMutualHash = hashEmployeeEmail(TEST_PEPPER, 'al.tx@acme.example');
    const paRecipHash = hashEmployeeEmail(TEST_PEPPER, 'pa.nj@acme.example');
    const salesPeHash = hashEmployeeEmail(TEST_PEPPER, 'sales@acme.example');

    await db.upsertEmployee({
      emp_hash: coteHash,
      home_jur: 'US-NJ',
      employer_entity_jur: 'US-NY',
      role_class: 'STANDARD',
      notice_acked_at: '2026-01-01T00:00:00Z',
      annual_salary_usd: 200000,
      created_at: NOW_ISO,
      updated_at: NOW_ISO
    });
    await db.upsertEmployee({
      emp_hash: alNonMutualHash,
      home_jur: 'US-CA', // Non-mutual for AL Act 2025-334
      employer_entity_jur: 'US-DE',
      role_class: 'STANDARD',
      notice_acked_at: '2026-01-01T00:00:00Z',
      annual_salary_usd: 150000,
      created_at: NOW_ISO,
      updated_at: NOW_ISO
    });
    await db.upsertEmployee({
      emp_hash: alMutualHash,
      home_jur: 'US-TX', // Mutual (no income tax) -> 30-day safe harbor
      employer_entity_jur: 'US-DE',
      role_class: 'STANDARD',
      notice_acked_at: '2026-01-01T00:00:00Z',
      annual_salary_usd: 150000,
      created_at: NOW_ISO,
      updated_at: NOW_ISO
    });
    await db.upsertEmployee({
      emp_hash: paRecipHash,
      home_jur: 'US-NJ',
      employer_entity_jur: 'US-DE',
      role_class: 'STANDARD',
      notice_acked_at: '2026-01-01T00:00:00Z',
      annual_salary_usd: 150000,
      created_at: NOW_ISO,
      updated_at: NOW_ISO
    });
    await db.upsertEmployee({
      emp_hash: salesPeHash,
      home_jur: 'US-NJ',
      employer_entity_jur: 'US-DE',
      role_class: 'COMMERCIAL_SALES',
      notice_acked_at: '2026-01-01T00:00:00Z',
      annual_salary_usd: 240000,
      created_at: NOW_ISO,
      updated_at: NOW_ISO
    });

    const events: RawAuthEvent[] = [
      // NY COTE employee working from NJ home
      { email: 'cote@acme.example', raw_ip: '198.51.100.10', timestamp_utc: '2026-10-05T14:00:00Z', source_connector: 'okta' },
      // AL non-mutual (CA resident) 2 consecutive days in AL -> Day-1 trigger!
      { email: 'al.ca@acme.example', raw_ip: '198.51.100.40', timestamp_utc: '2026-10-05T14:00:00Z', source_connector: 'okta' },
      { email: 'al.ca@acme.example', raw_ip: '198.51.100.40', timestamp_utc: '2026-10-06T14:00:00Z', source_connector: 'okta' },
      // AL mutual (TX resident) 2 consecutive days in AL -> safe harbor (no trigger at 2 days!)
      { email: 'al.tx@acme.example', raw_ip: '198.51.100.40', timestamp_utc: '2026-10-05T14:00:00Z', source_connector: 'okta' },
      { email: 'al.tx@acme.example', raw_ip: '198.51.100.40', timestamp_utc: '2026-10-06T14:00:00Z', source_connector: 'okta' },
      // NJ resident working 2 days in PA -> US-PA:REV-419 reciprocity form
      { email: 'pa.nj@acme.example', raw_ip: '198.51.100.50', timestamp_utc: '2026-10-05T14:00:00Z', source_connector: 'okta' },
      { email: 'pa.nj@acme.example', raw_ip: '198.51.100.50', timestamp_utc: '2026-10-06T14:00:00Z', source_connector: 'okta' }
    ];

    // COMMERCIAL_SALES employee working 15 workdays in Spain -> early PE review
    for (let d = 1; d <= 15; d += 1) {
      const dd = String(d).padStart(2, '0');
      events.push({
        email: 'sales@acme.example',
        raw_ip: '203.0.113.10',
        timestamp_utc: `2026-10-${dd}T10:00:00Z`,
        source_connector: 'okta'
      });
    }

    await runVolatileRamSieve(events, {
      tenantPepper: TEST_PEPPER,
      db,
      ipInfoProvider: new FixtureIpInfoProvider(),
      nowIso: NOW_ISO
    });

    const findings = await evaluateAllEmployees({
      db,
      ruleset: loadDefaultRuleset(),
      asOfDate: '2026-12-12'
    });

    const coteFinding = findings.find(
      (f) => f.emp_hash === coteHash && f.rule_id === 'US_NY_14D_CLIFF'
    );
    expect(coteFinding?.cote_override).toBe(true);
    expect(coteFinding?.severity).toBe('DAY2_IMMEDIATE');

    const alNonMutualFinding = findings.find(
      (f) => f.emp_hash === alNonMutualHash && f.rule_id === 'US_AL_30D_MUTUALITY_CLIFF'
    );
    expect(alNonMutualFinding?.mutuality_applied).toBe(false);
    expect(alNonMutualFinding?.severity).toBe('DAY2_IMMEDIATE');

    const alMutualFinding = findings.find(
      (f) => f.emp_hash === alMutualHash && f.rule_id === 'US_AL_30D_MUTUALITY_CLIFF'
    );
    expect(alMutualFinding).toBeUndefined();

    const paFinding = findings.find(
      (f) => f.emp_hash === paRecipHash && f.reciprocity_form === 'US-PA:REV-419'
    );
    expect(paFinding).toBeDefined();

    const peFinding = findings.find(
      (f) => f.emp_hash === salesPeHash && f.rule_id === 'OECD_ART5_HOME_OFFICE_PE'
    );
    expect(peFinding?.severity).toBe('PE_EARLY_REVIEW');
    db.close();
  });

  it('7. An explicitly confirmed DISPUTED_VPN attestation clears GL.iNet travel-router false positive alert', async () => {
    const db = new SqliteNexusDatabase(':memory:');
    await db.initSchema();

    const empHash = hashEmployeeEmail(TEST_PEPPER, 'glinet@acme.example');
    await db.upsertEmployee({
      emp_hash: empHash,
      home_jur: 'US-NJ',
      employer_entity_jur: 'US-DE',
      role_class: 'STANDARD',
      notice_acked_at: '2026-01-01T00:00:00Z',
      annual_salary_usd: 180000,
      created_at: NOW_ISO,
      updated_at: NOW_ISO
    });

    // 2 days in CA triggered by a GL.iNet residential tunnel
    await runVolatileRamSieve(
      [
        { email: 'glinet@acme.example', raw_ip: '198.51.100.30', timestamp_utc: '2026-10-12T14:00:00Z', source_connector: 'okta' },
        { email: 'glinet@acme.example', raw_ip: '198.51.100.30', timestamp_utc: '2026-10-13T14:00:00Z', source_connector: 'okta' }
      ],
      {
        tenantPepper: TEST_PEPPER,
        db,
        ipInfoProvider: new FixtureIpInfoProvider(),
        nowIso: NOW_ISO
      }
    );

    const ruleset = loadDefaultRuleset();
    const initialFindings = await evaluateAllEmployees({
      db,
      ruleset,
      asOfDate: '2026-12-12'
    });
    expect(initialFindings).toHaveLength(1);

    const dispatched = await persistAndDispatchAlerts({
      db,
      findings: initialFindings,
      attestationSecret: TEST_ATTEST_SECRET,
      publicBaseUrl: 'https://nexus-watch.example.workers.dev',
      nowIso: NOW_ISO
    });
    expect(dispatched).toHaveLength(1);

    // Emulate the D1 statement and transaction API with SQLite; never call a live Worker.
    function d1Statement(sql: string, args: string[] = []) {
      return {
        bind: (...next: string[]) => d1Statement(sql, next),
        first: async () => db.raw.prepare(sql).get(...args),
        run: () => ({ meta: { changes: db.raw.prepare(sql).run(...args).changes } })
      };
    }
    const d1 = {
      prepare: d1Statement,
      batch: async (queries: Array<ReturnType<typeof d1Statement>>) =>
        db.raw.transaction(() => queries.map(query => query.run())).immediate()
    } as unknown as WorkerEnv['DB'];
    const env = { DB: d1, ATTESTATION_SECRET: TEST_ATTEST_SECRET } as WorkerEnv;
    const ctx = {} as ExecutionContext;
    const fresh = await persistAndDispatchAlerts({
      db, findings: initialFindings, attestationSecret: TEST_ATTEST_SECRET,
      publicBaseUrl: 'https://nexus-watch.example.workers.dev'
    });
    const issued = fresh[0].attestation_token;
    const url = 'https://nexus-watch.example.workers.dev/attest';
    const form = new URLSearchParams({ token: issued, action: 'DISPUTED_VPN' });

    const page = await worker.fetch(new Request(`${url}?${form}`), env, ctx);
    expect(page.status).toBe(200);
    expect(page.headers.get('cache-control')).toBe('no-store');
    expect(await page.text()).toContain('method="post"');
    expect((await db.getAlertById(fresh[0].record.alert_id))?.attestation_status).toBe('OPEN');

    const request = () => new Request(url, { method: 'POST', body: form, headers: { accept: 'application/json' } });
    const responses = await Promise.all([worker.fetch(request(), env, ctx), worker.fetch(request(), env, ctx)]);
    expect(responses.map(response => response.status).sort()).toEqual([200, 409]);
    const cbRes = await responses.find(response => response.ok)!.json() as { ok: boolean; presence_rows_updated: number };
    expect(cbRes.ok).toBe(true);
    expect(cbRes.presence_rows_updated).toBe(2);

    const alertAfter = await db.getAlertById(dispatched[0].record.alert_id);
    expect(alertAfter?.attestation_status).toBe('DISPUTED_VPN');

    // Re-evaluating now yields 0 findings because presence rows are marked DISPUTED_VPN
    const afterFindings = await evaluateAllEmployees({
      db,
      ruleset,
      asOfDate: '2026-12-12'
    });
    expect(afterFindings).toHaveLength(0);
    db.close();
  });

  it('8. Verifies late-2026 connector catches (Okta isProxy/until, Google login+token, Entra v1+beta, CF Access 12h overlap, Tailscale excluded)', async () => {
    expect(EXCLUDED_CONNECTORS).toContain('tailscale_network_flow_logs');

    // Okta pre-lookup proxy drop + until cursor
    const oktaParsed = parseOktaLogEntries([
      {
        published: '2026-12-12T10:00:00Z',
        actor: { alternateId: 'a@acme.example' },
        client: { ipAddress: '198.51.100.10' },
        securityContext: { isProxy: true }
      },
      {
        published: '2026-12-12T10:05:00Z',
        actor: { alternateId: 'a@acme.example' },
        client: { ipAddress: '198.51.100.10' },
        securityContext: { isProxy: false }
      }
    ]);
    expect(oktaParsed.droppedPreLookupProxies).toBe(1);
    expect(oktaParsed.events).toHaveLength(1);

    const calledUrls: string[] = [];
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calledUrls.push(url);
      if (url.includes('/api/v1/logs')) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      if (url.includes('admin.googleapis.com')) {
        return new Response(JSON.stringify({ items: [] }), { status: 200 });
      }
      if (url.includes('graph.microsoft.com')) {
        return new Response(JSON.stringify({ value: [] }), { status: 200 });
      }
      return new Response(JSON.stringify({ success: true, result: [] }), { status: 200 });
    };

    const opts = {
      sinceIso: '2026-12-12T00:00:00.000Z',
      untilIso: '2026-12-12T12:00:00.000Z',
      fetchImpl: mockFetch
    };

    await pollOktaLogs({ orgUrl: 'https://acme.okta.com', apiToken: 'tok' }, opts);
    await pollGoogleWorkspaceLogs({ accessToken: 'gtok' }, opts);
    await pollEntraIdLogs({ accessToken: 'etok' }, opts);
    await pollCloudflareAccessLogs({ accountId: 'acc123', apiToken: 'ctok' }, opts);

    expect(calledUrls.some((u) => u.includes('/api/v1/logs') && u.includes('until='))).toBe(true);
    expect(calledUrls.some((u) => u.includes('/applications/login'))).toBe(true);
    expect(calledUrls.some((u) => u.includes('/applications/token'))).toBe(true);
    expect(calledUrls.some((u) => u.includes('/v1.0/auditLogs/signIns'))).toBe(true);
    expect(
      calledUrls.some((u) => u.includes('/beta/auditLogs/signIns') && u.includes('noninteractiveUser'))
    ).toBe(true);
    expect(
      calledUrls.some(
        (u) =>
          u.includes('/access/logs/access_requests') &&
          u.includes('non_identity=false') &&
          u.includes('2026-12-11T12%3A00%3A00.000Z')
      )
    ).toBe(true);
  });
});
