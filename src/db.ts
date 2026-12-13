import Database from 'better-sqlite3';
import { readFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { D1Database } from '@cloudflare/workers-types';
import type {
  AlertAuditRecord,
  AttestationDecision,
  DailyPresenceRecord,
  EmployeeRecord,
  PresenceStatus
} from './types.js';

const IPV4_PATTERN = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const IPV6_PATTERN = /\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b/;

/**
 * Runtime Zero-IP-Persistence Tripwire.
 * Throws immediately if any serialized persistence value accidentally contains an IP address.
 */
export function assertZeroIpPayload(serialized: string, context: string): void {
  if (IPV4_PATTERN.test(serialized) || IPV6_PATTERN.test(serialized)) {
    throw new Error(
      `ZERO_IP_PERSISTENCE_VIOLATION in ${context}: raw IP address detected before storage`
    );
  }
}

export interface NexusDatabase {
  initSchema(): Promise<void>;
  upsertEmployee(employee: EmployeeRecord): Promise<void>;
  getAckedEmployee(empHash: string): Promise<EmployeeRecord | null>;
  listAckedEmployees(): Promise<EmployeeRecord[]>;
  upsertDailyPresence(record: DailyPresenceRecord): Promise<void>;
  updatePresenceStatus(
    empHash: string,
    utcDate: string,
    regionIso: string,
    status: PresenceStatus
  ): Promise<void>;
  updatePresenceStatusForJurisdiction(
    empHash: string,
    jurisdiction: string,
    status: PresenceStatus
  ): Promise<number>;
  getDailyPresenceForEmployee(
    empHash: string,
    sinceDate?: string,
    untilDate?: string
  ): Promise<DailyPresenceRecord[]>;
  getAllDailyPresence(year?: number): Promise<DailyPresenceRecord[]>;
  upsertAlert(alert: AlertAuditRecord): Promise<void>;
  getAlertById(alertId: string): Promise<AlertAuditRecord | null>;
  listAlerts(status?: string): Promise<AlertAuditRecord[]>;
  recordAlertAttestation(
    alert: AlertAuditRecord,
    tokenHash: string,
    decision: AttestationDecision,
    attestedAt: string
  ): Promise<{ accepted: boolean; updatedRows: number }>;
  close?(): void;
}


// Both updates run in the same database transaction. The presence rows may
// change only while this exact issued token still owns an OPEN alert.
const OPEN_ATTESTATION = "alert_id = ? AND emp_hash = ? AND jurisdiction = ? AND attestation_token_hash = ? AND attestation_status = 'OPEN'";
const APPLY_PRESENCE = `UPDATE daily_presence SET status = ?
  WHERE emp_hash = ? AND (region_iso = ? OR country_iso = ?)
  AND EXISTS (SELECT 1 FROM alerts_audit WHERE ${OPEN_ATTESTATION})`;
const APPLY_ALERT = `UPDATE alerts_audit SET attestation_status = ?, attested_at = ?
  WHERE ${OPEN_ATTESTATION}`;

export function loadInitialMigrationSql(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(here, '../migrations/0001_initial_schema.sql'),
    resolve(process.cwd(), 'migrations/0001_initial_schema.sql')
  ];
  for (const p of candidates) {
    try {
      return readFileSync(p, 'utf-8');
    } catch {
      // continue
    }
  }
  throw new Error('Could not locate migrations/0001_initial_schema.sql');
}

/**
 * Local Node / CLI / Vitest SQLite implementation backed by better-sqlite3.
 */
export class SqliteNexusDatabase implements NexusDatabase {
  public readonly raw: Database.Database;

  constructor(filename: string = ':memory:') {
    this.raw = new Database(filename);
    this.raw.pragma('journal_mode = WAL');
    this.raw.pragma('foreign_keys = ON');
  }

  async initSchema(): Promise<void> {
    const sql = loadInitialMigrationSql();
    this.raw.exec(sql);
  }

  async upsertEmployee(employee: EmployeeRecord): Promise<void> {
    assertZeroIpPayload(JSON.stringify(employee), 'employees');
    const stmt = this.raw.prepare(`
      INSERT INTO employees (
        emp_hash, home_jur, employer_entity_jur, role_class,
        notice_acked_at, annual_salary_usd, created_at, updated_at
      ) VALUES (
        @emp_hash, @home_jur, @employer_entity_jur, @role_class,
        @notice_acked_at, @annual_salary_usd, @created_at, @updated_at
      )
      ON CONFLICT(emp_hash) DO UPDATE SET
        home_jur = excluded.home_jur,
        employer_entity_jur = excluded.employer_entity_jur,
        role_class = excluded.role_class,
        notice_acked_at = excluded.notice_acked_at,
        annual_salary_usd = excluded.annual_salary_usd,
        updated_at = excluded.updated_at
    `);
    stmt.run(employee);
  }

  async getAckedEmployee(empHash: string): Promise<EmployeeRecord | null> {
    const row = this.raw
      .prepare(
        `SELECT * FROM employees WHERE emp_hash = ? AND notice_acked_at IS NOT NULL`
      )
      .get(empHash) as EmployeeRecord | undefined;
    return row ?? null;
  }

  async listAckedEmployees(): Promise<EmployeeRecord[]> {
    return this.raw
      .prepare(
        `SELECT * FROM employees WHERE notice_acked_at IS NOT NULL ORDER BY emp_hash ASC`
      )
      .all() as EmployeeRecord[];
  }

  async upsertDailyPresence(record: DailyPresenceRecord): Promise<void> {
    assertZeroIpPayload(JSON.stringify(record), 'daily_presence');
    const stmt = this.raw.prepare(`
      INSERT INTO daily_presence (
        emp_hash, utc_date, country_iso, region_iso, status,
        source_connector, asn_class, created_at
      ) VALUES (
        @emp_hash, @utc_date, @country_iso, @region_iso, @status,
        @source_connector, @asn_class, @created_at
      )
      ON CONFLICT(emp_hash, utc_date, region_iso) DO UPDATE SET
        status = CASE
          WHEN daily_presence.status IN ('DISPUTED_VPN', 'PERSONAL_LEAVE') THEN daily_presence.status
          WHEN daily_presence.status = 'WORKDAY_CONFIRMED' AND excluded.status = 'PENDING_DAY1' THEN 'WORKDAY_CONFIRMED'
          ELSE excluded.status
        END,
        asn_class = excluded.asn_class
    `);
    stmt.run(record);
  }

  async updatePresenceStatus(
    empHash: string,
    utcDate: string,
    regionIso: string,
    status: PresenceStatus
  ): Promise<void> {
    this.raw
      .prepare(
        `UPDATE daily_presence SET status = ? WHERE emp_hash = ? AND utc_date = ? AND region_iso = ?`
      )
      .run(status, empHash, utcDate, regionIso);
  }

  async updatePresenceStatusForJurisdiction(
    empHash: string,
    jurisdiction: string,
    status: PresenceStatus
  ): Promise<number> {
    const res = this.raw
      .prepare(
        `UPDATE daily_presence
         SET status = ?
         WHERE emp_hash = ? AND (region_iso = ? OR country_iso = ?)`
      )
      .run(status, empHash, jurisdiction, jurisdiction);
    return res.changes;
  }

  async getDailyPresenceForEmployee(
    empHash: string,
    sinceDate?: string,
    untilDate?: string
  ): Promise<DailyPresenceRecord[]> {
    if (sinceDate && untilDate) {
      return this.raw
        .prepare(
          `SELECT * FROM daily_presence
           WHERE emp_hash = ? AND utc_date >= ? AND utc_date <= ?
           ORDER BY utc_date ASC`
        )
        .all(empHash, sinceDate, untilDate) as DailyPresenceRecord[];
    }
    if (sinceDate) {
      return this.raw
        .prepare(
          `SELECT * FROM daily_presence
           WHERE emp_hash = ? AND utc_date >= ?
           ORDER BY utc_date ASC`
        )
        .all(empHash, sinceDate) as DailyPresenceRecord[];
    }
    return this.raw
      .prepare(
        `SELECT * FROM daily_presence WHERE emp_hash = ? ORDER BY utc_date ASC`
      )
      .all(empHash) as DailyPresenceRecord[];
  }

  async getAllDailyPresence(year?: number): Promise<DailyPresenceRecord[]> {
    if (year) {
      return this.raw
        .prepare(
          `SELECT * FROM daily_presence
           WHERE utc_date >= ? AND utc_date <= ?
           ORDER BY emp_hash ASC, utc_date ASC`
        )
        .all(`${year}-01-01`, `${year}-12-31`) as DailyPresenceRecord[];
    }
    return this.raw
      .prepare(`SELECT * FROM daily_presence ORDER BY emp_hash ASC, utc_date ASC`)
      .all() as DailyPresenceRecord[];
  }

  async upsertAlert(alert: AlertAuditRecord): Promise<void> {
    assertZeroIpPayload(JSON.stringify(alert), 'alerts_audit');
    this.raw
      .prepare(`
        INSERT INTO alerts_audit (
          alert_id, emp_hash, rule_id, jurisdiction, severity,
          days_counted, threshold_days, window_type, triggered_at,
          attestation_token_hash, attestation_status, attested_at, payload_json
        ) VALUES (
          @alert_id, @emp_hash, @rule_id, @jurisdiction, @severity,
          @days_counted, @threshold_days, @window_type, @triggered_at,
          @attestation_token_hash, @attestation_status, @attested_at, @payload_json
        )
        ON CONFLICT(alert_id) DO UPDATE SET
          severity = excluded.severity,
          days_counted = excluded.days_counted,
          threshold_days = excluded.threshold_days,
          triggered_at = excluded.triggered_at,
          attestation_token_hash = CASE WHEN alerts_audit.attestation_status = 'OPEN'
            THEN excluded.attestation_token_hash ELSE alerts_audit.attestation_token_hash END,
          payload_json = excluded.payload_json
      `)
      .run(alert);
  }

  async getAlertById(alertId: string): Promise<AlertAuditRecord | null> {
    const row = this.raw
      .prepare(`SELECT * FROM alerts_audit WHERE alert_id = ?`)
      .get(alertId) as AlertAuditRecord | undefined;
    return row ?? null;
  }

  async listAlerts(status?: string): Promise<AlertAuditRecord[]> {
    if (status) {
      return this.raw
        .prepare(
          `SELECT * FROM alerts_audit WHERE attestation_status = ? ORDER BY triggered_at DESC`
        )
        .all(status) as AlertAuditRecord[];
    }
    return this.raw
      .prepare(`SELECT * FROM alerts_audit ORDER BY triggered_at DESC`)
      .all() as AlertAuditRecord[];
  }

  async recordAlertAttestation(
    alert: AlertAuditRecord,
    tokenHash: string,
    decision: AttestationDecision,
    attestedAt: string
  ): Promise<{ accepted: boolean; updatedRows: number }> {
    const key = [alert.alert_id, alert.emp_hash, alert.jurisdiction, tokenHash];
    return this.raw.transaction(() => {
      const updatedRows = decision === 'CONFIRM' ? 0 :
        this.raw.prepare(APPLY_PRESENCE)
          .run(decision, alert.emp_hash, alert.jurisdiction, alert.jurisdiction, ...key).changes;
      const accepted = this.raw.prepare(APPLY_ALERT).run(decision, attestedAt, ...key).changes === 1;
      return { accepted, updatedRows };
    }).immediate();
  }

  close(): void {
    this.raw.close();
  }
}

/**
 * Cloudflare Workers D1 implementation.
 */
export class D1NexusDatabase implements NexusDatabase {
  constructor(private readonly d1: D1Database) {}

  async initSchema(): Promise<void> {
    // Migrations are applied via wrangler d1 migrations apply in Cloudflare Workers.
  }

  async upsertEmployee(employee: EmployeeRecord): Promise<void> {
    assertZeroIpPayload(JSON.stringify(employee), 'employees');
    await this.d1
      .prepare(`
        INSERT INTO employees (
          emp_hash, home_jur, employer_entity_jur, role_class,
          notice_acked_at, annual_salary_usd, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(emp_hash) DO UPDATE SET
          home_jur = excluded.home_jur,
          employer_entity_jur = excluded.employer_entity_jur,
          role_class = excluded.role_class,
          notice_acked_at = excluded.notice_acked_at,
          annual_salary_usd = excluded.annual_salary_usd,
          updated_at = excluded.updated_at
      `)
      .bind(
        employee.emp_hash,
        employee.home_jur,
        employee.employer_entity_jur,
        employee.role_class,
        employee.notice_acked_at,
        employee.annual_salary_usd,
        employee.created_at,
        employee.updated_at
      )
      .run();
  }

  async getAckedEmployee(empHash: string): Promise<EmployeeRecord | null> {
    const res = await this.d1
      .prepare(
        `SELECT * FROM employees WHERE emp_hash = ? AND notice_acked_at IS NOT NULL`
      )
      .bind(empHash)
      .first<EmployeeRecord>();
    return res ?? null;
  }

  async listAckedEmployees(): Promise<EmployeeRecord[]> {
    const res = await this.d1
      .prepare(
        `SELECT * FROM employees WHERE notice_acked_at IS NOT NULL ORDER BY emp_hash ASC`
      )
      .all<EmployeeRecord>();
    return res.results;
  }

  async upsertDailyPresence(record: DailyPresenceRecord): Promise<void> {
    assertZeroIpPayload(JSON.stringify(record), 'daily_presence');
    await this.d1
      .prepare(`
        INSERT INTO daily_presence (
          emp_hash, utc_date, country_iso, region_iso, status,
          source_connector, asn_class, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(emp_hash, utc_date, region_iso) DO UPDATE SET
          status = CASE
            WHEN daily_presence.status IN ('DISPUTED_VPN', 'PERSONAL_LEAVE') THEN daily_presence.status
            WHEN daily_presence.status = 'WORKDAY_CONFIRMED' AND excluded.status = 'PENDING_DAY1' THEN 'WORKDAY_CONFIRMED'
            ELSE excluded.status
          END,
          asn_class = excluded.asn_class
      `)
      .bind(
        record.emp_hash,
        record.utc_date,
        record.country_iso,
        record.region_iso,
        record.status,
        record.source_connector,
        record.asn_class,
        record.created_at
      )
      .run();
  }

  async updatePresenceStatus(
    empHash: string,
    utcDate: string,
    regionIso: string,
    status: PresenceStatus
  ): Promise<void> {
    await this.d1
      .prepare(
        `UPDATE daily_presence SET status = ? WHERE emp_hash = ? AND utc_date = ? AND region_iso = ?`
      )
      .bind(status, empHash, utcDate, regionIso)
      .run();
  }

  async updatePresenceStatusForJurisdiction(
    empHash: string,
    jurisdiction: string,
    status: PresenceStatus
  ): Promise<number> {
    const res = await this.d1
      .prepare(
        `UPDATE daily_presence
         SET status = ?
         WHERE emp_hash = ? AND (region_iso = ? OR country_iso = ?)`
      )
      .bind(status, empHash, jurisdiction, jurisdiction)
      .run();
    return res.meta?.changes ?? 0;
  }

  async getDailyPresenceForEmployee(
    empHash: string,
    sinceDate?: string,
    untilDate?: string
  ): Promise<DailyPresenceRecord[]> {
    if (sinceDate && untilDate) {
      const res = await this.d1
        .prepare(
          `SELECT * FROM daily_presence
           WHERE emp_hash = ? AND utc_date >= ? AND utc_date <= ?
           ORDER BY utc_date ASC`
        )
        .bind(empHash, sinceDate, untilDate)
        .all<DailyPresenceRecord>();
      return res.results;
    }
    if (sinceDate) {
      const res = await this.d1
        .prepare(
          `SELECT * FROM daily_presence
           WHERE emp_hash = ? AND utc_date >= ?
           ORDER BY utc_date ASC`
        )
        .bind(empHash, sinceDate)
        .all<DailyPresenceRecord>();
      return res.results;
    }
    const res = await this.d1
      .prepare(
        `SELECT * FROM daily_presence WHERE emp_hash = ? ORDER BY utc_date ASC`
      )
      .bind(empHash)
      .all<DailyPresenceRecord>();
    return res.results;
  }

  async getAllDailyPresence(year?: number): Promise<DailyPresenceRecord[]> {
    if (year) {
      const res = await this.d1
        .prepare(
          `SELECT * FROM daily_presence
           WHERE utc_date >= ? AND utc_date <= ?
           ORDER BY emp_hash ASC, utc_date ASC`
        )
        .bind(`${year}-01-01`, `${year}-12-31`)
        .all<DailyPresenceRecord>();
      return res.results;
    }
    const res = await this.d1
      .prepare(`SELECT * FROM daily_presence ORDER BY emp_hash ASC, utc_date ASC`)
      .all<DailyPresenceRecord>();
    return res.results;
  }

  async upsertAlert(alert: AlertAuditRecord): Promise<void> {
    assertZeroIpPayload(JSON.stringify(alert), 'alerts_audit');
    await this.d1
      .prepare(`
        INSERT INTO alerts_audit (
          alert_id, emp_hash, rule_id, jurisdiction, severity,
          days_counted, threshold_days, window_type, triggered_at,
          attestation_token_hash, attestation_status, attested_at, payload_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(alert_id) DO UPDATE SET
          severity = excluded.severity,
          days_counted = excluded.days_counted,
          threshold_days = excluded.threshold_days,
          triggered_at = excluded.triggered_at,
          attestation_token_hash = CASE WHEN alerts_audit.attestation_status = 'OPEN'
            THEN excluded.attestation_token_hash ELSE alerts_audit.attestation_token_hash END,
          payload_json = excluded.payload_json
      `)
      .bind(
        alert.alert_id,
        alert.emp_hash,
        alert.rule_id,
        alert.jurisdiction,
        alert.severity,
        alert.days_counted,
        alert.threshold_days,
        alert.window_type,
        alert.triggered_at,
        alert.attestation_token_hash,
        alert.attestation_status,
        alert.attested_at,
        alert.payload_json
      )
      .run();
  }

  async getAlertById(alertId: string): Promise<AlertAuditRecord | null> {
    const res = await this.d1
      .prepare(`SELECT * FROM alerts_audit WHERE alert_id = ?`)
      .bind(alertId)
      .first<AlertAuditRecord>();
    return res ?? null;
  }

  async listAlerts(status?: string): Promise<AlertAuditRecord[]> {
    if (status) {
      const res = await this.d1
        .prepare(
          `SELECT * FROM alerts_audit WHERE attestation_status = ? ORDER BY triggered_at DESC`
        )
        .bind(status)
        .all<AlertAuditRecord>();
      return res.results;
    }
    const res = await this.d1
      .prepare(`SELECT * FROM alerts_audit ORDER BY triggered_at DESC`)
      .all<AlertAuditRecord>();
    return res.results;
  }

  async recordAlertAttestation(
    alert: AlertAuditRecord,
    tokenHash: string,
    decision: AttestationDecision,
    attestedAt: string
  ): Promise<{ accepted: boolean; updatedRows: number }> {
    const key = [alert.alert_id, alert.emp_hash, alert.jurisdiction, tokenHash];
    const queries = [];
    if (decision !== 'CONFIRM') {
      queries.push(this.d1.prepare(APPLY_PRESENCE)
        .bind(decision, alert.emp_hash, alert.jurisdiction, alert.jurisdiction, ...key));
    }
    queries.push(this.d1.prepare(APPLY_ALERT).bind(decision, attestedAt, ...key));
    const results = await this.d1.batch(queries);
    return {
      accepted: results.at(-1)?.meta?.changes === 1,
      updatedRows: decision === 'CONFIRM' ? 0 : results[0]?.meta?.changes ?? 0
    };
  }
}
