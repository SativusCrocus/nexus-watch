import {
  isValidAttestationDecision,
  sha256Hex,
  signAttestationToken,
  verifyAttestationToken
} from './crypto.js';
import type { NexusDatabase } from './db.js';
import { findingToAlertAuditRecord, type EvaluatedFinding } from './evaluator.js';
import type { AlertAuditRecord, AttestationDecision } from './types.js';

export interface AlertDispatchOptions {
  db: NexusDatabase;
  findings: EvaluatedFinding[];
  attestationSecret: string;
  publicBaseUrl: string;
  webhookUrl?: string;
  fetchImpl?: typeof fetch;
  nowIso?: string;
  tokenTtlSeconds?: number;
}

export interface SlackWebhookPayload {
  text: string;
  alert_id: string;
  emp_hash_prefix: string;
  rule_id: string;
  jurisdiction: string;
  severity: string;
  days_counted: number;
  threshold_days: number;
  attestation_links: {
    confirm: string;
    personal_leave: string;
    disputed_vpn: string;
  };
  blocks: Array<Record<string, unknown>>;
}

export interface DispatchedAlertResult {
  record: AlertAuditRecord;
  attestation_token: string;
  webhook_payload: SlackWebhookPayload;
  webhook_delivered: boolean;
}

export function buildSlackWebhookPayload(
  finding: EvaluatedFinding,
  publicBaseUrl: string,
  signedToken: string
): SlackWebhookPayload {
  const base = publicBaseUrl.replace(/\/+$/, '');
  const encToken = encodeURIComponent(signedToken);
  const confirmUrl = `${base}/attest?token=${encToken}&action=CONFIRM`;
  const personalLeaveUrl = `${base}/attest?token=${encToken}&action=PERSONAL_LEAVE`;
  const disputedVpnUrl = `${base}/attest?token=${encToken}&action=DISPUTED_VPN`;
  const empPrefix = finding.emp_hash.slice(0, 10);

  const summary = `[nexus-watch] ${finding.severity} | ${finding.rule_id} (${finding.jurisdiction}) | emp:${empPrefix} | ${finding.days_counted}/${finding.threshold_days} days`;

  return {
    text: summary,
    alert_id: finding.alert_id,
    emp_hash_prefix: empPrefix,
    rule_id: finding.rule_id,
    jurisdiction: finding.jurisdiction,
    severity: finding.severity,
    days_counted: finding.days_counted,
    threshold_days: finding.threshold_days,
    attestation_links: {
      confirm: confirmUrl,
      personal_leave: personalLeaveUrl,
      disputed_vpn: disputedVpnUrl
    },
    blocks: [
      {
        type: 'header',
        text: {
          type: 'plain_text',
          text: `nexus-watch: ${finding.severity} (${finding.jurisdiction})`
        }
      },
      {
        type: 'section',
        fields: [
          { type: 'mrkdwn', text: `*Rule:*\n\`${finding.rule_id}\`` },
          { type: 'mrkdwn', text: `*Employee Hash:*\n\`${empPrefix}…\`` },
          {
            type: 'mrkdwn',
            text: `*Counted / Threshold:*\n${finding.days_counted} / ${finding.threshold_days} (${finding.window_type})`
          },
          { type: 'mrkdwn', text: `*Statutory Ref:*\n${finding.statutory_ref}` }
        ]
      },
      {
        type: 'section',
        text: {
          type: 'mrkdwn',
          text: `*Guidance:* ${finding.action_guidance}`
        }
      },
      {
        type: 'actions',
        elements: [
          {
            type: 'button',
            text: { type: 'plain_text', text: 'Confirm Work Location' },
            style: 'primary',
            url: confirmUrl
          },
          {
            type: 'button',
            text: { type: 'plain_text', text: 'Personal Leave / PTO' },
            url: personalLeaveUrl
          },
          {
            type: 'button',
            text: { type: 'plain_text', text: 'Disputed VPN / Travel Router' },
            style: 'danger',
            url: disputedVpnUrl
          }
        ]
      }
    ]
  };
}

/**
 * Persists alerts to alerts_audit (strictly Zero-IP) and optionally delivers Slack/Webhook JSON.
 */
export async function persistAndDispatchAlerts(
  options: AlertDispatchOptions
): Promise<DispatchedAlertResult[]> {
  const nowIso = options.nowIso ?? new Date().toISOString();
  const nowEpoch = Math.floor(Date.parse(nowIso) / 1000);
  const ttl = options.tokenTtlSeconds ?? 14 * 86_400; // 14 days
  const fetchFn = options.fetchImpl ?? fetch;

  const results: DispatchedAlertResult[] = [];

  for (const finding of options.findings) {
    const existing = await options.db.getAlertById(finding.alert_id);
    if (existing && existing.attestation_status !== 'OPEN') continue;

    const mintToken = (issuedAt: string) => signAttestationToken(options.attestationSecret, {
      alert_id: finding.alert_id,
      emp_hash: finding.emp_hash,
      jurisdiction: finding.jurisdiction,
      exp: Math.floor(Date.parse(issuedAt) / 1000) + ttl
    });

    // Periodic reminders must not revoke a link that is still valid.
    let issuedAt = nowIso;
    let token = mintToken(issuedAt);
    if (existing && Math.floor(Date.parse(existing.triggered_at) / 1000) + ttl > nowEpoch) {
      const oldToken = mintToken(existing.triggered_at);
      if (sha256Hex(oldToken) === existing.attestation_token_hash) {
        issuedAt = existing.triggered_at;
        token = oldToken;
      }
    }

    const record = findingToAlertAuditRecord(finding, sha256Hex(token), issuedAt);
    await options.db.upsertAlert(record);

    const webhookPayload = buildSlackWebhookPayload(
      finding,
      options.publicBaseUrl,
      token
    );

    let delivered = false;
    if (options.webhookUrl) {
      const res = await fetchFn(options.webhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(webhookPayload)
      });
      delivered = res.ok;
    }

    results.push({
      record,
      attestation_token: token,
      webhook_payload: webhookPayload,
      webhook_delivered: delivered
    });
  }

  return results;
}

export interface AttestationCallbackResult {
  ok: boolean;
  status_code: number;
  message: string;
  alert_id?: string;
  decision?: AttestationDecision;
  presence_rows_updated?: number;
}

type AttestationCheck =
  | { valid: false; result: AttestationCallbackResult }
  | { valid: true; alert: AlertAuditRecord; decision: AttestationDecision; tokenHash: string };

async function checkAttestation(
  db: NexusDatabase,
  secret: string,
  token: string,
  action: string,
  nowIso: string
): Promise<AttestationCheck> {
  if (!isValidAttestationDecision(action)) {
    return { valid: false, result: { ok: false, status_code: 400, message: 'Invalid attestation decision.' } };
  }
  const payload = secret && token.length <= 2048
    ? verifyAttestationToken(secret, token, Math.floor(Date.parse(nowIso) / 1000))
    : null;
  if (!payload) {
    return { valid: false, result: { ok: false, status_code: 401, message: 'Invalid or expired attestation link.' } };
  }
  const alert = await db.getAlertById(payload.alert_id);
  const tokenHash = sha256Hex(token);
  if (!alert || alert.emp_hash !== payload.emp_hash || alert.jurisdiction !== payload.jurisdiction ||
      alert.attestation_token_hash !== tokenHash) {
    return { valid: false, result: { ok: false, status_code: 401, message: 'This attestation link is no longer valid.' } };
  }
  if (alert.attestation_status !== 'OPEN') {
    return { valid: false, result: alreadyRecorded() };
  }
  return { valid: true, alert, decision: action, tokenHash };
}

function alreadyRecorded(): AttestationCallbackResult {
  return { ok: false, status_code: 409, message: 'This attestation is closed. No changes were made.' };
}

/** Validate an attestation link without writing any records. */
export async function previewAttestation(
  db: NexusDatabase,
  secret: string,
  token: string,
  action: string,
  nowIso: string = new Date().toISOString()
): Promise<AttestationCallbackResult> {
  const checked = await checkAttestation(db, secret, token, action, nowIso);
  return checked.valid
    ? { ok: true, status_code: 200, message: 'Check your selection and submit to record it.', decision: checked.decision }
    : checked.result;
}

/** Record an explicitly submitted decision at most once. */
export async function handleAttestationCallback(
  db: NexusDatabase,
  secret: string,
  token: string,
  action: string,
  nowIso: string = new Date().toISOString()
): Promise<AttestationCallbackResult> {
  const checked = await checkAttestation(db, secret, token, action, nowIso);
  if (!checked.valid) return checked.result;

  const { alert, decision, tokenHash } = checked;
  const committed = await db.recordAlertAttestation(alert, tokenHash, decision, nowIso);
  if (!committed.accepted) return alreadyRecorded();
  return {
    ok: true,
    status_code: 200,
    message: `Attestation recorded as ${decision}.`,
    alert_id: alert.alert_id,
    decision,
    presence_rows_updated: committed.updatedRows
  };
}

export interface CpaWorkpaperRow {
  emp_hash: string;
  home_jur: string;
  employer_entity_jur: string;
  role_class: string;
  jurisdiction: string;
  confirmed_workdays: number;
  interpolated_presence_days: number;
  total_tax_presence_days: number;
  disputed_vpn_days: number;
  personal_leave_days: number;
  pending_day1_suppressed: number;
  open_alerts: string;
}

export async function generateCpaWorkpaper(
  db: NexusDatabase,
  year: number
): Promise<CpaWorkpaperRow[]> {
  const employees = await db.listAckedEmployees();
  const empMap = new Map(employees.map((e) => [e.emp_hash, e]));
  const presence = await db.getAllDailyPresence(year);
  const alerts = await db.listAlerts();

  const grouped = new Map<string, CpaWorkpaperRow>();

  for (const row of presence) {
    const emp = empMap.get(row.emp_hash);
    if (!emp) continue;
    const key = `${row.emp_hash}|${row.region_iso}`;
    let entry = grouped.get(key);
    if (!entry) {
      entry = {
        emp_hash: row.emp_hash,
        home_jur: emp.home_jur,
        employer_entity_jur: emp.employer_entity_jur,
        role_class: emp.role_class,
        jurisdiction: row.region_iso,
        confirmed_workdays: 0,
        interpolated_presence_days: 0,
        total_tax_presence_days: 0,
        disputed_vpn_days: 0,
        personal_leave_days: 0,
        pending_day1_suppressed: 0,
        open_alerts: ''
      };
      grouped.set(key, entry);
    }

    if (row.status === 'WORKDAY_CONFIRMED') {
      entry.confirmed_workdays += 1;
      entry.total_tax_presence_days += 1;
    } else if (row.status === 'INTERPOLATED_PRESENCE') {
      entry.interpolated_presence_days += 1;
      entry.total_tax_presence_days += 1;
    } else if (row.status === 'DISPUTED_VPN') {
      entry.disputed_vpn_days += 1;
    } else if (row.status === 'PERSONAL_LEAVE') {
      entry.personal_leave_days += 1;
    } else if (row.status === 'PENDING_DAY1') {
      entry.pending_day1_suppressed += 1;
    }
  }

  for (const entry of grouped.values()) {
    const matchingAlerts = alerts
      .filter(
        (a) =>
          a.emp_hash === entry.emp_hash &&
          a.jurisdiction === entry.jurisdiction &&
          a.attestation_status === 'OPEN'
      )
      .map((a) => `${a.rule_id}:${a.severity}`);
    entry.open_alerts = matchingAlerts.join(';');
  }

  return Array.from(grouped.values()).sort((a, b) =>
    a.emp_hash === b.emp_hash
      ? a.jurisdiction.localeCompare(b.jurisdiction)
      : a.emp_hash.localeCompare(b.emp_hash)
  );
}

export function formatCpaWorkpaperCsv(rows: CpaWorkpaperRow[]): string {
  const headers = [
    'emp_hash',
    'home_jur',
    'employer_entity_jur',
    'role_class',
    'jurisdiction',
    'confirmed_workdays',
    'interpolated_presence_days',
    'total_tax_presence_days',
    'disputed_vpn_days',
    'personal_leave_days',
    'pending_day1_suppressed',
    'open_alerts'
  ];
  const lines = [headers.join(',')];
  for (const r of rows) {
    lines.push(
      [
        r.emp_hash,
        r.home_jur,
        r.employer_entity_jur,
        r.role_class,
        r.jurisdiction,
        r.confirmed_workdays,
        r.interpolated_presence_days,
        r.total_tax_presence_days,
        r.disputed_vpn_days,
        r.personal_leave_days,
        r.pending_day1_suppressed,
        `"${r.open_alerts.replace(/"/g, '""')}"`
      ].join(',')
    );
  }
  return lines.join('\n') + '\n';
}
