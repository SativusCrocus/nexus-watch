import { sha256Hex } from './crypto.js';
import type { NexusDatabase } from './db.js';
import { findReciprocityExemption, type Ruleset, type StatutoryRule } from './rules.js';
import type {
  AlertAuditRecord,
  AlertSeverity,
  DailyPresenceRecord,
  EmployeeRecord,
  WindowType
} from './types.js';

export interface EvaluatedFinding {
  alert_id: string;
  emp_hash: string;
  rule_id: string;
  rule_name: string;
  jurisdiction: string;
  severity: AlertSeverity;
  days_counted: number;
  threshold_days: number;
  window_type: WindowType;
  statutory_ref: string;
  action_guidance: string;
  reciprocity_form?: string;
  cote_override?: boolean;
  mutuality_applied?: boolean;
  sunset_note?: string;
  estimated_ca_wages_usd?: number;
  franchise_tax_usd?: number;
}

export interface EvaluateOptions {
  db: NexusDatabase;
  ruleset: Ruleset;
  asOfDate?: string; // YYYY-MM-DD, defaults to today UTC
  nowIso?: string;
}

function minusDays(dateStr: string, days: number): string {
  const d = new Date(`${dateStr}T00:00:00.000Z`);
  d.setUTCDate(d.getUTCDate() - days);
  return d.toISOString().slice(0, 10);
}

function makeAlertId(
  empHash: string,
  ruleId: string,
  jurisdiction: string,
  yearTag: string
): string {
  return `alrt_${sha256Hex(`${empHash}|${ruleId}|${jurisdiction}|${yearTag}`).slice(0, 16)}`;
}

function getCountry(jur: string): string {
  return jur.split('-')[0].toUpperCase();
}

function isCountableWorkday(r: DailyPresenceRecord): boolean {
  return r.status === 'WORKDAY_CONFIRMED';
}

function isCountableTreatyPresence(r: DailyPresenceRecord): boolean {
  return r.status === 'WORKDAY_CONFIRMED' || r.status === 'INTERPOLATED_PRESENCE';
}

function findRule(ruleset: Ruleset, ruleId: string): StatutoryRule | undefined {
  return ruleset.rules.find((r) => r.rule_id === ruleId);
}

/**
 * Evaluates all notice-acknowledged employees' daily_presence records against rules.v2026-12.json.
 * Excludes PENDING_DAY1, PERSONAL_LEAVE, and DISPUTED_VPN from tax/withholding counters.
 */
export async function evaluateAllEmployees(
  options: EvaluateOptions
): Promise<EvaluatedFinding[]> {
  const nowIso = options.nowIso ?? new Date().toISOString();
  const asOfDate = options.asOfDate ?? nowIso.slice(0, 10);
  const currentYear = asOfDate.slice(0, 4);
  const yearStart = `${currentYear}-01-01`;
  const rolling365Start = minusDays(asOfDate, 364);

  const employees = await options.db.listAckedEmployees();
  const findings: EvaluatedFinding[] = [];

  for (const emp of employees) {
    const records = await options.db.getDailyPresenceForEmployee(
      emp.emp_hash,
      rolling365Start,
      asOfDate
    );
    const empFindings = evaluateSingleEmployee(
      emp,
      records,
      options.ruleset,
      yearStart,
      currentYear
    );
    findings.push(...empFindings);
  }

  return findings;
}

export function evaluateSingleEmployee(
  emp: EmployeeRecord,
  records: DailyPresenceRecord[],
  ruleset: Ruleset,
  yearStart: string,
  currentYear: string
): EvaluatedFinding[] {
  const findings: EvaluatedFinding[] = [];
  const homeCountry = getCountry(emp.home_jur);
  const employerCountry = getCountry(emp.employer_entity_jur);

  // Partition records into Calendar Year and Rolling 365-Day sets
  const calYearWorkdays = records.filter(
    (r) => r.utc_date >= yearStart && isCountableWorkday(r)
  );
  const rollingTreatyDays = records.filter((r) => isCountableTreatyPresence(r));

  // Group Calendar Year confirmed workdays by region_iso
  const calDaysByRegion = new Map<string, number>();
  for (const r of calYearWorkdays) {
    calDaysByRegion.set(r.region_iso, (calDaysByRegion.get(r.region_iso) ?? 0) + 1);
  }

  // Group Rolling 365-day presence (workdays + interpolated weekends/holidays) by country_iso
  const rollingDaysByCountry = new Map<string, number>();
  for (const r of rollingTreatyDays) {
    if (r.country_iso !== 'XX') {
      rollingDaysByCountry.set(
        r.country_iso,
        (rollingDaysByCountry.get(r.country_iso) ?? 0) + 1
      );
    }
  }

  // Group Calendar Year workdays by country_iso
  const calWorkdaysByCountry = new Map<string, number>();
  for (const r of calYearWorkdays) {
    if (r.country_iso !== 'XX') {
      calWorkdaysByCountry.set(
        r.country_iso,
        (calWorkdaysByCountry.get(r.country_iso) ?? 0) + 1
      );
    }
  }

  // -------------------------------------------------------------------------
  // 1. US_CA_DAY1_WITHHOLDING ($1,500 wage / Day 1 + $800 corp franchise nexus)
  // -------------------------------------------------------------------------
  const caRule = findRule(ruleset, 'US_CA_DAY1_WITHHOLDING');
  const caDays = calDaysByRegion.get('US-CA') ?? 0;
  if (caRule && emp.home_jur !== 'US-CA' && caDays >= caRule.threshold_days) {
    const dailyWage = emp.annual_salary_usd
      ? emp.annual_salary_usd / ruleset.annual_workdays_baseline
      : 600;
    const estCaWages = Math.round(dailyWage * caDays);
    findings.push({
      alert_id: makeAlertId(emp.emp_hash, caRule.rule_id, 'US-CA', currentYear),
      emp_hash: emp.emp_hash,
      rule_id: caRule.rule_id,
      rule_name: caRule.name,
      jurisdiction: 'US-CA',
      severity: 'DAY2_IMMEDIATE',
      days_counted: caDays,
      threshold_days: caRule.threshold_days,
      window_type: caRule.window_type,
      statutory_ref: caRule.statutory_ref,
      action_guidance: caRule.action_guidance,
      estimated_ca_wages_usd: estCaWages,
      franchise_tax_usd: caRule.franchise_tax_usd ?? 800
    });
  }

  // -------------------------------------------------------------------------
  // 2. US_NY_14D_CLIFF + COTE override when employer_entity_jur === "US-NY"
  // -------------------------------------------------------------------------
  const nyRule = findRule(ruleset, 'US_NY_14D_CLIFF');
  if (nyRule) {
    const nyDays = calDaysByRegion.get('US-NY') ?? 0;
    const isNyEmployerCote =
      emp.employer_entity_jur === 'US-NY' &&
      emp.home_jur.startsWith('US-') &&
      emp.home_jur !== 'US-NY';

    // Out-of-state remote days worked for a NY employer trigger COTE from Day 1
    const nonNyUsWorkdays = Array.from(calDaysByRegion.entries())
      .filter(([reg]) => reg.startsWith('US-') && reg !== 'US-NY')
      .reduce((acc, [, cnt]) => acc + cnt, 0);

    if (isNyEmployerCote && (nonNyUsWorkdays >= 1 || nyDays >= 1)) {
      findings.push({
        alert_id: makeAlertId(emp.emp_hash, nyRule.rule_id, 'US-NY', currentYear),
        emp_hash: emp.emp_hash,
        rule_id: nyRule.rule_id,
        rule_name: `${nyRule.name} [COTE OVERRIDE]`,
        jurisdiction: 'US-NY',
        severity: 'DAY2_IMMEDIATE',
        days_counted: nonNyUsWorkdays + nyDays,
        threshold_days: 1,
        window_type: nyRule.window_type,
        statutory_ref: nyRule.statutory_ref,
        action_guidance:
          'Employer entity is US-NY: Convenience of the Employer (COTE) overrides the 14-day rule and allocates remote non-NY days to NY payroll withholding unless a bona fide employer office exemption is documented.',
        cote_override: true
      });
    } else if (emp.home_jur !== 'US-NY' && nyDays >= 1) {
      const preCliffFloor = Math.max(1, nyRule.threshold_days - nyRule.pre_cliff_lead_days);
      if (nyDays >= nyRule.threshold_days) {
        findings.push({
          alert_id: makeAlertId(emp.emp_hash, nyRule.rule_id, 'US-NY', currentYear),
          emp_hash: emp.emp_hash,
          rule_id: nyRule.rule_id,
          rule_name: nyRule.name,
          jurisdiction: 'US-NY',
          severity: 'CLIFF_BREACHED',
          days_counted: nyDays,
          threshold_days: nyRule.threshold_days,
          window_type: nyRule.window_type,
          statutory_ref: nyRule.statutory_ref,
          action_guidance: nyRule.action_guidance,
          cote_override: false
        });
      } else if (nyDays >= Math.max(2, preCliffFloor)) {
        findings.push({
          alert_id: makeAlertId(emp.emp_hash, nyRule.rule_id, 'US-NY', currentYear),
          emp_hash: emp.emp_hash,
          rule_id: nyRule.rule_id,
          rule_name: nyRule.name,
          jurisdiction: 'US-NY',
          severity: 'PRE_CLIFF_14D',
          days_counted: nyDays,
          threshold_days: nyRule.threshold_days,
          window_type: nyRule.window_type,
          statutory_ref: nyRule.statutory_ref,
          action_guidance: nyRule.action_guidance,
          cote_override: false
        });
      }
    }
  }

  // -------------------------------------------------------------------------
  // 3. US_AL_30D_MUTUALITY_CLIFF (Act 2025-334 mutuality check)
  // -------------------------------------------------------------------------
  const alRule = findRule(ruleset, 'US_AL_30D_MUTUALITY_CLIFF');
  const alDays = calDaysByRegion.get('US-AL') ?? 0;
  if (alRule && emp.home_jur !== 'US-AL' && alDays >= 1) {
    const isMutual = ruleset.alabama_mutuality_qualifying_home_states.includes(
      emp.home_jur
    );
    const effectiveThreshold = isMutual
      ? alRule.threshold_days
      : (alRule.non_mutual_threshold_days ?? 1);
    const preCliffFloor = Math.max(1, effectiveThreshold - alRule.pre_cliff_lead_days);

    if (!isMutual && alDays >= effectiveThreshold) {
      findings.push({
        alert_id: makeAlertId(emp.emp_hash, alRule.rule_id, 'US-AL', currentYear),
        emp_hash: emp.emp_hash,
        rule_id: alRule.rule_id,
        rule_name: `${alRule.name} [NON-MUTUAL HOME STATE]`,
        jurisdiction: 'US-AL',
        severity: 'DAY2_IMMEDIATE',
        days_counted: alDays,
        threshold_days: effectiveThreshold,
        window_type: alRule.window_type,
        statutory_ref: alRule.statutory_ref,
        action_guidance: `Home state ${emp.home_jur} does not qualify for Alabama Act 2025-334 mutuality; Day-1 AL withholding applies.`,
        mutuality_applied: false
      });
    } else if (isMutual && alDays >= preCliffFloor) {
      findings.push({
        alert_id: makeAlertId(emp.emp_hash, alRule.rule_id, 'US-AL', currentYear),
        emp_hash: emp.emp_hash,
        rule_id: alRule.rule_id,
        rule_name: alRule.name,
        jurisdiction: 'US-AL',
        severity: alDays >= effectiveThreshold ? 'CLIFF_BREACHED' : 'PRE_CLIFF_14D',
        days_counted: alDays,
        threshold_days: effectiveThreshold,
        window_type: alRule.window_type,
        statutory_ref: alRule.statutory_ref,
        action_guidance: alRule.action_guidance,
        mutuality_applied: true
      });
    }
  }

  // -------------------------------------------------------------------------
  // 4. US_IL_30D_CLIFF (Retroactive cliff + reciprocity check)
  // -------------------------------------------------------------------------
  const ilRule = findRule(ruleset, 'US_IL_30D_CLIFF');
  const ilDays = calDaysByRegion.get('US-IL') ?? 0;
  if (ilRule && emp.home_jur !== 'US-IL' && ilDays >= 1) {
    const recip = findReciprocityExemption(ruleset, 'US-IL', emp.home_jur);
    const preCliffFloor = ilRule.threshold_days - ilRule.pre_cliff_lead_days;
    if (ilDays >= preCliffFloor) {
      findings.push({
        alert_id: makeAlertId(emp.emp_hash, ilRule.rule_id, 'US-IL', currentYear),
        emp_hash: emp.emp_hash,
        rule_id: ilRule.rule_id,
        rule_name: ilRule.name,
        jurisdiction: 'US-IL',
        severity: ilDays > ilRule.threshold_days ? 'CLIFF_BREACHED' : 'PRE_CLIFF_14D',
        days_counted: ilDays,
        threshold_days: ilRule.threshold_days,
        window_type: ilRule.window_type,
        statutory_ref: ilRule.statutory_ref,
        action_guidance: recip
          ? `Reciprocity applies (${recip.exemption_form}): ${recip.notes}`
          : ilRule.action_guidance,
        reciprocity_form: recip?.exemption_form
      });
    }
  }

  // -------------------------------------------------------------------------
  // 5. Bilateral State Wage Reciprocity Advisory (e.g. US-PA:REV-419)
  // -------------------------------------------------------------------------
  for (const [regionIso, days] of calDaysByRegion.entries()) {
    if (
      regionIso.startsWith('US-') &&
      regionIso !== emp.home_jur &&
      regionIso !== 'US-IL' &&
      days >= 2
    ) {
      const recip = findReciprocityExemption(ruleset, regionIso, emp.home_jur);
      if (recip) {
        findings.push({
          alert_id: makeAlertId(
            emp.emp_hash,
            'US_RECIPROCITY_FORM_REQUIRED',
            regionIso,
            currentYear
          ),
          emp_hash: emp.emp_hash,
          rule_id: 'US_RECIPROCITY_FORM_REQUIRED',
          rule_name: `Bilateral State Wage Reciprocity (${recip.exemption_form})`,
          jurisdiction: regionIso,
          severity: 'DAY2_IMMEDIATE',
          days_counted: days,
          threshold_days: 2,
          window_type: 'CALENDAR_YEAR',
          statutory_ref: `Bilateral Reciprocity Agreement (${emp.home_jur} <-> ${regionIso})`,
          action_guidance: `Collect signed ${recip.exemption_form} to maintain home-state withholding exemption. ${recip.notes}`,
          reciprocity_form: recip.exemption_form
        });
      }
    }
  }

  // -------------------------------------------------------------------------
  // 6. EU_A1_WORKATION_DAY1 & EU_TELEWORK_FRAMEWORK_50PCT
  // -------------------------------------------------------------------------
  const euA1Rule = findRule(ruleset, 'EU_A1_WORKATION_DAY1');
  const euTeleworkRule = findRule(ruleset, 'EU_TELEWORK_FRAMEWORK_50PCT');

  for (const [countryIso, workdays] of calWorkdaysByCountry.entries()) {
    if (countryIso === homeCountry) continue;

    const isHostEu = ruleset.eu_eea_ch_states.includes(countryIso);
    const isHomeOrEmployerEu =
      ruleset.eu_eea_ch_states.includes(homeCountry) ||
      ruleset.eu_eea_ch_states.includes(employerCountry);

    if (euA1Rule && isHostEu && isHomeOrEmployerEu && workdays >= 1) {
      findings.push({
        alert_id: makeAlertId(emp.emp_hash, euA1Rule.rule_id, countryIso, currentYear),
        emp_hash: emp.emp_hash,
        rule_id: euA1Rule.rule_id,
        rule_name: euA1Rule.name,
        jurisdiction: countryIso,
        severity: 'DAY2_IMMEDIATE',
        days_counted: workdays,
        threshold_days: euA1Rule.threshold_days,
        window_type: euA1Rule.window_type,
        statutory_ref: euA1Rule.statutory_ref,
        action_guidance: euA1Rule.action_guidance,
        sunset_note: euA1Rule.sunset_note
      });
    }

    if (
      euTeleworkRule &&
      ruleset.eu_telework_framework_signatories.includes(countryIso) &&
      (ruleset.eu_telework_framework_signatories.includes(homeCountry) ||
        ruleset.eu_telework_framework_signatories.includes(employerCountry))
    ) {
      const pct = workdays / ruleset.annual_workdays_baseline;
      const lowerPct = euTeleworkRule.threshold_pct ?? 0.25;
      const upperPct = euTeleworkRule.upper_threshold_pct ?? 0.5;
      const lowerDays = Math.round(ruleset.annual_workdays_baseline * lowerPct);
      const upperDays = Math.round(ruleset.annual_workdays_baseline * upperPct);

      if (pct >= upperPct) {
        findings.push({
          alert_id: makeAlertId(
            emp.emp_hash,
            euTeleworkRule.rule_id,
            countryIso,
            currentYear
          ),
          emp_hash: emp.emp_hash,
          rule_id: euTeleworkRule.rule_id,
          rule_name: `${euTeleworkRule.name} [>=50% MANDATORY SHIFT]`,
          jurisdiction: countryIso,
          severity: 'CLIFF_BREACHED',
          days_counted: workdays,
          threshold_days: upperDays,
          window_type: euTeleworkRule.window_type,
          statutory_ref: euTeleworkRule.statutory_ref,
          action_guidance: euTeleworkRule.action_guidance
        });
      } else if (workdays >= lowerDays - euTeleworkRule.pre_cliff_lead_days) {
        findings.push({
          alert_id: makeAlertId(
            emp.emp_hash,
            euTeleworkRule.rule_id,
            countryIso,
            currentYear
          ),
          emp_hash: emp.emp_hash,
          rule_id: euTeleworkRule.rule_id,
          rule_name: euTeleworkRule.name,
          jurisdiction: countryIso,
          severity: 'PRE_CLIFF_14D',
          days_counted: workdays,
          threshold_days: lowerDays,
          window_type: euTeleworkRule.window_type,
          statutory_ref: euTeleworkRule.statutory_ref,
          action_guidance: euTeleworkRule.action_guidance
        });
      }
    }
  }

  // -------------------------------------------------------------------------
  // 7. OECD_ART5_HOME_OFFICE_PE (50% + commercial reason & early review roles)
  // -------------------------------------------------------------------------
  const peRule = findRule(ruleset, 'OECD_ART5_HOME_OFFICE_PE');
  if (peRule) {
    const earlyRoles = peRule.early_review_roles ?? ['COMMERCIAL_SALES', 'EXEC_AGENT'];
    const earlyDays = peRule.early_review_days ?? 15;
    const isEarlyRole = earlyRoles.includes(emp.role_class);

    for (const [countryIso, workdays] of calWorkdaysByCountry.entries()) {
      if (countryIso === employerCountry) continue;
      const pct = workdays / ruleset.annual_workdays_baseline;
      const peThresholdDays = Math.round(
        ruleset.annual_workdays_baseline * (peRule.threshold_pct ?? 0.5)
      );

      if (pct >= (peRule.threshold_pct ?? 0.5)) {
        findings.push({
          alert_id: makeAlertId(emp.emp_hash, peRule.rule_id, countryIso, currentYear),
          emp_hash: emp.emp_hash,
          rule_id: peRule.rule_id,
          rule_name: `${peRule.name} [>=50% THRESHOLD]`,
          jurisdiction: countryIso,
          severity: 'CLIFF_BREACHED',
          days_counted: workdays,
          threshold_days: peThresholdDays,
          window_type: peRule.window_type,
          statutory_ref: peRule.statutory_ref,
          action_guidance: peRule.action_guidance
        });
      } else if (isEarlyRole && workdays >= earlyDays) {
        findings.push({
          alert_id: makeAlertId(emp.emp_hash, peRule.rule_id, countryIso, currentYear),
          emp_hash: emp.emp_hash,
          rule_id: peRule.rule_id,
          rule_name: `${peRule.name} [${emp.role_class} EARLY REVIEW]`,
          jurisdiction: countryIso,
          severity: 'PE_EARLY_REVIEW',
          days_counted: workdays,
          threshold_days: earlyDays,
          window_type: peRule.window_type,
          statutory_ref: peRule.statutory_ref,
          action_guidance: `Role ${emp.role_class} reached ${workdays} workdays in ${countryIso}; initiate Dependent Agent / Commercial Reason PE review immediately.`
        });
      }
    }
  }

  // -------------------------------------------------------------------------
  // 8. TREATY_183D_PRESENCE (Rolling 365-day calendar presence incl. weekends)
  // -------------------------------------------------------------------------
  const treatyRule = findRule(ruleset, 'TREATY_183D_PRESENCE');
  if (treatyRule) {
    for (const [countryIso, totalPresenceDays] of rollingDaysByCountry.entries()) {
      if (countryIso === homeCountry) continue;
      const preCliffFloor = treatyRule.threshold_days - treatyRule.pre_cliff_lead_days;
      if (totalPresenceDays >= preCliffFloor) {
        findings.push({
          alert_id: makeAlertId(
            emp.emp_hash,
            treatyRule.rule_id,
            countryIso,
            'ROLLING365'
          ),
          emp_hash: emp.emp_hash,
          rule_id: treatyRule.rule_id,
          rule_name: treatyRule.name,
          jurisdiction: countryIso,
          severity:
            totalPresenceDays >= treatyRule.threshold_days
              ? 'CLIFF_BREACHED'
              : 'PRE_CLIFF_14D',
          days_counted: totalPresenceDays,
          threshold_days: treatyRule.threshold_days,
          window_type: treatyRule.window_type,
          statutory_ref: treatyRule.statutory_ref,
          action_guidance: treatyRule.action_guidance
        });
      }
    }
  }

  // -------------------------------------------------------------------------
  // 9. OPAQUE_VPN_FLAG (>15 consecutive opaque anonymizer days)
  // -------------------------------------------------------------------------
  const opaqueDays = records.filter((r) => r.status === 'OPAQUE_VPN').length;
  if (opaqueDays > ruleset.opaque_vpn_consecutive_day_threshold) {
    findings.push({
      alert_id: makeAlertId(emp.emp_hash, 'OPAQUE_VPN_STREAK', 'XX-VPN', currentYear),
      emp_hash: emp.emp_hash,
      rule_id: 'OPAQUE_VPN_STREAK',
      rule_name: 'Sustained Opaque VPN / Anonymizer Masking (>15 Consecutive Days)',
      jurisdiction: 'XX-VPN',
      severity: 'OPAQUE_VPN_FLAG',
      days_counted: opaqueDays,
      threshold_days: ruleset.opaque_vpn_consecutive_day_threshold,
      window_type: 'CONSECUTIVE_DAYS',
      statutory_ref: 'Internal Mobility & Tax Governance Policy (Opaque Telemetry)',
      action_guidance:
        'Employee authenticated exclusively via commercial VPN/proxy/hosting for >15 consecutive days. Send 1-click self-attestation to confirm physical work location.'
    });
  }

  return findings;
}

export function findingToAlertAuditRecord(
  finding: EvaluatedFinding,
  tokenHash: string | null,
  triggeredAt: string
): AlertAuditRecord {
  return {
    alert_id: finding.alert_id,
    emp_hash: finding.emp_hash,
    rule_id: finding.rule_id,
    jurisdiction: finding.jurisdiction,
    severity: finding.severity,
    days_counted: finding.days_counted,
    threshold_days: finding.threshold_days,
    window_type: finding.window_type,
    triggered_at: triggeredAt,
    attestation_token_hash: tokenHash,
    attestation_status: 'OPEN',
    attested_at: null,
    payload_json: JSON.stringify(finding)
  };
}
