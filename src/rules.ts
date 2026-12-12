import { z } from 'zod';
import { readFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ReciprocityEntrySchema = z.object({
  work_state: z.string().min(2),
  home_states: z.array(z.string().min(2)),
  exemption_form: z.string().min(2),
  notes: z.string()
});

export const StatutoryRuleSchema = z.object({
  rule_id: z.string().min(3),
  name: z.string().min(3),
  scope: z.enum([
    'US_STATE',
    'CROSS_BORDER_EU',
    'CROSS_BORDER_EU_TELEWORK',
    'CROSS_BORDER_GLOBAL'
  ]),
  jurisdiction: z.string().min(2),
  window_type: z.enum([
    'CALENDAR_YEAR',
    'ROLLING_365D',
    'CONSECUTIVE_DAYS',
    'ANNUAL_WORKDAYS_PCT'
  ]),
  threshold_days: z.number().int().positive(),
  pre_cliff_lead_days: z.number().int().nonnegative(),
  wage_threshold_usd: z.number().positive().optional(),
  franchise_tax_usd: z.number().positive().optional(),
  retroactive: z.boolean(),
  cote_employer_entity_jur: z.string().optional(),
  requires_mutuality: z.boolean().optional(),
  non_mutual_threshold_days: z.number().int().positive().optional(),
  threshold_pct: z.number().min(0).max(1).optional(),
  upper_threshold_pct: z.number().min(0).max(1).optional(),
  early_review_roles: z.array(z.enum(['STANDARD', 'COMMERCIAL_SALES', 'EXEC_AGENT'])).optional(),
  early_review_days: z.number().int().positive().optional(),
  alert_severity_on_trigger: z.enum([
    'DAY2_IMMEDIATE',
    'PRE_CLIFF_14D',
    'CLIFF_BREACHED',
    'OPAQUE_VPN_FLAG',
    'PE_EARLY_REVIEW'
  ]),
  statutory_ref: z.string(),
  sunset_note: z.string().optional(),
  action_guidance: z.string()
});

export const RulesetSchema = z.object({
  version: z.string(),
  effective_date: z.string(),
  description: z.string(),
  annual_workdays_baseline: z.number().int().positive(),
  opaque_vpn_consecutive_day_threshold: z.number().int().positive(),
  reciprocity_matrix: z.array(ReciprocityEntrySchema),
  alabama_mutuality_qualifying_home_states: z.array(z.string()),
  eu_eea_ch_states: z.array(z.string()),
  eu_telework_framework_signatories: z.array(z.string()),
  rules: z.array(StatutoryRuleSchema)
});

export type ReciprocityEntry = z.infer<typeof ReciprocityEntrySchema>;
export type StatutoryRule = z.infer<typeof StatutoryRuleSchema>;
export type Ruleset = z.infer<typeof RulesetSchema>;

export function parseRuleset(raw: unknown): Ruleset {
  return RulesetSchema.parse(raw);
}

export function loadDefaultRuleset(): Ruleset {
  const here = dirname(fileURLToPath(import.meta.url));
  const candidatePaths = [
    resolve(here, '../rules/rules.v2026-12.json'),
    resolve(process.cwd(), 'rules/rules.v2026-12.json')
  ];
  for (const filePath of candidatePaths) {
    try {
      const content = readFileSync(filePath, 'utf-8');
      return parseRuleset(JSON.parse(content));
    } catch {
      // try next path
    }
  }
  throw new Error('Could not locate rules/rules.v2026-12.json');
}

export function findReciprocityExemption(
  ruleset: Ruleset,
  workState: string,
  homeState: string
): ReciprocityEntry | null {
  const entry = ruleset.reciprocity_matrix.find(
    (r) => r.work_state === workState && r.home_states.includes(homeState)
  );
  return entry ?? null;
}
