-- nexus-watch Initial Schema (D1 / SQLite)
-- CORE INVARIANT (Zero-IP-Persistence):
-- No raw IP addresses, user agents, exact login timestamps, cities, or lat/lon coordinates
-- are permitted anywhere in this schema. Only coarse date + ISO jurisdiction + status exist.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS employees (
  emp_hash TEXT PRIMARY KEY NOT NULL, -- HMAC_SHA256(tenant_pepper, lowercase(email))
  home_jur TEXT NOT NULL,             -- ISO 3166-2 (e.g. 'US-NJ', 'US-PA', 'DE', 'GB')
  employer_entity_jur TEXT NOT NULL,  -- Employing legal entity jurisdiction (e.g. 'US-NY', 'US-DE', 'DE')
  role_class TEXT NOT NULL DEFAULT 'STANDARD'
    CHECK (role_class IN ('STANDARD', 'COMMERCIAL_SALES', 'EXEC_AGENT')),
  notice_acked_at TEXT DEFAULT NULL,  -- Hard legal notice gate (ISO-8601 UTC). NULL = strictly dropped in RAM
  annual_salary_usd INTEGER DEFAULT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS daily_presence (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  emp_hash TEXT NOT NULL,
  utc_date TEXT NOT NULL,             -- Coarse YYYY-MM-DD only (never exact timestamp)
  country_iso TEXT NOT NULL,          -- ISO 3166-1 alpha-2 (e.g. 'US', 'ES', 'DE')
  region_iso TEXT NOT NULL,           -- ISO 3166-2 for US states ('US-NY', 'US-CA') or country_iso ('ES')
  status TEXT NOT NULL
    CHECK (status IN (
      'PENDING_DAY1',
      'WORKDAY_CONFIRMED',
      'INTERPOLATED_PRESENCE',
      'OPAQUE_VPN',
      'PERSONAL_LEAVE',
      'DISPUTED_VPN'
    )),
  source_connector TEXT NOT NULL
    CHECK (source_connector IN (
      'okta',
      'google_workspace',
      'entra_id',
      'cloudflare_access',
      'interpolated'
    )),
  asn_class TEXT NOT NULL DEFAULT 'RESIDENTIAL_ISP'
    CHECK (asn_class IN (
      'RESIDENTIAL_ISP',
      'MOBILE_CGNAT',
      'STARLINK',
      'ICLOUD_PRIVATE_RELAY',
      'CORPORATE_FIXED',
      'OPAQUE_ANONYMIZER',
      'UNKNOWN'
    )),
  created_at TEXT NOT NULL,
  UNIQUE(emp_hash, utc_date, region_iso),
  FOREIGN KEY (emp_hash) REFERENCES employees(emp_hash) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS alerts_audit (
  alert_id TEXT PRIMARY KEY NOT NULL,
  emp_hash TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  jurisdiction TEXT NOT NULL,
  severity TEXT NOT NULL
    CHECK (severity IN (
      'DAY2_IMMEDIATE',
      'PRE_CLIFF_14D',
      'CLIFF_BREACHED',
      'OPAQUE_VPN_FLAG',
      'PE_EARLY_REVIEW'
    )),
  days_counted INTEGER NOT NULL,
  threshold_days INTEGER NOT NULL,
  window_type TEXT NOT NULL
    CHECK (window_type IN (
      'CALENDAR_YEAR',
      'ROLLING_365D',
      'CONSECUTIVE_DAYS',
      'ANNUAL_WORKDAYS_PCT'
    )),
  triggered_at TEXT NOT NULL,
  attestation_token_hash TEXT DEFAULT NULL,
  attestation_status TEXT NOT NULL DEFAULT 'OPEN'
    CHECK (attestation_status IN ('OPEN', 'CONFIRM', 'PERSONAL_LEAVE', 'DISPUTED_VPN')),
  attested_at TEXT DEFAULT NULL,
  payload_json TEXT NOT NULL,         -- Strictly IP-free structured JSON summary
  FOREIGN KEY (emp_hash) REFERENCES employees(emp_hash) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_employees_notice_acked
  ON employees(notice_acked_at);

CREATE INDEX IF NOT EXISTS idx_daily_presence_emp_date
  ON daily_presence(emp_hash, utc_date);

CREATE INDEX IF NOT EXISTS idx_daily_presence_emp_region_status
  ON daily_presence(emp_hash, region_iso, status);

CREATE INDEX IF NOT EXISTS idx_alerts_audit_emp_rule
  ON alerts_audit(emp_hash, rule_id, jurisdiction);

CREATE INDEX IF NOT EXISTS idx_alerts_audit_status
  ON alerts_audit(attestation_status, triggered_at);
