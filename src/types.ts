export type RoleClass = 'STANDARD' | 'COMMERCIAL_SALES' | 'EXEC_AGENT';

export type PresenceStatus =
  | 'PENDING_DAY1'
  | 'WORKDAY_CONFIRMED'
  | 'INTERPOLATED_PRESENCE'
  | 'OPAQUE_VPN'
  | 'PERSONAL_LEAVE'
  | 'DISPUTED_VPN';

export type ConnectorSource =
  | 'okta'
  | 'google_workspace'
  | 'entra_id'
  | 'cloudflare_access'
  | 'interpolated';

export type AsnClass =
  | 'RESIDENTIAL_ISP'
  | 'MOBILE_CGNAT'
  | 'STARLINK'
  | 'ICLOUD_PRIVATE_RELAY'
  | 'CORPORATE_FIXED'
  | 'OPAQUE_ANONYMIZER'
  | 'UNKNOWN';

export type AlertSeverity =
  | 'DAY2_IMMEDIATE'
  | 'PRE_CLIFF_14D'
  | 'CLIFF_BREACHED'
  | 'OPAQUE_VPN_FLAG'
  | 'PE_EARLY_REVIEW';

export type WindowType =
  | 'CALENDAR_YEAR'
  | 'ROLLING_365D'
  | 'CONSECUTIVE_DAYS'
  | 'ANNUAL_WORKDAYS_PCT';

export type AttestationDecision = 'CONFIRM' | 'PERSONAL_LEAVE' | 'DISPUTED_VPN';

export type AttestationStatus = 'OPEN' | AttestationDecision;

export interface EmployeeRecord {
  emp_hash: string;
  home_jur: string;
  employer_entity_jur: string;
  role_class: RoleClass;
  notice_acked_at: string | null;
  annual_salary_usd: number | null;
  created_at: string;
  updated_at: string;
}

export interface DailyPresenceRecord {
  id?: number;
  emp_hash: string;
  utc_date: string; // YYYY-MM-DD
  country_iso: string;
  region_iso: string;
  status: PresenceStatus;
  source_connector: ConnectorSource;
  asn_class: AsnClass;
  created_at: string;
}

export interface AlertAuditRecord {
  alert_id: string;
  emp_hash: string;
  rule_id: string;
  jurisdiction: string;
  severity: AlertSeverity;
  days_counted: number;
  threshold_days: number;
  window_type: WindowType;
  triggered_at: string;
  attestation_token_hash: string | null;
  attestation_status: AttestationStatus;
  attested_at: string | null;
  payload_json: string;
}

/**
 * STRICTLY VOLATILE-RAM TRANSIENT EVENT.
 * Never persisted to SQLite/D1, never logged, never exported.
 */
export interface RawAuthEvent {
  email: string;
  raw_ip: string;
  timestamp_utc: string;
  source_connector: Exclude<ConnectorSource, 'interpolated'>;
  pre_filtered_proxy?: boolean;
  user_agent?: string;
}

export interface IpInfoCoreResponse {
  country: string; // ISO 3166-1 alpha-2, e.g. 'US', 'ES'
  region: string;  // State/Region name or ISO 3166-2, e.g. 'New York' or 'US-NY'
  privacy: {
    vpn: boolean;
    proxy: boolean;
    tor: boolean;
    relay: boolean;
    hosting: boolean;
  };
  asn: {
    asn: string;   // e.g. 'AS7922', 'AS14593'
    name: string;
    type: 'isp' | 'hosting' | 'business' | 'education' | 'mobile' | 'unknown';
  };
}

export interface IpInfoProvider {
  lookup(rawIp: string): Promise<IpInfoCoreResponse | null>;
}

export interface SieveStats {
  raw_events_ingested: number;
  dropped_unacked_or_unregistered: number;
  dropped_pre_filtered_proxy: number;
  unique_ip_day_tuples: number;
  ipinfo_lookups_performed: number;
  dropped_anonymizer: number;
  suppressed_carrier_state_hops: number;
  pending_day1_held: number;
  workdays_confirmed: number;
  retroactive_day1_upgrades: number;
  interpolated_gap_days: number;
  opaque_vpn_flags: number;
}
