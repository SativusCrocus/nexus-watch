export * from './types.js';
export * from './okta.js';
export * from './google_workspace.js';
export * from './entra_id.js';
export * from './cloudflare_access.js';

/**
 * Architectural Exclusion Policy:
 * Tailscale Network Flow Logs are explicitly excluded from nexus-watch connectors.
 * Tailscale delegates user authentication to the upstream IdP (Okta, Google Workspace,
 * or Entra ID); polling Tailscale flow logs would introduce redundant high-volume
 * packet-level metadata without improving jurisdiction accuracy while increasing
 * privacy surface area.
 */
export const SUPPORTED_CONNECTORS = [
  'okta',
  'google_workspace',
  'entra_id',
  'cloudflare_access'
] as const;

export const EXCLUDED_CONNECTORS = ['tailscale_network_flow_logs'] as const;
