import type { RawAuthEvent } from '../types.js';
import type { ConnectorPollOptions, ConnectorPollResult } from './types.js';

/**
 * Cloudflare Access Audit Logs configuration.
 * Required API Token permission: Access: Audit Logs Read
 */
export interface CloudflareAccessConnectorConfig {
  accountId: string;
  apiToken: string;
  overlapHours?: number; // Defaults to 12h overlap to safely clear Free tier 24h retention
}

export interface CloudflareAccessRequestLog {
  user_email?: string;
  ip_address?: string;
  created_at?: string;
  allowed?: boolean;
}

interface CloudflareAccessResponse {
  success: boolean;
  result?: CloudflareAccessRequestLog[];
}

export function parseCloudflareAccessLogs(
  records: CloudflareAccessRequestLog[]
): RawAuthEvent[] {
  const events: RawAuthEvent[] = [];
  for (const rec of records) {
    if (rec.allowed === false) continue;
    if (!rec.user_email || !rec.ip_address || !rec.created_at) continue;
    events.push({
      email: rec.user_email,
      raw_ip: rec.ip_address,
      timestamp_utc: rec.created_at,
      source_connector: 'cloudflare_access'
    });
  }
  return events;
}

/**
 * Polls GET /accounts/{id}/access/logs/access_requests?non_identity=false
 * Applies a 12-hour lookback overlap by default so Cloudflare Access Free tier
 * 24-hour retention never drops boundary events.
 */
export async function pollCloudflareAccessLogs(
  config: CloudflareAccessConnectorConfig,
  options: ConnectorPollOptions
): Promise<ConnectorPollResult> {
  const fetchFn = options.fetchImpl ?? fetch;
  const overlapHours = config.overlapHours ?? 12;
  const sinceMs = Date.parse(options.sinceIso) - overlapHours * 3600 * 1000;
  const overlappedSinceIso = new Date(sinceMs).toISOString();

  const endpointPath = `/accounts/${config.accountId}/access/logs/access_requests`;
  const url = new URL(`https://api.cloudflare.com/client/v4${endpointPath}`);
  url.searchParams.set('non_identity', 'false');
  url.searchParams.set('since', overlappedSinceIso);
  url.searchParams.set('until', options.untilIso);
  url.searchParams.set('limit', '1000');
  url.searchParams.set('direction', 'asc');

  const res = await fetchFn(url.toString(), {
    headers: {
      Authorization: `Bearer ${config.apiToken}`,
      Accept: 'application/json'
    }
  });
  if (!res.ok) {
    throw new Error(`Cloudflare Access Logs API error: HTTP ${res.status}`);
  }
  const body = (await res.json()) as CloudflareAccessResponse;
  if (!body.success) {
    throw new Error('Cloudflare Access Logs API returned success=false');
  }

  return {
    events: parseCloudflareAccessLogs(body.result ?? []),
    dropped_pre_lookup_proxies: 0,
    endpoints_polled: [`${endpointPath}?non_identity=false`],
    next_cursor_iso: options.untilIso
  };
}
