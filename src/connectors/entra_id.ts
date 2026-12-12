import type { RawAuthEvent } from '../types.js';
import type { ConnectorPollOptions, ConnectorPollResult } from './types.js';

/**
 * Microsoft Entra ID (Azure AD) read-only Graph API configuration.
 * Required application permission: AuditLog.Read.All
 */
export interface EntraIdConnectorConfig {
  accessToken: string;
}

export interface EntraSignInRecord {
  createdDateTime?: string;
  userPrincipalName?: string;
  ipAddress?: string;
  status?: { errorCode?: number };
}

interface EntraSignInResponse {
  value?: EntraSignInRecord[];
  '@odata.nextLink'?: string;
}

export function parseEntraSignIns(records: EntraSignInRecord[]): RawAuthEvent[] {
  const events: RawAuthEvent[] = [];
  for (const rec of records) {
    if (rec.status?.errorCode && rec.status.errorCode !== 0) {
      continue;
    }
    if (!rec.userPrincipalName || !rec.ipAddress || !rec.createdDateTime) {
      continue;
    }
    events.push({
      email: rec.userPrincipalName,
      raw_ip: rec.ipAddress,
      timestamp_utc: rec.createdDateTime,
      source_connector: 'entra_id'
    });
  }
  return events;
}

/**
 * Polls BOTH:
 *  1. /v1.0/auditLogs/signIns (interactive user sign-ins)
 *  2. /beta/auditLogs/signIns with signInEventTypes/any(t:t eq 'noninteractiveUser')
 *     to capture Teams, Outlook, and mobile silent token refreshes.
 */
export async function pollEntraIdLogs(
  config: EntraIdConnectorConfig,
  options: ConnectorPollOptions
): Promise<ConnectorPollResult> {
  const fetchFn = options.fetchImpl ?? fetch;
  const allEvents: RawAuthEvent[] = [];
  const endpointsPolled: string[] = [];

  const dateFilter = `createdDateTime ge ${options.sinceIso} and createdDateTime le ${options.untilIso}`;
  const targets = [
    {
      label: '/v1.0/auditLogs/signIns',
      url: `https://graph.microsoft.com/v1.0/auditLogs/signIns?$filter=${encodeURIComponent(dateFilter)}&$top=999`
    },
    {
      label: "/beta/auditLogs/signIns (noninteractiveUser)",
      url: `https://graph.microsoft.com/beta/auditLogs/signIns?$filter=${encodeURIComponent(`${dateFilter} and signInEventTypes/any(t:t eq 'noninteractiveUser')`)}&$top=999`
    }
  ];

  for (const target of targets) {
    endpointsPolled.push(target.label);
    let nextUrl: string | undefined = target.url;
    let pageGuard = 0;

    while (nextUrl && pageGuard < 50) {
      pageGuard += 1;
      const res = await fetchFn(nextUrl, {
        headers: {
          Authorization: `Bearer ${config.accessToken}`,
          Accept: 'application/json'
        }
      });
      if (!res.ok) {
        throw new Error(`Entra ID Graph API (${target.label}) error: HTTP ${res.status}`);
      }
      const data = (await res.json()) as EntraSignInResponse;
      allEvents.push(...parseEntraSignIns(data.value ?? []));
      nextUrl = data['@odata.nextLink'];
    }
  }

  return {
    events: allEvents,
    dropped_pre_lookup_proxies: 0,
    endpoints_polled: endpointsPolled,
    next_cursor_iso: options.untilIso
  };
}
