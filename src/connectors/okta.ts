import type { RawAuthEvent } from '../types.js';
import type { ConnectorPollOptions, ConnectorPollResult } from './types.js';

export interface OktaConnectorConfig {
  orgUrl: string; // e.g. https://acme.okta.com
  apiToken: string; // Read-only scope: okta.logs.read
}

export interface OktaLogEntry {
  published: string;
  actor?: {
    alternateId?: string;
    type?: string;
  };
  client?: {
    ipAddress?: string;
    userAgent?: { rawUserAgent?: string };
  };
  securityContext?: {
    isProxy?: boolean;
  };
  outcome?: {
    result?: string;
  };
}

/**
 * Normalizes Okta System Log entries into volatile-RAM RawAuthEvent objects.
 * Late-2026 catch: drops securityContext.isProxy === true strictly BEFORE IPinfo lookup.
 */
export function parseOktaLogEntries(entries: OktaLogEntry[]): {
  events: RawAuthEvent[];
  droppedPreLookupProxies: number;
} {
  const events: RawAuthEvent[] = [];
  let droppedPreLookupProxies = 0;

  for (const entry of entries) {
    if (entry.securityContext?.isProxy === true) {
      droppedPreLookupProxies += 1;
      continue;
    }
    const email = entry.actor?.alternateId;
    const rawIp = entry.client?.ipAddress;
    if (!email || !email.includes('@') || !rawIp || !entry.published) {
      continue;
    }
    if (entry.outcome?.result && entry.outcome.result === 'FAILURE') {
      continue;
    }
    events.push({
      email,
      raw_ip: rawIp,
      timestamp_utc: entry.published,
      source_connector: 'okta',
      pre_filtered_proxy: false
    });
  }

  return { events, droppedPreLookupProxies };
}

function extractNextLink(linkHeader: string | null): string | null {
  if (!linkHeader) return null;
  const parts = linkHeader.split(',');
  for (const part of parts) {
    const match = part.match(/<([^>]+)>;\s*rel="next"/i);
    if (match) return match[1];
  }
  return null;
}

/**
 * Polls Okta System Log API: GET /api/v1/logs (scope: okta.logs.read)
 * Uses explicit `since` and `until` cursor bounds so pagination terminates cleanly
 * without drifting into live events.
 */
export async function pollOktaLogs(
  config: OktaConnectorConfig,
  options: ConnectorPollOptions
): Promise<ConnectorPollResult> {
  const fetchFn = options.fetchImpl ?? fetch;
  const baseUrl = config.orgUrl.replace(/\/+$/, '');
  const initialUrl = new URL(`${baseUrl}/api/v1/logs`);
  initialUrl.searchParams.set('since', options.sinceIso);
  initialUrl.searchParams.set('until', options.untilIso);
  initialUrl.searchParams.set('sortOrder', 'ASCENDING');
  initialUrl.searchParams.set('limit', '1000');
  initialUrl.searchParams.set(
    'filter',
    'eventType eq "user.session.start" or eventType eq "user.authentication.sso" or eventType eq "app.oauth2.token.grant.access_token"'
  );

  const allEvents: RawAuthEvent[] = [];
  let droppedProxies = 0;
  let nextUrl: string | null = initialUrl.toString();
  let pageGuard = 0;

  while (nextUrl && pageGuard < 50) {
    pageGuard += 1;
    const res = await fetchFn(nextUrl, {
      headers: {
        Authorization: `SSWS ${config.apiToken}`,
        Accept: 'application/json'
      }
    });
    if (!res.ok) {
      throw new Error(`Okta System Log API error: HTTP ${res.status}`);
    }
    const batch = (await res.json()) as OktaLogEntry[];
    const parsed = parseOktaLogEntries(batch);
    allEvents.push(...parsed.events);
    droppedProxies += parsed.droppedPreLookupProxies;

    if (batch.length === 0) break;
    nextUrl = extractNextLink(res.headers.get('link'));
  }

  return {
    events: allEvents,
    dropped_pre_lookup_proxies: droppedProxies,
    endpoints_polled: ['/api/v1/logs'],
    next_cursor_iso: options.untilIso
  };
}
