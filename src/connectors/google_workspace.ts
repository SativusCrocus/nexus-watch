import type { RawAuthEvent } from '../types.js';
import type { ConnectorPollOptions, ConnectorPollResult } from './types.js';

/**
 * Customer-owned Internal Google Workspace OAuth client configuration.
 * Required read-only scope: https://www.googleapis.com/auth/admin.reports.audit.readonly
 */
export interface GoogleWorkspaceConnectorConfig {
  accessToken: string;
  customerId?: string; // defaults to 'my_customer'
}

export interface GoogleAdminActivityItem {
  id?: { time?: string };
  actor?: { email?: string };
  ipAddress?: string;
}

interface GoogleAdminReportsResponse {
  items?: GoogleAdminActivityItem[];
  nextPageToken?: string;
}

const GOOGLE_APPLICATIONS = ['login', 'token'] as const;

export function parseGoogleWorkspaceActivities(
  items: GoogleAdminActivityItem[]
): RawAuthEvent[] {
  const events: RawAuthEvent[] = [];
  for (const item of items) {
    const email = item.actor?.email;
    const rawIp = item.ipAddress;
    const ts = item.id?.time;
    if (!email || !email.includes('@') || !rawIp || !ts) {
      continue;
    }
    events.push({
      email,
      raw_ip: rawIp,
      timestamp_utc: ts,
      source_connector: 'google_workspace'
    });
  }
  return events;
}

/**
 * Polls BOTH:
 *  - /admin/reports/v1/activity/users/all/applications/login
 *  - /admin/reports/v1/activity/users/all/applications/token
 * to capture long-lived OAuth refresh sessions where no full interactive login occurs.
 */
export async function pollGoogleWorkspaceLogs(
  config: GoogleWorkspaceConnectorConfig,
  options: ConnectorPollOptions
): Promise<ConnectorPollResult> {
  const fetchFn = options.fetchImpl ?? fetch;
  const allEvents: RawAuthEvent[] = [];
  const endpointsPolled: string[] = [];

  for (const app of GOOGLE_APPLICATIONS) {
    const endpointPath = `/admin/reports/v1/activity/users/all/applications/${app}`;
    endpointsPolled.push(endpointPath);
    let pageToken: string | undefined;
    let pageGuard = 0;

    do {
      pageGuard += 1;
      const url = new URL(`https://admin.googleapis.com${endpointPath}`);
      url.searchParams.set('startTime', options.sinceIso);
      url.searchParams.set('endTime', options.untilIso);
      url.searchParams.set('maxResults', '1000');
      if (config.customerId) {
        url.searchParams.set('customerId', config.customerId);
      }
      if (pageToken) {
        url.searchParams.set('pageToken', pageToken);
      }

      const res = await fetchFn(url.toString(), {
        headers: {
          Authorization: `Bearer ${config.accessToken}`,
          Accept: 'application/json'
        }
      });
      if (!res.ok) {
        throw new Error(`Google Workspace Admin Reports (${app}) error: HTTP ${res.status}`);
      }
      const data = (await res.json()) as GoogleAdminReportsResponse;
      allEvents.push(...parseGoogleWorkspaceActivities(data.items ?? []));
      pageToken = data.nextPageToken;
    } while (pageToken && pageGuard < 50);
  }

  return {
    events: allEvents,
    dropped_pre_lookup_proxies: 0,
    endpoints_polled: endpointsPolled,
    next_cursor_iso: options.untilIso
  };
}
