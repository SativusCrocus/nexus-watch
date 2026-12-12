import type { RawAuthEvent } from '../types.js';

export interface ConnectorPollOptions {
  sinceIso: string;
  untilIso: string;
  fetchImpl?: typeof fetch;
}

export interface ConnectorPollResult {
  events: RawAuthEvent[];
  dropped_pre_lookup_proxies: number;
  endpoints_polled: string[];
  next_cursor_iso: string;
}
