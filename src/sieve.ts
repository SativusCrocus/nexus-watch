import { hashEmployeeEmail } from './crypto.js';
import type { NexusDatabase } from './db.js';
import { classifyAsn, normalizeRegionIso } from './ipinfo.js';
import type {
  AsnClass,
  ConnectorSource,
  DailyPresenceRecord,
  EmployeeRecord,
  IpInfoCoreResponse,
  IpInfoProvider,
  RawAuthEvent,
  SieveStats
} from './types.js';

export interface SieveOptions {
  tenantPepper: string;
  db: NexusDatabase;
  ipInfoProvider: IpInfoProvider;
  opaqueVpnThresholdDays?: number; // default 15 (>15 consecutive days triggers OPAQUE_VPN)
  nowIso?: string;
}

interface TransientEnrichedObservation {
  emp_hash: string;
  utc_date: string;
  country_iso: string;
  region_iso: string;
  source_connector: Exclude<ConnectorSource, 'interpolated'>;
  asn_class: AsnClass;
}

function parseUtcDate(dateStr: string): Date {
  return new Date(`${dateStr}T00:00:00.000Z`);
}

function formatUtcDate(d: Date): string {
  return d.toISOString().slice(0, 10);
}

export function diffCalendarDays(earlierDate: string, laterDate: string): number {
  const msPerDay = 86_400_000;
  return Math.round(
    (parseUtcDate(laterDate).getTime() - parseUtcDate(earlierDate).getTime()) / msPerDay
  );
}

function addCalendarDays(dateStr: string, days: number): string {
  const d = parseUtcDate(dateStr);
  d.setUTCDate(d.getUTCDate() + days);
  return formatUtcDate(d);
}

/**
 * Returns true if laterDate is the next consecutive workday after earlierDate:
 * - adjacent calendar days (diff === 1), OR
 * - separated solely by weekend days (Saturday/Sunday), e.g., Friday -> Monday (diff === 3).
 */
export function isConsecutiveWorkday(earlierDate: string, laterDate: string): boolean {
  const diff = diffCalendarDays(earlierDate, laterDate);
  if (diff <= 0) return false;
  if (diff === 1) return true;
  if (diff > 3) return false;

  for (let i = 1; i < diff; i += 1) {
    const mid = parseUtcDate(addCalendarDays(earlierDate, i));
    const dow = mid.getUTCDay(); // 0=Sun, 6=Sat
    if (dow !== 0 && dow !== 6) {
      return false;
    }
  }
  return true;
}

function extractHomeCountry(homeJur: string): string {
  return homeJur.split('-')[0].toUpperCase();
}

/**
 * 4-Stage Volatile-RAM Sieve:
 * 1. Notice & Scope Gate (HMAC-SHA256 + hard notice_acked_at IS NOT NULL)
 * 2. In-RAM Deduplication & IPinfo Core Enrichment (immediate raw_ip destruction)
 * 3. Anonymizer & Carrier Noise Suppression (drop commercial VPN/Tor/hosting, retain iCloud Private Relay,
 *    flag >15 consecutive opaque days, allow country hops / suppress US state hops on mobile CGNAT & Starlink)
 * 4. 2-Day Persistence (US out-of-home states) & Weekend Gap Interpolation (1-4 day gaps for non-US countries)
 */
export async function runVolatileRamSieve(
  rawEvents: RawAuthEvent[],
  options: SieveOptions
): Promise<SieveStats> {
  const nowIso = options.nowIso ?? new Date().toISOString();
  const opaqueThreshold = options.opaqueVpnThresholdDays ?? 15;

  const stats: SieveStats = {
    raw_events_ingested: rawEvents.length,
    dropped_unacked_or_unregistered: 0,
    dropped_pre_filtered_proxy: 0,
    unique_ip_day_tuples: 0,
    ipinfo_lookups_performed: 0,
    dropped_anonymizer: 0,
    suppressed_carrier_state_hops: 0,
    pending_day1_held: 0,
    workdays_confirmed: 0,
    retroactive_day1_upgrades: 0,
    interpolated_gap_days: 0,
    opaque_vpn_flags: 0
  };

  // =========================================================================
  // STAGE 1: Notice & Scope Gate (Strictly in Volatile RAM)
  // =========================================================================
  const employeeCache = new Map<string, EmployeeRecord | null>();
  const dedupedTuples = new Map<
    string,
    {
      emp_hash: string;
      raw_ip: string;
      utc_date: string;
      source_connector: Exclude<ConnectorSource, 'interpolated'>;
    }
  >();

  for (const ev of rawEvents) {
    if (ev.pre_filtered_proxy === true) {
      stats.dropped_pre_filtered_proxy += 1;
      continue;
    }
    const empHash = hashEmployeeEmail(options.tenantPepper, ev.email);
    let employee = employeeCache.get(empHash);
    if (employee === undefined) {
      employee = await options.db.getAckedEmployee(empHash);
      employeeCache.set(empHash, employee);
    }
    if (!employee || !employee.notice_acked_at) {
      stats.dropped_unacked_or_unregistered += 1;
      continue;
    }

    const utcDate = ev.timestamp_utc.slice(0, 10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(utcDate)) {
      continue;
    }

    // Collapse (emp_hash, raw_ip, utc_date) in RAM
    const tupleKey = `${empHash}|${ev.raw_ip}|${utcDate}`;
    if (!dedupedTuples.has(tupleKey)) {
      dedupedTuples.set(tupleKey, {
        emp_hash: empHash,
        raw_ip: ev.raw_ip,
        utc_date: utcDate,
        source_connector: ev.source_connector
      });
    }
  }

  stats.unique_ip_day_tuples = dedupedTuples.size;

  // =========================================================================
  // STAGE 2: In-RAM IPinfo Core Enrichment + Immediate Raw IP Destruction
  // =========================================================================
  const ipBatchCache = new Map<string, IpInfoCoreResponse | null>();
  const observationsByEmp = new Map<string, TransientEnrichedObservation[]>();
  const opaqueDaysByEmp = new Map<
    string,
    Map<string, Exclude<ConnectorSource, 'interpolated'>>
  >();

  for (const tuple of dedupedTuples.values()) {
    let info = ipBatchCache.get(tuple.raw_ip);
    if (info === undefined) {
      info = await options.ipInfoProvider.lookup(tuple.raw_ip);
      ipBatchCache.set(tuple.raw_ip, info);
      stats.ipinfo_lookups_performed += 1;
    }

    // Immediately destroy raw_ip in RAM before proceeding
    tuple.raw_ip = '';

    if (!info || !info.country) {
      continue;
    }

    const employee = employeeCache.get(tuple.emp_hash)!;
    const asnClass = classifyAsn(info);

    // =======================================================================
    // STAGE 3: Anonymizer & Carrier Noise Suppression
    // =======================================================================
    if (asnClass === 'OPAQUE_ANONYMIZER') {
      stats.dropped_anonymizer += 1;
      let empOpaque = opaqueDaysByEmp.get(tuple.emp_hash);
      if (!empOpaque) {
        empOpaque = new Map();
        opaqueDaysByEmp.set(tuple.emp_hash, empOpaque);
      }
      empOpaque.set(tuple.utc_date, tuple.source_connector);
      continue;
    }

    const countryIso = info.country.toUpperCase();
    const regionIso = normalizeRegionIso(countryIso, info.region);
    const homeCountry = extractHomeCountry(employee.home_jur);

    // Mobile CGNAT & Starlink: allow international country transitions, suppress US state hops
    if (
      (asnClass === 'MOBILE_CGNAT' || asnClass === 'STARLINK') &&
      countryIso === 'US' &&
      homeCountry === 'US' &&
      regionIso !== employee.home_jur
    ) {
      stats.suppressed_carrier_state_hops += 1;
      continue;
    }

    const list = observationsByEmp.get(tuple.emp_hash) ?? [];
    list.push({
      emp_hash: tuple.emp_hash,
      utc_date: tuple.utc_date,
      country_iso: countryIso,
      region_iso: regionIso,
      source_connector: tuple.source_connector,
      asn_class: asnClass
    });
    observationsByEmp.set(tuple.emp_hash, list);
  }

  // Clear IP lookup cache from RAM immediately after enrichment completes
  ipBatchCache.clear();
  dedupedTuples.clear();

  // Check consecutive opaque VPN streaks (>15 consecutive days -> persist OPAQUE_VPN)
  for (const [empHash, opaqueMap] of opaqueDaysByEmp.entries()) {
    const existing = await options.db.getDailyPresenceForEmployee(empHash);
    const existingOpaqueDates = new Set(
      existing.filter((r) => r.status === 'OPAQUE_VPN').map((r) => r.utc_date)
    );
    const allOpaqueDates = Array.from(
      new Set([...existingOpaqueDates, ...opaqueMap.keys()])
    ).sort();

    // Find runs of consecutive calendar days
    let runStart = 0;
    for (let i = 0; i < allOpaqueDates.length; i += 1) {
      const isEnd =
        i === allOpaqueDates.length - 1 ||
        diffCalendarDays(allOpaqueDates[i], allOpaqueDates[i + 1]) > 1;
      if (isEnd) {
        const runLength = i - runStart + 1;
        if (runLength > opaqueThreshold) {
          stats.opaque_vpn_flags += 1;
          for (let j = runStart; j <= i; j += 1) {
            const d = allOpaqueDates[j];
            const src = opaqueMap.get(d) ?? 'okta';
            await options.db.upsertDailyPresence({
              emp_hash: empHash,
              utc_date: d,
              country_iso: 'XX',
              region_iso: 'XX-VPN',
              status: 'OPAQUE_VPN',
              source_connector: src,
              asn_class: 'OPAQUE_ANONYMIZER',
              created_at: nowIso
            });
          }
        }
        runStart = i + 1;
      }
    }
  }

  // =========================================================================
  // STAGE 4: 2-Day Persistence & Weekend Gap Interpolation
  // =========================================================================
  for (const [empHash, obsList] of observationsByEmp.entries()) {
    const employee = employeeCache.get(empHash)!;
    const homeCountry = extractHomeCountry(employee.home_jur);

    // Deduplicate same (utc_date, region_iso) in case multiple non-VPN IPs hit same region
    const uniqueDayRegions = new Map<string, TransientEnrichedObservation>();
    for (const obs of obsList) {
      const key = `${obs.utc_date}|${obs.region_iso}`;
      if (!uniqueDayRegions.has(key)) {
        uniqueDayRegions.set(key, obs);
      }
    }

    const sortedObs = Array.from(uniqueDayRegions.values()).sort((a, b) =>
      a.utc_date.localeCompare(b.utc_date)
    );

    const existingRecords = await options.db.getDailyPresenceForEmployee(empHash);
    // Track in-memory mirror of presence for this employee to resolve consecutive days within same batch
    const presenceByRegion = new Map<string, DailyPresenceRecord[]>();
    for (const rec of existingRecords) {
      const arr = presenceByRegion.get(rec.region_iso) ?? [];
      arr.push(rec);
      presenceByRegion.set(rec.region_iso, arr);
    }

    for (const obs of sortedObs) {
      const isOutOfHomeUsState =
        obs.country_iso === 'US' &&
        obs.region_iso !== employee.home_jur &&
        obs.region_iso.startsWith('US-');

      if (!isOutOfHomeUsState) {
        const record: DailyPresenceRecord = {
          emp_hash: empHash,
          utc_date: obs.utc_date,
          country_iso: obs.country_iso,
          region_iso: obs.region_iso,
          status: 'WORKDAY_CONFIRMED',
          source_connector: obs.source_connector,
          asn_class: obs.asn_class,
          created_at: nowIso
        };
        await options.db.upsertDailyPresence(record);
        const arr = presenceByRegion.get(obs.region_iso) ?? [];
        if (!arr.some((r) => r.utc_date === obs.utc_date)) {
          arr.push(record);
          presenceByRegion.set(obs.region_iso, arr);
        }
        stats.workdays_confirmed += 1;
        continue;
      }

      // Out-of-home US State: apply 2-Day Persistence rule
      const priorInState = (presenceByRegion.get(obs.region_iso) ?? [])
        .filter(
          (r) =>
            r.utc_date < obs.utc_date &&
            (r.status === 'PENDING_DAY1' || r.status === 'WORKDAY_CONFIRMED')
        )
        .sort((a, b) => a.utc_date.localeCompare(b.utc_date));

      const immediatePrev =
        priorInState.length > 0 ? priorInState[priorInState.length - 1] : null;

      if (immediatePrev && isConsecutiveWorkday(immediatePrev.utc_date, obs.utc_date)) {
        // Retroactively confirm Day 1 if it was held in PENDING_DAY1
        if (immediatePrev.status === 'PENDING_DAY1') {
          await options.db.updatePresenceStatus(
            empHash,
            immediatePrev.utc_date,
            obs.region_iso,
            'WORKDAY_CONFIRMED'
          );
          immediatePrev.status = 'WORKDAY_CONFIRMED';
          stats.retroactive_day1_upgrades += 1;
          stats.workdays_confirmed += 1;
        }

        const confirmedDay: DailyPresenceRecord = {
          emp_hash: empHash,
          utc_date: obs.utc_date,
          country_iso: obs.country_iso,
          region_iso: obs.region_iso,
          status: 'WORKDAY_CONFIRMED',
          source_connector: obs.source_connector,
          asn_class: obs.asn_class,
          created_at: nowIso
        };
        await options.db.upsertDailyPresence(confirmedDay);
        const arr = presenceByRegion.get(obs.region_iso) ?? [];
        arr.push(confirmedDay);
        presenceByRegion.set(obs.region_iso, arr);
        stats.workdays_confirmed += 1;
      } else {
        // Hold Day 1 in PENDING_DAY1 (suppresses 1-day border routing flickers)
        const pendingDay: DailyPresenceRecord = {
          emp_hash: empHash,
          utc_date: obs.utc_date,
          country_iso: obs.country_iso,
          region_iso: obs.region_iso,
          status: 'PENDING_DAY1',
          source_connector: obs.source_connector,
          asn_class: obs.asn_class,
          created_at: nowIso
        };
        await options.db.upsertDailyPresence(pendingDay);
        const arr = presenceByRegion.get(obs.region_iso) ?? [];
        arr.push(pendingDay);
        presenceByRegion.set(obs.region_iso, arr);
        stats.pending_day1_held += 1;
      }
    }

    // Weekend & Holiday Gap Interpolation (1-4 calendar days) for non-US foreign countries
    const refreshed = await options.db.getDailyPresenceForEmployee(empHash);
    const foreignByCountry = new Map<string, DailyPresenceRecord[]>();
    for (const rec of refreshed) {
      if (
        rec.country_iso !== 'US' &&
        rec.country_iso !== 'XX' &&
        rec.country_iso !== homeCountry &&
        rec.status === 'WORKDAY_CONFIRMED'
      ) {
        const arr = foreignByCountry.get(rec.country_iso) ?? [];
        arr.push(rec);
        foreignByCountry.set(rec.country_iso, arr);
      }
    }

    const existingDateSet = new Set(
      refreshed.map((r) => `${r.utc_date}|${r.region_iso}`)
    );

    for (const [countryIso, recs] of foreignByCountry.entries()) {
      const sorted = recs.sort((a, b) => a.utc_date.localeCompare(b.utc_date));
      for (let i = 0; i < sorted.length - 1; i += 1) {
        const diff = diffCalendarDays(sorted[i].utc_date, sorted[i + 1].utc_date);
        const gapDays = diff - 1;
        if (gapDays >= 1 && gapDays <= 4) {
          for (let g = 1; g <= gapDays; g += 1) {
            const interpDate = addCalendarDays(sorted[i].utc_date, g);
            const key = `${interpDate}|${countryIso}`;
            if (!existingDateSet.has(key)) {
              await options.db.upsertDailyPresence({
                emp_hash: empHash,
                utc_date: interpDate,
                country_iso: countryIso,
                region_iso: countryIso,
                status: 'INTERPOLATED_PRESENCE',
                source_connector: 'interpolated',
                asn_class: sorted[i].asn_class,
                created_at: nowIso
              });
              existingDateSet.add(key);
              stats.interpolated_gap_days += 1;
            }
          }
        }
      }
    }
  }

  return stats;
}
