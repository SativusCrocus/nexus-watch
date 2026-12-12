import type { AsnClass, IpInfoCoreResponse, IpInfoProvider } from './types.js';

export const US_STATE_NAME_TO_ISO: Record<string, string> = {
  alabama: 'US-AL',
  alaska: 'US-AK',
  arizona: 'US-AZ',
  arkansas: 'US-AR',
  california: 'US-CA',
  colorado: 'US-CO',
  connecticut: 'US-CT',
  delaware: 'US-DE',
  'district of columbia': 'US-DC',
  florida: 'US-FL',
  georgia: 'US-GA',
  hawaii: 'US-HI',
  idaho: 'US-ID',
  illinois: 'US-IL',
  indiana: 'US-IN',
  iowa: 'US-IA',
  kansas: 'US-KS',
  kentucky: 'US-KY',
  louisiana: 'US-LA',
  maine: 'US-ME',
  maryland: 'US-MD',
  massachusetts: 'US-MA',
  michigan: 'US-MI',
  minnesota: 'US-MN',
  mississippi: 'US-MS',
  missouri: 'US-MO',
  montana: 'US-MT',
  nebraska: 'US-NE',
  nevada: 'US-NV',
  'new hampshire': 'US-NH',
  'new jersey': 'US-NJ',
  'new mexico': 'US-NM',
  'new york': 'US-NY',
  'north carolina': 'US-NC',
  'north dakota': 'US-ND',
  ohio: 'US-OH',
  oklahoma: 'US-OK',
  oregon: 'US-OR',
  pennsylvania: 'US-PA',
  'rhode island': 'US-RI',
  'south carolina': 'US-SC',
  'south dakota': 'US-SD',
  tennessee: 'US-TN',
  texas: 'US-TX',
  utah: 'US-UT',
  vermont: 'US-VT',
  virginia: 'US-VA',
  washington: 'US-WA',
  'west virginia': 'US-WV',
  wisconsin: 'US-WI',
  wyoming: 'US-WY'
};

export function normalizeRegionIso(countryIso: string, rawRegion: string): string {
  const country = countryIso.trim().toUpperCase();
  if (country !== 'US') {
    return country;
  }
  const cleaned = rawRegion.trim();
  if (/^US-[A-Z]{2}$/.test(cleaned.toUpperCase())) {
    return cleaned.toUpperCase();
  }
  if (/^[A-Z]{2}$/.test(cleaned.toUpperCase())) {
    return `US-${cleaned.toUpperCase()}`;
  }
  const mapped = US_STATE_NAME_TO_ISO[cleaned.toLowerCase()];
  return mapped ?? 'US';
}

const MOBILE_CARRIER_PATTERNS = [
  /t-mobile/i,
  /verizon\s*wireless/i,
  /at&t\s*mobility/i,
  /vodafone/i,
  /orange\s*mobile/i,
  /telefonica\s*moviles/i,
  /cellco/i,
  /dish\s*wireless/i
];

export function isApplePrivateRelay(info: IpInfoCoreResponse): boolean {
  if (!info.privacy.relay) return false;
  const asnName = info.asn.name.toLowerCase();
  return (
    asnName.includes('icloud') ||
    asnName.includes('apple') ||
    asnName.includes('cloudflare') ||
    asnName.includes('fastly') ||
    asnName.includes('akamai')
  );
}

export function classifyAsn(info: IpInfoCoreResponse): AsnClass {
  if (isApplePrivateRelay(info)) {
    return 'ICLOUD_PRIVATE_RELAY';
  }
  if (
    info.privacy.vpn ||
    info.privacy.proxy ||
    info.privacy.tor ||
    info.privacy.hosting ||
    info.asn.type === 'hosting'
  ) {
    return 'OPAQUE_ANONYMIZER';
  }
  if (info.asn.asn === 'AS14593' || /starlink|spacex/i.test(info.asn.name)) {
    return 'STARLINK';
  }
  if (
    info.asn.type === 'mobile' ||
    MOBILE_CARRIER_PATTERNS.some((p) => p.test(info.asn.name))
  ) {
    return 'MOBILE_CGNAT';
  }
  if (info.asn.type === 'business') {
    return 'CORPORATE_FIXED';
  }
  if (info.asn.type === 'isp') {
    return 'RESIDENTIAL_ISP';
  }
  return 'UNKNOWN';
}

/**
 * Live IPinfo Core HTTP client.
 * Requests ONLY country, region, privacy flags, and ASN metadata.
 * Discards city/lat/lon immediately and never logs raw IPs.
 */
export class LiveIpInfoCoreProvider implements IpInfoProvider {
  constructor(
    private readonly token: string,
    private readonly fetchImpl: typeof fetch = fetch
  ) {}

  async lookup(rawIp: string): Promise<IpInfoCoreResponse | null> {
    const url = `https://ipinfo.io/${encodeURIComponent(rawIp)}?token=${encodeURIComponent(this.token)}`;
    const res = await this.fetchImpl(url, {
      headers: { Accept: 'application/json' }
    });
    if (!res.ok) {
      return null;
    }
    const body = (await res.json()) as Record<string, unknown>;
    const privacyObj = (body.privacy as Record<string, unknown>) ?? {};
    const asnObj = (body.asn as Record<string, unknown>) ?? {};

    // Strictly drop city, loc, postal, hostname — retain only coarse country/region/privacy/asn
    return {
      country: String(body.country ?? '').toUpperCase(),
      region: String(body.region ?? ''),
      privacy: {
        vpn: Boolean(privacyObj.vpn),
        proxy: Boolean(privacyObj.proxy),
        tor: Boolean(privacyObj.tor),
        relay: Boolean(privacyObj.relay),
        hosting: Boolean(privacyObj.hosting)
      },
      asn: {
        asn: String(asnObj.asn ?? ''),
        name: String(asnObj.name ?? ''),
        type: (['isp', 'hosting', 'business', 'education', 'mobile'].includes(
          String(asnObj.type ?? '')
        )
          ? String(asnObj.type)
          : 'unknown') as IpInfoCoreResponse['asn']['type']
      }
    };
  }
}

/**
 * Deterministic offline mock/fixture IPinfo Core provider for local audits, demos, and Vitest.
 */
export class FixtureIpInfoProvider implements IpInfoProvider {
  private readonly map: Map<string, IpInfoCoreResponse>;

  constructor(entries: Record<string, IpInfoCoreResponse> = DEFAULT_FIXTURE_IP_MAP) {
    this.map = new Map(Object.entries(entries));
  }

  async lookup(rawIp: string): Promise<IpInfoCoreResponse | null> {
    return this.map.get(rawIp) ?? null;
  }
}

export const DEFAULT_FIXTURE_IP_MAP: Record<string, IpInfoCoreResponse> = {
  // Home NJ residential Comcast
  '198.51.100.10': {
    country: 'US',
    region: 'New Jersey',
    privacy: { vpn: false, proxy: false, tor: false, relay: false, hosting: false },
    asn: { asn: 'AS7922', name: 'Comcast Cable Communications', type: 'isp' }
  },
  // NY residential Verizon Fios
  '198.51.100.20': {
    country: 'US',
    region: 'New York',
    privacy: { vpn: false, proxy: false, tor: false, relay: false, hosting: false },
    asn: { asn: 'AS701', name: 'Verizon Business / Fios', type: 'isp' }
  },
  // NY T-Mobile CGNAT (mobile carrier)
  '198.51.100.21': {
    country: 'US',
    region: 'New York',
    privacy: { vpn: false, proxy: false, tor: false, relay: false, hosting: false },
    asn: { asn: 'AS21928', name: 'T-Mobile USA, Inc.', type: 'mobile' }
  },
  // CA residential AT&T Fiber
  '198.51.100.30': {
    country: 'US',
    region: 'California',
    privacy: { vpn: false, proxy: false, tor: false, relay: false, hosting: false },
    asn: { asn: 'AS7018', name: 'AT&T Services, Inc.', type: 'isp' }
  },
  // AL residential Charter Spectrum
  '198.51.100.40': {
    country: 'US',
    region: 'Alabama',
    privacy: { vpn: false, proxy: false, tor: false, relay: false, hosting: false },
    asn: { asn: 'AS20115', name: 'Charter Communications', type: 'isp' }
  },
  // PA residential Comcast
  '198.51.100.50': {
    country: 'US',
    region: 'Pennsylvania',
    privacy: { vpn: false, proxy: false, tor: false, relay: false, hosting: false },
    asn: { asn: 'AS7922', name: 'Comcast Cable Communications', type: 'isp' }
  },
  // IL residential RCN
  '198.51.100.60': {
    country: 'US',
    region: 'Illinois',
    privacy: { vpn: false, proxy: false, tor: false, relay: false, hosting: false },
    asn: { asn: 'AS6079', name: 'RCN Telecom Services', type: 'isp' }
  },
  // Spain (ES) Telefónica Fiber
  '203.0.113.10': {
    country: 'ES',
    region: 'Madrid',
    privacy: { vpn: false, proxy: false, tor: false, relay: false, hosting: false },
    asn: { asn: 'AS3352', name: 'Telefonica de Espana', type: 'isp' }
  },
  // Spain (ES) Starlink mobile/satellite
  '203.0.113.11': {
    country: 'ES',
    region: 'Catalonia',
    privacy: { vpn: false, proxy: false, tor: false, relay: false, hosting: false },
    asn: { asn: 'AS14593', name: 'SpaceX Starlink', type: 'isp' }
  },
  // Estonia (EE) Telia Eesti
  '203.0.113.20': {
    country: 'EE',
    region: 'Harju',
    privacy: { vpn: false, proxy: false, tor: false, relay: false, hosting: false },
    asn: { asn: 'AS3249', name: 'Telia Eesti AS', type: 'isp' }
  },
  // Germany (DE) Deutsche Telekom
  '203.0.113.30': {
    country: 'DE',
    region: 'Berlin',
    privacy: { vpn: false, proxy: false, tor: false, relay: false, hosting: false },
    asn: { asn: 'AS3320', name: 'Deutsche Telekom AG', type: 'isp' }
  },
  // Commercial VPN (NordVPN / Datacamp Hosting)
  '203.0.113.90': {
    country: 'NL',
    region: 'North Holland',
    privacy: { vpn: true, proxy: false, tor: false, relay: false, hosting: true },
    asn: { asn: 'AS212238', name: 'Datacamp Limited', type: 'hosting' }
  },
  // Apple iCloud Private Relay (retained!)
  '203.0.113.95': {
    country: 'US',
    region: 'California',
    privacy: { vpn: false, proxy: false, tor: false, relay: true, hosting: false },
    asn: { asn: 'AS13335', name: 'Cloudflare / Apple iCloud Private Relay', type: 'isp' }
  },
  // GL.iNet home-tunnel residential IP appearing in NY
  '198.51.100.77': {
    country: 'US',
    region: 'New York',
    privacy: { vpn: false, proxy: false, tor: false, relay: false, hosting: false },
    asn: { asn: 'AS701', name: 'Verizon Fios Residential', type: 'isp' }
  }
};
