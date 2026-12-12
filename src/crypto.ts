import { createHmac, createHash, timingSafeEqual } from 'node:crypto';
import type { AttestationDecision } from './types.js';

/**
 * Deterministic employee pseudonymization:
 * emp_hash = HMAC_SHA256(tenant_pepper, lowercase(trimmed_email))
 */
export function hashEmployeeEmail(tenantPepper: string, email: string): string {
  if (!tenantPepper || tenantPepper.length < 8) {
    throw new Error('tenant_pepper must be at least 8 characters');
  }
  const normalized = email.trim().toLowerCase();
  return createHmac('sha256', tenantPepper).update(normalized).digest('hex');
}

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

export interface AttestationPayload {
  alert_id: string;
  emp_hash: string;
  jurisdiction: string;
  exp: number; // epoch seconds
}

function toBase64Url(input: string): string {
  return Buffer.from(input, 'utf-8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function fromBase64Url(input: string): string {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64').toString('utf-8');
}

export function signAttestationToken(
  secret: string,
  payload: AttestationPayload
): string {
  const encoded = toBase64Url(JSON.stringify(payload));
  const sig = createHmac('sha256', secret)
    .update(encoded)
    .digest('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
  return `${encoded}.${sig}`;
}

export function verifyAttestationToken(
  secret: string,
  token: string,
  nowEpochSec: number = Math.floor(Date.now() / 1000)
): AttestationPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, providedSig] = parts;
  const expectedSig = createHmac('sha256', secret)
    .update(encoded)
    .digest('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');

  const a = Buffer.from(providedSig, 'utf-8');
  const b = Buffer.from(expectedSig, 'utf-8');
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return null;
  }

  try {
    const parsed = JSON.parse(fromBase64Url(encoded)) as AttestationPayload;
    if (
      typeof parsed.alert_id !== 'string' ||
      typeof parsed.emp_hash !== 'string' ||
      typeof parsed.jurisdiction !== 'string' ||
      typeof parsed.exp !== 'number'
    ) {
      return null;
    }
    if (parsed.exp < nowEpochSec) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function isValidAttestationDecision(val: string): val is AttestationDecision {
  return val === 'CONFIRM' || val === 'PERSONAL_LEAVE' || val === 'DISPUTED_VPN';
}
