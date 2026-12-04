import crypto from 'node:crypto';
import type { AuthenticatedAgentClaims, AuthenticatedOwner } from './types.ts';

// In-memory random fallback when AGENTVAULT_JWT_SECRET is unset in local preview.
const EPHEMERAL_DEV_SECRET = crypto.randomBytes(32).toString('hex');

function getSigningSecret(): string {
  const configured = process.env.AGENTVAULT_JWT_SECRET?.trim();
  return configured && configured.length >= 16 ? configured : EPHEMERAL_DEV_SECRET;
}

export function generateId(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(10).toString('hex')}`;
}

export function hashPassword(password: string, salt?: string): string {
  const usedSalt = salt ?? crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, usedSalt, 32).toString('hex');
  return `${usedSalt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  const derivedHex = crypto.scryptSync(password, salt, 32).toString('hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const derivedBuf = Buffer.from(derivedHex, 'hex');
  if (expectedBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, derivedBuf);
}

export function generateAgentApiKey(): {
  rawKey: string;
  keyPrefix: string;
  secretHash: string;
} {
  const prefix = crypto.randomBytes(4).toString('hex');
  const secretPart = crypto.randomBytes(24).toString('base64url');
  const rawKey = `avk_live_${prefix}_${secretPart}`;
  const keyPrefix = `avk_live_${prefix}`;
  const secretHash = hashAgentSecret(rawKey);
  return { rawKey, keyPrefix, secretHash };
}

export function hashAgentSecret(rawKey: string): string {
  return crypto
    .createHmac('sha256', getSigningSecret())
    .update(rawKey)
    .digest('hex');
}

export function verifyAgentSecret(rawKey: string, storedHash: string): boolean {
  const computed = hashAgentSecret(rawKey);
  const a = Buffer.from(computed, 'hex');
  const b = Buffer.from(storedHash, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function base64UrlEncode(input: Buffer | string): string {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  return buf.toString('base64url');
}

function base64UrlDecode(input: string): string {
  return Buffer.from(input, 'base64url').toString('utf8');
}

export function signJwt(payload: Record<string, unknown>, ttlSeconds: number): string {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'HS256', typ: 'JWT' };
  const fullPayload = {
    ...payload,
    iat: now,
    exp: now + ttlSeconds,
  };
  const headerEnc = base64UrlEncode(JSON.stringify(header));
  const payloadEnc = base64UrlEncode(JSON.stringify(fullPayload));
  const signingInput = `${headerEnc}.${payloadEnc}`;
  const sig = crypto
    .createHmac('sha256', getSigningSecret())
    .update(signingInput)
    .digest('base64url');
  return `${signingInput}.${sig}`;
}

export function verifyJwt<T extends Record<string, unknown>>(
  token: string,
  expectedIssuer: string,
  expectedAudience?: string
): { valid: true; payload: T } | { valid: false; reason: 'INVALID' | 'EXPIRED' | 'AUDIENCE' } {
  const parts = token.split('.');
  if (parts.length !== 3) return { valid: false, reason: 'INVALID' };
  const [headerEnc, payloadEnc, sigEnc] = parts;
  const signingInput = `${headerEnc}.${payloadEnc}`;
  const expectedSig = crypto
    .createHmac('sha256', getSigningSecret())
    .update(signingInput)
    .digest('base64url');

  const sigBuf = Buffer.from(sigEnc);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return { valid: false, reason: 'INVALID' };
  }

  try {
    const parsed = JSON.parse(base64UrlDecode(payloadEnc)) as T & {
      exp?: number;
      iss?: string;
      aud?: string;
    };
    const now = Math.floor(Date.now() / 1000);
    if (typeof parsed.exp !== 'number' || parsed.exp <= now) {
      return { valid: false, reason: 'EXPIRED' };
    }
    if (parsed.iss !== expectedIssuer) {
      return { valid: false, reason: 'INVALID' };
    }
    if (expectedAudience && parsed.aud !== expectedAudience) {
      return { valid: false, reason: 'AUDIENCE' };
    }
    return { valid: true, payload: parsed };
  } catch {
    return { valid: false, reason: 'INVALID' };
  }
}

export function signOwnerToken(owner: AuthenticatedOwner, ttlSeconds = 60 * 60 * 12): string {
  return signJwt(
    {
      iss: 'agentvault-auth',
      aud: 'agentvault-dashboard',
      sub: owner.auth_user_id,
      email: owner.email,
      display_name: owner.display_name,
      role: owner.role,
      org_id: owner.organization_id ?? 'org_default',
      sid: owner.session_id,
      aal: owner.aal ?? 'aal1',
      mfa_enabled: Boolean(owner.mfa_enabled),
      mfa_verified: Boolean(owner.mfa_verified),
      email_verified: Boolean(owner.email_verified),
      phone: owner.phone ?? null,
      phone_verified: Boolean(owner.phone_verified),
      is_demo: Boolean(owner.is_demo),
      auth_provider: owner.auth_provider ?? 'password',
    },
    ttlSeconds
  );
}

export function signAgentToken(claims: Omit<AuthenticatedAgentClaims, 'iat' | 'exp' | 'iss' | 'aud'>, ttlSeconds = 900): string {
  return signJwt(
    {
      iss: 'agentvault',
      aud: 'agentvault-gateway',
      ...claims,
    },
    ttlSeconds
  );
}

function deriveEncryptionKey(): Buffer {
  return crypto.createHash('sha256').update(`agentvault-enc:${getSigningSecret()}`).digest();
}

export function encryptSecret(plaintext: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', deriveEncryptionKey(), iv);
  const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${enc.toString('base64url')}`;
}

export function decryptSecret(encoded: string): string {
  const parts = encoded.split('.');
  if (parts.length !== 3) {
    throw new Error('INVALID_ENCRYPTED_SECRET');
  }
  const [ivEnc, tagEnc, dataEnc] = parts;
  const iv = Buffer.from(ivEnc, 'base64url');
  const tag = Buffer.from(tagEnc, 'base64url');
  const data = Buffer.from(dataEnc, 'base64url');
  const decipher = crypto.createDecipheriv('aes-256-gcm', deriveEncryptionKey(), iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
}

export function hashOtpCode(code: string, salt?: string): string {
  const usedSalt = salt ?? crypto.randomBytes(12).toString('hex');
  const digest = crypto
    .createHmac('sha256', getSigningSecret())
    .update(`${usedSalt}:${code.trim().toUpperCase()}`)
    .digest('hex');
  return `${usedSalt}:${digest}`;
}

export function verifyOtpCode(code: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  const computed = crypto
    .createHmac('sha256', getSigningSecret())
    .update(`${salt}:${code.trim().toUpperCase()}`)
    .digest('hex');
  const a = Buffer.from(computed, 'hex');
  const b = Buffer.from(expectedHex, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export interface PasswordPolicyResult {
  valid: boolean;
  score: number; // 0..100
  label: 'Weak' | 'Fair' | 'Strong' | 'Hardened';
  checks: {
    min_length: boolean;
    has_uppercase: boolean;
    has_lowercase: boolean;
    has_number: boolean;
    has_special: boolean;
  };
  errors: string[];
}

export function validatePasswordPolicy(password: string): PasswordPolicyResult {
  const checks = {
    min_length: password.length >= 10,
    has_uppercase: /[A-Z]/.test(password),
    has_lowercase: /[a-z]/.test(password),
    has_number: /\d/.test(password),
    has_special: /[^A-Za-z0-9\s]/.test(password),
  };

  const errors: string[] = [];
  if (!checks.min_length) errors.push('Use at least 10 characters');
  if (!checks.has_uppercase) errors.push('Include an uppercase letter');
  if (!checks.has_lowercase) errors.push('Include a lowercase letter');
  if (!checks.has_number) errors.push('Include at least one digit');
  if (!checks.has_special) errors.push('Include a special character (e.g. !@#$%)');

  const passedCount = Object.values(checks).filter(Boolean).length;
  const lengthBonus = password.length >= 14 ? 15 : password.length >= 12 ? 8 : 0;
  const score = Math.min(100, passedCount * 17 + lengthBonus);
  const label: PasswordPolicyResult['label'] =
    score >= 85 && errors.length === 0
      ? 'Hardened'
      : errors.length === 0
        ? 'Strong'
        : score >= 50
          ? 'Fair'
          : 'Weak';

  return {
    valid: errors.length === 0,
    score,
    label,
    checks,
    errors,
  };
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const sortedKeys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${sortedKeys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

export function computePayloadHash(payload: unknown): string {
  return crypto.createHash('sha256').update(canonicalJson(payload)).digest('hex');
}

const SECRET_KEY_PATTERN = /(secret|token|password|api_key|apikey|authorization|credential|private_key)/i;
const RAW_SECRET_VALUE_PATTERN = /(avk_live_[a-zA-Z0-9_-]+|Bearer\s+[a-zA-Z0-9._-]+|AIza[0-9A-Za-z_-]{20,}|sk-[a-zA-Z0-9]{16,})/g;

export function redactSecrets(input: unknown): unknown {
  if (input === null || input === undefined) return input;
  if (typeof input === 'string') {
    return input.replace(RAW_SECRET_VALUE_PATTERN, '[REDACTED]');
  }
  if (Array.isArray(input)) {
    return input.map((item) => redactSecrets(item));
  }
  if (typeof input === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
      if (SECRET_KEY_PATTERN.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = redactSecrets(v);
      }
    }
    return out;
  }
  return input;
}
