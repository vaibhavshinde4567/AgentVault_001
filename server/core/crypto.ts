import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { getCleanEnv, validateSecretQuality } from './env.ts';
import type { AuthenticatedAgentClaims, AuthenticatedOwner } from './types.ts';

export { validateSecretQuality };

// In-memory fallback if persistent data/.secret write fails in dev
const EPHEMERAL_DEV_SECRET = crypto.randomBytes(32).toString('hex');
const DEV_SECRET_FILE = path.resolve(process.cwd(), 'data', '.secret');

export function getRawSecret(): string {
  const envSecret = getCleanEnv('AGENTVAULT_SECRET');
  if (envSecret) {
    if (process.env.NODE_ENV === 'production') {
      const check = validateSecretQuality(envSecret);
      if (!check.valid) {
        throw new Error(`INSECURE_PRODUCTION_SECRET: ${check.reason}`);
      }
    }
    return envSecret;
  }

  if (process.env.NODE_ENV === 'production') {
    throw new Error(
      'MISSING_AGENTVAULT_SECRET: AGENTVAULT_SECRET is required in production and must be at least 32 high-entropy characters.'
    );
  }

  // Non-production local dev mode: persist key in data/.secret (0600)
  try {
    if (fs.existsSync(DEV_SECRET_FILE)) {
      const persisted = fs.readFileSync(DEV_SECRET_FILE, 'utf8').trim();
      if (persisted.length >= 32) {
        return persisted;
      }
    }
    const dataDir = path.dirname(DEV_SECRET_FILE);
    if (!fs.existsSync(dataDir)) {
      fs.mkdirSync(dataDir, { recursive: true });
    }
    const generated = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(DEV_SECRET_FILE, generated, { mode: 0o600 });
    console.warn(
      '[AgentVault Dev] AGENTVAULT_SECRET is unset; generated random dev secret and persisted to data/.secret (file mode 0600).'
    );
    return generated;
  } catch (_err) {
    console.warn('[AgentVault Dev] Failed writing data/.secret, using in-memory ephemeral secret.');
    return EPHEMERAL_DEV_SECRET;
  }
}

export function deriveKey(purpose: string): Buffer {
  const rawSecret = getRawSecret();
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      Buffer.from(rawSecret, 'utf8'),
      Buffer.alloc(0),
      Buffer.from(`agentvault:${purpose}`, 'utf8'),
      32
    )
  );
}

export function getSigningSecret(): string {
  return deriveKey('session-jwt').toString('hex');
}

export function getVaultMasterSecret(): string | null {
  try {
    return deriveKey('vault-master').toString('hex');
  } catch {
    return null;
  }
}

export function assertVaultMasterSecret(): {
  masterSecret: string;
  mode: 'configured' | 'dev_fallback';
} {
  const rawSecret = getRawSecret(); // Throws in production if missing/weak
  return {
    masterSecret: deriveKey('vault-master').toString('hex'),
    mode: process.env.NODE_ENV === 'production' || getCleanEnv('AGENTVAULT_SECRET') ? 'configured' : 'dev_fallback',
  };
}

export function getCronSecret(): string {
  const explicit = getCleanEnv('CRON_SECRET');
  if (explicit) {
    return explicit;
  }
  return deriveKey('cron').toString('hex');
}

export function generateId(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(10).toString('hex')}`;
}

export const PASSWORD_SCRYPT_PARAMS = {
  version: 'v2',
  N: 16384,
  r: 8,
  p: 1,
  keylen: 32,
  maxmem: 32 * 1024 * 1024,
} as const;

export const PASSWORD_HASH_MAX_CONCURRENCY = 8;

let activePasswordHashOps = 0;
let peakPasswordHashOps = 0;
const passwordHashWaitQueue: Array<() => void> = [];

export function getPasswordHashConcurrencyStats(): {
  active: number;
  queued: number;
  maxConcurrent: number;
  peakActive: number;
} {
  return {
    active: activePasswordHashOps,
    queued: passwordHashWaitQueue.length,
    maxConcurrent: PASSWORD_HASH_MAX_CONCURRENCY,
    peakActive: peakPasswordHashOps,
  };
}

async function withPasswordHashSlot<T>(fn: () => Promise<T>): Promise<T> {
  if (activePasswordHashOps >= PASSWORD_HASH_MAX_CONCURRENCY) {
    await new Promise<void>((resolve) => {
      passwordHashWaitQueue.push(resolve);
    });
  }
  activePasswordHashOps += 1;
  if (activePasswordHashOps > peakPasswordHashOps) {
    peakPasswordHashOps = activePasswordHashOps;
  }
  try {
    return await fn();
  } finally {
    activePasswordHashOps -= 1;
    const next = passwordHashWaitQueue.shift();
    if (next) next();
  }
}

function scryptAsyncBuffer(
  password: string,
  salt: string,
  keylen: number,
  options: crypto.ScryptOptions
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, keylen, options, (err, derivedKey) => {
      if (err) reject(err);
      else resolve(derivedKey);
    });
  });
}

function parseVersionedScryptHash(storedHash: string): {
  kind: 'v2';
  N: number;
  r: number;
  p: number;
  salt: string;
  expectedHex: string;
} | { kind: 'legacy'; salt: string; expectedHex: string } | null {
  if (!storedHash || typeof storedHash !== 'string') return null;

  if (storedHash.startsWith('scrypt$v2$')) {
    const parts = storedHash.split('$');
    if (parts.length !== 5) return null;
    const paramStr = parts[2];
    const salt = parts[3];
    const expectedHex = parts[4];
    if (!salt || !expectedHex || !/^[0-9a-f]+$/i.test(expectedHex)) return null;

    let N = 0;
    let r = 0;
    let p = 0;
    for (const pair of paramStr.split(',')) {
      const [k, v] = pair.split('=');
      if (k === 'N') N = Number(v);
      else if (k === 'r') r = Number(v);
      else if (k === 'p') p = Number(v);
    }

    const isPowerOfTwo = N >= 1024 && N <= 65536 && (N & (N - 1)) === 0;
    if (!isPowerOfTwo || !Number.isInteger(r) || r < 1 || r > 32 || !Number.isInteger(p) || p < 1 || p > 8) {
      return null;
    }
    return { kind: 'v2', N, r, p, salt, expectedHex };
  }

  const legacyParts = storedHash.split(':');
  if (legacyParts.length === 2 && legacyParts[0] && /^[0-9a-f]+$/i.test(legacyParts[1])) {
    return { kind: 'legacy', salt: legacyParts[0], expectedHex: legacyParts[1] };
  }

  return null;
}

export function needsPasswordRehash(
  storedHash: string,
  target: { N: number; r: number; p: number } = PASSWORD_SCRYPT_PARAMS
): boolean {
  const parsed = parseVersionedScryptHash(storedHash);
  if (!parsed || parsed.kind === 'legacy') return true;
  return parsed.N !== target.N || parsed.r !== target.r || parsed.p !== target.p;
}

export async function hashPasswordAsync(
  password: string,
  customParams?: Partial<{ N: number; r: number; p: number; keylen: number }>,
  salt?: string
): Promise<string> {
  const N = customParams?.N ?? PASSWORD_SCRYPT_PARAMS.N;
  const r = customParams?.r ?? PASSWORD_SCRYPT_PARAMS.r;
  const p = customParams?.p ?? PASSWORD_SCRYPT_PARAMS.p;
  const keylen = customParams?.keylen ?? PASSWORD_SCRYPT_PARAMS.keylen;
  const usedSalt = salt ?? crypto.randomBytes(16).toString('hex');
  const maxmem = Math.max(PASSWORD_SCRYPT_PARAMS.maxmem, 256 * N * r);

  const derived = await withPasswordHashSlot(() =>
    scryptAsyncBuffer(password, usedSalt, keylen, { N, r, p, maxmem })
  );
  return `scrypt$${PASSWORD_SCRYPT_PARAMS.version}$N=${N},r=${r},p=${p}$${usedSalt}$${derived.toString('hex')}`;
}

export async function verifyPasswordAsync(password: string, storedHash: string): Promise<boolean> {
  const parsed = parseVersionedScryptHash(storedHash);
  if (!parsed) return false;

  const expectedBuf = Buffer.from(parsed.expectedHex, 'hex');
  if (expectedBuf.length === 0) return false;

  const options: crypto.ScryptOptions =
    parsed.kind === 'v2'
      ? {
          N: parsed.N,
          r: parsed.r,
          p: parsed.p,
          maxmem: Math.max(PASSWORD_SCRYPT_PARAMS.maxmem, 256 * parsed.N * parsed.r),
        }
      : { N: 16384, r: 8, p: 1, maxmem: PASSWORD_SCRYPT_PARAMS.maxmem };

  const derivedBuf = await withPasswordHashSlot(() =>
    scryptAsyncBuffer(password, parsed.salt, expectedBuf.length, options)
  );

  if (expectedBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, derivedBuf);
}

/**
 * Synchronous helper reserved strictly for initial DB seeding (`seedDatabase`).
 * All HTTP/runtime auth paths must use `hashPasswordAsync` and `verifyPasswordAsync`.
 */
export function hashPassword(password: string, salt?: string): string {
  const usedSalt = salt ?? crypto.randomBytes(16).toString('hex');
  const { N, r, p, keylen, maxmem } = PASSWORD_SCRYPT_PARAMS;
  const derived = crypto.scryptSync(password, usedSalt, keylen, { N, r, p, maxmem }).toString('hex');
  return `scrypt$${PASSWORD_SCRYPT_PARAMS.version}$N=${N},r=${r},p=${p}$${usedSalt}$${derived}`;
}

/** @deprecated Use `verifyPasswordAsync` in runtime code. */
export function verifyPassword(password: string, storedHash: string): boolean {
  const parsed = parseVersionedScryptHash(storedHash);
  if (!parsed) return false;
  const expectedBuf = Buffer.from(parsed.expectedHex, 'hex');
  if (expectedBuf.length === 0) return false;
  const options: crypto.ScryptOptions =
    parsed.kind === 'v2'
      ? { N: parsed.N, r: parsed.r, p: parsed.p, maxmem: Math.max(PASSWORD_SCRYPT_PARAMS.maxmem, 256 * parsed.N * parsed.r) }
      : { N: 16384, r: 8, p: 1, maxmem: PASSWORD_SCRYPT_PARAMS.maxmem };
  const derivedBuf = crypto.scryptSync(password, parsed.salt, expectedBuf.length, options);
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
    .createHmac('sha256', deriveKey('agent-jwt'))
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

export function signJwt(
  payload: Record<string, unknown>,
  ttlSeconds: number,
  purpose?: string
): string {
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

  const resolvedPurpose =
    purpose ??
    (payload.iss === 'agentvault'
      ? 'agent-jwt'
      : payload.iss === 'agentvault-google-state'
        ? 'oauth-state'
        : 'session-jwt');

  const sig = crypto
    .createHmac('sha256', deriveKey(resolvedPurpose))
    .update(signingInput)
    .digest('base64url');
  return `${signingInput}.${sig}`;
}

export function verifyJwt<T extends Record<string, unknown>>(
  token: string,
  expectedIssuer: string,
  expectedAudience?: string,
  purpose?: string
): { valid: true; payload: T } | { valid: false; reason: 'INVALID' | 'EXPIRED' | 'AUDIENCE' } {
  const parts = token.split('.');
  if (parts.length !== 3) return { valid: false, reason: 'INVALID' };
  const [headerEnc, payloadEnc, sigEnc] = parts;
  const signingInput = `${headerEnc}.${payloadEnc}`;

  const resolvedPurpose =
    purpose ??
    (expectedIssuer === 'agentvault'
      ? 'agent-jwt'
      : expectedIssuer === 'agentvault-google-state'
        ? 'oauth-state'
        : 'session-jwt');

  const expectedSig = crypto
    .createHmac('sha256', deriveKey(resolvedPurpose))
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
    ttlSeconds,
    'session-jwt'
  );
}

export function signAgentToken(
  claims: Omit<AuthenticatedAgentClaims, 'iat' | 'exp' | 'iss' | 'aud'>,
  ttlSeconds = 900
): string {
  return signJwt(
    {
      iss: 'agentvault',
      aud: 'agentvault-gateway',
      ...claims,
    },
    ttlSeconds,
    'agent-jwt'
  );
}

export function encryptSecret(plaintext: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', deriveKey('totp-encryption'), iv);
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
  const decipher = crypto.createDecipheriv('aes-256-gcm', deriveKey('totp-encryption'), iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
}

export function deriveVaultItemKey(
  masterSecret: Buffer | string,
  itemId: string,
  ownerId: string,
  keyVersion = 2
): Buffer {
  const secretBuf = Buffer.isBuffer(masterSecret) ? masterSecret : Buffer.from(masterSecret, 'utf8');
  const raw = crypto.hkdfSync(
    'sha256',
    secretBuf,
    Buffer.from(`${ownerId}:kv${keyVersion}`, 'utf8'),
    Buffer.from(`agentvault-vault:${itemId}:${ownerId}:v${keyVersion}`, 'utf8'),
    32
  );
  return Buffer.from(raw);
}

export function encryptVaultField(
  plaintext: string,
  itemId: string,
  ownerId: string,
  keyVersion = 2
): { ciphertext: string; nonce: string; tag: string; key_version: number } {
  const masterKey = deriveKey('vault-master');
  const key = deriveVaultItemKey(masterKey, itemId, ownerId, keyVersion);
  const nonce = crypto.randomBytes(12); // unique 96-bit nonce
  const aad = Buffer.from(`${itemId}:${ownerId}`, 'utf8');
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ciphertext: encrypted.toString('base64url'),
    nonce: nonce.toString('base64url'),
    tag: tag.toString('base64url'),
    key_version: keyVersion,
  };
}

function decryptLegacyVaultField(
  encrypted: { ciphertext: string; nonce: string; tag: string; key_version?: number },
  itemId: string,
  ownerId: string
): string {
  const legacyCandidates: Array<{ name: string; secret: string | Buffer }> = [];

  // Legacy key 1: AGENTVAULT_VAULT_KEY (if present in environment for migration)
  const legacyVaultKey = process.env.AGENTVAULT_VAULT_KEY;
  if (legacyVaultKey) {
    legacyCandidates.push({ name: 'AGENTVAULT_VAULT_KEY', secret: legacyVaultKey });
  }

  // Legacy key 2: dev-vault:${SESSION_SECRET} (if present in environment for migration)
  const legacySessionSecret = process.env.SESSION_SECRET;
  if (legacySessionSecret) {
    legacyCandidates.push({ name: 'SESSION_SECRET', secret: `dev-vault:${legacySessionSecret}` });
  }

  // Legacy key 3: deriveKey('vault-master') with kv1
  try {
    legacyCandidates.push({ name: 'derived-vault-master', secret: deriveKey('vault-master') });
  } catch {
    // ignore
  }

  const nonce = Buffer.from(encrypted.nonce, 'base64url');
  const tag = Buffer.from(encrypted.tag, 'base64url');
  const data = Buffer.from(encrypted.ciphertext, 'base64url');
  const aad = Buffer.from(`${itemId}:${ownerId}`, 'utf8');

  for (const candidate of legacyCandidates) {
    try {
      const itemKey = deriveVaultItemKey(candidate.secret, itemId, ownerId, 1);
      const decipher = crypto.createDecipheriv('aes-256-gcm', itemKey, nonce);
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      const plaintext = Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
      if (candidate.name !== 'derived-vault-master') {
        console.warn(
          `[AgentVault Deprecation] Decrypted legacy vault item ${itemId} using legacy ${candidate.name}. Lazy migration to AGENTVAULT_SECRET (key_version 2) active.`
        );
      }
      return plaintext;
    } catch {
      // try next candidate
    }
  }

  throw new Error(`VAULT_DECRYPT_FAILED: Unable to decrypt legacy vault item ${itemId} with available keys.`);
}

export function decryptVaultField(
  encrypted: { ciphertext: string; nonce: string; tag: string; key_version?: number },
  itemId: string,
  ownerId: string
): string {
  const keyVersion = encrypted.key_version ?? 1;

  if (keyVersion >= 2) {
    const masterKey = deriveKey('vault-master');
    const key = deriveVaultItemKey(masterKey, itemId, ownerId, keyVersion);
    const nonce = Buffer.from(encrypted.nonce, 'base64url');
    const tag = Buffer.from(encrypted.tag, 'base64url');
    const data = Buffer.from(encrypted.ciphertext, 'base64url');
    const aad = Buffer.from(`${itemId}:${ownerId}`, 'utf8');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
  }

  return decryptLegacyVaultField(encrypted, itemId, ownerId);
}

export function computeLocalSecretHmac(plaintext: string): string {
  return crypto
    .createHmac('sha256', deriveKey('secret-reuse-hmac'))
    .update(`vault-reuse:${plaintext}`)
    .digest('hex');
}

export function hashOtpCode(code: string, salt?: string): string {
  const usedSalt = salt ?? crypto.randomBytes(12).toString('hex');
  const digest = crypto
    .createHmac('sha256', deriveKey('otp-hmac'))
    .update(`${usedSalt}:${code.trim().toUpperCase()}`)
    .digest('hex');
  return `sha256:${usedSalt}:${digest}`;
}

export function verifyOtpCode(code: string, storedHash: string): boolean {
  const normalized = code.trim().toUpperCase();
  const parts = storedHash.split(':');
  if (parts.length === 3 && parts[0] === 'sha256') {
    const [, salt, expectedHex] = parts;
    const computedHmac = crypto
      .createHmac('sha256', deriveKey('otp-hmac'))
      .update(`${salt}:${normalized}`)
      .digest('hex');
    const a = Buffer.from(computedHmac, 'hex');
    const b = Buffer.from(expectedHex, 'hex');
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      return true;
    }
    // Backward compatibility with legacy plain sha256 otp hash
    const computedPlain = crypto.createHash('sha256').update(`${salt}:${normalized}`).digest('hex');
    const aPlain = Buffer.from(computedPlain, 'hex');
    if (aPlain.length === b.length && crypto.timingSafeEqual(aPlain, b)) {
      return true;
    }
    return false;
  }
  if (parts.length === 2) {
    const [salt, expectedHex] = parts;
    const computed = crypto
      .createHmac('sha256', deriveKey('otp-hmac'))
      .update(`${salt}:${normalized}`)
      .digest('hex');
    const a = Buffer.from(computed, 'hex');
    const b = Buffer.from(expectedHex, 'hex');
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  }
  return false;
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

export function runCryptoSelfTest(): void {
  const purposes = [
    'session-jwt',
    'agent-jwt',
    'oauth-state',
    'otp-hmac',
    'vault-master',
    'totp-encryption',
    'secret-reuse-hmac',
    'audit-hmac',
    'cron',
  ];

  // 1. Proof that different purposes yield different keys
  const keys = new Map<string, string>();
  for (const purpose of purposes) {
    const key = deriveKey(purpose);
    if (!Buffer.isBuffer(key) || key.length !== 32) {
      throw new Error(`CRYPTO_SELF_TEST_FAILED: Purpose '${purpose}' did not produce a 32-byte key.`);
    }
    const hex = key.toString('hex');
    if (keys.has(hex)) {
      throw new Error(`CRYPTO_SELF_TEST_FAILED: Key collision between purposes '${purpose}' and '${keys.get(hex)}'.`);
    }
    keys.set(hex, purpose);
  }

  // 2. Encrypt/decrypt round-trip test (totp-encryption)
  const testPlaintext = 'agentvault-crypto-self-test-round-trip-' + crypto.randomBytes(8).toString('hex');
  const encrypted = encryptSecret(testPlaintext);
  const decrypted = decryptSecret(encrypted);
  if (decrypted !== testPlaintext) {
    throw new Error('CRYPTO_SELF_TEST_FAILED: encryptSecret/decryptSecret round-trip mismatch.');
  }

  // 3. Vault encrypt/decrypt round-trip test (vault-master)
  const testVaultItem = 'vlt_selftest';
  const testOwner = 'usr_selftest';
  const vaultEnc = encryptVaultField(testPlaintext, testVaultItem, testOwner, 2);
  const vaultDec = decryptVaultField(vaultEnc, testVaultItem, testOwner);
  if (vaultDec !== testPlaintext) {
    throw new Error('CRYPTO_SELF_TEST_FAILED: encryptVaultField/decryptVaultField round-trip mismatch.');
  }
}
