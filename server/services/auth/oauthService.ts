import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import {
  generateId,
  hashOtpCode,
  verifyOtpCode,
  signJwt,
  verifyJwt,
  redactSecrets,
  hashPasswordAsync,
  validatePasswordPolicy,
} from '../../core/crypto.ts';
import { getCleanEnv, getEffectiveAppUrl, getGoogleOAuthCredentials, isAllowedOrigin } from '../../core/env.ts';
import {
  createSupabaseAnonClient,
  createSupabaseAdminClient,
  getAuthCapabilities,
  isDevMailboxEnabled,
} from '../supabaseAuthService.ts';
import {
  getFreeDeliveryConfig,
  isValidE164Phone,
  normalizeE164Phone,
  sendDirectEmailOtp,
  sendDirectFreeSmsOtp,
  sendDirectPasswordResetEmail,
} from '../freeDeliveryService.ts';
import {
  hydrateOAuthHandshakeFromSupabase,
  hydrateUserFromSupabase,
  isSupabaseStoreConfigured,
  syncOAuthHandshakeToSupabase,
  syncOtpChallengeToSupabase,
  syncUserAndOrgToSupabase,
} from '../../db/supabaseStore.ts';
import type { AuthenticatedOwner } from '../../core/types.ts';
import { recordAuthSecurityEvent } from './securityEventsService.ts';
import { createOwnerSession, revokeAllOwnerSessions, verifyOwnerSessionToken } from './sessionService.ts';
import { rowToAuthenticatedOwner } from './types.ts';
import { syncExternalUserIntoLocalDb } from './passwordAuthService.ts';

export function checkOtpSendRateLimit(
  db: DatabaseSync,
  channel: 'email_otp' | 'phone_otp' | 'email_verify' | 'password_reset',
  target: string
): { allowed: true } | { allowed: false; retry_after_seconds: number; message: string } {
  const recent = db
    .prepare(
      `SELECT created_at FROM auth_otp_challenges
       WHERE channel = ? AND target = ?
       ORDER BY created_at DESC LIMIT 5`
    )
    .all(channel, target.toLowerCase()) as Array<{ created_at: string }>;

  const now = Date.now();
  if (recent.length > 0) {
    const lastMs = new Date(recent[0].created_at).getTime();
    const diffSec = Math.floor((now - lastMs) / 1000);
    if (diffSec < 60) {
      const wait = 60 - diffSec;
      return {
        allowed: false,
        retry_after_seconds: wait,
        message: `Please wait ${wait}s before requesting another code.`,
      };
    }
  }

  const fiveMinAgo = now - 5 * 60 * 1000;
  const recentWindowCount = recent.filter((r) => new Date(r.created_at).getTime() >= fiveMinAgo).length;
  if (recentWindowCount >= 3) {
    return {
      allowed: false,
      retry_after_seconds: 300,
      message: 'OTP rate limit reached (3 requests per 5 minutes). Try again shortly.',
    };
  }

  return { allowed: true };
}

function storeLocalOtpChallenge(
  db: DatabaseSync,
  input: {
    userId?: string | null;
    channel: 'email_otp' | 'phone_otp';
    target: string;
    otpCode: string;
    ttlSeconds: number;
  }
): void {
  const now = new Date();
  const expiresAt = new Date(now.getTime() + input.ttlSeconds * 1000).toISOString();
  db.prepare(
    `UPDATE auth_otp_challenges SET consumed_at = ?
     WHERE channel = ? AND target = ? AND consumed_at IS NULL`
  ).run(now.toISOString(), input.channel, input.target.toLowerCase());

  db.prepare(
    `INSERT INTO auth_otp_challenges (id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, 0, 5, ?, ?)`
  ).run(
    generateId('otp'),
    input.userId ?? null,
    input.channel,
    input.target.toLowerCase(),
    hashOtpCode(input.otpCode),
    expiresAt,
    now.toISOString()
  );
}

function verifyLocalOtpChallenge(
  db: DatabaseSync,
  channel: 'email_otp' | 'phone_otp',
  target: string,
  submittedCode: string
):
  | { mode: 'none' }
  | { mode: 'verified'; userId: string | null }
  | { mode: 'rejected'; status: number; error: string; message: string } {
  const row = db
    .prepare(
      `SELECT * FROM auth_otp_challenges
       WHERE channel = ? AND target = ? AND consumed_at IS NULL
       ORDER BY created_at DESC LIMIT 1`
    )
    .get(channel, target.toLowerCase()) as Record<string, unknown> | undefined;

  if (!row || String(row.code_hash) === 'supabase_managed') {
    return { mode: 'none' };
  }

  if (new Date(String(row.expires_at)).getTime() <= Date.now()) {
    return {
      mode: 'rejected',
      status: 401,
      error: 'OTP_EXPIRED',
      message: 'This verification code has expired. Request a new code.',
    };
  }

  const attempts = Number(row.attempts ?? 0);
  const maxAttempts = Number(row.max_attempts ?? 5);
  if (attempts >= maxAttempts) {
    return {
      mode: 'rejected',
      status: 429,
      error: 'OTP_ATTEMPTS_EXCEEDED',
      message: 'Too many invalid code attempts. Request a new verification code.',
    };
  }

  if (!verifyOtpCode(submittedCode.trim(), String(row.code_hash))) {
    db.prepare('UPDATE auth_otp_challenges SET attempts = attempts + 1 WHERE id = ?').run(String(row.id));
    return {
      mode: 'rejected',
      status: 401,
      error: 'INVALID_OR_EXPIRED_OTP',
      message: 'Invalid verification code.',
    };
  }

  const nowIso = new Date().toISOString();
  const upd = db
    .prepare('UPDATE auth_otp_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL')
    .run(nowIso, String(row.id));

  if (Number(upd.changes) !== 1) {
    return {
      mode: 'rejected',
      status: 401,
      error: 'OTP_REPLAYED',
      message: 'This verification code has already been used.',
    };
  }

  return {
    mode: 'verified',
    userId: row.user_id ? String(row.user_id) : null,
  };
}

async function upsertVerifiedLocalEmailUser(
  db: DatabaseSync,
  email: string,
  authProvider: string
): Promise<Record<string, unknown>> {
  const normalized = email.trim().toLowerCase();
  const existing = db
    .prepare('SELECT * FROM users WHERE LOWER(email) = LOWER(?)')
    .get(normalized) as Record<string, unknown> | undefined;

  if (existing) {
    if (Number(existing.is_demo ?? 0) === 1) {
      throw new Error('DEMO_IDENTITY_ISOLATED');
    }
    db.prepare('UPDATE users SET email_verified = 1, auth_provider = ? WHERE auth_user_id = ?').run(
      authProvider,
      String(existing.auth_user_id)
    );
    return db
      .prepare('SELECT * FROM users WHERE auth_user_id = ?')
      .get(String(existing.auth_user_id)) as Record<string, unknown>;
  }

  const userId = generateId('usr');
  const orgId = generateId('org');
  const displayName = normalized.split('@')[0];
  const now = new Date().toISOString();
  const placeholderPw = await hashPasswordAsync(crypto.randomBytes(24).toString('hex'));

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `INSERT INTO users (
        auth_user_id, email, display_name, password_hash, role, phone,
        email_verified, phone_verified, mfa_enabled, auth_provider, supabase_user_id,
        organization_id, failed_login_attempts, password_updated_at, is_demo, created_at
      ) VALUES (?, ?, ?, ?, 'owner', NULL, 1, 0, 0, ?, NULL, ?, 0, ?, 0, ?)`
    ).run(userId, normalized, displayName, placeholderPw, authProvider, orgId, now, now);

    db.prepare(
      'INSERT INTO organizations (id, name, owner_user_id, is_demo, created_at) VALUES (?, ?, ?, 0, ?)'
    ).run(orgId, `${displayName}'s Organization`, userId, now);

    db.prepare(
      'INSERT INTO organization_members (organization_id, user_id, role, invited_by, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(orgId, userId, 'owner', userId, now);

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as Record<string, unknown>;
}

async function upsertVerifiedLocalPhoneUser(db: DatabaseSync, phone: string): Promise<Record<string, unknown>> {
  const existing = db
    .prepare('SELECT * FROM users WHERE phone = ? AND is_demo = 0')
    .get(phone) as Record<string, unknown> | undefined;

  if (existing) {
    db.prepare('UPDATE users SET phone_verified = 1 WHERE auth_user_id = ?').run(String(existing.auth_user_id));
    return db
      .prepare('SELECT * FROM users WHERE auth_user_id = ?')
      .get(String(existing.auth_user_id)) as Record<string, unknown>;
  }

  const userId = generateId('usr');
  const orgId = generateId('org');
  const digits = phone.replace(/[^0-9]/g, '');
  const fallbackEmail = `${digits}@phone.agentvault.local`;
  const now = new Date().toISOString();
  const placeholderPw = await hashPasswordAsync(crypto.randomBytes(24).toString('hex'));

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `INSERT INTO users (
        auth_user_id, email, display_name, password_hash, role, phone,
        email_verified, phone_verified, mfa_enabled, auth_provider, supabase_user_id,
        organization_id, failed_login_attempts, password_updated_at, is_demo, created_at
      ) VALUES (?, ?, ?, ?, 'owner', ?, 0, 1, 0, 'phone_otp', NULL, ?, 0, ?, 0, ?)`
    ).run(userId, fallbackEmail, phone, placeholderPw, phone, orgId, now, now);

    db.prepare(
      'INSERT INTO organizations (id, name, owner_user_id, is_demo, created_at) VALUES (?, ?, ?, 0, ?)'
    ).run(orgId, `${phone} Organization`, userId, now);

    db.prepare(
      'INSERT INTO organization_members (organization_id, user_id, role, invited_by, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(orgId, userId, 'owner', userId, now);

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as Record<string, unknown>;
}

export async function dispatchEmailOtp(
  db: DatabaseSync,
  identifierOrEmail: string,
  ipAddress?: string | null
): Promise<
  | {
      ok: true;
      message: string;
      delivery_channel: 'email' | 'mobile_linked_email';
      delivery_engine: string;
      expires_in_seconds: number;
      cooldown_seconds: number;
    }
  | { ok: false; status: number; error: string; message: string; retry_after_seconds?: number }
> {
  const raw = identifierOrEmail.trim();
  const isEmail = raw.includes('@');
  let targetEmail = raw.toLowerCase();
  let mobileContext: string | null = null;

  if (isEmail) {
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(targetEmail)) {
      return { ok: false, status: 400, error: 'INVALID_EMAIL', message: 'Enter a valid email address or E.164 mobile number.' };
    }
  } else {
    const normalizedPhone = normalizeE164Phone(raw);
    if (!isValidE164Phone(normalizedPhone)) {
      return {
        ok: false,
        status: 400,
        error: 'INVALID_IDENTIFIER',
        message: 'Enter a valid email address or international E.164 mobile number (e.g. +14155550199).',
      };
    }
    mobileContext = normalizedPhone;
  }

  const caps = await getAuthCapabilities();
  if (!caps.methods.email_otp.operational) {
    return {
      ok: false,
      status: 503,
      error: 'PROVIDER_NOT_CONFIGURED',
      message: caps.methods.email_otp.reason,
    };
  }

  if (mobileContext) {
    const mobileRl = checkOtpSendRateLimit(db, 'email_otp', `mobile:${mobileContext}`);
    if (!mobileRl.allowed) {
      return {
        ok: false,
        status: 429,
        error: 'OTP_RATE_LIMITED',
        message: mobileRl.message,
        retry_after_seconds: mobileRl.retry_after_seconds,
      };
    }

    const matchedUser = db
      .prepare('SELECT auth_user_id, email FROM users WHERE phone = ? AND is_demo = 0')
      .get(mobileContext) as { auth_user_id: string; email: string } | undefined;

    const now = new Date();
    db.prepare(
      `INSERT INTO auth_otp_challenges (id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, created_at)
       VALUES (?, NULL, 'email_otp', ?, 'supabase_managed', 0, 5, ?, ?)`
    ).run(generateId('otp'), `mobile:${mobileContext}`, new Date(now.getTime() + 60_000).toISOString(), now.toISOString());

    if (!matchedUser || matchedUser.email.endsWith('@phone.agentvault.local')) {
      recordAuthSecurityEvent(db, {
        email_or_target: mobileContext,
        event_type: 'MOBILE_LINKED_OTP_SKIPPED',
        outcome: 'DENIED',
        ip_address: ipAddress,
        detail: 'No registered non-demo email-linked account found for submitted mobile number.',
      });
      return {
        ok: true,
        delivery_channel: 'mobile_linked_email',
        delivery_engine: caps.free_otp.email_delivery_engine,
        message: 'If an AgentVault account is linked to this mobile number, a verification code has been sent.',
        expires_in_seconds: 600,
        cooldown_seconds: 60,
      };
    }
    targetEmail = matchedUser.email.toLowerCase();
  }

  const rl = checkOtpSendRateLimit(db, 'email_otp', targetEmail);
  if (!rl.allowed) {
    return {
      ok: false,
      status: 429,
      error: 'OTP_RATE_LIMITED',
      message: rl.message,
      retry_after_seconds: rl.retry_after_seconds,
    };
  }

  const freeCfg = getFreeDeliveryConfig();
  if (freeCfg.directEmailConfigured) {
    const otpCode = String(crypto.randomInt(100000, 1000000));
    const sent = await sendDirectEmailOtp({
      to: targetEmail,
      otpCode,
      ttlMinutes: 10,
      mobileContext,
    });
    if (!sent.ok) {
      const safeDetail = String(redactSecrets(sent.message)).slice(0, 180);
      recordAuthSecurityEvent(db, {
        email_or_target: mobileContext ?? targetEmail,
        event_type: 'EMAIL_OTP_FAILED',
        outcome: 'BLOCKED',
        ip_address: ipAddress,
        detail: safeDetail,
      });
      return {
        ok: false,
        status: 502,
        error: 'EMAIL_DELIVERY_FAILED',
        message: `Unable to send verification code: ${safeDetail}`,
      };
    }
    storeLocalOtpChallenge(db, {
      channel: 'email_otp',
      target: targetEmail,
      otpCode,
      ttlSeconds: 600,
    });
    recordAuthSecurityEvent(db, {
      email_or_target: mobileContext ?? targetEmail,
      event_type: mobileContext ? 'MOBILE_LINKED_EMAIL_OTP_SENT' : 'EMAIL_OTP_SENT',
      outcome: 'SUCCESS',
      ip_address: ipAddress,
      detail: 'Dispatched 6-digit AgentVault verification code.',
    });
    return {
      ok: true,
      delivery_channel: mobileContext ? 'mobile_linked_email' : 'email',
      delivery_engine: sent.provider,
      message: mobileContext
        ? 'If an AgentVault account is linked to this mobile number, a verification code has been sent.'
        : 'AgentVault has sent a verification code to your email address.',
      expires_in_seconds: 600,
      cooldown_seconds: 60,
    };
  }

  const supabase = createSupabaseAnonClient();
  if (!supabase) {
    if (!isDevMailboxEnabled()) {
      return {
        ok: false,
        status: 503,
        error: 'PROVIDER_NOT_CONFIGURED',
        message: 'Verification code delivery is temporarily unavailable.',
      };
    }
    const otpCode = String(crypto.randomInt(100000, 1000000));
    storeLocalOtpChallenge(db, {
      channel: 'email_otp',
      target: targetEmail,
      otpCode,
      ttlSeconds: 600,
    });
    const now = new Date();
    db.prepare(
      `INSERT INTO dev_mailbox (id, channel, target, subject, body_text, action_url, code, expires_at, created_at)
       VALUES (?, 'email_otp', ?, ?, ?, NULL, ?, ?, ?)`
    ).run(
      generateId('mail'),
      targetEmail,
      'Your AgentVault Verification Code',
      `Your single-use 6-digit verification code is ${otpCode} (valid for 10 minutes).`,
      otpCode,
      new Date(now.getTime() + 600_000).toISOString(),
      now.toISOString()
    );
    return {
      ok: true,
      delivery_channel: mobileContext ? 'mobile_linked_email' : 'email',
      delivery_engine: 'dev_mailbox',
      message: mobileContext
        ? 'If an AgentVault account is linked to this mobile number, a verification code has been sent.'
        : 'AgentVault has sent a verification code to your local dev mailbox.',
      expires_in_seconds: 600,
      cooldown_seconds: 60,
    };
  }

  const { error } = await supabase.auth.signInWithOtp({
    email: targetEmail,
    options: {
      shouldCreateUser: true,
      emailRedirectTo: caps.callback_urls.app_oauth_callback,
    },
  });

  if (error) {
    return { ok: false, status: 400, error: 'OTP_DISPATCH_ERROR', message: error.message };
  }

  const now = new Date();
  db.prepare(
    `INSERT INTO auth_otp_challenges (id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, created_at)
     VALUES (?, NULL, 'email_otp', ?, 'supabase_managed', 0, 5, ?, ?)`
  ).run(generateId('otp'), targetEmail, new Date(now.getTime() + 600_000).toISOString(), now.toISOString());

  return {
    ok: true,
    delivery_channel: mobileContext ? 'mobile_linked_email' : 'email',
    delivery_engine: 'supabase_email',
    message: mobileContext
      ? 'If an AgentVault account is linked to this mobile number, a verification code or sign-in link has been sent.'
      : 'AgentVault has sent a verification code or sign-in link to your email address.',
    expires_in_seconds: 600,
    cooldown_seconds: 60,
  };
}

export async function verifyEmailOtp(
  db: DatabaseSync,
  input: { email: string; token: string; rememberMe?: boolean; ipAddress?: string | null; userAgent?: string | null }
) {
  const raw = input.email.trim();
  let resolvedEmail = raw.toLowerCase();
  if (!raw.includes('@')) {
    const normalizedPhone = normalizeE164Phone(raw);
    if (!isValidE164Phone(normalizedPhone)) {
      return {
        ok: false as const,
        status: 400,
        error: 'INVALID_IDENTIFIER',
        message: 'Enter a valid email address or E.164 mobile number.',
      };
    }
    const matched = db
      .prepare('SELECT email FROM users WHERE phone = ? AND is_demo = 0')
      .get(normalizedPhone) as { email: string } | undefined;
    if (!matched) {
      return {
        ok: false as const,
        status: 401,
        error: 'INVALID_OR_EXPIRED_OTP',
        message: 'Invalid or expired verification code.',
      };
    }
    resolvedEmail = matched.email.toLowerCase();
  }

  const caps = await getAuthCapabilities();
  if (!caps.methods.email_otp.operational) {
    return {
      ok: false as const,
      status: 503,
      error: 'PROVIDER_NOT_CONFIGURED',
      message: caps.methods.email_otp.reason,
    };
  }

  const localCheck = verifyLocalOtpChallenge(db, 'email_otp', resolvedEmail, input.token);
  if (localCheck.mode === 'rejected') {
    return {
      ok: false as const,
      status: localCheck.status,
      error: localCheck.error,
      message: localCheck.message,
    };
  }

  if (localCheck.mode === 'verified') {
    const userRow = await upsertVerifiedLocalEmailUser(db, resolvedEmail, 'email_otp');
    const sessionRes = createOwnerSession(db, userRow, {
      authMethod: 'email_otp',
      rememberMe: input.rememberMe,
      mfaVerified: false,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
    });
    recordAuthSecurityEvent(db, {
      user_id: sessionRes.owner.auth_user_id,
      email_or_target: resolvedEmail,
      event_type: 'EMAIL_OTP_VERIFIED',
      outcome: 'SUCCESS',
      ip_address: input.ipAddress,
      detail: 'Verified free 6-digit Email OTP.',
    });
    return { ok: true as const, ...sessionRes, mfa_required: Number(userRow.mfa_enabled ?? 0) === 1 };
  }

  const freeCfg = getFreeDeliveryConfig();
  if (freeCfg.directEmailConfigured || isDevMailboxEnabled()) {
    const supabaseFallback = createSupabaseAnonClient();
    if (!supabaseFallback || freeCfg.directEmailConfigured) {
      return {
        ok: false as const,
        status: 401,
        error: 'INVALID_OR_EXPIRED_OTP',
        message: 'Invalid, expired, or already used verification code.',
      };
    }
  }

  const supabase = createSupabaseAnonClient();
  if (!supabase) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_OR_EXPIRED_OTP',
      message: 'Invalid or expired verification code.',
    };
  }

  const res = await supabase.auth.verifyOtp({
    email: resolvedEmail,
    token: input.token.trim(),
    type: 'email',
  });

  if (res.error || !res.data.user) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_OR_EXPIRED_OTP',
      message: res.error?.message || 'Invalid or expired verification code.',
    };
  }

  const userRow = await syncExternalUserIntoLocalDb(db, {
    supabaseUserId: res.data.user.id,
    email: res.data.user.email ?? resolvedEmail,
    displayName: String(res.data.user.user_metadata?.display_name ?? resolvedEmail.split('@')[0]),
    emailVerified: true,
    authProvider: 'email_otp',
  });

  const sessionRes = createOwnerSession(db, userRow, {
    authMethod: 'email_otp',
    rememberMe: input.rememberMe,
    mfaVerified: false,
    ipAddress: input.ipAddress,
    userAgent: input.userAgent,
  });

  return { ok: true as const, ...sessionRes, mfa_required: Number(userRow.mfa_enabled ?? 0) === 1 };
}

export async function dispatchPhoneOtp(
  db: DatabaseSync,
  phone: string,
  ipAddress?: string | null
) {
  const normalized = normalizeE164Phone(phone);
  if (!isValidE164Phone(normalized)) {
    return {
      ok: false as const,
      status: 400,
      error: 'INVALID_PHONE',
      message: 'Enter mobile number in international E.164 format (e.g. +14155550100).',
    };
  }

  const caps = await getAuthCapabilities();
  if (!caps.methods.phone_otp.operational) {
    return {
      ok: false as const,
      status: 503,
      error: 'SMS_PROVIDER_NOT_CONFIGURED',
      message: caps.sms_provider.detail,
    };
  }

  const rl = checkOtpSendRateLimit(db, 'phone_otp', normalized);
  if (!rl.allowed) {
    return {
      ok: false as const,
      status: 429,
      error: 'OTP_RATE_LIMITED',
      message: rl.message,
      retry_after_seconds: rl.retry_after_seconds,
    };
  }

  const freeCfg = getFreeDeliveryConfig();
  if (freeCfg.directFreeSmsConfigured) {
    const otpCode = String(crypto.randomInt(100000, 1000000));
    const sent = await sendDirectFreeSmsOtp({
      phone: normalized,
      otpCode,
      ttlMinutes: 5,
    });
    if (!sent.ok) {
      const safeDetail = String(redactSecrets(sent.message)).slice(0, 180);
      return {
        ok: false as const,
        status: 502,
        error: 'FREE_SMS_DELIVERY_FAILED',
        message: `Unable to deliver mobile verification code: ${safeDetail}`,
      };
    }

    storeLocalOtpChallenge(db, {
      channel: 'phone_otp',
      target: normalized,
      otpCode,
      ttlSeconds: 300,
    });

    return {
      ok: true as const,
      message: 'AgentVault has sent a 6-digit verification code to your mobile number.',
      expires_in_seconds: 300,
      cooldown_seconds: 60,
    };
  }

  const supabase = createSupabaseAnonClient();
  if (!supabase) {
    return {
      ok: false as const,
      status: 503,
      error: 'SMS_PROVIDER_NOT_CONFIGURED',
      message: 'Direct mobile SMS verification is not available right now.',
    };
  }

  const { error } = await supabase.auth.signInWithOtp({ phone: normalized });
  if (error) {
    return { ok: false as const, status: 400, error: 'SMS_OTP_ERROR', message: error.message };
  }

  const now = new Date();
  db.prepare(
    `INSERT INTO auth_otp_challenges (id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, created_at)
     VALUES (?, NULL, 'phone_otp', ?, 'supabase_managed', 0, 5, ?, ?)`
  ).run(generateId('otp'), normalized, new Date(now.getTime() + 300_000).toISOString(), now.toISOString());

  return {
    ok: true as const,
    message: 'AgentVault has sent a 6-digit verification code to your mobile number.',
    expires_in_seconds: 300,
    cooldown_seconds: 60,
  };
}

export async function verifyPhoneOtp(
  db: DatabaseSync,
  input: { phone: string; token: string; rememberMe?: boolean; ipAddress?: string | null; userAgent?: string | null }
) {
  const normalized = normalizeE164Phone(input.phone);
  const caps = await getAuthCapabilities();
  if (!caps.methods.phone_otp.operational) {
    return {
      ok: false as const,
      status: 503,
      error: 'SMS_PROVIDER_NOT_CONFIGURED',
      message: 'Direct mobile SMS verification is not available right now.',
    };
  }

  const localCheck = verifyLocalOtpChallenge(db, 'phone_otp', normalized, input.token);
  if (localCheck.mode === 'rejected') {
    return {
      ok: false as const,
      status: localCheck.status,
      error: localCheck.error,
      message: localCheck.message,
    };
  }

  if (localCheck.mode === 'verified') {
    const userRow = await upsertVerifiedLocalPhoneUser(db, normalized);
    const sessionRes = createOwnerSession(db, userRow, {
      authMethod: 'phone_otp',
      rememberMe: input.rememberMe,
      mfaVerified: false,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
    });
    return { ok: true as const, ...sessionRes, mfa_required: Number(userRow.mfa_enabled ?? 0) === 1 };
  }

  const freeCfg = getFreeDeliveryConfig();
  if (freeCfg.directFreeSmsConfigured) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_OR_EXPIRED_OTP',
      message: 'Invalid, expired, or already used SMS verification code.',
    };
  }

  const supabase = createSupabaseAnonClient();
  if (!supabase) {
    return {
      ok: false as const,
      status: 503,
      error: 'SMS_PROVIDER_NOT_CONFIGURED',
      message: 'Supabase Auth client unavailable.',
    };
  }

  const res = await supabase.auth.verifyOtp({
    phone: normalized,
    token: input.token.trim(),
    type: 'sms',
  });

  if (res.error || !res.data.user) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_OR_EXPIRED_OTP',
      message: res.error?.message || 'Invalid or expired SMS code.',
    };
  }

  const fallbackEmail = res.data.user.email ?? `${normalized.replace(/[^0-9]/g, '')}@phone.agentvault.local`;
  const userRow = await syncExternalUserIntoLocalDb(db, {
    supabaseUserId: res.data.user.id,
    email: fallbackEmail,
    displayName: normalized,
    emailVerified: Boolean(res.data.user.email_confirmed_at),
    phone: normalized,
    phoneVerified: true,
    authProvider: 'phone_otp',
  });

  const sessionRes = createOwnerSession(db, userRow, {
    authMethod: 'phone_otp',
    rememberMe: input.rememberMe,
    mfaVerified: false,
    ipAddress: input.ipAddress,
    userAgent: input.userAgent,
  });

  return { ok: true as const, ...sessionRes, mfa_required: Number(userRow.mfa_enabled ?? 0) === 1 };
}

export function listDevMailboxMessages(
  db: DatabaseSync,
  filters?: { channel?: string; target?: string; limit?: number }
) {
  if (!isDevMailboxEnabled()) {
    return [];
  }
  const where: string[] = [];
  const params: Array<string | number> = [];
  if (filters?.channel) {
    where.push('channel = ?');
    params.push(filters.channel);
  }
  if (filters?.target) {
    where.push('LOWER(target) = LOWER(?)');
    params.push(filters.target.trim());
  }
  const limit = Math.min(Math.max(filters?.limit ?? 20, 1), 100);
  const sql = `
    SELECT id, channel, target, subject, body_text, action_url, code, expires_at, created_at
    FROM dev_mailbox
    ${where.length > 0 ? `WHERE ${where.join(' AND ')}` : ''}
    ORDER BY created_at DESC
    LIMIT ?
  `;
  params.push(limit);
  return db.prepare(sql).all(...params) as Array<{
    id: string;
    channel: string;
    target: string;
    subject: string;
    body_text: string;
    action_url: string | null;
    code: string | null;
    expires_at: string;
    created_at: string;
  }>;
}

function decodeJwtPayloadUnsafe(token: string): Record<string, unknown> | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function isSupabaseRecoveryJwt(token: string): boolean {
  const payload = decodeJwtPayloadUnsafe(token);
  if (!payload) return false;
  const amr = payload.amr;
  if (Array.isArray(amr)) {
    return amr.some((entry) => {
      if (typeof entry === 'string') return entry === 'recovery';
      if (entry && typeof entry === 'object') {
        return (entry as { method?: unknown }).method === 'recovery';
      }
      return false;
    });
  }
  return false;
}

export async function dispatchPasswordResetEmail(
  db: DatabaseSync,
  email: string,
  ipAddress?: string | null,
  requestOrigin?: string
) {
  const normalized = email.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized)) {
    return {
      ok: false as const,
      status: 400,
      error: 'INVALID_EMAIL',
      message: 'Enter a valid email address.',
    };
  }

  const caps = await getAuthCapabilities(requestOrigin);
  const neutralMsg =
    'If an account is associated with that email address, password reset instructions have been sent.';

  if (!caps.methods.password_reset.operational) {
    return {
      ok: false as const,
      status: 503,
      error: 'PROVIDER_NOT_CONFIGURED',
      message: caps.methods.password_reset.reason,
    };
  }

  const rl = checkOtpSendRateLimit(db, 'password_reset', normalized);
  if (!rl.allowed) {
    return {
      ok: false as const,
      status: 429,
      error: 'OTP_RATE_LIMITED',
      message: rl.message,
      retry_after_seconds: rl.retry_after_seconds,
    };
  }

  const appUrl = getEffectiveAppUrl(requestOrigin);
  const recoveryCallbackUrl = `${appUrl}/auth/callback?flow=recovery`;
  let userRow = db
    .prepare('SELECT auth_user_id, email, supabase_user_id, is_demo FROM users WHERE LOWER(email) = LOWER(?) AND is_demo = 0')
    .get(normalized) as { auth_user_id: string; email: string; supabase_user_id: string | null; is_demo: number } | undefined;

  if (!userRow && isSupabaseStoreConfigured()) {
    await hydrateUserFromSupabase(db, { email: normalized });
    userRow = db
      .prepare('SELECT auth_user_id, email, supabase_user_id, is_demo FROM users WHERE LOWER(email) = LOWER(?) AND is_demo = 0')
      .get(normalized) as { auth_user_id: string; email: string; supabase_user_id: string | null; is_demo: number } | undefined;
  }

  const supabase = createSupabaseAnonClient();
  const freeCfg = getFreeDeliveryConfig();

  if (userRow && freeCfg.directEmailConfigured) {
    const now = new Date();
    const ttlMs = 900_000;
    const expiresAt = new Date(now.getTime() + ttlMs).toISOString();
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const challengeId = generateId('pwr');
    const hashed = hashOtpCode(rawToken);
    db.prepare(
      `INSERT INTO auth_otp_challenges (id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, created_at)
       VALUES (?, ?, 'password_reset', ?, ?, 0, 1, ?, ?)`
    ).run(challengeId, userRow.auth_user_id, normalized, hashed, expiresAt, now.toISOString());

    if (isSupabaseStoreConfigured()) {
      await syncUserAndOrgToSupabase(db, userRow.auth_user_id);
      await syncOtpChallengeToSupabase({
        id: challengeId,
        user_id: userRow.auth_user_id,
        channel: 'password_reset',
        target: normalized,
        code_hash: hashed,
        attempts: 0,
        max_attempts: 1,
        expires_at: expiresAt,
        consumed_at: null,
        created_at: now.toISOString(),
      });
    }

    const resetUrl = `${recoveryCallbackUrl}#recovery_token=${encodeURIComponent(rawToken)}`;
    const sent = await sendDirectPasswordResetEmail({
      to: normalized,
      resetUrl,
      ttlMinutes: 15,
    });
    if (!sent.ok) {
      const safeDetail = String(redactSecrets(sent.message)).slice(0, 180);
      return {
        ok: false as const,
        status: 502,
        error: 'EMAIL_DELIVERY_FAILED',
        message: `Unable to send password reset instructions: ${safeDetail}`,
      };
    }
  } else if (supabase) {
    const { error: resetErr } = await supabase.auth.resetPasswordForEmail(normalized, {
      redirectTo: recoveryCallbackUrl,
    });
    if (resetErr) {
      return {
        ok: false as const,
        status: resetErr.status === 429 ? 429 : 502,
        error: 'EMAIL_DELIVERY_FAILED',
        message: 'Unable to send password reset instructions.',
      };
    }
  } else {
    const now = new Date();
    const ttlMs = 900_000;
    const expiresAt = new Date(now.getTime() + ttlMs).toISOString();

    if (userRow) {
      const rawToken = crypto.randomBytes(32).toString('base64url');
      const challengeId = generateId('pwr');
      const hashed = hashOtpCode(rawToken);
      db.prepare(
        `INSERT INTO auth_otp_challenges (id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, created_at)
         VALUES (?, ?, 'password_reset', ?, ?, 0, 1, ?, ?)`
      ).run(challengeId, userRow.auth_user_id, normalized, hashed, expiresAt, now.toISOString());

      const resetUrl = `${recoveryCallbackUrl}#recovery_token=${encodeURIComponent(rawToken)}`;
      if (freeCfg.directEmailConfigured) {
        await sendDirectPasswordResetEmail({ to: normalized, resetUrl, ttlMinutes: 15 });
      } else if (isDevMailboxEnabled()) {
        db.prepare(
          `INSERT INTO dev_mailbox (id, channel, target, subject, body_text, action_url, code, expires_at, created_at)
           VALUES (?, 'password_reset', ?, ?, ?, ?, NULL, ?, ?)`
        ).run(
          generateId('mail'),
          normalized,
          'Reset your AgentVault password',
          `Open the single-use reset link within 15 minutes: ${resetUrl}`,
          resetUrl,
          expiresAt,
          now.toISOString()
        );
      }
    }
  }

  return { ok: true as const, message: neutralMsg, cooldown_seconds: 60 };
}

export async function completePasswordReset(
  db: DatabaseSync,
  input: {
    recoveryToken?: string;
    recoveryCode?: string;
    recoveryRefreshToken?: string;
    newPassword: string;
    ipAddress?: string | null;
  }
) {
  const policy = validatePasswordPolicy(input.newPassword);
  if (!policy.valid) {
    return {
      ok: false as const,
      status: 400,
      error: 'WEAK_PASSWORD',
      message: `Password does not meet security policy: ${policy.errors.join(', ')}.`,
    };
  }

  const recoveryCode = input.recoveryCode?.trim() || '';
  const recoveryToken = input.recoveryToken?.trim() || '';
  const ip = input.ipAddress ?? null;

  if (!recoveryCode && !recoveryToken) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_RECOVERY_TOKEN',
      message: 'Password reset link is invalid or has expired.',
    };
  }

  const supabase = createSupabaseAnonClient();
  const admin = createSupabaseAdminClient();

  if (recoveryCode) {
    if (!supabase) {
      return { ok: false as const, status: 503, error: 'PROVIDER_NOT_CONFIGURED', message: 'Recovery service unavailable.' };
    }
    const ex = await supabase.auth.exchangeCodeForSession(recoveryCode);
    if (ex.error || !ex.data?.session?.access_token) {
      return { ok: false as const, status: 401, error: 'INVALID_RECOVERY_TOKEN', message: 'Password reset link is invalid or expired.' };
    }
    const sbUser = ex.data.user ?? ex.data.session.user;
    if (admin && sbUser) {
      await admin.auth.admin.updateUserById(sbUser.id, { password: input.newPassword });
    }
    return { ok: true as const, message: 'Password updated. Sign in with your new password.' };
  }

  let activeLocalChallenges = db
    .prepare(
      `SELECT id, user_id, target, code_hash, expires_at
       FROM auth_otp_challenges
       WHERE channel = 'password_reset'
         AND code_hash NOT IN ('supabase_managed', 'unusable_anchor')
         AND consumed_at IS NULL`
    )
    .all() as Array<{ id: string; user_id: string | null; target: string; code_hash: string; expires_at: string }>;

  let matchedLocal = activeLocalChallenges.find((ch) => verifyOtpCode(recoveryToken, ch.code_hash));
  if (matchedLocal) {
    const nowIso = new Date().toISOString();
    if (Date.parse(matchedLocal.expires_at) <= Date.now() || !matchedLocal.user_id) {
      db.prepare('UPDATE auth_otp_challenges SET consumed_at = ? WHERE id = ?').run(nowIso, matchedLocal.id);
      return {
        ok: false as const,
        status: 401,
        error: 'INVALID_RECOVERY_TOKEN',
        message: 'Password reset link is invalid or has expired.',
      };
    }
    const consumeRes = db
      .prepare('UPDATE auth_otp_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL')
      .run(nowIso, matchedLocal.id);
    if (Number(consumeRes.changes ?? 0) !== 1) {
      return {
        ok: false as const,
        status: 401,
        error: 'INVALID_RECOVERY_TOKEN',
        message: 'Password reset link has already been used.',
      };
    }
    if (matchedLocal.user_id) {
      const resetHash = await hashPasswordAsync(input.newPassword);
      db.prepare('UPDATE users SET password_hash = ?, failed_login_attempts = 0, locked_until = NULL WHERE auth_user_id = ?').run(
        resetHash,
        matchedLocal.user_id
      );
      revokeAllOwnerSessions(db, matchedLocal.user_id);
    }
    return { ok: true as const, message: 'Password updated and all prior sessions revoked.' };
  }

  return { ok: false as const, status: 401, error: 'INVALID_RECOVERY_TOKEN', message: 'Password reset link is invalid or expired.' };
}

export async function completePasswordResetWithSupabaseToken(
  db: DatabaseSync,
  supabaseAccessToken: string,
  newPassword: string,
  ipAddress?: string | null
) {
  return completePasswordReset(db, {
    recoveryToken: supabaseAccessToken,
    newPassword,
    ipAddress,
  });
}

export async function createOAuthHandshakeRecord(
  db: DatabaseSync | undefined,
  provider: 'google' | 'github'
): Promise<{ nonce: string; poll_secret: string } | null> {
  if (!db) return null;
  const nonce = crypto.randomBytes(16).toString('base64url');
  const pollSecret = crypto.randomBytes(24).toString('base64url');
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 10 * 60_000).toISOString();
  const row = {
    nonce,
    poll_secret_hash: hashOtpCode(pollSecret),
    provider,
    status: 'PENDING',
    result_json: null,
    error_message: null,
    expires_at: expiresAt,
    created_at: now.toISOString(),
  };
  db.prepare(
    `INSERT INTO oauth_handshakes (nonce, poll_secret_hash, provider, status, result_json, error_message, expires_at, created_at)
     VALUES (?, ?, ?, 'PENDING', NULL, NULL, ?, ?)`
  ).run(row.nonce, row.poll_secret_hash, row.provider, row.expires_at, row.created_at);
  if (isSupabaseStoreConfigured()) {
    await syncOAuthHandshakeToSupabase(row);
  }
  return { nonce, poll_secret: pollSecret };
}

export async function completeOAuthHandshakeRecord(
  db: DatabaseSync,
  input: {
    nonce: string;
    status: 'COMPLETED' | 'ERROR';
    result?: {
      owner: AuthenticatedOwner;
      access_token: string;
      refresh_cookie_token: string | null;
      mfa_required: boolean;
      expires_in: number;
    };
    error_message?: string;
  }
): Promise<boolean> {
  if (!input.nonce) return false;
  let existing = db
    .prepare('SELECT * FROM oauth_handshakes WHERE nonce = ?')
    .get(input.nonce) as Record<string, unknown> | undefined;
  if (!existing && isSupabaseStoreConfigured()) {
    await hydrateOAuthHandshakeFromSupabase(db, input.nonce);
    existing = db
      .prepare('SELECT * FROM oauth_handshakes WHERE nonce = ?')
      .get(input.nonce) as Record<string, unknown> | undefined;
  }
  if (!existing) return false;
  if (Date.parse(String(existing.expires_at)) <= Date.now()) return false;

  const resultJson = input.result ? JSON.stringify(input.result) : null;
  const errMsg = input.error_message ?? null;
  db.prepare(
    `UPDATE oauth_handshakes SET status = ?, result_json = ?, error_message = ? WHERE nonce = ? AND status = 'PENDING'`
  ).run(input.status, resultJson, errMsg, input.nonce);

  if (isSupabaseStoreConfigured()) {
    await syncOAuthHandshakeToSupabase({
      nonce: input.nonce,
      poll_secret_hash: String(existing.poll_secret_hash),
      provider: String(existing.provider),
      status: input.status,
      result_json: input.result ?? null,
      error_message: errMsg,
      expires_at: String(existing.expires_at),
      created_at: String(existing.created_at),
    });
  }
  return true;
}

export async function getOAuthHandshakeStatus(
  db: DatabaseSync,
  nonce: string,
  pollSecret: string
) {
  let row = db
    .prepare('SELECT * FROM oauth_handshakes WHERE nonce = ?')
    .get(nonce) as Record<string, unknown> | undefined;

  if ((!row || row.status === 'PENDING') && isSupabaseStoreConfigured()) {
    await hydrateOAuthHandshakeFromSupabase(db, nonce);
    row = db
      .prepare('SELECT * FROM oauth_handshakes WHERE nonce = ?')
      .get(nonce) as Record<string, unknown> | undefined;
  }

  if (!row) {
    return { ok: false, status: 404, error: 'HANDSHAKE_NOT_FOUND', message: 'OAuth sign-in session expired or not found.' };
  }
  if (!verifyOtpCode(pollSecret, String(row.poll_secret_hash))) {
    return { ok: false, status: 403, error: 'INVALID_HANDSHAKE_SECRET', message: 'Invalid handshake verification token.' };
  }
  if (Date.parse(String(row.expires_at)) <= Date.now()) {
    return { ok: false, status: 410, error: 'HANDSHAKE_EXPIRED', message: 'OAuth sign-in session expired.' };
  }

  const st = String(row.status) as 'PENDING' | 'COMPLETED' | 'ERROR';
  if (st === 'COMPLETED' && row.result_json) {
    const parsed = JSON.parse(String(row.result_json)) as {
      owner: AuthenticatedOwner;
      access_token: string;
      refresh_cookie_token?: string | null;
      mfa_required: boolean;
      expires_in: number;
    };
    return { ok: true, state: 'COMPLETED' as const, ...parsed };
  }
  if (st === 'ERROR') {
    return { ok: true, state: 'ERROR' as const, error_message: row.error_message ? String(row.error_message) : 'Sign-in failed.' };
  }
  return { ok: true, state: 'PENDING' as const };
}

export async function buildOAuthProviderUrl(
  provider: 'google' | 'github',
  requestOrigin?: string,
  openerOrigin?: string,
  db?: DatabaseSync
) {
  const caps = await getAuthCapabilities(requestOrigin);
  const cap = provider === 'google' ? caps.methods.google_oauth : caps.methods.github_oauth;

  if (!cap.operational) {
    return {
      ok: false as const,
      status: 503,
      error: 'OAUTH_NOT_CONFIGURED',
      message: `${provider === 'google' ? 'Google' : 'Social'} sign-in is currently unavailable.`,
      callback_urls: caps.callback_urls,
      setup_steps: cap.setup_steps ?? [],
    };
  }

  let safeOpenerOrigin = '';
  if (openerOrigin && isAllowedOrigin(openerOrigin)) {
    try {
      safeOpenerOrigin = new URL(openerOrigin.trim()).origin;
    } catch {
      safeOpenerOrigin = '';
    }
  }
  if (!safeOpenerOrigin) {
    safeOpenerOrigin = caps.app_url;
  }

  if (provider === 'google') {
    const { clientId: googleClientId } = getGoogleOAuthCredentials();
    const handshake = await createOAuthHandshakeRecord(db, 'google');
    const callbackNonce = handshake?.nonce ?? crypto.randomBytes(12).toString('hex');
    const stateJwt = signJwt(
      {
        iss: 'agentvault-google-state',
        aud: 'google',
        r: caps.callback_urls.app_oauth_callback,
        o: safeOpenerOrigin || caps.app_url,
        n: callbackNonce,
      },
      600
    );
    const params = new URLSearchParams({
      client_id: googleClientId,
      redirect_uri: caps.callback_urls.app_oauth_callback,
      response_type: 'code',
      scope: 'openid email profile',
      access_type: 'offline',
      prompt: 'select_account',
      state: `google.${stateJwt}`,
    });
    return {
      ok: true as const,
      url: `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`,
      callback_url: caps.callback_urls.app_oauth_callback,
      nonce: handshake?.nonce,
      poll_secret: handshake?.poll_secret,
    };
  }

  const supabase = createSupabaseAnonClient();
  if (supabase) {
    const { data, error } = await supabase.auth.signInWithOAuth({
      provider,
      options: {
        redirectTo: caps.callback_urls.app_oauth_callback,
        skipBrowserRedirect: true,
      },
    });
    if (error || !data?.url) {
      return {
        ok: false as const,
        status: 400,
        error: 'OAUTH_URL_ERROR',
        message: 'Unable to start sign-in right now.',
      };
    }
    return { ok: true as const, url: data.url, callback_url: caps.callback_urls.app_oauth_callback };
  }

  return {
    ok: false as const,
    status: 503,
    error: 'OAUTH_NOT_CONFIGURED',
    message: 'Sign-in provider is currently unavailable.',
  };
}

export async function exchangeDirectGoogleCode(
  db: DatabaseSync,
  input: {
    code: string;
    state?: string | null;
    fallbackRedirectUri: string;
    ipAddress?: string | null;
    userAgent?: string | null;
  }
) {
  const { clientId, clientSecret } = getGoogleOAuthCredentials();
  if (!clientId || !clientSecret) {
    return {
      ok: false as const,
      status: 503,
      error: 'OAUTH_NOT_CONFIGURED',
      message: 'Google sign-in is currently unavailable.',
    };
  }

  if (!input.state || !input.state.startsWith('google.')) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_OAUTH_STATE',
      message: 'Missing or invalid Google sign-in state parameter.',
    };
  }

  const verified = verifyJwt<{ r?: string }>(
    input.state.slice('google.'.length),
    'agentvault-google-state',
    'google'
  );
  if (!verified.valid) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_OAUTH_STATE',
      message: 'Google sign-in session expired or could not be verified.',
    };
  }
  const redirectUri = verified.payload.r || input.fallbackRedirectUri;

  const tokenEndpoint = process.env.AGENTVAULT_GOOGLE_TOKEN_URL?.trim() || 'https://oauth2.googleapis.com/token';
  const userinfoEndpoint =
    process.env.AGENTVAULT_GOOGLE_USERINFO_URL?.trim() || 'https://openidconnect.googleapis.com/v1/userinfo';

  const bodyParams = new URLSearchParams({
    code: input.code,
    client_id: clientId,
    client_secret: clientSecret,
    redirect_uri: redirectUri,
    grant_type: 'authorization_code',
  });

  const tokenResp = await fetch(tokenEndpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: bodyParams.toString(),
  });
  const tokenJson = (await tokenResp.json().catch(() => ({}))) as {
    access_token?: string;
  };
  if (!tokenResp.ok || !tokenJson.access_token) {
    return {
      ok: false as const,
      status: 401,
      error: 'OAUTH_EXCHANGE_FAILED',
      message: 'Unable to complete Google sign-in.',
    };
  }

  const userResp = await fetch(userinfoEndpoint, {
    headers: { Authorization: `Bearer ${tokenJson.access_token}` },
  });
  const profile = (await userResp.json().catch(() => ({}))) as {
    sub?: string;
    email?: string;
    email_verified?: boolean;
    name?: string;
  };
  if (!userResp.ok || !profile.email || !profile.sub) {
    return {
      ok: false as const,
      status: 401,
      error: 'OAUTH_USERINFO_FAILED',
      message: 'Could not read your verified Google email profile.',
    };
  }

  const userRow = await syncExternalUserIntoLocalDb(db, {
    supabaseUserId: `google:${profile.sub}`,
    email: profile.email,
    displayName: profile.name?.trim() || profile.email.split('@')[0],
    emailVerified: profile.email_verified !== false,
    authProvider: 'google',
  });

  const sessionRes = createOwnerSession(db, userRow, {
    authMethod: 'google',
    rememberMe: true,
    mfaVerified: false,
    ipAddress: input.ipAddress,
    userAgent: input.userAgent,
  });

  recordAuthSecurityEvent(db, {
    user_id: sessionRes.owner.auth_user_id,
    email_or_target: sessionRes.owner.email,
    event_type: 'GOOGLE_SIGNIN',
    outcome: 'SUCCESS',
    ip_address: input.ipAddress,
    detail: 'Signed in to AgentVault with Google.',
  });

  return { ok: true as const, ...sessionRes, mfa_required: Number(userRow.mfa_enabled ?? 0) === 1 };
}

export async function finalizeSupabaseAccessTokenLogin(
  db: DatabaseSync,
  accessToken: string,
  providerHint: string,
  ipAddress?: string | null,
  userAgent?: string | null
) {
  const supabase = createSupabaseAnonClient();
  if (!supabase) {
    return {
      ok: false as const,
      status: 503,
      error: 'AUTH_NOT_CONFIGURED',
      message: 'Sign-in session verification is currently unavailable.',
    };
  }
  const userRes = await supabase.auth.getUser(accessToken);
  if (userRes.error || !userRes.data.user) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_SESSION_TOKEN',
      message: 'Sign-in link or session token is invalid or has expired.',
    };
  }
  const sbUser = userRes.data.user;
  const email = sbUser.email ?? `${sbUser.id}@oauth.agentvault.local`;
  const displayName = String(
    sbUser.user_metadata?.full_name ??
      sbUser.user_metadata?.name ??
      email.split('@')[0]
  );
  const emailVerified = Boolean(sbUser.email_confirmed_at);

  const userRow = await syncExternalUserIntoLocalDb(db, {
    supabaseUserId: sbUser.id,
    email,
    displayName,
    emailVerified,
    phone: sbUser.phone ?? null,
    phoneVerified: Boolean(sbUser.phone_confirmed_at),
    authProvider: providerHint || 'supabase_oauth',
  });

  const sessionRes = createOwnerSession(db, userRow, {
    authMethod: providerHint || 'supabase_oauth',
    rememberMe: true,
    mfaVerified: false,
    ipAddress,
    userAgent,
  });

  return { ok: true as const, ...sessionRes, mfa_required: Number(userRow.mfa_enabled ?? 0) === 1 };
}
