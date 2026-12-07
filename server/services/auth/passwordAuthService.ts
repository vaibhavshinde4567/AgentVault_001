import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import {
  generateId,
  hashPasswordAsync,
  needsPasswordRehash,
  verifyPasswordAsync,
  validatePasswordPolicy,
  hashOtpCode,
  verifyOtpCode,
  signOwnerToken,
  decryptSecret,
} from '../../core/crypto.ts';
import { verifyTotpToken } from '../../core/totp.ts';
import { ensureOwnerWorkspaceProvisioned } from '../../db/database.ts';
import { syncSessionToSupabase } from '../../db/supabaseStore.ts';
import {
  normalizeE164Phone,
  isValidE164Phone,
} from '../freeDeliveryService.ts';
import {
  createSupabaseAnonClient,
  createSupabaseAdminClient,
  getSupabaseConfig,
} from '../supabaseAuthService.ts';
import type { AuthenticatedOwner, UserRole } from '../../core/types.ts';
import { normalizeRole, ROLE_RANK, AuthSessionRecord, OrganizationMemberRecord } from './types.ts';
import { recordAuthSecurityEvent } from './securityEventsService.ts';
import { createOwnerSession, revokeAllOwnerSessions } from './sessionService.ts';

export async function loginWithEmailPassword(
  db: DatabaseSync,
  input: {
    email: string;
    password: string;
    rememberMe?: boolean;
    ipAddress?: string | null;
    userAgent?: string | null;
  }
): Promise<
  | {
      ok: true;
      owner: AuthenticatedOwner;
      access_token: string;
      session: AuthSessionRecord;
      refresh_cookie_token: string | null;
      mfa_required: boolean;
      expires_in: number;
    }
  | { ok: false; status: number; error: string; message: string; locked_until?: string }
> {
  const normalizedEmail = input.email.trim().toLowerCase();
  const userRow = db
    .prepare('SELECT * FROM users WHERE LOWER(email) = LOWER(?)')
    .get(normalizedEmail) as Record<string, unknown> | undefined;

  if (userRow?.locked_until) {
    const lockMs = new Date(String(userRow.locked_until)).getTime();
    if (lockMs > Date.now()) {
      recordAuthSecurityEvent(db, {
        user_id: String(userRow.auth_user_id),
        email_or_target: normalizedEmail,
        event_type: 'LOGIN_PASSWORD',
        outcome: 'LOCKED',
        ip_address: input.ipAddress,
        detail: 'Sign-in attempt blocked during brute-force lockout window.',
      });
      return {
        ok: false,
        status: 423,
        error: 'ACCOUNT_LOCKED',
        message: 'Too many failed sign-in attempts. Account temporarily locked for security.',
        locked_until: String(userRow.locked_until),
      };
    }
  }

  const supabase = createSupabaseAnonClient();
  let matchedUser = userRow;

  if (supabase && (!userRow || Number(userRow.is_demo ?? 0) === 0)) {
    const sbRes = await supabase.auth.signInWithPassword({
      email: normalizedEmail,
      password: input.password,
    });
    if (!sbRes.error && sbRes.data.user) {
      matchedUser = await syncExternalUserIntoLocalDb(db, {
        supabaseUserId: sbRes.data.user.id,
        email: sbRes.data.user.email ?? normalizedEmail,
        displayName:
          String(sbRes.data.user.user_metadata?.display_name ?? sbRes.data.user.user_metadata?.full_name ?? normalizedEmail.split('@')[0]),
        emailVerified: Boolean(sbRes.data.user.email_confirmed_at),
        phone: sbRes.data.user.phone ?? null,
        phoneVerified: Boolean(sbRes.data.user.phone_confirmed_at),
        authProvider: 'password',
        passwordForSync: input.password,
      });
    } else if (sbRes.error) {
      const msg = (sbRes.error.message || '').toLowerCase();
      const explicitAuthRejection =
        sbRes.error.status === 400 ||
        msg.includes('invalid login credentials') ||
        msg.includes('email not confirmed');
      if (!matchedUser || (Boolean(matchedUser.supabase_user_id) && explicitAuthRejection)) {
        if (matchedUser) {
          const nextFails = Number(matchedUser.failed_login_attempts ?? 0) + 1;
          const shouldLock = nextFails >= 5;
          const lockUntil = shouldLock ? new Date(Date.now() + 15 * 60 * 1000).toISOString() : null;
          db.prepare('UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE auth_user_id = ?').run(
            nextFails,
            lockUntil,
            String(matchedUser.auth_user_id)
          );
          recordAuthSecurityEvent(db, {
            user_id: String(matchedUser.auth_user_id),
            email_or_target: normalizedEmail,
            event_type: 'LOGIN_PASSWORD',
            outcome: shouldLock ? 'LOCKED' : 'DENIED',
            ip_address: input.ipAddress,
            detail: 'Supabase Auth rejected password credentials.',
          });
          if (shouldLock) {
            return {
              ok: false,
              status: 423,
              error: 'ACCOUNT_LOCKED',
              message: 'Account temporarily locked after 5 failed attempts. Try again in 15 minutes or use Account Recovery.',
              locked_until: lockUntil!,
            };
          }
        }
        return {
          ok: false,
          status: 401,
          error: 'INVALID_CREDENTIALS',
          message: 'Invalid email or password.',
        };
      }
    }
  }

  const storedPasswordHash = matchedUser ? String(matchedUser.password_hash ?? '') : '';
  if (!matchedUser || !(await verifyPasswordAsync(input.password, storedPasswordHash))) {
    if (matchedUser) {
      const nextFails = Number(matchedUser.failed_login_attempts ?? 0) + 1;
      const shouldLock = nextFails >= 5;
      const lockUntil = shouldLock ? new Date(Date.now() + 15 * 60 * 1000).toISOString() : null;
      db.prepare('UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE auth_user_id = ?').run(
        nextFails,
        lockUntil,
        String(matchedUser.auth_user_id)
      );
      recordAuthSecurityEvent(db, {
        user_id: String(matchedUser.auth_user_id),
        email_or_target: normalizedEmail,
        event_type: 'LOGIN_PASSWORD',
        outcome: shouldLock ? 'LOCKED' : 'DENIED',
        ip_address: input.ipAddress,
        detail: shouldLock
          ? '5 consecutive failed attempts triggered 15-minute lockout.'
          : `Failed password verification (${nextFails}/5 attempts).`,
      });
      if (shouldLock) {
        return {
          ok: false,
          status: 423,
          error: 'ACCOUNT_LOCKED',
          message: 'Account temporarily locked after 5 failed attempts. Try again in 15 minutes or use Account Recovery.',
          locked_until: lockUntil!,
        };
      }
    }
    return {
      ok: false,
      status: 401,
      error: 'INVALID_CREDENTIALS',
      message: 'Invalid email or password.',
    };
  }

  if (needsPasswordRehash(storedPasswordHash)) {
    const upgradedHash = await hashPasswordAsync(input.password);
    db.prepare(
      'UPDATE users SET password_hash = ?, failed_login_attempts = 0, locked_until = NULL WHERE auth_user_id = ?'
    ).run(upgradedHash, String(matchedUser.auth_user_id));
  } else {
    db.prepare('UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE auth_user_id = ?').run(
      String(matchedUser.auth_user_id)
    );
  }

  const mfaEnabled = Number(matchedUser.mfa_enabled ?? 0) === 1;
  const created = createOwnerSession(db, matchedUser, {
    authMethod: 'password',
    rememberMe: input.rememberMe,
    mfaVerified: false,
    ipAddress: input.ipAddress,
    userAgent: input.userAgent,
  });

  recordAuthSecurityEvent(db, {
    user_id: created.owner.auth_user_id,
    email_or_target: created.owner.email,
    event_type: 'LOGIN_PASSWORD',
    outcome: 'SUCCESS',
    ip_address: input.ipAddress,
    detail: mfaEnabled
      ? 'Password verified; awaiting TOTP MFA step-up (AAL2).'
      : 'Signed in with email and password.',
  });

  return {
    ok: true,
    ...created,
    mfa_required: mfaEnabled,
  };
}

export async function registerAccount(
  db: DatabaseSync,
  input: {
    email: string;
    displayName: string;
    password: string;
    phone?: string;
    rememberMe?: boolean;
    ipAddress?: string | null;
    userAgent?: string | null;
  }
): Promise<
  | {
      ok: true;
      owner: AuthenticatedOwner;
      access_token: string;
      session: AuthSessionRecord;
      refresh_cookie_token: string | null;
      expires_in: number;
      email_verification_sent: boolean;
      supabase_synced: boolean;
    }
  | { ok: false; status: number; error: string; message: string }
> {
  const email = input.email.trim().toLowerCase();
  const displayName = input.displayName.trim();
  const rawPhone = input.phone?.trim() || '';
  const phone = rawPhone ? normalizeE164Phone(rawPhone) : null;

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return { ok: false, status: 400, error: 'INVALID_EMAIL', message: 'Enter a valid email address.' };
  }
  if (phone && !isValidE164Phone(phone)) {
    return {
      ok: false,
      status: 400,
      error: 'INVALID_PHONE',
      message: 'Mobile number must be in international E.164 format (e.g. +14155550199).',
    };
  }
  if (phone) {
    const phoneInUse = db
      .prepare('SELECT auth_user_id FROM users WHERE phone = ? AND is_demo = 0')
      .get(phone);
    if (phoneInUse) {
      return {
        ok: false,
        status: 409,
        error: 'PHONE_ALREADY_REGISTERED',
        message: 'An account with this mobile number is already registered.',
      };
    }
  }
  if (displayName.length < 2) {
    return { ok: false, status: 400, error: 'INVALID_NAME', message: 'Display name must be at least 2 characters.' };
  }
  const policy = validatePasswordPolicy(input.password);
  if (!policy.valid) {
    return {
      ok: false,
      status: 400,
      error: 'WEAK_PASSWORD',
      message: `Password does not meet security policy: ${policy.errors.join(', ')}.`,
    };
  }

  const existing = db.prepare('SELECT auth_user_id FROM users WHERE LOWER(email) = LOWER(?)').get(email);
  if (existing) {
    return {
      ok: false,
      status: 409,
      error: 'EMAIL_ALREADY_REGISTERED',
      message: 'An account with this email already exists.',
    };
  }

  let supabaseUserId: string | null = null;
  let emailVerified = false;
  let emailVerificationSent = false;
  const supabase = createSupabaseAnonClient();
  const cfg = getSupabaseConfig();

  if (supabase) {
    const sbSignUp = await supabase.auth.signUp({
      email,
      password: input.password,
      options: {
        emailRedirectTo: `${cfg.appUrl}/auth/callback`,
        data: { display_name: displayName, role: 'owner' },
      },
    });
    if (sbSignUp.error) {
      return {
        ok: false,
        status: 400,
        error: 'SUPABASE_SIGNUP_ERROR',
        message: sbSignUp.error.message,
      };
    }
    supabaseUserId = sbSignUp.data.user?.id ?? null;
    emailVerified = Boolean(sbSignUp.data.user?.email_confirmed_at);
    emailVerificationSent = !emailVerified;
  }

  const userId = supabaseUserId ?? generateId('usr');
  const orgId = generateId('org');
  const now = new Date().toISOString();
  const pwHash = await hashPasswordAsync(input.password);

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `INSERT INTO users (
        auth_user_id, email, display_name, password_hash, role, phone,
        email_verified, phone_verified, mfa_enabled, auth_provider, supabase_user_id,
        organization_id, failed_login_attempts, password_updated_at, is_demo, created_at
      ) VALUES (?, ?, ?, ?, 'owner', ?, ?, ?, 0, 'password', ?, ?, 0, ?, 0, ?)`
    ).run(
      userId,
      email,
      displayName,
      pwHash,
      phone,
      emailVerified ? 1 : 0,
      0,
      supabaseUserId,
      orgId,
      now,
      now
    );

    db.prepare(
      'INSERT INTO organizations (id, name, owner_user_id, is_demo, created_at) VALUES (?, ?, ?, 0, ?)'
    ).run(orgId, `${displayName}'s Organization`, userId, now);

    db.prepare(
      'INSERT INTO organization_members (organization_id, user_id, role, invited_by, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(orgId, userId, 'owner', userId, now);

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    return {
      ok: false,
      status: 400,
      error: 'REGISTRATION_FAILED',
      message: err instanceof Error ? err.message : 'Unable to register account.',
    };
  }

  ensureOwnerWorkspaceProvisioned(db, userId);
  const userRow = db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as Record<string, unknown>;
  const created = createOwnerSession(db, userRow, {
    authMethod: 'password',
    rememberMe: input.rememberMe,
    mfaVerified: false,
    ipAddress: input.ipAddress,
    userAgent: input.userAgent,
  });

  recordAuthSecurityEvent(db, {
    user_id: userId,
    email_or_target: email,
    event_type: 'REGISTER',
    outcome: 'SUCCESS',
    ip_address: input.ipAddress,
    detail: 'Account registered and provisioned.',
  });

  return {
    ok: true,
    ...created,
    email_verification_sent: emailVerificationSent,
    supabase_synced: Boolean(supabaseUserId),
  };
}

export async function syncExternalUserIntoLocalDb(
  db: DatabaseSync,
  input: {
    supabaseUserId: string;
    email: string;
    displayName: string;
    emailVerified: boolean;
    phone?: string | null;
    phoneVerified?: boolean;
    authProvider: string;
    passwordForSync?: string;
  }
): Promise<Record<string, unknown>> {
  const email = input.email.trim().toLowerCase();
  const existing = db
    .prepare('SELECT * FROM users WHERE supabase_user_id = ? OR LOWER(email) = LOWER(?)')
    .get(input.supabaseUserId, email) as Record<string, unknown> | undefined;

  const now = new Date().toISOString();
  if (existing) {
    if (Number(existing.is_demo ?? 0) === 1) {
      throw new Error('DEMO_IDENTITY_ISOLATED');
    }
    if (input.passwordForSync) {
      const syncedHash = await hashPasswordAsync(input.passwordForSync);
      db.prepare(
        `UPDATE users SET
           supabase_user_id = COALESCE(supabase_user_id, ?),
           email_verified = CASE WHEN ? = 1 THEN 1 ELSE email_verified END,
           phone = COALESCE(?, phone),
           phone_verified = CASE WHEN ? = 1 THEN 1 ELSE phone_verified END,
           auth_provider = ?,
           password_hash = ?,
           password_updated_at = ?
         WHERE auth_user_id = ?`
      ).run(
        input.supabaseUserId,
        input.emailVerified ? 1 : 0,
        input.phone ?? null,
        input.phoneVerified ? 1 : 0,
        input.authProvider,
        syncedHash,
        now,
        String(existing.auth_user_id)
      );
    } else {
      db.prepare(
        `UPDATE users SET
           supabase_user_id = COALESCE(supabase_user_id, ?),
           email_verified = CASE WHEN ? = 1 THEN 1 ELSE email_verified END,
           phone = COALESCE(?, phone),
           phone_verified = CASE WHEN ? = 1 THEN 1 ELSE phone_verified END,
           auth_provider = ?
         WHERE auth_user_id = ?`
      ).run(
        input.supabaseUserId,
        input.emailVerified ? 1 : 0,
        input.phone ?? null,
        input.phoneVerified ? 1 : 0,
        input.authProvider,
        String(existing.auth_user_id)
      );
    }
    return db
      .prepare('SELECT * FROM users WHERE auth_user_id = ?')
      .get(String(existing.auth_user_id)) as Record<string, unknown>;
  }

  const userId = input.supabaseUserId || generateId('usr');
  const orgId = generateId('org');
  const placeholderPw = await hashPasswordAsync(input.passwordForSync ?? crypto.randomBytes(24).toString('hex'));

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `INSERT INTO users (
        auth_user_id, email, display_name, password_hash, role, phone,
        email_verified, phone_verified, mfa_enabled, auth_provider, supabase_user_id,
        organization_id, failed_login_attempts, password_updated_at, is_demo, created_at
      ) VALUES (?, ?, ?, ?, 'owner', ?, ?, ?, 0, ?, ?, ?, 0, ?, 0, ?)`
    ).run(
      userId,
      email,
      input.displayName,
      placeholderPw,
      input.phone ?? null,
      input.emailVerified ? 1 : 0,
      input.phoneVerified ? 1 : 0,
      input.authProvider,
      input.supabaseUserId,
      orgId,
      now,
      now
    );
    db.prepare(
      'INSERT INTO organizations (id, name, owner_user_id, is_demo, created_at) VALUES (?, ?, ?, 0, ?)'
    ).run(orgId, `${input.displayName}'s Organization`, userId, now);
    db.prepare(
      'INSERT INTO organization_members (organization_id, user_id, role, invited_by, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(orgId, userId, 'owner', userId, now);
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  ensureOwnerWorkspaceProvisioned(db, userId);
  return db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as Record<string, unknown>;
}

export async function recoverAccountWithRecoveryCode(
  db: DatabaseSync,
  input: { email: string; recoveryCode: string; newPassword: string; ipAddress?: string | null }
): Promise<{ ok: true; message: string } | { ok: false; status: number; error: string; message: string }> {
  const email = input.email.trim().toLowerCase();
  const policy = validatePasswordPolicy(input.newPassword);
  if (!policy.valid) {
    return {
      ok: false,
      status: 400,
      error: 'WEAK_PASSWORD',
      message: `Password does not meet security policy: ${policy.errors.join(', ')}.`,
    };
  }

  const row = db.prepare('SELECT * FROM users WHERE LOWER(email) = LOWER(?)').get(email) as
    | Record<string, unknown>
    | undefined;
  if (!row || Number(row.is_demo ?? 0) === 1 || !row.mfa_recovery_codes_json) {
    return {
      ok: false,
      status: 401,
      error: 'RECOVERY_FAILED',
      message: 'Invalid email or recovery code.',
    };
  }

  const hashes = JSON.parse(String(row.mfa_recovery_codes_json)) as string[];
  const idx = hashes.findIndex((h) => verifyOtpCode(input.recoveryCode, h));
  if (idx === -1) {
    recordAuthSecurityEvent(db, {
      user_id: String(row.auth_user_id),
      email_or_target: email,
      event_type: 'ACCOUNT_RECOVERY',
      outcome: 'DENIED',
      ip_address: input.ipAddress,
      detail: 'Invalid recovery code submitted during account recovery.',
    });
    return {
      ok: false,
      status: 401,
      error: 'RECOVERY_FAILED',
      message: 'Invalid email or recovery code.',
    };
  }

  if (row.supabase_user_id) {
    const admin = createSupabaseAdminClient();
    if (admin) {
      const upd = await admin.auth.admin.updateUserById(String(row.supabase_user_id), {
        password: input.newPassword,
      });
      if (upd.error) {
        return {
          ok: false,
          status: 502,
          error: 'SUPABASE_SYNC_FAILED',
          message: 'Unable to update upstream password store. Try email password reset instead.',
        };
      }
    }
  }

  hashes.splice(idx, 1);
  const now = new Date().toISOString();
  const recoveredHash = await hashPasswordAsync(input.newPassword);
  db.prepare(
    `UPDATE users SET
       password_hash = ?,
       mfa_recovery_codes_json = ?,
       failed_login_attempts = 0,
       locked_until = NULL,
       password_updated_at = ?
     WHERE auth_user_id = ?`
  ).run(recoveredHash, JSON.stringify(hashes), now, String(row.auth_user_id));

  revokeAllOwnerSessions(db, String(row.auth_user_id));

  recordAuthSecurityEvent(db, {
    user_id: String(row.auth_user_id),
    email_or_target: email,
    event_type: 'ACCOUNT_RECOVERY',
    outcome: 'SUCCESS',
    ip_address: input.ipAddress,
    detail: 'Password reset via recovery code and all active sessions revoked.',
  });

  return {
    ok: true,
    message: 'Password updated and all prior sessions revoked. Sign in with your new password.',
  };
}

export async function verifyOwnerStepUpReauth(
  db: DatabaseSync,
  owner: AuthenticatedOwner,
  input: { password?: string; totp_code?: string }
): Promise<{ ok: true; reauth_at: string } | { ok: false; status: number; error: string; message: string }> {
  if (owner.is_demo) {
    const now = new Date().toISOString();
    if (owner.session_id) {
      db.prepare('UPDATE auth_sessions SET reauth_at = ? WHERE session_id = ?').run(now, owner.session_id);
    }
    return { ok: true, reauth_at: now };
  }
  const userRow = db
    .prepare('SELECT password_hash, mfa_enabled, mfa_secret_enc FROM users WHERE auth_user_id = ?')
    .get(owner.auth_user_id) as { password_hash: string; mfa_enabled: number; mfa_secret_enc: string | null } | undefined;
  if (!userRow) {
    return { ok: false, status: 404, error: 'NOT_FOUND', message: 'User account not found.' };
  }

  let verified = false;
  if (input.totp_code && Number(userRow.mfa_enabled) === 1 && userRow.mfa_secret_enc) {
    const secret = decryptSecret(userRow.mfa_secret_enc);
    const res = verifyTotpToken(secret, input.totp_code);
    verified = res.valid;
  } else if (input.password) {
    verified = await verifyPasswordAsync(input.password, userRow.password_hash);
    if (verified && needsPasswordRehash(userRow.password_hash)) {
      const upgraded = await hashPasswordAsync(input.password);
      db.prepare('UPDATE users SET password_hash = ? WHERE auth_user_id = ?').run(upgraded, owner.auth_user_id);
    }
  }

  if (!verified) {
    recordAuthSecurityEvent(db, {
      user_id: owner.auth_user_id,
      email_or_target: owner.email,
      event_type: 'VAULT_REAUTH',
      outcome: 'DENIED',
      detail: 'Step-up reauthentication failed before secret reveal.',
    });
    return {
      ok: false,
      status: 401,
      error: 'REAUTH_FAILED',
      message: 'Verify your current password or 6-digit authenticator code to continue.',
    };
  }

  const now = new Date().toISOString();
  if (owner.session_id) {
    db.prepare('UPDATE auth_sessions SET reauth_at = ? WHERE session_id = ?').run(now, owner.session_id);
  }
  recordAuthSecurityEvent(db, {
    user_id: owner.auth_user_id,
    email_or_target: owner.email,
    event_type: 'VAULT_REAUTH',
    outcome: 'SUCCESS',
    detail: 'Completed step-up reauthentication for vault access.',
  });
  return { ok: true, reauth_at: now };
}

export function hasRecentOwnerReauth(db: DatabaseSync, sessionId: string, maxAgeSeconds = 300): boolean {
  const row = db
    .prepare('SELECT reauth_at FROM auth_sessions WHERE session_id = ? AND revoked_at IS NULL')
    .get(sessionId) as { reauth_at: string | null } | undefined;
  if (!row?.reauth_at) return false;
  const ageMs = Date.now() - Date.parse(row.reauth_at);
  return Number.isFinite(ageMs) && ageMs >= 0 && ageMs <= maxAgeSeconds * 1000;
}

export function listOrganizationMembers(
  db: DatabaseSync,
  organizationId: string
): OrganizationMemberRecord[] {
  const rows = db
    .prepare(
      `SELECT om.organization_id, om.user_id, u.email, u.display_name, om.role,
              u.mfa_enabled, u.email_verified, u.is_demo, om.created_at
       FROM organization_members om
       JOIN users u ON u.auth_user_id = om.user_id
       WHERE om.organization_id = ?
       ORDER BY CASE om.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, om.created_at ASC`
    )
    .all(organizationId) as Array<Record<string, unknown>>;

  return rows.map((r) => ({
    organization_id: String(r.organization_id),
    user_id: String(r.user_id),
    email: String(r.email),
    display_name: String(r.display_name),
    role: normalizeRole(r.role),
    mfa_enabled: Number(r.mfa_enabled ?? 0) === 1,
    email_verified: Number(r.email_verified ?? 0) === 1,
    is_demo: Number(r.is_demo ?? 0) === 1,
    created_at: String(r.created_at),
  }));
}

export async function createOrInviteOrgMember(
  db: DatabaseSync,
  actor: AuthenticatedOwner,
  input: { email: string; displayName: string; password: string; role: UserRole }
): Promise<{ ok: true; member: OrganizationMemberRecord } | { ok: false; status: number; error: string; message: string }> {
  const actorRole = normalizeRole(actor.role);
  if (ROLE_RANK[actorRole] < ROLE_RANK.admin) {
    return {
      ok: false,
      status: 403,
      error: 'FORBIDDEN',
      message: 'Only Owner or Admin roles can add organization members.',
    };
  }
  if (input.role === 'owner' && actorRole !== 'owner') {
    return {
      ok: false,
      status: 403,
      error: 'FORBIDDEN',
      message: 'Only an Owner can assign the Owner role.',
    };
  }
  const email = input.email.trim().toLowerCase();
  const policy = validatePasswordPolicy(input.password);
  if (!policy.valid) {
    return {
      ok: false,
      status: 400,
      error: 'WEAK_PASSWORD',
      message: `Password does not meet security policy: ${policy.errors.join(', ')}.`,
    };
  }

  const existing = db.prepare('SELECT auth_user_id FROM users WHERE LOWER(email) = LOWER(?)').get(email);
  if (existing) {
    return {
      ok: false,
      status: 409,
      error: 'EMAIL_ALREADY_REGISTERED',
      message: 'A user with this email is already registered.',
    };
  }

  const orgId = actor.organization_id ?? 'org_default';
  const userId = generateId('usr');
  const now = new Date().toISOString();

  const memberPasswordHash = await hashPasswordAsync(input.password);
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `INSERT INTO users (
        auth_user_id, email, display_name, password_hash, role, email_verified,
        auth_provider, organization_id, password_updated_at, is_demo, created_at
      ) VALUES (?, ?, ?, ?, ?, 0, 'password', ?, ?, ?, ?)`
    ).run(
      userId,
      email,
      input.displayName.trim(),
      memberPasswordHash,
      input.role,
      orgId,
      now,
      actor.is_demo ? 1 : 0,
      now
    );

    db.prepare(
      'INSERT INTO organization_members (organization_id, user_id, role, invited_by, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(orgId, userId, input.role, actor.auth_user_id, now);
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    return {
      ok: false,
      status: 400,
      error: 'MEMBER_INVITE_FAILED',
      message: err instanceof Error ? err.message : 'Unable to invite member.',
    };
  }

  recordAuthSecurityEvent(db, {
    user_id: actor.auth_user_id,
    email_or_target: email,
    event_type: 'ORG_INVITE',
    outcome: 'SUCCESS',
    detail: `Created user ${userId} with role ${input.role} in org ${orgId}.`,
  });

  return {
    ok: true,
    member: {
      organization_id: orgId,
      user_id: userId,
      email,
      display_name: input.displayName.trim(),
      role: input.role,
      mfa_enabled: false,
      email_verified: false,
      is_demo: Boolean(actor.is_demo),
      created_at: now,
    },
  };
}
