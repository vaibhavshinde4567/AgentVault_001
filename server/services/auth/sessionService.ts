import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import {
  generateId,
  hashOtpCode,
  signOwnerToken,
  verifyOtpCode,
} from '../../core/crypto.ts';
import { syncSessionToSupabase } from '../../db/supabaseStore.ts';
import { verifyOwnerBearer } from '../identityService.ts';
import {
  normalizeE164Phone,
  isValidE164Phone,
} from '../freeDeliveryService.ts';
import type { AuthAal, AuthenticatedOwner, UserRole } from '../../core/types.ts';
import { AuthSessionRecord, OrganizationMemberRecord, normalizeRole, ROLE_RANK } from './types.ts';
import { rowToAuthenticatedOwner } from './types.ts';
import { recordAuthSecurityEvent } from './securityEventsService.ts';

export function createOwnerSession(
  db: DatabaseSync,
  userRow: Record<string, unknown>,
  options: {
    authMethod: string;
    rememberMe?: boolean;
    mfaVerified?: boolean;
    ipAddress?: string | null;
    userAgent?: string | null;
  }
): {
  owner: AuthenticatedOwner;
  access_token: string;
  session: AuthSessionRecord;
  refresh_cookie_token: string | null;
  expires_in: number;
} {
  const sessionId = generateId('ses');
  const rememberMe = Boolean(options.rememberMe);
  const ttlSeconds = rememberMe ? 60 * 60 * 24 * 14 : 60 * 60 * 2;
  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttlSeconds * 1000).toISOString();
  const mfaEnabled = Number(userRow.mfa_enabled ?? 0) === 1;
  const mfaVerified = Boolean(options.mfaVerified) || !mfaEnabled;
  const aal: AuthAal = Boolean(options.mfaVerified) && mfaEnabled ? 'aal2' : 'aal1';

  const rawRefresh = `avrt_${crypto.randomBytes(24).toString('base64url')}`;
  const refreshHash = hashOtpCode(rawRefresh);
  const orgId = String(userRow.organization_id ?? 'org_default');
  const role = normalizeRole(userRow.role);

  db.prepare(
    `INSERT INTO auth_sessions (
      session_id, user_id, organization_id, role, auth_method, aal,
      mfa_verified, remember_me, refresh_token_hash, ip_address, user_agent,
      created_at, expires_at, last_seen_at, revoked_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`
  ).run(
    sessionId,
    String(userRow.auth_user_id),
    orgId,
    role,
    options.authMethod,
    aal,
    options.mfaVerified ? 1 : 0,
    rememberMe ? 1 : 0,
    refreshHash,
    options.ipAddress ?? null,
    options.userAgent ? options.userAgent.slice(0, 200) : null,
    now.toISOString(),
    expiresAt,
    now.toISOString()
  );

  const owner = rowToAuthenticatedOwner(userRow, {
    session_id: sessionId,
    aal,
    mfa_verified: Boolean(options.mfaVerified),
  });
  const accessToken = signOwnerToken(owner, ttlSeconds);

  if (Number(userRow.is_demo ?? 0) === 0) {
    void syncSessionToSupabase(db, sessionId);
  }

  return {
    owner,
    access_token: accessToken,
    refresh_cookie_token: rawRefresh ? `${sessionId}.${rawRefresh}` : null,
    expires_in: ttlSeconds,
    session: {
      session_id: sessionId,
      user_id: owner.auth_user_id,
      organization_id: orgId,
      role,
      auth_method: options.authMethod,
      aal,
      mfa_verified: Boolean(options.mfaVerified),
      remember_me: rememberMe,
      ip_address: options.ipAddress ?? null,
      user_agent: options.userAgent ?? null,
      created_at: now.toISOString(),
      expires_at: expiresAt,
      last_seen_at: now.toISOString(),
      revoked_at: null,
    },
  };
}

export function verifyOwnerSessionToken(db: DatabaseSync, token: string): AuthenticatedOwner | null {
  const bearer = verifyOwnerBearer(token);
  if (!bearer) return null;

  if (!bearer.session_id) {
    return bearer;
  }

  const row = db
    .prepare(
      `SELECT s.*, u.auth_user_id, u.mfa_enabled, u.email_verified, u.phone, u.phone_verified, u.is_demo, u.auth_provider, u.display_name, u.email, u.role, u.organization_id
       FROM auth_sessions s
       JOIN users u ON u.auth_user_id = s.user_id
       WHERE s.session_id = ?`
    )
    .get(bearer.session_id) as Record<string, unknown> | undefined;

  if (!row) return null;
  if (row.revoked_at) return null;
  if (new Date(String(row.expires_at)).getTime() <= Date.now()) return null;

  db.prepare('UPDATE auth_sessions SET last_seen_at = ? WHERE session_id = ?').run(
    new Date().toISOString(),
    bearer.session_id
  );

  return rowToAuthenticatedOwner(row, {
    session_id: String(row.session_id),
    aal: String(row.aal) as AuthAal,
    mfa_verified: Number(row.mfa_verified) === 1,
  });
}

export async function verifyOwnerSessionTokenAsync(
  db: DatabaseSync,
  token: string
): Promise<AuthenticatedOwner | null> {
  const direct = verifyOwnerSessionToken(db, token);
  if (direct) return direct;
  return null;
}

export function refreshOwnerSessionFromCookie(
  db: DatabaseSync,
  cookieValue: string
): { owner: AuthenticatedOwner; access_token: string; expires_in: number } | null {
  const dotIdx = cookieValue.indexOf('.');
  if (dotIdx <= 0) return null;
  const sessionId = cookieValue.slice(0, dotIdx);
  const rawRefresh = cookieValue.slice(dotIdx + 1);
  if (!sessionId || !rawRefresh) return null;

  const row = db
    .prepare(
      `SELECT s.*, u.auth_user_id, u.mfa_enabled, u.email_verified, u.phone, u.phone_verified, u.is_demo, u.auth_provider, u.display_name, u.email, u.role, u.organization_id
       FROM auth_sessions s
       JOIN users u ON u.auth_user_id = s.user_id
       WHERE s.session_id = ?`
    )
    .get(sessionId) as Record<string, unknown> | undefined;

  if (!row || row.revoked_at || !row.refresh_token_hash) return null;
  if (new Date(String(row.expires_at)).getTime() <= Date.now()) return null;
  if (!verifyOtpCode(rawRefresh, String(row.refresh_token_hash))) return null;

  const owner = rowToAuthenticatedOwner(row, {
    session_id: String(row.session_id),
    aal: String(row.aal) as AuthAal,
    mfa_verified: Number(row.mfa_verified) === 1,
  });
  const remainingSeconds = Math.max(
    60,
    Math.floor((new Date(String(row.expires_at)).getTime() - Date.now()) / 1000)
  );
  db.prepare('UPDATE auth_sessions SET last_seen_at = ? WHERE session_id = ?').run(
    new Date().toISOString(),
    sessionId
  );

  return {
    owner,
    access_token: signOwnerToken(owner, Math.min(remainingSeconds, 60 * 60 * 12)),
    expires_in: Math.min(remainingSeconds, 60 * 60 * 12),
  };
}

export async function refreshOwnerSessionFromCookieAsync(
  db: DatabaseSync,
  cookieValue: string
): Promise<{ owner: AuthenticatedOwner; access_token: string; expires_in: number } | null> {
  const direct = refreshOwnerSessionFromCookie(db, cookieValue);
  if (direct) return direct;
  return null;
}

export function listOwnerSessions(db: DatabaseSync, userId: string): AuthSessionRecord[] {
  const rows = db
    .prepare(
      `SELECT session_id, user_id, organization_id, role, auth_method, aal, mfa_verified,
              remember_me, ip_address, user_agent, created_at, expires_at, last_seen_at, revoked_at
       FROM auth_sessions
       WHERE user_id = ?
       ORDER BY created_at DESC
       LIMIT 30`
    )
    .all(userId) as Array<Record<string, unknown>>;

  return rows.map((r) => ({
    session_id: String(r.session_id),
    user_id: String(r.user_id),
    organization_id: String(r.organization_id),
    role: normalizeRole(r.role),
    auth_method: String(r.auth_method),
    aal: String(r.aal) as AuthAal,
    mfa_verified: Number(r.mfa_verified) === 1,
    remember_me: Number(r.remember_me) === 1,
    ip_address: r.ip_address ? String(r.ip_address) : null,
    user_agent: r.user_agent ? String(r.user_agent) : null,
    created_at: String(r.created_at),
    expires_at: String(r.expires_at),
    last_seen_at: String(r.last_seen_at),
    revoked_at: r.revoked_at ? String(r.revoked_at) : null,
  }));
}

export function revokeOwnerSession(db: DatabaseSync, userId: string, sessionId: string): boolean {
  const res = db
    .prepare('UPDATE auth_sessions SET revoked_at = ? WHERE session_id = ? AND user_id = ? AND revoked_at IS NULL')
    .run(new Date().toISOString(), sessionId, userId);
  return Number(res.changes) > 0;
}

export function revokeAllOwnerSessions(
  db: DatabaseSync,
  userId: string,
  exceptSessionId?: string
): number {
  const now = new Date().toISOString();
  if (exceptSessionId) {
    const res = db
      .prepare(
        'UPDATE auth_sessions SET revoked_at = ? WHERE user_id = ? AND session_id != ? AND revoked_at IS NULL'
      )
      .run(now, userId, exceptSessionId);
    return Number(res.changes);
  }
  const res = db
    .prepare('UPDATE auth_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
    .run(now, userId);
  return Number(res.changes);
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

export function updateOrganizationMemberRole(
  db: DatabaseSync,
  actor: AuthenticatedOwner,
  targetUserId: string,
  nextRole: UserRole
): { ok: true; members: OrganizationMemberRecord[] } | { ok: false; status: number; error: string; message: string } {
  if (normalizeRole(actor.role) !== 'owner') {
    return {
      ok: false,
      status: 403,
      error: 'FORBIDDEN',
      message: 'Only an Organization Owner can modify member roles.',
    };
  }

  const orgId = actor.organization_id ?? 'org_default';
  const target = db
    .prepare('SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?')
    .get(orgId, targetUserId) as { role: string } | undefined;

  if (!target) {
    return { ok: false, status: 404, error: 'MEMBER_NOT_FOUND', message: 'Organization member not found.' };
  }

  if (target.role === 'owner' && nextRole !== 'owner') {
    const ownerCountRow = db
      .prepare("SELECT COUNT(*) as cnt FROM organization_members WHERE organization_id = ? AND role = 'owner'")
      .get(orgId) as { cnt: number };
    if (ownerCountRow.cnt <= 1) {
      return {
        ok: false,
        status: 400,
        error: 'LAST_OWNER_PROTECTED',
        message: 'Cannot demote the sole organization owner.',
      };
    }
  }

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare('UPDATE organization_members SET role = ? WHERE organization_id = ? AND user_id = ?').run(
      nextRole,
      orgId,
      targetUserId
    );
    db.prepare('UPDATE users SET role = ? WHERE auth_user_id = ?').run(nextRole, targetUserId);
    db.prepare('UPDATE auth_sessions SET role = ? WHERE user_id = ? AND revoked_at IS NULL').run(
      nextRole,
      targetUserId
    );
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    return {
      ok: false,
      status: 400,
      error: 'ROLE_UPDATE_FAILED',
      message: err instanceof Error ? err.message : 'Unable to update role.',
    };
  }

  recordAuthSecurityEvent(db, {
    user_id: actor.auth_user_id,
    email_or_target: targetUserId,
    event_type: 'ROLE_UPDATED',
    outcome: 'SUCCESS',
    detail: `Role updated to ${nextRole} by owner ${actor.email}.`,
  });

  return { ok: true, members: listOrganizationMembers(db, orgId) };
}

export function updateOwnerProfile(
  db: DatabaseSync,
  userId: string,
  input: { displayName?: string; phone?: string | null }
): { ok: true; owner: AuthenticatedOwner } | { ok: false; status: number; error: string; message: string } {
  const current = db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as
    | Record<string, unknown>
    | undefined;
  if (!current) {
    return { ok: false, status: 404, error: 'USER_NOT_FOUND', message: 'Account not found.' };
  }
  if (Number(current.is_demo ?? 0) === 1) {
    return {
      ok: false,
      status: 403,
      error: 'DEMO_PROFILE_LOCKED',
      message: 'Demo profiles are fixed; register an account to link a personal mobile number.',
    };
  }

  let nextName = String(current.display_name);
  if (typeof input.displayName === 'string') {
    const trimmed = input.displayName.trim();
    if (trimmed.length < 2) {
      return { ok: false, status: 400, error: 'INVALID_NAME', message: 'Display name must be at least 2 characters.' };
    }
    nextName = trimmed;
  }

  let nextPhone: string | null = current.phone ? String(current.phone) : null;
  if (input.phone !== undefined) {
    const raw = input.phone === null ? '' : String(input.phone).trim();
    if (!raw) {
      nextPhone = null;
    } else {
      const normalized = normalizeE164Phone(raw);
      if (!isValidE164Phone(normalized)) {
        return {
          ok: false,
          status: 400,
          error: 'INVALID_PHONE',
          message: 'Mobile number must be in E.164 format (e.g. +14155550199).',
        };
      }
      const conflict = db
        .prepare('SELECT auth_user_id FROM users WHERE phone = ? AND auth_user_id != ? AND is_demo = 0')
        .get(normalized, userId);
      if (conflict) {
        return {
          ok: false,
          status: 409,
          error: 'PHONE_ALREADY_REGISTERED',
          message: 'This mobile number is already linked to another account.',
        };
      }
      nextPhone = normalized;
    }
  }

  db.prepare('UPDATE users SET display_name = ?, phone = ? WHERE auth_user_id = ?').run(nextName, nextPhone, userId);
  const updated = db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as Record<string, unknown>;
  recordAuthSecurityEvent(db, {
    user_id: userId,
    email_or_target: String(updated.email),
    event_type: 'PROFILE_UPDATED',
    outcome: 'SUCCESS',
    detail: nextPhone ? `Linked mobile number (${nextPhone}) for free OTP lookup.` : 'Updated profile details.',
  });
  return { ok: true, owner: rowToAuthenticatedOwner(updated) };
}
