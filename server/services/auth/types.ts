import type { AuthAal, AuthenticatedOwner, UserRole } from '../../core/types.ts';

export interface AuthSessionRecord {
  session_id: string;
  user_id: string;
  organization_id: string;
  role: UserRole;
  auth_method: string;
  aal: AuthAal;
  mfa_verified: boolean;
  remember_me: boolean;
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
  expires_at: string;
  last_seen_at: string;
  revoked_at: string | null;
}

export interface OrganizationMemberRecord {
  organization_id: string;
  user_id: string;
  email: string;
  display_name: string;
  role: UserRole;
  mfa_enabled: boolean;
  email_verified: boolean;
  is_demo: boolean;
  created_at: string;
}

export const ROLE_RANK: Record<UserRole, number> = {
  member: 1,
  admin: 2,
  owner: 3,
};

export function normalizeRole(raw: unknown): UserRole {
  const s = String(raw ?? '').toLowerCase();
  if (s === 'owner' || s === 'admin' || s === 'member') return s;
  return 'member';
}

export function hasRequiredRole(actualRole: string | undefined, allowedRoles: UserRole[]): boolean {
  const normalized = normalizeRole(actualRole);
  return allowedRoles.includes(normalized);
}

export function rowToAuthenticatedOwner(
  row: Record<string, unknown>,
  sessionInfo?: { session_id?: string; aal?: AuthAal; mfa_verified?: boolean }
): AuthenticatedOwner {
  const mfaEnabled = Number(row.mfa_enabled ?? 0) === 1;
  const mfaVerified = sessionInfo?.mfa_verified ?? false;
  return {
    auth_user_id: String(row.auth_user_id),
    email: String(row.email),
    display_name: String(row.display_name),
    role: normalizeRole(row.role),
    organization_id: String(row.organization_id ?? 'org_default'),
    session_id: sessionInfo?.session_id,
    aal: sessionInfo?.aal ?? (mfaVerified ? 'aal2' : 'aal1'),
    mfa_enabled: mfaEnabled,
    mfa_verified: mfaVerified,
    email_verified: Number(row.email_verified ?? 0) === 1,
    phone: row.phone ? String(row.phone) : null,
    phone_verified: Number(row.phone_verified ?? 0) === 1,
    is_demo: Number(row.is_demo ?? 0) === 1,
    auth_provider: String(row.auth_provider ?? 'password'),
  };
}
