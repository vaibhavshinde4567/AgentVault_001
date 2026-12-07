import type { NextFunction, Request, Response } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import { getEffectiveAppUrl } from '../../core/env.ts';
import type { AuthenticatedOwner, UserRole } from '../../core/types.ts';
import { hydrateOwnerWorkspaceFromSupabase, isSupabaseStoreConfigured } from '../../db/supabaseStore.ts';
import { hasRequiredRole, normalizeRole, verifyOwnerSessionTokenAsync } from '../../services/authService.ts';

export interface AuthedRequest extends Request {
  owner?: AuthenticatedOwner;
  workspaceOwnerId?: string;
}

export interface RouterContext {
  db: DatabaseSync;
  checkRateLimit: (key: string, maxRequests: number, windowMs: number) => boolean;
  requireOwner: (req: AuthedRequest, res: Response, next: NextFunction) => Promise<void>;
  requireRoles: (...allowedRoles: UserRole[]) => (req: AuthedRequest, res: Response, next: NextFunction) => void;
  requireSensitiveMfa: (req: AuthedRequest, res: Response, next: NextFunction) => void;
}

export function rejectUnexpectedKeys(body: unknown, allowedKeys: string[]): string | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return 'Request body must be a JSON object.';
  }
  const allowed = new Set(allowedKeys);
  for (const key of Object.keys(body as Record<string, unknown>)) {
    if (!allowed.has(key)) {
      return `Unexpected property '${key}' rejected.`;
    }
  }
  return null;
}

export function getClientIp(req: Request): string {
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

export function parseCookies(headerValue: string | undefined): Record<string, string> {
  if (!headerValue) return {};
  const out: Record<string, string> = {};
  for (const part of headerValue.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      try {
        out[k] = decodeURIComponent(v);
      } catch {
        out[k] = v;
      }
    }
  }
  return out;
}

export function getRequestProto(req?: Request): string {
  if (!req) return 'http';
  return (req.protocol || 'http').toLowerCase();
}

export function shouldUsePartitionedNoneCookie(req?: Request): boolean {
  if (!req) return true;
  const canonicalUrl = getEffectiveAppUrl();
  const isHttps = req.secure || getRequestProto(req) === 'https' || canonicalUrl.startsWith('https://');
  return isHttps || canonicalUrl.startsWith('http://localhost') || canonicalUrl.startsWith('http://127.0.0.1');
}

export function emitSessionCookie(
  res: Response,
  cookieToken: string | null,
  maxAgeSeconds: number,
  req?: Request
): void {
  if (!cookieToken) return;
  const parts = [
    `av_session=${encodeURIComponent(cookieToken)}`,
    'Path=/',
    `Max-Age=${maxAgeSeconds}`,
    'HttpOnly',
  ];
  if (shouldUsePartitionedNoneCookie(req)) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

export function clearSessionCookie(res: Response, req?: Request): void {
  const suffix = shouldUsePartitionedNoneCookie(req)
    ? 'HttpOnly; Secure; SameSite=None; Partitioned'
    : 'HttpOnly; SameSite=Lax';
  res.setHeader('Set-Cookie', `av_session=; Path=/; Max-Age=0; ${suffix}`);
}

export function resolveWorkspaceOwnerId(db: DatabaseSync, owner: AuthenticatedOwner): string {
  if (owner.is_demo || !owner.organization_id || owner.organization_id === 'org_default') {
    return owner.auth_user_id;
  }
  const org = db
    .prepare('SELECT owner_user_id, is_demo FROM organizations WHERE id = ?')
    .get(owner.organization_id) as { owner_user_id: string; is_demo: number } | undefined;
  if (!org || Number(org.is_demo) === 1) {
    return owner.auth_user_id;
  }
  return org.owner_user_id;
}

export const hydratedWorkspaces = new Set<string>();

export function createAuthMiddlewares(
  db: DatabaseSync,
  checkRateLimit: (key: string, maxRequests: number, windowMs: number) => boolean
) {
  const requireOwner = async (req: AuthedRequest, res: Response, next: NextFunction) => {
    try {
      const auth = req.headers.authorization;
      if (!auth || !auth.startsWith('Bearer ')) {
        res.status(401).json({ error: 'UNAUTHORIZED', message: 'Missing Bearer owner token.' });
        return;
      }
      const owner = await verifyOwnerSessionTokenAsync(db, auth.slice(7).trim());
      if (!owner) {
        res.status(401).json({ error: 'UNAUTHORIZED', message: 'Invalid, expired, or revoked session token.' });
        return;
      }
      if (!checkRateLimit(`owner:${owner.auth_user_id}`, 240, 60_000)) {
        res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Owner rate limit exceeded.' });
        return;
      }
      req.owner = owner;
      req.workspaceOwnerId = resolveWorkspaceOwnerId(db, owner);
      if (!owner.is_demo && isSupabaseStoreConfigured() && !hydratedWorkspaces.has(req.workspaceOwnerId)) {
        hydratedWorkspaces.add(req.workspaceOwnerId);
        await hydrateOwnerWorkspaceFromSupabase(db, req.workspaceOwnerId);
      }
      next();
    } catch (err) {
      next(err);
    }
  };

  const requireRoles = (...allowedRoles: UserRole[]) => {
    return (req: AuthedRequest, res: Response, next: NextFunction) => {
      if (!req.owner) {
        res.status(401).json({ error: 'UNAUTHORIZED', message: 'Authentication required.' });
        return;
      }
      if (!hasRequiredRole(req.owner.role, allowedRoles)) {
        res.status(403).json({
          error: 'FORBIDDEN',
          message: `Role '${normalizeRole(req.owner.role)}' is not permitted for this operation. Required: ${allowedRoles.join(', ')}.`,
        });
        return;
      }
      next();
    };
  };

  const requireSensitiveMfa = (req: AuthedRequest, res: Response, next: NextFunction) => {
    if (!req.owner) {
      res.status(401).json({ error: 'UNAUTHORIZED', message: 'Authentication required.' });
      return;
    }
    if (req.owner.mfa_enabled && !req.owner.mfa_verified) {
      res.status(403).json({
        error: 'MFA_REQUIRED',
        message: 'Two-factor verification (AAL2) is required before executing this sensitive administrative action.',
      });
      return;
    }
    next();
  };

  return { requireOwner, requireRoles, requireSensitiveMfa };
}
