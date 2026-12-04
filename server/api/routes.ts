import express, { type NextFunction, type Request, type Response } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import { getGeminiProviderStatus, summarizeAuditWithModel } from '../ai/geminiAdapter.ts';
import { signAgentToken } from '../core/crypto.ts';
import { resetSyntheticDemoState } from '../db/database.ts';
import { checkSupabaseIntegrationStatus } from '../db/supabaseStatus.ts';
import type { AuthenticatedOwner, PolicyEffect, UserRole } from '../core/types.ts';
import { handleMcpRequest, type McpJsonRpcRequest } from '../mcp/mcpServer.ts';
import {
  beginTotpEnrollment,
  completePasswordResetWithSupabaseToken,
  confirmTotpEnrollment,
  createOrInviteOrgMember,
  disableTotpMfa,
  dispatchEmailOtp,
  dispatchPasswordResetEmail,
  dispatchPhoneOtp,
  exchangeDirectGoogleCode,
  finalizeSupabaseAccessTokenLogin,
  hasRequiredRole,
  listOrganizationMembers,
  listOwnerSessions,
  listUserSecurityEvents,
  loginWithEmailPassword,
  normalizeRole,
  recoverAccountWithRecoveryCode,
  refreshOwnerSessionFromCookie,
  registerAccount,
  revokeAllOwnerSessions,
  revokeOwnerSession,
  updateOrganizationMemberRole,
  updateOwnerProfile,
  verifyEmailOtp,
  verifyMfaChallenge,
  verifyOwnerSessionToken,
  verifyPhoneOtp,
  buildOAuthProviderUrl,
} from '../services/authService.ts';
import { queryAuditEvents, verifyAuditHashChain } from '../services/auditService.ts';
import {
  createDelegation,
  getAgentEffectiveScope,
  listOwnerDelegations,
  revokeAgentCascade,
} from '../services/delegationService.ts';
import { executeApprovedRequest, invokeToolThroughGateway } from '../services/gatewayService.ts';
import {
  exchangeAgentApiKeyForToken,
  getOwnerAgent,
  issueDemoOwnerSession,
  listOwnerAgents,
  registerAgent,
  rotateAgentCredential,
  transitionAgentStatus,
  verifyAgentCredentialOrToken,
} from '../services/identityService.ts';
import { acknowledgeAlert, listMonitoringAlerts } from '../services/monitoringService.ts';
import {
  cancelOrchestratorTask,
  listOrchestratorTasks,
  runBoundedOrchestratorTask,
} from '../services/orchestratorService.ts';
import {
  createNewPolicyVersion,
  evaluateRulesDeterministic,
  getActivePolicyForAgent,
  listOwnerPolicies,
} from '../services/policyService.ts';
import { runSecurityLabScenario, type LabScenarioId } from '../services/securityLabService.ts';
import {
  DEMO_SCENARIO_CATALOG,
  formatInvestigationMarkdown,
  getSentinelInvestigationById,
  listSentinelInvestigations,
  replaySentinelInvestigation,
  requestSentinelCancellation,
  runSentinelInvestigation,
  type DemoScenarioId,
} from '../services/sentinelService.ts';
import { SENTINEL_TOOLS_CATALOG, simulatePolicyWhatIf } from '../services/sentinelTools.ts';
import { getAuthCapabilities, createSupabaseAnonClient } from '../services/supabaseAuthService.ts';
import { runCoreTestMatrixSuite } from '../services/testMatrixRunner.ts';
import {
  decideApproval,
  getAgentSpendTotals,
  listOwnerApprovals,
  listOwnerCarts,
  listSpendLedger,
} from '../services/transactionService.ts';
import {
  processAssistantChat,
  resolveAssistantConfirmation,
  runPublicAssistantHelp,
} from '../services/assistantService.ts';
import { generateAgentSecurityReportPdf } from '../services/pdfReportService.ts';
import {
  getLatestPrivateJudgeRun,
  initializePrivateJudgeEnvironment,
  inspectPrivateJudgeEnvironment,
  isAuthorizedPrivateJudgeOwner,
  maybeAutoInitializePrivateJudge,
  resetPrivateJudgeEnvironment,
} from '../services/privateJudgeService.ts';
import { generateId } from '../core/crypto.ts';
import { appendAuditEvent } from '../services/auditService.ts';
import { listRegisteredTools } from '../tools/toolRegistry.ts';

interface AuthedRequest extends Request {
  owner?: AuthenticatedOwner;
  workspaceOwnerId?: string;
}

// Simple sliding-window in-memory rate limiter by key (owner, ip, or agent)
const rateBuckets = new Map<string, { count: number; resetAt: number }>();

function checkRateLimit(key: string, maxRequests: number, windowMs: number): boolean {
  const now = Date.now();
  const bucket = rateBuckets.get(key);
  if (!bucket || bucket.resetAt <= now) {
    rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (bucket.count >= maxRequests) {
    return false;
  }
  bucket.count += 1;
  return true;
}

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.ip || 'unknown';
}

function parseCookies(headerValue: string | undefined): Record<string, string> {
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

function emitSessionCookie(res: Response, cookieToken: string | null, maxAgeSeconds: number): void {
  if (!cookieToken) return;
  const parts = [
    `av_session=${encodeURIComponent(cookieToken)}`,
    'Path=/',
    `Max-Age=${maxAgeSeconds}`,
    'HttpOnly',
    'Secure',
    'SameSite=None',
    'Partitioned',
  ];
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(res: Response): void {
  res.setHeader(
    'Set-Cookie',
    'av_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=None; Partitioned'
  );
}

function resolveWorkspaceOwnerId(db: DatabaseSync, owner: AuthenticatedOwner): string {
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

export function createApiRouter(db: DatabaseSync): express.Router {
  const router = express.Router();

  const requireOwner = (req: AuthedRequest, res: Response, next: NextFunction) => {
    const auth = req.headers.authorization;
    if (!auth || !auth.startsWith('Bearer ')) {
      res.status(401).json({ error: 'UNAUTHORIZED', message: 'Missing Bearer owner token.' });
      return;
    }
    const owner = verifyOwnerSessionToken(db, auth.slice(7).trim());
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
    next();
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

  // ── Health ────────────────────────────────────────────────────────────────
  router.get('/health', (_req, res) => {
    try {
      const row = db.prepare('SELECT 1 as ok').get() as { ok: number };
      res.json({
        status: row.ok === 1 ? 'ok' : 'degraded',
        service: 'agentvault-gateway',
        runtime: 'node-express-sqlite',
        database: 'connected',
        timestamp: new Date().toISOString(),
      });
    } catch {
      res.status(503).json({ status: 'error', database: 'unavailable' });
    }
  });

  // ── Auth Capabilities & Multi-Method Authentication ───────────────────────
  router.get('/v1/auth/capabilities', async (req, res) => {
    const proto = (req.headers['x-forwarded-proto'] as string) || req.protocol || 'http';
    const host = (req.headers['x-forwarded-host'] as string) || req.get('host');
    const origin = host ? `${proto}://${host}` : undefined;
    const report = await getAuthCapabilities(origin);
    res.json(report);
  });

  router.post('/v1/auth/demo-session', (req, res) => {
    const userId = String(req.body?.user_id ?? 'usr_alex');
    const session = issueDemoOwnerSession(db, userId);
    if (!session) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Demo workspace user not found.' });
      return;
    }
    res.json(session);
  });

  router.post('/v1/auth/login', async (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(`login:${ip}`, 30, 60_000)) {
      res.status(429).json({
        error: 'RATE_LIMIT_EXCEEDED',
        message: 'Too many sign-in attempts from this network. Please wait a minute.',
      });
      return;
    }
    const email = String(req.body?.email ?? '').trim();
    const password = String(req.body?.password ?? '');
    const rememberMe = Boolean(req.body?.remember_me);
    if (!email || !password) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Email and password are required.' });
      return;
    }
    const authRes = await loginWithEmailPassword(db, {
      email,
      password,
      rememberMe,
      ipAddress: ip,
      userAgent: req.get('user-agent') ?? null,
    });
    if (!authRes.ok) {
      res.status(authRes.status).json({
        error: authRes.error,
        message: authRes.message,
        locked_until: authRes.locked_until,
      });
      return;
    }
    if (rememberMe && authRes.refresh_cookie_token) {
      emitSessionCookie(res, authRes.refresh_cookie_token, authRes.expires_in);
    }
    await maybeAutoInitializePrivateJudge(db, authRes.owner);
    res.json({
      owner: authRes.owner,
      access_token: authRes.access_token,
      session: authRes.session,
      mfa_required: authRes.mfa_required,
      expires_in: authRes.expires_in,
    });
  });

  router.post('/v1/auth/register', async (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(`register:${ip}`, 15, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Too many registration requests.' });
      return;
    }
    const email = String(req.body?.email ?? '').trim();
    const displayName = String(req.body?.display_name ?? '').trim();
    const password = String(req.body?.password ?? '');
    const phone = req.body?.phone ? String(req.body.phone) : undefined;
    const rememberMe = Boolean(req.body?.remember_me);
    if (!email || !displayName || !password) {
      res.status(400).json({
        error: 'BAD_REQUEST',
        message: 'Email, display_name, and password are required.',
      });
      return;
    }
    const reg = await registerAccount(db, {
      email,
      displayName,
      password,
      phone,
      rememberMe,
      ipAddress: ip,
      userAgent: req.get('user-agent') ?? null,
    });
    if (!reg.ok) {
      res.status(reg.status).json({ error: reg.error, message: reg.message });
      return;
    }
    if (rememberMe && reg.refresh_cookie_token) {
      emitSessionCookie(res, reg.refresh_cookie_token, reg.expires_in);
    }
    await maybeAutoInitializePrivateJudge(db, reg.owner);
    res.status(201).json({
      owner: reg.owner,
      access_token: reg.access_token,
      session: reg.session,
      expires_in: reg.expires_in,
      email_verification_sent: reg.email_verification_sent,
      supabase_synced: reg.supabase_synced,
    });
  });

  router.post('/v1/auth/session/refresh', async (req, res) => {
    const origin = req.headers.origin;
    const host = (req.headers['x-forwarded-host'] as string) || req.get('host');
    const hasCustomHeader = req.headers['x-requested-with'] === 'AgentVault-SPA';
    if (origin && host && !origin.includes(host) && !hasCustomHeader) {
      res.status(403).json({ error: 'CSRF_REJECTED', message: 'Cross-origin refresh rejected.' });
      return;
    }
    const cookies = parseCookies(req.headers.cookie);
    const rawCookie = cookies.av_session;
    if (!rawCookie) {
      res.json({ restored: false, owner: null, access_token: null });
      return;
    }
    const refreshed = refreshOwnerSessionFromCookie(db, rawCookie);
    if (!refreshed) {
      clearSessionCookie(res);
      res.json({ restored: false, owner: null, access_token: null });
      return;
    }
    await maybeAutoInitializePrivateJudge(db, refreshed.owner);
    res.json({ restored: true, ...refreshed });
  });

  router.post('/v1/auth/logout', (req: AuthedRequest, res) => {
    const auth = req.headers.authorization;
    if (auth && auth.startsWith('Bearer ')) {
      const owner = verifyOwnerSessionToken(db, auth.slice(7).trim());
      if (owner?.session_id) {
        revokeOwnerSession(db, owner.auth_user_id, owner.session_id);
      }
    }
    clearSessionCookie(res);
    res.json({ logged_out: true });
  });

  router.get('/v1/auth/me', requireOwner, (req: AuthedRequest, res) => {
    const owner = req.owner!;
    const sessions = listOwnerSessions(db, owner.auth_user_id);
    const events = listUserSecurityEvents(db, owner.auth_user_id, 20);
    const members =
      owner.organization_id && hasRequiredRole(owner.role, ['owner', 'admin'])
        ? listOrganizationMembers(db, owner.organization_id)
        : [];
    res.json({ owner, sessions, security_events: events, members });
  });

  router.post('/v1/auth/profile', requireOwner, (req: AuthedRequest, res) => {
    const out = updateOwnerProfile(db, req.owner!.auth_user_id, {
      displayName: typeof req.body?.display_name === 'string' ? req.body.display_name : undefined,
      phone: req.body?.phone !== undefined ? (req.body.phone ? String(req.body.phone) : null) : undefined,
    });
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json({ owner: out.owner });
  });

  router.get('/v1/auth/sessions', requireOwner, (req: AuthedRequest, res) => {
    res.json({ sessions: listOwnerSessions(db, req.owner!.auth_user_id) });
  });

  router.post('/v1/auth/sessions/:sessionId/revoke', requireOwner, (req: AuthedRequest, res) => {
    const revoked = revokeOwnerSession(db, req.owner!.auth_user_id, String(req.params.sessionId));
    if (!revoked) {
      res.status(404).json({ error: 'SESSION_NOT_FOUND', message: 'Active session not found.' });
      return;
    }
    res.json({ revoked: true, session_id: String(req.params.sessionId) });
  });

  router.post('/v1/auth/sessions/revoke-all', requireOwner, requireSensitiveMfa, (req: AuthedRequest, res) => {
    const keepCurrent = req.body?.keep_current !== false;
    const count = revokeAllOwnerSessions(
      db,
      req.owner!.auth_user_id,
      keepCurrent ? req.owner!.session_id : undefined
    );
    if (!keepCurrent) {
      clearSessionCookie(res);
    }
    res.json({ revoked_count: count });
  });

  // Free Email & Mobile-Linked Email OTP
  router.post('/v1/auth/email-otp/send', async (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(`otp-send:${ip}`, 15, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Too many OTP requests.' });
      return;
    }
    const identifier = String(req.body?.identifier ?? req.body?.email ?? '').trim();
    const out = await dispatchEmailOtp(db, identifier, ip);
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json(out);
  });

  router.post('/v1/auth/email-otp/verify', async (req, res) => {
    const ip = getClientIp(req);
    const identifier = String(req.body?.identifier ?? req.body?.email ?? '').trim();
    const token = String(req.body?.token ?? '').trim();
    const rememberMe = Boolean(req.body?.remember_me);
    if (!identifier || !token) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Email or mobile number and 6-digit code are required.' });
      return;
    }
    const out = await verifyEmailOtp(db, {
      email: identifier,
      token,
      rememberMe,
      ipAddress: ip,
      userAgent: req.get('user-agent') ?? null,
    });
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    if (rememberMe && out.refresh_cookie_token) {
      emitSessionCookie(res, out.refresh_cookie_token, out.expires_in);
    }
    await maybeAutoInitializePrivateJudge(db, out.owner);
    res.json({
      owner: out.owner,
      access_token: out.access_token,
      session: out.session,
      mfa_required: out.mfa_required,
      expires_in: out.expires_in,
    });
  });

  // Phone SMS OTP
  router.post('/v1/auth/phone-otp/send', async (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(`sms-send:${ip}`, 10, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Too many SMS OTP requests.' });
      return;
    }
    const phone = String(req.body?.phone ?? '').trim();
    const out = await dispatchPhoneOtp(db, phone, ip);
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json(out);
  });

  router.post('/v1/auth/phone-otp/verify', async (req, res) => {
    const ip = getClientIp(req);
    const phone = String(req.body?.phone ?? '').trim();
    const token = String(req.body?.token ?? '').trim();
    const rememberMe = Boolean(req.body?.remember_me);
    if (!phone || !token) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Phone number and OTP code are required.' });
      return;
    }
    const out = await verifyPhoneOtp(db, {
      phone,
      token,
      rememberMe,
      ipAddress: ip,
      userAgent: req.get('user-agent') ?? null,
    });
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    if (rememberMe && out.refresh_cookie_token) {
      emitSessionCookie(res, out.refresh_cookie_token, out.expires_in);
    }
    res.json({
      owner: out.owner,
      access_token: out.access_token,
      session: out.session,
      mfa_required: out.mfa_required,
      expires_in: out.expires_in,
    });
  });

  // Google & GitHub OAuth (Popup-based for iframe compatibility)
  router.get('/v1/auth/oauth/url', async (req, res) => {
    const provider = String(req.query.provider ?? '').toLowerCase();
    if (provider !== 'google' && provider !== 'github') {
      res.status(400).json({ error: 'INVALID_PROVIDER', message: 'Provider must be google or github.' });
      return;
    }
    const proto = (req.headers['x-forwarded-proto'] as string) || req.protocol || 'http';
    const host = (req.headers['x-forwarded-host'] as string) || req.get('host');
    const origin = host ? `${proto}://${host}` : undefined;
    const out = await buildOAuthProviderUrl(provider, origin);
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json(out);
  });

  router.post('/v1/auth/oauth/exchange', async (req, res) => {
    const ip = getClientIp(req);
    const accessToken = req.body?.access_token ? String(req.body.access_token) : '';
    const code = req.body?.code ? String(req.body.code) : '';
    const state = req.body?.state ? String(req.body.state) : '';
    const provider = req.body?.provider ? String(req.body.provider) : 'oauth';

    const proto = (req.headers['x-forwarded-proto'] as string) || req.protocol || 'http';
    const host = (req.headers['x-forwarded-host'] as string) || req.get('host');
    const origin = host ? `${proto}://${host}` : undefined;
    const effectiveAppUrl = (process.env.APP_URL?.trim() || origin || 'http://localhost:3000').replace(/\/+$/, '');
    const fallbackRedirectUri = `${effectiveAppUrl}/auth/callback`;

    const hasDirectGoogle = Boolean(
      process.env.GOOGLE_OAUTH_CLIENT_ID?.trim() && process.env.GOOGLE_OAUTH_CLIENT_SECRET?.trim()
    );

    if (!accessToken && code && hasDirectGoogle && (provider === 'google' || state.startsWith('google.'))) {
      const directRes = await exchangeDirectGoogleCode(db, {
        code,
        state: state || null,
        fallbackRedirectUri,
        ipAddress: ip,
        userAgent: req.get('user-agent') ?? null,
      });
      if (!directRes.ok) {
        res.status(directRes.status).json(directRes);
        return;
      }
      if (directRes.refresh_cookie_token) {
        emitSessionCookie(res, directRes.refresh_cookie_token, directRes.expires_in);
      }
      await maybeAutoInitializePrivateJudge(db, directRes.owner);
      res.json({
        owner: directRes.owner,
        access_token: directRes.access_token,
        session: directRes.session,
        mfa_required: directRes.mfa_required,
        expires_in: directRes.expires_in,
      });
      return;
    }

    let finalToken = accessToken;
    if (!finalToken && code) {
      const sb = createSupabaseAnonClient();
      if (!sb) {
        res.status(503).json({
          error: 'OAUTH_NOT_CONFIGURED',
          message: 'Sign-in session exchange is currently unavailable.',
        });
        return;
      }
      const ex = await sb.auth.exchangeCodeForSession(code);
      if (ex.error || !ex.data.session?.access_token) {
        res.status(401).json({
          error: 'OAUTH_EXCHANGE_FAILED',
          message: 'Unable to complete sign-in. Please try again.',
        });
        return;
      }
      finalToken = ex.data.session.access_token;
    }

    if (!finalToken) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Authorization token or code is required.' });
      return;
    }

    const finalized = await finalizeSupabaseAccessTokenLogin(
      db,
      finalToken,
      provider,
      ip,
      req.get('user-agent') ?? null
    );
    if (!finalized.ok) {
      res.status(finalized.status).json(finalized);
      return;
    }
    if (finalized.refresh_cookie_token) {
      emitSessionCookie(res, finalized.refresh_cookie_token, finalized.expires_in);
    }
    await maybeAutoInitializePrivateJudge(db, finalized.owner);
    res.json({
      owner: finalized.owner,
      access_token: finalized.access_token,
      session: finalized.session,
      mfa_required: finalized.mfa_required,
      expires_in: finalized.expires_in,
    });
  });

  // Forgot Password, Reset Password & Account Recovery
  router.post('/v1/auth/forgot-password', async (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(`forgot:${ip}`, 10, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Too many reset requests.' });
      return;
    }
    const email = String(req.body?.email ?? '').trim();
    if (!email) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Email is required.' });
      return;
    }
    const out = await dispatchPasswordResetEmail(db, email, ip);
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json(out);
  });

  router.post('/v1/auth/reset-password', async (req, res) => {
    const ip = getClientIp(req);
    const newPassword = String(req.body?.new_password ?? '');
    const recoveryToken = req.body?.recovery_token ? String(req.body.recovery_token) : '';
    const email = req.body?.email ? String(req.body.email) : '';
    const recoveryCode = req.body?.recovery_code ? String(req.body.recovery_code) : '';

    if (recoveryToken) {
      const out = await completePasswordResetWithSupabaseToken(db, recoveryToken, newPassword);
      if (!out.ok) {
        res.status(out.status).json(out);
        return;
      }
      res.json(out);
      return;
    }

    if (email && recoveryCode) {
      const out = recoverAccountWithRecoveryCode(db, {
        email,
        recoveryCode,
        newPassword,
        ipAddress: ip,
      });
      if (!out.ok) {
        res.status(out.status).json(out);
        return;
      }
      res.json(out);
      return;
    }

    res.status(400).json({
      error: 'BAD_REQUEST',
      message: 'Provide a recovery token from email or an account email + MFA recovery code.',
    });
  });

  // TOTP Authenticator MFA (RFC 6238)
  router.post('/v1/auth/mfa/enroll', requireOwner, async (req: AuthedRequest, res) => {
    try {
      const setup = await beginTotpEnrollment(db, req.owner!.auth_user_id);
      res.json(setup);
    } catch (err) {
      res.status(400).json({
        error: 'MFA_ENROLL_ERROR',
        message: err instanceof Error ? err.message : 'Unable to start MFA enrollment.',
      });
    }
  });

  router.post('/v1/auth/mfa/verify-enroll', requireOwner, (req: AuthedRequest, res) => {
    const code = String(req.body?.code ?? '').trim();
    const out = confirmTotpEnrollment(db, req.owner!.auth_user_id, req.owner!.session_id, code);
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json(out);
  });

  router.post('/v1/auth/mfa/verify', requireOwner, (req: AuthedRequest, res) => {
    const code = String(req.body?.code ?? '').trim();
    const out = verifyMfaChallenge(db, req.owner!.auth_user_id, req.owner!.session_id, code);
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json(out);
  });

  router.post('/v1/auth/mfa/disable', requireOwner, requireSensitiveMfa, (req: AuthedRequest, res) => {
    const code = String(req.body?.code ?? '').trim();
    const out = disableTotpMfa(db, req.owner!.auth_user_id, code);
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json({ mfa_enabled: false });
  });

  // Organization RBAC (Owner / Admin / Member)
  router.get('/v1/auth/roles', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const orgId = req.owner!.organization_id ?? 'org_default';
    res.json({ organization_id: orgId, members: listOrganizationMembers(db, orgId) });
  });

  router.post(
    '/v1/auth/roles/invite',
    requireOwner,
    requireRoles('owner', 'admin'),
    requireSensitiveMfa,
    (req: AuthedRequest, res) => {
      const email = String(req.body?.email ?? '').trim();
      const displayName = String(req.body?.display_name ?? '').trim();
      const password = String(req.body?.password ?? '');
      const role = normalizeRole(req.body?.role ?? 'member');
      const out = createOrInviteOrgMember(db, req.owner!, { email, displayName, password, role });
      if (!out.ok) {
        res.status(out.status).json(out);
        return;
      }
      res.status(201).json({ member: out.member });
    }
  );

  router.post(
    '/v1/auth/roles/update',
    requireOwner,
    requireRoles('owner'),
    requireSensitiveMfa,
    (req: AuthedRequest, res) => {
      const userId = String(req.body?.user_id ?? '').trim();
      const role = normalizeRole(req.body?.role ?? 'member');
      if (!userId) {
        res.status(400).json({ error: 'BAD_REQUEST', message: 'user_id is required.' });
        return;
      }
      const out = updateOrganizationMemberRole(db, req.owner!, userId, role);
      if (!out.ok) {
        res.status(out.status).json(out);
        return;
      }
      res.json({ members: out.members });
    }
  );

  // ── Dashboard Overview Metrics ────────────────────────────────────────────
  router.get('/v1/dashboard/overview', requireOwner, async (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agents = listOwnerAgents(db, ownerId);
    const activeAgents = agents.filter((a) => a.status === 'ACTIVE').length;
    const revokedAgents = agents.filter((a) => a.status === 'REVOKED').length;

    const blockedRow = db
      .prepare(`SELECT COUNT(*) as cnt FROM audit_events WHERE owner_user_id = ? AND decision IN ('BLOCKED','REVOKED')`)
      .get(ownerId) as { cnt: number };
    const executedRow = db
      .prepare(`SELECT COUNT(*) as cnt FROM audit_events WHERE owner_user_id = ? AND decision = 'EXECUTED'`)
      .get(ownerId) as { cnt: number };
    const approvalReqRow = db
      .prepare(`SELECT COUNT(*) as cnt FROM audit_events WHERE owner_user_id = ? AND decision = 'APPROVAL_REQUIRED'`)
      .get(ownerId) as { cnt: number };
    const pendingApprovals = db
      .prepare(`SELECT COUNT(*) as cnt FROM approvals WHERE owner_user_id = ? AND decision = 'PENDING'`)
      .get(ownerId) as { cnt: number };
    const openAlerts = db
      .prepare(`SELECT COUNT(*) as cnt FROM monitoring_alerts WHERE owner_user_id = ? AND acknowledged = 0`)
      .get(ownerId) as { cnt: number };
    const totalSpendRow = db
      .prepare(`SELECT COALESCE(SUM(amount), 0) as total FROM spend_ledger WHERE owner_user_id = ? AND state = 'COMMITTED'`)
      .get(ownerId) as { total: number };

    const reasonRows = db
      .prepare(
        `SELECT reason_code, COUNT(*) as cnt FROM audit_events WHERE owner_user_id = ? GROUP BY reason_code ORDER BY cnt DESC LIMIT 6`
      )
      .all(ownerId) as Array<{ reason_code: string; cnt: number }>;

    const chain = verifyAuditHashChain(db);
    const supabase = await checkSupabaseIntegrationStatus();
    const quota = db.prepare('SELECT * FROM connector_quotas WHERE connector = ?').get('olostep') as
      | Record<string, unknown>
      | undefined;

    const sentinelTotalRow = db
      .prepare(`SELECT COUNT(*) as cnt FROM sentinel_investigations WHERE owner_user_id = ?`)
      .get(ownerId) as { cnt: number };
    const sentinelCompletedRow = db
      .prepare(`SELECT COUNT(*) as cnt FROM sentinel_investigations WHERE owner_user_id = ? AND status = 'COMPLETED'`)
      .get(ownerId) as { cnt: number };
    const sentinelHighRow = db
      .prepare(`SELECT COUNT(*) as cnt FROM sentinel_investigations WHERE owner_user_id = ? AND risk_level IN ('HIGH','CRITICAL')`)
      .get(ownerId) as { cnt: number };
    const sentinelReplannedRow = db
      .prepare(
        `SELECT COUNT(DISTINCT s.investigation_id) as cnt
         FROM sentinel_investigation_steps s
         JOIN sentinel_investigations i ON i.investigation_id = s.investigation_id
         WHERE i.owner_user_id = ? AND s.replanned = 1`
      )
      .get(ownerId) as { cnt: number };

    res.json({
      counts: {
        total_agents: agents.length,
        active_agents: activeAgents,
        revoked_agents: revokedAgents,
        blocked_calls: blockedRow.cnt,
        executed_calls: executedRow.cnt,
        approval_required_calls: approvalReqRow.cnt,
        pending_approvals: pendingApprovals.cnt,
        security_alerts: openAlerts.cnt,
        committed_spend_inr: Number(totalSpendRow.total ?? 0),
      },
      sentinel_metrics: {
        total_investigations: sentinelTotalRow.cnt,
        completed_investigations: sentinelCompletedRow.cnt,
        high_critical_findings: sentinelHighRow.cnt,
        replanned_count: sentinelReplannedRow.cnt,
        gemini_configured: Boolean(process.env.GEMINI_API_KEY?.trim()),
      },
      reason_distribution: reasonRows.map((r) => ({ reason_code: r.reason_code, count: Number(r.cnt) })),
      audit_chain: chain,
      supabase,
      integrations: {
        gemini_configured: Boolean(process.env.GEMINI_API_KEY?.trim()),
        olostep_configured: Boolean(process.env.OLOSTEP_API_KEY?.trim()),
        olostep_quota: quota
          ? {
              daily_limit: Number(quota.daily_limit),
              used_today: Number(quota.used_today),
              enabled: Number(quota.enabled) === 1,
            }
          : null,
        crustdata_status: 'deferred_per_blueprint',
        bitsbee_ops_status: 'internal_testing_deferred',
      },
    });
  });

  // ── Agents & Credentials ──────────────────────────────────────────────────
  router.get('/v1/agents', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agents = listOwnerAgents(db, ownerId).map((a) => ({
      ...a,
      effective_scope: getAgentEffectiveScope(db, ownerId, a.id),
      spend_totals: getAgentSpendTotals(db, ownerId, a.id),
    }));
    res.json({ agents });
  });

  router.get('/v1/agents/:id', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agent = getOwnerAgent(db, ownerId, String(req.params.id));
    if (!agent) {
      res.status(404).json({ error: 'AGENT_NOT_FOUND', message: 'Agent not found for owner.' });
      return;
    }
    res.json({
      agent,
      effective_scope: getAgentEffectiveScope(db, ownerId, agent.id),
      spend_totals: getAgentSpendTotals(db, ownerId, agent.id),
    });
  });

  router.post('/v1/agents', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const name = String(req.body?.name ?? '').trim();
    const purpose = String(req.body?.purpose ?? '').trim();
    const parentAgentId = req.body?.parent_agent_id ? String(req.body.parent_agent_id) : null;
    const ttlHours = typeof req.body?.ttl_hours === 'number' ? req.body.ttl_hours : 720;

    if (!name || !purpose) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Agent name and purpose are required.' });
      return;
    }
    try {
      const created = registerAgent(db, {
        owner_user_id: req.workspaceOwnerId!,
        name,
        purpose,
        parent_agent_id: parentAgentId,
        ttl_hours: ttlHours,
      });
      res.status(201).json(created);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Agent registration failed';
      res.status(400).json({ error: msg, message: msg });
    }
  });

  router.post(
    '/v1/agents/:id/credentials/rotate',
    requireOwner,
    requireRoles('owner', 'admin'),
    requireSensitiveMfa,
    (req: AuthedRequest, res) => {
      try {
        const rotated = rotateAgentCredential(db, req.workspaceOwnerId!, String(req.params.id));
        if (!rotated) {
          res.status(404).json({ error: 'AGENT_NOT_FOUND', message: 'Agent not found.' });
          return;
        }
        res.json(rotated);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Rotation failed';
        res.status(400).json({ error: msg, message: msg });
      }
    }
  );

  router.post('/v1/agents/:id/status', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const targetStatus = String(req.body?.status ?? '');
    if (targetStatus !== 'ACTIVE' && targetStatus !== 'SUSPENDED') {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Allowed status transitions here: ACTIVE or SUSPENDED. Use /revoke for terminal revocation.' });
      return;
    }
    const result = transitionAgentStatus(db, req.workspaceOwnerId!, String(req.params.id), targetStatus);
    if (!result.ok) {
      res.status(result.error === 'AGENT_NOT_FOUND' ? 404 : 400).json({ error: result.error, message: result.error });
      return;
    }
    res.json({ agent: result.agent });
  });

  router.post(
    '/v1/agents/:id/revoke',
    requireOwner,
    requireRoles('owner', 'admin'),
    requireSensitiveMfa,
    (req: AuthedRequest, res) => {
      const reason = req.body?.reason ? String(req.body.reason) : 'Emergency kill switch activated by owner';
      const result = revokeAgentCascade(db, req.workspaceOwnerId!, String(req.params.id), reason);
      if (!result) {
        res.status(404).json({ error: 'AGENT_NOT_FOUND', message: 'Agent not found.' });
        return;
      }
      res.json(result);
    }
  );

  // Agent API-Key -> Short-Lived Scoped JWT Exchange (agent-facing route)
  router.post('/v1/agents/token', (req, res) => {
    const rawKey = String(req.body?.api_key ?? req.headers['x-agent-key'] ?? '').trim();
    const ttlSeconds = typeof req.body?.ttl_seconds === 'number' ? req.body.ttl_seconds : 900;
    if (!rawKey) {
      res.status(400).json({ error: 'CREDENTIAL_INVALID', message: 'api_key is required.' });
      return;
    }
    const result = exchangeAgentApiKeyForToken(db, rawKey, ttlSeconds);
    if (!result.ok) {
      res.status(401).json({ error: result.reason_code, message: result.message });
      return;
    }
    res.json(result);
  });

  // ── Policies ──────────────────────────────────────────────────────────────
  router.get('/v1/policies', requireOwner, (req: AuthedRequest, res) => {
    const policies = listOwnerPolicies(db, req.workspaceOwnerId!);
    res.json({ policies });
  });

  router.post('/v1/policies', requireOwner, requireRoles('owner', 'admin'), requireSensitiveMfa, (req: AuthedRequest, res) => {
    const subjectAgentId = String(req.body?.subject_agent_id ?? '').trim();
    const name = String(req.body?.name ?? '').trim();
    const rules = Array.isArray(req.body?.rules) ? req.body.rules : [];

    if (!subjectAgentId || !name) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'subject_agent_id and name are required.' });
      return;
    }

    try {
      const sanitizedRules = rules.map((r: Record<string, unknown>) => ({
        resource: String(r.resource ?? ''),
        action: String(r.action ?? ''),
        effect: (String(r.effect ?? 'DENY') as PolicyEffect),
        constraints: (r.constraints && typeof r.constraints === 'object' ? r.constraints : {}) as Record<string, unknown>,
        priority: typeof r.priority === 'number' ? r.priority : 100,
        expires_at: r.expires_at ? String(r.expires_at) : null,
      }));
      const policy = createNewPolicyVersion(db, {
        owner_user_id: req.workspaceOwnerId!,
        subject_agent_id: subjectAgentId,
        name,
        rules: sanitizedRules,
      });
      res.status(201).json({ policy });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Policy creation failed';
      res.status(400).json({ error: msg, message: msg });
    }
  });

  router.post('/v1/policies/evaluate-preview', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agentId = String(req.body?.agent_id ?? '');
    const resource = String(req.body?.resource ?? '');
    const action = String(req.body?.action ?? '');
    const amountInr = typeof req.body?.amount_inr === 'number' ? req.body.amount_inr : undefined;
    const merchant = req.body?.merchant ? String(req.body.merchant) : undefined;
    const taskScope = req.body?.task_scope ? String(req.body.task_scope) : undefined;

    const agent = getOwnerAgent(db, ownerId, agentId);
    if (!agent) {
      res.status(404).json({ error: 'AGENT_NOT_FOUND', message: 'Agent not found.' });
      return;
    }
    const pol = getActivePolicyForAgent(db, ownerId, agentId);
    const spend = getAgentSpendTotals(db, ownerId, agentId);
    const evaluation = evaluateRulesDeterministic(pol?.id ?? null, pol?.version ?? null, pol?.rules ?? [], {
      resource,
      action,
      amount_inr: amountInr,
      daily_spend_inr: spend.daily_spend_inr,
      monthly_spend_inr: spend.monthly_spend_inr,
      merchant,
      task_scope: taskScope,
    });
    res.json({ evaluation });
  });

  // Read-only Policy Simulator & What-If Security Analysis (never mutates active policies)
  router.post('/v1/policies/simulate', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agentId = String(req.body?.agent_id ?? '').trim();
    if (!agentId) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'agent_id is required.' });
      return;
    }
    const rawRules = Array.isArray(req.body?.proposed_rules) ? req.body.proposed_rules : [];
    const proposedRules = rawRules.map((r: Record<string, unknown>) => ({
      resource: String(r.resource ?? ''),
      action: String(r.action ?? ''),
      effect: String(r.effect ?? 'DENY') as PolicyEffect,
      constraints: (r.constraints && typeof r.constraints === 'object' ? r.constraints : {}) as Record<string, unknown>,
      priority: typeof r.priority === 'number' ? r.priority : 90,
    }));
    const whatIfGrantScope = req.body?.what_if_grant_scope ? String(req.body.what_if_grant_scope).trim() : undefined;

    try {
      const simulation = simulatePolicyWhatIf(db, {
        owner_user_id: ownerId,
        agent_id: agentId,
        proposed_rules: proposedRules,
        what_if_grant_scope: whatIfGrantScope,
      });
      res.json({ simulation });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Policy simulation failed';
      res.status(msg === 'AGENT_NOT_FOUND' ? 404 : 400).json({ error: msg, message: msg });
    }
  });

  // ── Delegations ───────────────────────────────────────────────────────────
  router.get('/v1/delegations', requireOwner, (req: AuthedRequest, res) => {
    const delegations = listOwnerDelegations(db, req.workspaceOwnerId!);
    res.json({ delegations });
  });

  router.post('/v1/delegations', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const parentAgentId = String(req.body?.parent_agent_id ?? '');
    const childAgentId = String(req.body?.child_agent_id ?? '');
    const scopes = Array.isArray(req.body?.requested_scopes) ? req.body.requested_scopes.map(String) : [];
    const purpose = String(req.body?.purpose ?? '').trim();
    const ttlHours = typeof req.body?.ttl_hours === 'number' ? req.body.ttl_hours : 24;

    if (!parentAgentId || !childAgentId || scopes.length === 0 || !purpose) {
      res.status(400).json({
        error: 'BAD_REQUEST',
        message: 'parent_agent_id, child_agent_id, requested_scopes[], and purpose are required.',
      });
      return;
    }

    const result = createDelegation(db, {
      owner_user_id: req.workspaceOwnerId!,
      parent_agent_id: parentAgentId,
      child_agent_id: childAgentId,
      requested_scopes: scopes,
      purpose,
      ttl_hours: ttlHours,
    });

    if (!result.ok) {
      res.status(403).json(result);
      return;
    }
    res.status(201).json(result);
  });

  // ── Runtime Security Gateway (Single Mandatory Execution Path) ────────────
  // Strictly authenticates the calling agent from its credential/token; never trusts body agent_id/owner_id.
  router.post('/v1/gateway/invoke', async (req, res) => {
    const agentAuth = req.headers.authorization || String(req.headers['x-agent-key'] ?? '');
    const verified = verifyAgentCredentialOrToken(db, String(agentAuth));
    if (!verified.ok) {
      res.status(401).json({
        status: verified.reason_code === 'AGENT_REVOKED' ? 'REVOKED' : 'BLOCKED',
        reason_code: verified.reason_code,
        message: verified.message,
      });
      return;
    }

    if (!checkRateLimit(`agent:${verified.agent.id}`, 120, 60_000)) {
      res.status(429).json({
        status: 'BLOCKED',
        reason_code: 'RATE_LIMIT_EXCEEDED',
        message: 'Agent rate limit exceeded.',
      });
      return;
    }

    const body = (req.body ?? {}) as Record<string, unknown>;
    // Reject explicit forged identity fields if supplied
    if (
      (typeof body.agent_id === 'string' && body.agent_id !== verified.agent.id) ||
      (typeof body.owner_id === 'string' && body.owner_id !== verified.agent.owner_user_id)
    ) {
      res.status(403).json({
        status: 'BLOCKED',
        reason_code: 'OWNER_MISMATCH',
        message: 'Forged agent_id or owner_id in request body rejected; credential identity is authoritative.',
      });
      return;
    }

    const gatewayRes = await invokeToolThroughGateway(db, {
      authenticated_agent_id: verified.agent.id,
      owner_user_id: verified.agent.owner_user_id,
      tool: String(body.tool ?? ''),
      action: body.action ? String(body.action) : undefined,
      resource: body.resource ? String(body.resource) : undefined,
      arguments: (body.arguments && typeof body.arguments === 'object' ? body.arguments : {}) as Record<string, unknown>,
      idempotency_key: body.idempotency_key ? String(body.idempotency_key) : undefined,
      task_scope: body.task_scope ? String(body.task_scope) : undefined,
      channel: 'REST',
    });

    const httpCode =
      gatewayRes.status === 'EXECUTED' || gatewayRes.status === 'ALLOWED'
        ? 200
        : gatewayRes.status === 'APPROVAL_REQUIRED'
          ? 202
          : gatewayRes.status === 'REVOKED'
            ? 401
            : 403;
    res.status(httpCode).json(gatewayRes);
  });

  // Owner-authenticated interactive simulator route for the Dashboard Workbench
  // (verifies owner owns the selected agent, then executes via the exact same RuntimeGateway)
  router.post('/v1/gateway/workbench-invoke', requireOwner, async (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agentId = String(req.body?.agent_id ?? '');
    const channel = req.body?.channel === 'MCP' ? 'MCP' : 'REST';
    const agent = getOwnerAgent(db, ownerId, agentId);
    if (!agent) {
      res.status(404).json({ error: 'AGENT_NOT_FOUND', message: 'Agent not found for authenticated owner.' });
      return;
    }

    if (!checkRateLimit(`agent:${agent.id}`, 120, 60_000)) {
      res.status(429).json({
        status: 'BLOCKED',
        reason_code: 'RATE_LIMIT_EXCEEDED',
        message: 'Agent rate limit exceeded.',
      });
      return;
    }

    if (channel === 'MCP') {
      const mcpTool = String(req.body?.tool ?? '').startsWith('agentvault.')
        ? String(req.body?.tool)
        : `agentvault.${String(req.body?.tool ?? '')}`;
      // Mint an ephemeral short-lived signed gateway JWT for the verified owner's agent
      const ephemeralJwt = signAgentToken(
        {
          sub: agent.id,
          owner_id: ownerId,
          token_version: agent.token_version,
          scopes: [],
        },
        300
      );
      const rpcRes = await handleMcpRequest(
        db,
        {
          jsonrpc: '2.0',
          id: 'workbench',
          method: 'tools/call',
          params: {
            name:
              mcpTool === 'agentvault.product_search'
                ? 'agentvault.search_products'
                : mcpTool === 'agentvault.product_compare'
                  ? 'agentvault.compare_products'
                  : mcpTool === 'agentvault.cart_add'
                    ? 'agentvault.add_to_cart'
                    : mcpTool === 'agentvault.personal_data_read'
                      ? 'agentvault.read_personal_data'
                      : mcpTool,
            arguments: (req.body?.arguments ?? {}) as Record<string, unknown>,
            idempotency_key: req.body?.idempotency_key ? String(req.body.idempotency_key) : undefined,
          },
        },
        `Bearer ${ephemeralJwt}`
      );
      const structured = (rpcRes.result as { structuredContent?: unknown } | undefined)?.structuredContent;
      if (structured) {
        res.json(structured);
        return;
      }
      res.status(401).json({
        request_id: 'mcp_auth_rejected',
        status: agent.status === 'REVOKED' ? 'REVOKED' : 'BLOCKED',
        action_status: 'BLOCKED',
        reason_code: agent.status === 'REVOKED' ? 'AGENT_REVOKED' : 'TOKEN_INVALID',
        message: (rpcRes.error as { message?: string } | undefined)?.message ?? 'MCP request rejected by gateway.',
        agent_id: agent.id,
        owner_user_id: ownerId,
        tool: String(req.body?.tool ?? ''),
        action: 'unknown',
        resource: 'unknown',
        policy_version: null,
        risk_flags: [],
        latency_ms: 0,
      });
      return;
    }

    const gatewayRes = await invokeToolThroughGateway(db, {
      authenticated_agent_id: agent.id,
      owner_user_id: ownerId,
      tool: String(req.body?.tool ?? ''),
      action: req.body?.action ? String(req.body.action) : undefined,
      resource: req.body?.resource ? String(req.body.resource) : undefined,
      arguments: (req.body?.arguments && typeof req.body.arguments === 'object' ? req.body.arguments : {}) as Record<
        string,
        unknown
      >,
      idempotency_key: req.body?.idempotency_key ? String(req.body.idempotency_key) : undefined,
      task_scope: req.body?.task_scope ? String(req.body.task_scope) : undefined,
      channel: 'REST',
    });
    res.json(gatewayRes);
  });

  // ── Approvals & Transactions ──────────────────────────────────────────────
  router.get('/v1/approvals', requireOwner, (req: AuthedRequest, res) => {
    res.json({ approvals: listOwnerApprovals(db, req.workspaceOwnerId!) });
  });

  router.post(
    '/v1/approvals/:id/approve',
    requireOwner,
    requireRoles('owner', 'admin'),
    requireSensitiveMfa,
    async (req: AuthedRequest, res) => {
      const ownerId = req.workspaceOwnerId!;
      const approvalId = String(req.params.id);
      const decideRes = decideApproval(db, ownerId, approvalId, 'APPROVED');
      if (!decideRes.ok) {
        res.status(400).json(decideRes);
        return;
      }
      if (req.body?.auto_execute !== false) {
        const execRes = await executeApprovedRequest(db, { owner_user_id: ownerId, approval_id: approvalId });
        res.json({ approval: decideRes.approval, execution: execRes });
        return;
      }
      res.json({ approval: decideRes.approval });
    }
  );

  router.post('/v1/approvals/:id/reject', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const decideRes = decideApproval(db, req.workspaceOwnerId!, String(req.params.id), 'REJECTED');
    if (!decideRes.ok) {
      res.status(400).json(decideRes);
      return;
    }
    res.json({ approval: decideRes.approval });
  });

  router.post(
    '/v1/approvals/:id/execute',
    requireOwner,
    requireRoles('owner', 'admin'),
    requireSensitiveMfa,
    async (req: AuthedRequest, res) => {
      const execRes = await executeApprovedRequest(db, {
        owner_user_id: req.workspaceOwnerId!,
        approval_id: String(req.params.id),
        override_amount_inr: typeof req.body?.override_amount_inr === 'number' ? req.body.override_amount_inr : undefined,
        override_merchant: req.body?.override_merchant ? String(req.body.override_merchant) : undefined,
      });
      res.status(execRes.status === 'EXECUTED' ? 200 : 403).json(execRes);
    }
  );

  router.get('/v1/transactions/ledger', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    res.json({
      ledger: listSpendLedger(db, ownerId),
      carts: listOwnerCarts(db, ownerId),
      catalogue: db.prepare('SELECT * FROM seeded_products ORDER BY price_inr ASC').all(),
    });
  });

  // ── Tool Registry ─────────────────────────────────────────────────────────
  router.get('/v1/tools', requireOwner, (_req, res) => {
    res.json({ tools: listRegisteredTools(db) });
  });

  // ── Bounded Orchestrator ──────────────────────────────────────────────────
  router.get('/v1/orchestrator/tasks', requireOwner, (req: AuthedRequest, res) => {
    res.json({ tasks: listOrchestratorTasks(db, req.workspaceOwnerId!) });
  });

  router.post('/v1/orchestrator/tasks', requireOwner, async (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agentId = String(req.body?.agent_id ?? '');
    const goal = String(req.body?.goal ?? '').trim();
    if (!agentId || !goal) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'agent_id and goal are required.' });
      return;
    }
    try {
      const task = await runBoundedOrchestratorTask(db, {
        owner_user_id: ownerId,
        agent_id: agentId,
        goal,
        custom_steps: Array.isArray(req.body?.custom_steps) ? req.body.custom_steps : undefined,
        max_steps: typeof req.body?.max_steps === 'number' ? req.body.max_steps : 5,
        max_tool_calls: typeof req.body?.max_tool_calls === 'number' ? req.body.max_tool_calls : 5,
        use_model_planner: Boolean(req.body?.use_model_planner),
      });
      res.status(201).json({ task });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Orchestrator error';
      res.status(400).json({ error: msg, message: msg });
    }
  });

  router.post('/v1/orchestrator/tasks/:id/cancel', requireOwner, (req: AuthedRequest, res) => {
    const cancelled = cancelOrchestratorTask(db, req.workspaceOwnerId!, String(req.params.id));
    if (!cancelled) {
      res.status(404).json({ error: 'TASK_NOT_FOUND', message: 'Task not found.' });
      return;
    }
    res.json({ task: cancelled });
  });

  // ── Audit & Monitoring ────────────────────────────────────────────────────
  router.get('/v1/audit/events', requireOwner, (req: AuthedRequest, res) => {
    const events = queryAuditEvents(db, {
      owner_user_id: req.workspaceOwnerId!,
      actor: req.query.actor ? String(req.query.actor) : undefined,
      tool: req.query.tool ? String(req.query.tool) : undefined,
      decision: req.query.decision ? String(req.query.decision) : undefined,
      reason_code: req.query.reason_code ? String(req.query.reason_code) : undefined,
      search: req.query.search ? String(req.query.search) : undefined,
      limit: req.query.limit ? Number(req.query.limit) : 250,
    });
    res.json({ events, integrity: verifyAuditHashChain(db) });
  });

  router.post('/v1/audit/summarize', requireOwner, async (req: AuthedRequest, res) => {
    const events = queryAuditEvents(db, { owner_user_id: req.workspaceOwnerId!, limit: 25 });
    const text = events
      .map((e) => `${e.timestamp} | actor=${e.actor} | tool=${e.tool} | decision=${e.decision} (${e.reason_code}) | ${e.result_summary}`)
      .join('\n');
    const summary = await summarizeAuditWithModel(text);
    res.json(summary);
  });

  router.get('/v1/audit/verify', requireOwner, (_req, res) => {
    res.json({ integrity: verifyAuditHashChain(db) });
  });

  router.get('/v1/monitoring/alerts', requireOwner, (req: AuthedRequest, res) => {
    const severity = req.query.severity ? String(req.query.severity) : undefined;
    res.json({ alerts: listMonitoringAlerts(db, req.workspaceOwnerId!, severity) });
  });

  router.post('/v1/monitoring/alerts/:id/ack', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const ok = acknowledgeAlert(db, req.workspaceOwnerId!, String(req.params.id));
    res.json({ acknowledged: ok });
  });

  // ── Live Security Lab (Scenarios A-F) & System Health ─────────────────────
  router.post('/v1/lab/scenarios/:scenarioId', requireOwner, async (req: AuthedRequest, res) => {
    const rawId = String(req.params.scenarioId ?? '').toUpperCase();
    const allowed: LabScenarioId[] = ['A', 'B', 'C', 'C_APPROVAL', 'D', 'E', 'F'];
    if (!allowed.includes(rawId as LabScenarioId)) {
      res.status(400).json({
        error: 'INVALID_SCENARIO',
        message: `Scenario must be one of: ${allowed.join(', ')}`,
      });
      return;
    }
    const result = await runSecurityLabScenario(db, req.workspaceOwnerId!, rawId as LabScenarioId);
    res.json(result);
  });

  router.post('/v1/lab/reset', requireOwner, requireRoles('owner'), requireSensitiveMfa, (_req, res) => {
    resetSyntheticDemoState(db);
    res.json({ reset: true, message: 'Live Security Lab synthetic sandbox restored to clean initial seed state.' });
  });

  // ── Demo Center & Sentinel Investigation Engine ───────────────────────────
  router.get('/v1/demo/scenarios', (_req, res) => {
    res.json({ scenarios: DEMO_SCENARIO_CATALOG });
  });

  router.get('/v1/demo/sentinel/history', (_req, res) => {
    res.json({ investigations: listSentinelInvestigations(db, 'usr_alex', true) });
  });

  router.post('/v1/demo/sentinel/investigate', async (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(`demo-sentinel:${ip}`, 45, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Demo investigation rate limit exceeded. Wait a moment and retry.' });
      return;
    }
    const rawScenarioId = req.body?.scenario_id ? String(req.body.scenario_id) : undefined;
    const validScenarioIds = DEMO_SCENARIO_CATALOG.map((s) => s.id);
    if (rawScenarioId && !validScenarioIds.includes(rawScenarioId as DemoScenarioId)) {
      res.status(400).json({ error: 'INVALID_SCENARIO', message: 'Unknown Demo scenario ID.' });
      return;
    }
    const prompt = req.body?.prompt ? String(req.body.prompt).slice(0, 500) : undefined;
    const targetAgentId = req.body?.target_agent_id ? String(req.body.target_agent_id).slice(0, 64) : undefined;

    try {
      // Strictly isolated to synthetic demo workspace 'usr_alex'
      const report = await runSentinelInvestigation(db, {
        owner_user_id: 'usr_alex',
        is_demo: true,
        scenario_id: rawScenarioId as DemoScenarioId | undefined,
        prompt,
        target_agent_id: targetAgentId,
      });
      res.json({ report });
    } catch (err) {
      res.status(500).json({
        error: 'INVESTIGATION_FAILED',
        message: err instanceof Error ? err.message : 'Sentinel investigation failed.',
      });
    }
  });

  router.post('/v1/demo/sentinel/investigate/stream', async (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(`demo-sentinel-stream:${ip}`, 45, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Demo investigation stream rate limit exceeded.' });
      return;
    }
    const rawScenarioId = req.body?.scenario_id ? String(req.body.scenario_id) : undefined;
    const validScenarioIds = DEMO_SCENARIO_CATALOG.map((s) => s.id);
    if (rawScenarioId && !validScenarioIds.includes(rawScenarioId as DemoScenarioId)) {
      res.status(400).json({ error: 'INVALID_SCENARIO', message: 'Unknown Demo scenario ID.' });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    const writeEvent = (evt: unknown) => {
      res.write(`data: ${JSON.stringify(evt)}\n\n`);
    };

    try {
      await runSentinelInvestigation(
        db,
        {
          owner_user_id: 'usr_alex',
          is_demo: true,
          scenario_id: rawScenarioId as DemoScenarioId | undefined,
          prompt: req.body?.prompt ? String(req.body.prompt).slice(0, 500) : undefined,
          target_agent_id: req.body?.target_agent_id ? String(req.body.target_agent_id).slice(0, 64) : undefined,
        },
        (evt) => writeEvent(evt)
      );
    } catch (err) {
      writeEvent({
        type: 'error',
        message: err instanceof Error ? err.message : 'Streaming investigation failed.',
      });
    } finally {
      res.end();
    }
  });

  router.get('/v1/demo/sentinel/investigations/:id/export', (req, res) => {
    const report = getSentinelInvestigationById(db, 'usr_alex', String(req.params.id));
    if (!report || !report.is_demo) {
      res.status(404).json({ error: 'INVESTIGATION_NOT_FOUND', message: 'Demo investigation not found.' });
      return;
    }
    const format = String(req.query.format ?? 'json').toLowerCase();
    if (format === 'markdown' || format === 'md') {
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      res.send(formatInvestigationMarkdown(report));
      return;
    }
    res.json({ report });
  });

  router.post('/v1/demo/sentinel/investigations/:id/replay', async (req, res) => {
    const report = await replaySentinelInvestigation(db, 'usr_alex', String(req.params.id));
    if (!report) {
      res.status(404).json({ error: 'INVESTIGATION_NOT_FOUND', message: 'Demo investigation not found.' });
      return;
    }
    res.json({ report });
  });

  router.post('/v1/demo/sentinel/investigations/:id/cancel', (req, res) => {
    const cancelRes = requestSentinelCancellation(db, 'usr_alex', String(req.params.id));
    if (!cancelRes.found) {
      res.status(404).json({ error: 'INVESTIGATION_NOT_FOUND', message: 'Demo investigation not found.' });
      return;
    }
    res.json(cancelRes);
  });

  // Authenticated Workspace Sentinel 2.0 Endpoints (strictly scoped to caller's tenant)
  router.get('/v1/sentinel/tools', requireOwner, (_req, res) => {
    res.json({
      tools: SENTINEL_TOOLS_CATALOG,
      gemini: getGeminiProviderStatus(),
    });
  });

  router.get('/v1/sentinel/investigations', requireOwner, (req: AuthedRequest, res) => {
    res.json({
      investigations: listSentinelInvestigations(
        db,
        req.workspaceOwnerId!,
        req.owner?.is_demo ? undefined : false
      ),
    });
  });

  router.get('/v1/sentinel/investigations/:id', requireOwner, (req: AuthedRequest, res) => {
    const report = getSentinelInvestigationById(db, req.workspaceOwnerId!, String(req.params.id));
    if (!report) {
      res.status(404).json({ error: 'INVESTIGATION_NOT_FOUND', message: 'Investigation not found for authenticated owner.' });
      return;
    }
    res.json({ report });
  });

  router.get('/v1/sentinel/investigations/:id/export', requireOwner, (req: AuthedRequest, res) => {
    const report = getSentinelInvestigationById(db, req.workspaceOwnerId!, String(req.params.id));
    if (!report) {
      res.status(404).json({ error: 'INVESTIGATION_NOT_FOUND', message: 'Investigation not found for authenticated owner.' });
      return;
    }
    const format = String(req.query.format ?? 'json').toLowerCase();
    if (format === 'markdown' || format === 'md') {
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      res.send(formatInvestigationMarkdown(report));
      return;
    }
    res.json({ report });
  });

  router.post('/v1/sentinel/investigations/:id/cancel', requireOwner, (req: AuthedRequest, res) => {
    const cancelRes = requestSentinelCancellation(db, req.workspaceOwnerId!, String(req.params.id));
    if (!cancelRes.found) {
      res.status(404).json({ error: 'INVESTIGATION_NOT_FOUND', message: 'Investigation not found for authenticated owner.' });
      return;
    }
    res.json(cancelRes);
  });

  router.post('/v1/sentinel/investigations/:id/replay', requireOwner, async (req: AuthedRequest, res) => {
    const report = await replaySentinelInvestigation(db, req.workspaceOwnerId!, String(req.params.id), {
      role: req.owner?.role,
      mfa_verified: Boolean(req.owner?.mfa_verified),
    });
    if (!report) {
      res.status(404).json({ error: 'INVESTIGATION_NOT_FOUND', message: 'Investigation not found for authenticated owner.' });
      return;
    }
    res.status(201).json({ report });
  });

  router.post('/v1/sentinel/investigations', requireOwner, async (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const prompt = String(req.body?.prompt ?? '').trim();
    const targetAgentId = req.body?.target_agent_id ? String(req.body.target_agent_id).trim() : undefined;
    if (!prompt) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Investigation prompt is required.' });
      return;
    }
    try {
      const report = await runSentinelInvestigation(db, {
        owner_user_id: ownerId,
        is_demo: Boolean(req.owner?.is_demo),
        prompt: prompt.slice(0, 500),
        target_agent_id: targetAgentId,
        owner_role: req.owner?.role,
        owner_mfa_verified: Boolean(req.owner?.mfa_verified),
      });
      res.status(201).json({ report });
    } catch (err) {
      res.status(500).json({
        error: 'INVESTIGATION_FAILED',
        message: err instanceof Error ? err.message : 'Workspace investigation failed.',
      });
    }
  });

  router.post('/v1/sentinel/investigations/stream', requireOwner, async (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const prompt = String(req.body?.prompt ?? '').trim();
    const targetAgentId = req.body?.target_agent_id ? String(req.body.target_agent_id).trim() : undefined;
    if (!prompt) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Investigation prompt is required.' });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    const writeEvent = (evt: unknown) => {
      res.write(`data: ${JSON.stringify(evt)}\n\n`);
    };

    try {
      await runSentinelInvestigation(
        db,
        {
          owner_user_id: ownerId,
          is_demo: Boolean(req.owner?.is_demo),
          prompt: prompt.slice(0, 500),
          target_agent_id: targetAgentId,
          owner_role: req.owner?.role,
          owner_mfa_verified: Boolean(req.owner?.mfa_verified),
        },
        (evt) => writeEvent(evt)
      );
    } catch (err) {
      writeEvent({
        type: 'error',
        message: err instanceof Error ? err.message : 'Streaming investigation failed.',
      });
    } finally {
      res.end();
    }
  });

  router.get('/v1/system/health', requireOwner, async (_req, res) => {
    const chain = verifyAuditHashChain(db);
    const supabase = await checkSupabaseIntegrationStatus();
    const toolCountRow = db.prepare('SELECT COUNT(*) as cnt FROM tool_definitions WHERE enabled = 1').get() as {
      cnt: number;
    };
    res.json({
      status: 'ok',
      runtime: 'node-express-sqlite-wal',
      uptime_seconds: Math.round(process.uptime()),
      audit_chain: chain,
      enabled_tools_count: toolCountRow.cnt,
      rate_limiting: {
        owner_limit_per_min: 240,
        agent_limit_per_min: 120,
      },
      supabase,
      timestamp: new Date().toISOString(),
    });
  });

  // ── Core Test Matrix & Demo Sandbox Controls ──────────────────────────────
  router.post('/v1/test-matrix/run', requireOwner, async (_req, res) => {
    const report = await runCoreTestMatrixSuite();
    res.json(report);
  });

  router.post('/v1/demo/reset', requireOwner, (_req, res) => {
    resetSyntheticDemoState(db);
    res.json({
      reset: true,
      message: 'Synthetic Demo state reset cleanly. Real user accounts and production records were preserved.',
    });
  });

  // ── Global Sentinel Assistant & Agent PDF Reports ─────────────────────────
  router.post('/v1/assistant/public-help', (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(`assistant-public:${ip}`, 40, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Assistant rate limit exceeded.' });
      return;
    }
    const message = String(req.body?.message ?? '').slice(0, 400);
    res.json(runPublicAssistantHelp(message));
  });

  router.post('/v1/assistant/chat', requireOwner, async (req: AuthedRequest, res) => {
    const message = String(req.body?.message ?? '').slice(0, 800);
    const currentSection = req.body?.current_section ? String(req.body.current_section) : undefined;
    try {
      const response = await processAssistantChat(
        db,
        {
          workspaceOwnerId: req.workspaceOwnerId!,
          actorUserId: req.owner!.auth_user_id,
          role: req.owner!.role,
          isDemo: Boolean(req.owner?.is_demo),
          mfaEnabled: Boolean(req.owner?.mfa_enabled),
          mfaVerified: Boolean(req.owner?.mfa_verified),
          currentSection,
        },
        { message }
      );
      res.json(response);
    } catch (err) {
      res.status(500).json({
        error: 'ASSISTANT_ERROR',
        message: err instanceof Error ? err.message : 'Assistant request failed.',
      });
    }
  });

  router.post('/v1/assistant/confirm', requireOwner, async (req: AuthedRequest, res) => {
    const confirmationId = String(req.body?.confirmation_id ?? '').trim();
    const rawDecision = String(req.body?.decision ?? '').toUpperCase();
    if (!confirmationId || (rawDecision !== 'CONFIRM' && rawDecision !== 'CANCEL')) {
      res.status(400).json({
        error: 'BAD_REQUEST',
        message: 'confirmation_id and decision (CONFIRM or CANCEL) are required.',
      });
      return;
    }
    const result = await resolveAssistantConfirmation(
      db,
      {
        workspaceOwnerId: req.workspaceOwnerId!,
        actorUserId: req.owner!.auth_user_id,
        role: req.owner!.role,
        isDemo: Boolean(req.owner?.is_demo),
        mfaEnabled: Boolean(req.owner?.mfa_enabled),
        mfaVerified: Boolean(req.owner?.mfa_verified),
      },
      { confirmation_id: confirmationId, decision: rawDecision as 'CONFIRM' | 'CANCEL' }
    );
    res.status(result.status).json(result);
  });

  router.get('/v1/assistant/agents/:agentId/report.pdf', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agentId = String(req.params.agentId ?? '').trim();
    const report = generateAgentSecurityReportPdf(db, ownerId, agentId);
    if (!report) {
      res.status(404).json({ error: 'AGENT_NOT_FOUND', message: 'Agent not found in authenticated workspace.' });
      return;
    }

    appendAuditEvent(db, {
      request_id: generateId('req'),
      owner_user_id: ownerId,
      actor: req.owner!.auth_user_id,
      parent_chain: [],
      tool: 'global_sentinel_assistant',
      action: 'export_agent_pdf_report',
      resource: report.agent_id,
      decision: 'EXECUTED',
      reason_code: 'POLICY_ALLOWED',
      execution_status: 'SUCCEEDED',
      policy_version: null,
      channel: 'REST',
      result_summary: `Exported PDF security report '${report.filename}' (${report.page_count} page(s)) for ${report.agent_name} (${report.agent_id}).`,
    });

    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${report.filename}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.send(report.pdf_buffer);
  });

  // ── Private Judge Evaluation Environment (Target Owner Only) ──────────────
  router.get('/v1/private-judge/status', requireOwner, async (req: AuthedRequest, res) => {
    if (!isAuthorizedPrivateJudgeOwner(db, req.owner, req.workspaceOwnerId)) {
      res.json({ authorized: false });
      return;
    }
    const inspection = await inspectPrivateJudgeEnvironment(db);
    const run = getLatestPrivateJudgeRun(db, req.workspaceOwnerId!);
    res.json({ authorized: true, inspection, run });
  });

  router.post(
    '/v1/private-judge/initialize',
    requireOwner,
    requireRoles('owner'),
    async (req: AuthedRequest, res) => {
      if (!isAuthorizedPrivateJudgeOwner(db, req.owner, req.workspaceOwnerId)) {
        res.status(403).json({
          error: 'FORBIDDEN',
          message: 'Access to Private Judge environment controls is not authorized for this account.',
        });
        return;
      }
      const run = await initializePrivateJudgeEnvironment(db);
      res.json({ initialized: true, run });
    }
  );

  router.post(
    '/v1/private-judge/reseed',
    requireOwner,
    requireRoles('owner'),
    requireSensitiveMfa,
    async (req: AuthedRequest, res) => {
      if (!isAuthorizedPrivateJudgeOwner(db, req.owner, req.workspaceOwnerId)) {
        res.status(403).json({
          error: 'FORBIDDEN',
          message: 'Access to Private Judge environment controls is not authorized for this account.',
        });
        return;
      }
      const run = await initializePrivateJudgeEnvironment(db, { forceReseed: true });
      res.json({ reseeded: true, run });
    }
  );

  router.post(
    '/v1/private-judge/reset',
    requireOwner,
    requireRoles('owner'),
    requireSensitiveMfa,
    (req: AuthedRequest, res) => {
      if (!isAuthorizedPrivateJudgeOwner(db, req.owner, req.workspaceOwnerId)) {
        res.status(403).json({
          error: 'FORBIDDEN',
          message: 'Access to Private Judge environment controls is not authorized for this account.',
        });
        return;
      }
      const result = resetPrivateJudgeEnvironment(db, req.workspaceOwnerId!);
      res.json({
        reset: true,
        ...result,
        total_deleted: result.deleted_records_count,
        message: 'Selective reset removed only tagged Private Judge records while preserving user data and audit integrity.',
      });
    }
  );

  // ── MCP JSON-RPC 2.0 Endpoint (Same Runtime Gateway) ──────────────────────
  router.post('/mcp', async (req, res) => {
    const rpc = req.body as McpJsonRpcRequest;
    const authHeader = req.headers.authorization || (req.headers['x-agent-key'] ? String(req.headers['x-agent-key']) : undefined);
    const result = await handleMcpRequest(db, rpc, authHeader);
    res.json(result);
  });

  return router;
}
