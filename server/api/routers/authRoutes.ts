import express, { type Request } from 'express';
import { getCleanEnv, getEffectiveAppUrl, isAllowedOrigin } from '../../core/env.ts';
import { isSupabaseStoreConfigured, syncSessionToSupabase } from '../../db/supabaseStore.ts';
import {
  beginTotpEnrollment,
  buildOAuthProviderUrl,
  completeOAuthHandshakeRecord,
  completePasswordReset,
  confirmTotpEnrollment,
  createOrInviteOrgMember,
  disableTotpMfa,
  dispatchEmailOtp,
  dispatchPasswordResetEmail,
  dispatchPhoneOtp,
  exchangeDirectGoogleCode,
  finalizeSupabaseAccessTokenLogin,
  getOAuthHandshakeStatus,
  hasRequiredRole,
  listDevMailboxMessages,
  listOrganizationMembers,
  listOwnerSessions,
  listUserSecurityEvents,
  loginWithEmailPassword,
  normalizeRole,
  recoverAccountWithRecoveryCode,
  refreshOwnerSessionFromCookie,
  refreshOwnerSessionFromCookieAsync,
  registerAccount,
  revokeAllOwnerSessions,
  revokeOwnerSession,
  updateOrganizationMemberRole,
  updateOwnerProfile,
  verifyEmailOtp,
  verifyMfaChallenge,
  verifyOwnerSessionToken,
  verifyPhoneOtp,
} from '../../services/authService.ts';
import { issueDemoOwnerSession } from '../../services/identityService.ts';
import {
  createSupabaseAnonClient,
  getAuthCapabilities,
  isDevMailboxEnabled,
  resolveGoogleOAuthMode,
} from '../../services/supabaseAuthService.ts';
import { verifyAndMarkSessionReauth } from '../../services/vaultService.ts';
import {
  type AuthedRequest,
  clearSessionCookie,
  emitSessionCookie,
  getClientIp,
  parseCookies,
  rejectUnexpectedKeys,
  type RouterContext,
} from './common.ts';

export function createAuthRoutes(ctx: RouterContext): express.Router {
  const router = express.Router();
  const { db, checkRateLimit, requireOwner, requireRoles, requireSensitiveMfa } = ctx;

  // ── Auth Capabilities & Multi-Method Authentication ───────────────────────
  router.get('/v1/auth/capabilities', async (_req, res) => {
    const report = await getAuthCapabilities(getEffectiveAppUrl());
    res.json(report);
  });

  router.post('/v1/auth/demo-session', (req, res) => {
    const userId = String(req.body?.user_id ?? 'usr_alex');
    const session = issueDemoOwnerSession(db, userId);
    if (!session) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Demo workspace user not found.' });
      return;
    }
    emitSessionCookie(res, session.refresh_cookie_token, session.expires_in, req);
    res.json({
      owner: session.owner,
      access_token: session.access_token,
      expires_in: session.expires_in,
    });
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
    if (authRes.refresh_cookie_token) {
      emitSessionCookie(res, authRes.refresh_cookie_token, authRes.expires_in, req);
    }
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
    if (reg.refresh_cookie_token) {
      emitSessionCookie(res, reg.refresh_cookie_token, reg.expires_in, req);
    }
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
    const origin = typeof req.headers.origin === 'string' ? req.headers.origin : '';
    const hasCustomHeader = req.headers['x-requested-with'] === 'AgentVault-SPA';
    if (origin && !isAllowedOrigin(origin) && !hasCustomHeader) {
      res.status(403).json({ error: 'CSRF_REJECTED', message: 'Cross-origin refresh rejected.' });
      return;
    }
    const cookies = parseCookies(req.headers.cookie);
    const rawCookie = cookies.av_session;
    if (!rawCookie) {
      res.json({ restored: false, owner: null, access_token: null });
      return;
    }
    const refreshed = await refreshOwnerSessionFromCookieAsync(db, rawCookie);
    if (!refreshed) {
      clearSessionCookie(res, req);
      res.json({ restored: false, owner: null, access_token: null });
      return;
    }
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
    const cookies = parseCookies(req.headers.cookie);
    if (cookies.av_session) {
      const refreshed = refreshOwnerSessionFromCookie(db, cookies.av_session);
      if (refreshed?.owner.session_id) {
        revokeOwnerSession(db, refreshed.owner.auth_user_id, refreshed.owner.session_id);
      }
    }
    clearSessionCookie(res, req);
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
      clearSessionCookie(res, req);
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
    if (out.refresh_cookie_token) {
      emitSessionCookie(res, out.refresh_cookie_token, out.expires_in, req);
    }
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
    if (out.refresh_cookie_token) {
      emitSessionCookie(res, out.refresh_cookie_token, out.expires_in, req);
    }
    res.json({
      owner: out.owner,
      access_token: out.access_token,
      session: out.session,
      mfa_required: out.mfa_required,
      expires_in: out.expires_in,
    });
  });

  // Google & GitHub OAuth (Popup-based for iframe & COOP compatibility)
  router.get('/v1/auth/oauth/url', async (req, res) => {
    const provider = String(req.query.provider ?? '').toLowerCase();
    if (provider !== 'google' && provider !== 'github') {
      res.status(400).json({ error: 'INVALID_PROVIDER', message: 'Provider must be google or github.' });
      return;
    }
    const canonicalOrigin = getEffectiveAppUrl();
    const openerOrigin =
      typeof req.query.opener_origin === 'string' && req.query.opener_origin
        ? req.query.opener_origin
        : typeof req.headers.origin === 'string'
          ? req.headers.origin
          : canonicalOrigin;
    const out = await buildOAuthProviderUrl(provider, canonicalOrigin, openerOrigin, db);
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json(out);
  });

  const performOAuthExchange = async (
    req: Request,
    input: { code?: string; state?: string; access_token?: string; provider?: string }
  ) => {
    const ip = getClientIp(req);
    const accessToken = input.access_token || '';
    const code = input.code || '';
    const state = input.state || '';
    const provider = input.provider || 'oauth';

    const effectiveAppUrl = getEffectiveAppUrl();
    const fallbackRedirectUri = `${effectiveAppUrl}/auth/callback`;

    const googleMode = resolveGoogleOAuthMode({
      supabaseGoogleEnabled: Boolean(createSupabaseAnonClient()),
    });

    if (!accessToken && code && googleMode === 'direct_google' && (provider === 'google' || state.startsWith('google.'))) {
      const directRes = await exchangeDirectGoogleCode(db, {
        code,
        state: state || null,
        fallbackRedirectUri,
        ipAddress: ip,
        userAgent: req.get('user-agent') ?? null,
      });
      if (!directRes.ok) return directRes;
      if (directRes.session?.session_id && isSupabaseStoreConfigured()) {
        await syncSessionToSupabase(db, directRes.session.session_id);
      }
      return directRes;
    }

    if (!accessToken && code && provider === 'google' && googleMode !== 'supabase_oauth') {
      return {
        ok: false as const,
        status: 503,
        error: 'OAUTH_NOT_CONFIGURED',
        message: 'Google sign-in is not configured in this deployment.',
      };
    }

    let finalToken = accessToken;
    if (!finalToken && code) {
      const sb = createSupabaseAnonClient();
      if (!sb) {
        return {
          ok: false as const,
          status: 503,
          error: 'OAUTH_NOT_CONFIGURED',
          message: 'Sign-in session exchange is currently unavailable.',
        };
      }
      const ex = await sb.auth.exchangeCodeForSession(code);
      if (ex.error || !ex.data.session?.access_token) {
        return {
          ok: false as const,
          status: 401,
          error: 'OAUTH_EXCHANGE_FAILED',
          message: 'Unable to complete sign-in. Please try again.',
        };
      }
      finalToken = ex.data.session.access_token;
    }

    if (!finalToken) {
      return {
        ok: false as const,
        status: 400,
        error: 'BAD_REQUEST',
        message: 'Authorization token or code is required.',
      };
    }

    const finalized = await finalizeSupabaseAccessTokenLogin(
      db,
      finalToken,
      provider,
      ip,
      req.get('user-agent') ?? null
    );
    if (finalized.ok && finalized.session?.session_id && isSupabaseStoreConfigured()) {
      await syncSessionToSupabase(db, finalized.session.session_id);
    }
    return finalized;
  };

  router.post('/v1/auth/oauth/complete-popup', async (req, res) => {
    const nonce = req.body?.nonce ? String(req.body.nonce).trim() : '';
    const errText = req.body?.error ? String(req.body.error).trim() : '';
    if (!nonce) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Missing OAuth handshake nonce.' });
      return;
    }
    if (errText) {
      await completeOAuthHandshakeRecord(db, {
        nonce,
        status: 'ERROR',
        error_message: errText,
      });
      res.status(400).json({ ok: false, error: 'OAUTH_CALLBACK_ERROR', message: errText });
      return;
    }
    const exchanged = await performOAuthExchange(req, {
      code: req.body?.code ? String(req.body.code) : '',
      state: req.body?.state ? String(req.body.state) : '',
      access_token: req.body?.access_token ? String(req.body.access_token) : '',
      provider: req.body?.provider ? String(req.body.provider) : 'google',
    });
    if (!exchanged.ok) {
      await completeOAuthHandshakeRecord(db, {
        nonce,
        status: 'ERROR',
        error_message: exchanged.message,
      });
      res.status(exchanged.status).json(exchanged);
      return;
    }
    const saved = await completeOAuthHandshakeRecord(db, {
      nonce,
      status: 'COMPLETED',
      result: {
        owner: exchanged.owner,
        access_token: exchanged.access_token,
        refresh_cookie_token: exchanged.refresh_cookie_token,
        mfa_required: exchanged.mfa_required,
        expires_in: exchanged.expires_in,
      },
    });
    if (!saved) {
      res.status(404).json({ error: 'HANDSHAKE_NOT_FOUND', message: 'OAuth handshake expired or unknown.' });
      return;
    }
    res.json({ ok: true });
  });

  router.get('/v1/auth/oauth/status', async (req, res) => {
    const nonce = typeof req.query.nonce === 'string' ? req.query.nonce.trim() : '';
    const secret = typeof req.query.secret === 'string' ? req.query.secret.trim() : '';
    if (!nonce || !secret) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'nonce and secret are required.' });
      return;
    }
    const st = await getOAuthHandshakeStatus(db, nonce, secret);
    if (!st.ok) {
      res.status(st.status ?? 400).json(st);
      return;
    }
    if (st.state === 'COMPLETED' && st.owner && st.access_token) {
      if (st.refresh_cookie_token) {
        emitSessionCookie(res, st.refresh_cookie_token, st.expires_in ?? 3600, req);
      }
      res.json({
        ok: true,
        state: 'COMPLETED',
        owner: st.owner,
        access_token: st.access_token,
        mfa_required: Boolean(st.mfa_required),
        expires_in: st.expires_in,
      });
      return;
    }
    res.json({
      ok: true,
      state: st.state,
      error_message: st.error_message ?? null,
    });
  });

  router.post('/v1/auth/oauth/exchange', async (req, res) => {
    const exchanged = await performOAuthExchange(req, {
      code: req.body?.code ? String(req.body.code) : '',
      state: req.body?.state ? String(req.body.state) : '',
      access_token: req.body?.access_token ? String(req.body.access_token) : '',
      provider: req.body?.provider ? String(req.body.provider) : 'oauth',
    });
    if (!exchanged.ok) {
      res.status(exchanged.status).json(exchanged);
      return;
    }
    if (exchanged.refresh_cookie_token) {
      emitSessionCookie(res, exchanged.refresh_cookie_token, exchanged.expires_in, req);
    }
    res.json({
      owner: exchanged.owner,
      access_token: exchanged.access_token,
      session: exchanged.session,
      mfa_required: exchanged.mfa_required,
      expires_in: exchanged.expires_in,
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
    const out = await dispatchPasswordResetEmail(db, email, ip, getEffectiveAppUrl());
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json(out);
  });

  router.post('/v1/auth/reset-password', async (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(`reset-pw:${ip}`, 10, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Too many password reset attempts. Please wait a minute.' });
      return;
    }
    const newPassword = String(req.body?.new_password ?? '');
    const recoveryToken = req.body?.recovery_token ? String(req.body.recovery_token) : '';
    const recoveryCodeParam = req.body?.recovery_code ? String(req.body.recovery_code) : '';
    const recoveryRefreshToken = req.body?.recovery_refresh_token ? String(req.body.recovery_refresh_token) : '';
    const email = req.body?.email ? String(req.body.email) : '';
    const pkceCode = req.body?.code ? String(req.body.code) : '';

    if (recoveryToken || pkceCode) {
      const out = await completePasswordReset(db, {
        recoveryToken: recoveryToken || undefined,
        recoveryCode: pkceCode || undefined,
        recoveryRefreshToken: recoveryRefreshToken || undefined,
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

    if (email && recoveryCodeParam) {
      const out = await recoverAccountWithRecoveryCode(db, {
        email,
        recoveryCode: recoveryCodeParam,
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
      message: 'A valid password reset link or email + MFA recovery code is required.',
    });
  });

  // Non-production local Dev Mail Sink inspection endpoint (disabled in NODE_ENV=production)
  router.get('/v1/dev/mailbox', (req, res) => {
    if (process.env.NODE_ENV === 'production' || !isDevMailboxEnabled() || getCleanEnv('NODE_ENV') === 'production') {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Endpoint not available in production.' });
      return;
    }
    res.setHeader('Cache-Control', 'no-store');
    const channel = typeof req.query.channel === 'string' ? req.query.channel : undefined;
    const target = typeof req.query.target === 'string' ? req.query.target : undefined;
    const messages = listDevMailboxMessages(db, { channel, target, limit: 25 });
    res.json({ dev_mailbox_enabled: true, messages });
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
    async (req: AuthedRequest, res) => {
      const email = String(req.body?.email ?? '').trim();
      const displayName = String(req.body?.display_name ?? '').trim();
      const password = String(req.body?.password ?? '');
      const role = normalizeRole(req.body?.role ?? 'member');
      const out = await createOrInviteOrgMember(db, req.owner!, { email, displayName, password, role });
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

  router.post('/v1/auth/reauthenticate', requireOwner, async (req: AuthedRequest, res) => {
    if (!checkRateLimit(`reauth:${req.owner!.auth_user_id}`, 12, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Too many verification attempts. Wait a minute.' });
      return;
    }
    const keyErr = rejectUnexpectedKeys(req.body ?? {}, ['password', 'totp_code', 'confirm_demo']);
    if (keyErr) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
      return;
    }
    const result = await verifyAndMarkSessionReauth(db, req.owner!, {
      password: typeof req.body?.password === 'string' ? req.body.password : undefined,
      totp_code: typeof req.body?.totp_code === 'string' ? req.body.totp_code : undefined,
      confirm_demo: Boolean(req.body?.confirm_demo),
    });
    if (!result.ok) {
      res.status(result.status).json({ error: result.error, message: result.message });
      return;
    }
    res.setHeader('Cache-Control', 'no-store');
    res.json(result);
  });

  return router;
}
