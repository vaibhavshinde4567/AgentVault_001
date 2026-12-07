import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { createDatabase, seedDatabase } from '../../server/db/database';
import { createApiRouter } from '../../server/api/routes';
import { generateTotpToken } from '../../server/core/totp';

async function startAuthFlowServer() {
  const db = createDatabase(':memory:');
  seedDatabase(db);
  const app = express();
  app.use(express.json({ limit: '128kb' }));
  app.use(createApiRouter(db));
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind ephemeral port');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    db,
    baseUrl,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      db.close();
    },
  };
}

async function reqJson(
  baseUrl: string,
  path: string,
  options: { method?: string; token?: string; cookie?: string; body?: unknown } = {}
) {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'AgentVault-SPA',
  };
  if (options.token) headers.Authorization = `Bearer ${options.token}`;
  if (options.cookie) headers.Cookie = options.cookie;

  const resp = await fetch(`${baseUrl}${path}`, {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await resp.text();
  let json: Record<string, unknown> = {};
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    json = {};
  }
  const setCookie = resp.headers.get('set-cookie');
  return { status: resp.status, json, rawText: text, setCookie };
}

test('Auth lifecycle E2E: register, logout revokes protected routes, re-login, and remembered session refresh', async () => {
  const srv = await startAuthFlowServer();
  try {
    const email = `lifecycle_${Date.now()}@example.org`;
    const password = 'VaultOwner#2026Strong!';

    // 1. Unauthenticated protected endpoints fail closed
    const unauthMe = await reqJson(srv.baseUrl, '/v1/auth/me');
    assert.equal(unauthMe.status, 401);
    const unauthAgents = await reqJson(srv.baseUrl, '/v1/agents');
    assert.equal(unauthAgents.status, 401);

    // 2. Register
    const reg = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: {
        email,
        display_name: 'Lifecycle Owner',
        password,
        remember_me: true,
      },
    });
    assert.equal(reg.status, 201);
    const firstToken = String(reg.json.access_token);
    const cookiePair = reg.setCookie!.split(';')[0];

    const meBeforeLogout = await reqJson(srv.baseUrl, '/v1/auth/me', { token: firstToken });
    assert.equal(meBeforeLogout.status, 200);

    // 3. Logout invalidates both Bearer session and cookie refresh
    const logout = await reqJson(srv.baseUrl, '/v1/auth/logout', {
      method: 'POST',
      token: firstToken,
      cookie: cookiePair,
      body: {},
    });
    assert.equal(logout.status, 200);

    const meAfterLogout = await reqJson(srv.baseUrl, '/v1/auth/me', { token: firstToken });
    assert.equal(meAfterLogout.status, 401);
    const agentsAfterLogout = await reqJson(srv.baseUrl, '/v1/agents', { token: firstToken });
    assert.equal(agentsAfterLogout.status, 401);
    const refreshAfterLogout = await reqJson(srv.baseUrl, '/v1/auth/session/refresh', {
      method: 'POST',
      cookie: cookiePair,
      body: {},
    });
    assert.equal(refreshAfterLogout.status, 200);
    assert.equal(refreshAfterLogout.json.restored, false);
    assert.equal(refreshAfterLogout.json.access_token, null);

    // 4. Re-login establishes fresh session and persists across refresh
    const relogin = await reqJson(srv.baseUrl, '/v1/auth/login', {
      method: 'POST',
      body: { email, password, remember_me: true },
    });
    assert.equal(relogin.status, 200);
    const secondToken = String(relogin.json.access_token);
    const secondCookie = relogin.setCookie!.split(';')[0];

    const refreshRes = await reqJson(srv.baseUrl, '/v1/auth/session/refresh', {
      method: 'POST',
      cookie: secondCookie,
      body: {},
    });
    assert.equal(refreshRes.status, 200);
    assert.equal((refreshRes.json.owner as Record<string, unknown>).email, email);

    const agentsAuthed = await reqJson(srv.baseUrl, '/v1/agents', { token: secondToken });
    assert.equal(agentsAuthed.status, 200);
  } finally {
    await srv.close();
  }
});

test('Password recovery E2E: enumeration-safe dispatch, dev_mailbox link, token validation, replay block, and session revocation', async () => {
  const srv = await startAuthFlowServer();
  try {
    const email = `recover_${Date.now()}@example.org`;
    const oldPassword = 'OldVaultPassword#2026!';
    const newPassword = 'NewVaultPassword#2026!';

    const reg = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: { email, display_name: 'Recover User', password: oldPassword, remember_me: true },
    });
    assert.equal(reg.status, 201);
    const oldToken = String(reg.json.access_token);
    const oldCookie = reg.setCookie!.split(';')[0];

    // 1. Enumeration check: unknown vs registered return identical status and neutral message
    const unknownReset = await reqJson(srv.baseUrl, '/v1/auth/forgot-password', {
      method: 'POST',
      body: { email: 'nonexistent-user@example.org' },
    });
    assert.equal(unknownReset.status, 200);
    assert.equal((unknownReset.json as Record<string, unknown>).recovery_token, undefined);

    const knownReset = await reqJson(srv.baseUrl, '/v1/auth/forgot-password', {
      method: 'POST',
      body: { email },
    });
    assert.equal(knownReset.status, 200);
    assert.equal(knownReset.json.message, unknownReset.json.message);
    assert.equal((knownReset.json as Record<string, unknown>).recovery_token, undefined);

    // 2. Unknown email must NEVER create a dev_mailbox entry
    const unknownMailbox = await reqJson(
      srv.baseUrl,
      `/v1/dev/mailbox?target=${encodeURIComponent('nonexistent-user@example.org')}`
    );
    assert.equal(unknownMailbox.status, 200);
    assert.equal((unknownMailbox.json.messages as unknown[]).length, 0);

    // 3. Registered user receives a reset URL with #recovery_token= fragment in dev_mailbox
    const mailboxRes = await reqJson(srv.baseUrl, `/v1/dev/mailbox?target=${encodeURIComponent(email)}`);
    assert.equal(mailboxRes.status, 200);
    const messages = mailboxRes.json.messages as Array<{
      channel: string;
      action_url: string | null;
      body_text: string;
    }>;
    assert.equal(messages.length, 1);
    assert.equal(messages[0].channel, 'password_reset');
    assert.ok(messages[0].action_url && messages[0].action_url.includes('#recovery_token='));

    const fragment = messages[0].action_url!.split('#')[1] ?? '';
    const resetToken = new URLSearchParams(fragment).get('recovery_token') ?? '';
    assert.ok(resetToken.length >= 24);

    // 4. Reject missing, malformed, and normal-login-JWT tokens on reset-password
    const missingTokenRes = await reqJson(srv.baseUrl, '/v1/auth/reset-password', {
      method: 'POST',
      body: { new_password: newPassword },
    });
    assert.equal(missingTokenRes.status, 400);

    const malformedRes = await reqJson(srv.baseUrl, '/v1/auth/reset-password', {
      method: 'POST',
      body: { recovery_token: 'not-a-valid-token-at-all', new_password: newPassword },
    });
    assert.equal(malformedRes.status, 401);
    assert.ok(!malformedRes.rawText.includes('not-a-valid-token-at-all'));

    const loginJwtAsRecovery = await reqJson(srv.baseUrl, '/v1/auth/reset-password', {
      method: 'POST',
      body: { recovery_token: oldToken, new_password: newPassword },
    });
    assert.equal(loginJwtAsRecovery.status, 401);

    // 5. Complete reset with valid token (even without Bearer auth header)
    const resetSuccess = await reqJson(srv.baseUrl, '/v1/auth/reset-password', {
      method: 'POST',
      body: { recovery_token: resetToken, new_password: newPassword },
    });
    assert.equal(resetSuccess.status, 200);

    // 6. Prior Bearer token AND prior refresh cookie must be revoked immediately
    const oldSessionCheck = await reqJson(srv.baseUrl, '/v1/auth/me', { token: oldToken });
    assert.equal(oldSessionCheck.status, 401);
    const oldCookieCheck = await reqJson(srv.baseUrl, '/v1/auth/session/refresh', {
      method: 'POST',
      cookie: oldCookie,
      body: {},
    });
    assert.equal(oldCookieCheck.status, 200);
    assert.equal(oldCookieCheck.json.restored, false);
    assert.equal(oldCookieCheck.json.access_token, null);

    // 7. Old password rejected; new password succeeds
    const oldPwLogin = await reqJson(srv.baseUrl, '/v1/auth/login', {
      method: 'POST',
      body: { email, password: oldPassword },
    });
    assert.equal(oldPwLogin.status, 401);

    const newPwLogin = await reqJson(srv.baseUrl, '/v1/auth/login', {
      method: 'POST',
      body: { email, password: newPassword },
    });
    assert.equal(newPwLogin.status, 200);

    // 8. Replaying used reset token must fail with 401
    const replayRes = await reqJson(srv.baseUrl, '/v1/auth/reset-password', {
      method: 'POST',
      body: { recovery_token: resetToken, new_password: 'Another#Password99!' },
    });
    assert.equal(replayRes.status, 401);

    // 9. Verify rate-limit cooldown enforcement (429), then expire challenge to verify expired-token rejection
    const rateLimitedDispatch = await reqJson(srv.baseUrl, '/v1/auth/forgot-password', {
      method: 'POST',
      body: { email },
    });
    assert.equal(rateLimitedDispatch.status, 429);

    srv.db
      .prepare("UPDATE auth_otp_challenges SET created_at = datetime('now', '-5 minutes') WHERE channel = 'password_reset'")
      .run();
    const secondDispatch = await reqJson(srv.baseUrl, '/v1/auth/forgot-password', {
      method: 'POST',
      body: { email },
    });
    assert.equal(secondDispatch.status, 200);
    const mailbox2 = await reqJson(srv.baseUrl, `/v1/dev/mailbox?target=${encodeURIComponent(email)}`);
    const latestUrl = ((mailbox2.json.messages as Array<{ action_url: string }>)?.[0]?.action_url) || '';
    const freshToken = new URLSearchParams(latestUrl.split('#')[1] ?? '').get('recovery_token') ?? '';
    assert.ok(freshToken.length >= 24);
    assert.notEqual(freshToken, resetToken);

    // Force challenge expiry
    srv.db
      .prepare("UPDATE auth_otp_challenges SET expires_at = datetime('now', '-5 minutes') WHERE channel = 'password_reset'")
      .run();
    const expiredRes = await reqJson(srv.baseUrl, '/v1/auth/reset-password', {
      method: 'POST',
      body: { recovery_token: freshToken, new_password: 'Third#Password99!' },
    });
    assert.equal(expiredRes.status, 401);

    // 10. Confirm audit trail never stores plaintext recovery token or password
    const securityAuditRows = srv.db
      .prepare('SELECT detail FROM auth_security_events')
      .all() as Array<{ detail: string }>;
    for (const row of securityAuditRows) {
      assert.ok(!row.detail.includes(resetToken));
      assert.ok(!row.detail.includes(newPassword));
      assert.ok(!row.detail.includes(oldPassword));
    }
  } finally {
    await srv.close();
  }
});

test('Email OTP via dev_mailbox and TOTP MFA step-up remain fully functional', async () => {
  const srv = await startAuthFlowServer();
  try {
    const email = `otp_mfa_${Date.now()}@example.org`;
    const password = 'OtpMfaVault#2026!';

    const reg = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: { email, display_name: 'OTP Owner', password },
    });
    assert.equal(reg.status, 201);
    const token = String(reg.json.access_token);

    // Send Email OTP through dev_mailbox local fallback
    const sendOtp = await reqJson(srv.baseUrl, '/v1/auth/email-otp/send', {
      method: 'POST',
      body: { email },
    });
    assert.equal(sendOtp.status, 200);
    assert.equal((sendOtp.json as Record<string, unknown>).otp_code, undefined);

    const mailbox = await reqJson(srv.baseUrl, `/v1/dev/mailbox?target=${encodeURIComponent(email)}`);
    const otpMsg = (mailbox.json.messages as Array<{ channel: string; code: string | null }>).find(
      (m) => m.channel === 'email_otp' && Boolean(m.code)
    );
    assert.ok(otpMsg?.code && /^\d{6}$/.test(otpMsg.code));

    const verifyOtp = await reqJson(srv.baseUrl, '/v1/auth/email-otp/verify', {
      method: 'POST',
      body: { email, token: otpMsg!.code },
    });
    assert.equal(verifyOtp.status, 200);
    assert.ok(typeof verifyOtp.json.access_token === 'string');

    // Enroll TOTP MFA and verify AAL2 upgrade
    const enroll = await reqJson(srv.baseUrl, '/v1/auth/mfa/enroll', { method: 'POST', token, body: {} });
    assert.equal(enroll.status, 200);
    const secret = String(enroll.json.secret);
    const confirmMfa = await reqJson(srv.baseUrl, '/v1/auth/mfa/verify-enroll', {
      method: 'POST',
      token,
      body: { code: generateTotpToken(secret) },
    });
    assert.equal(confirmMfa.status, 200);
    const aal2Token = String(confirmMfa.json.access_token);
    const meAal2 = await reqJson(srv.baseUrl, '/v1/auth/me', { token: aal2Token });
    assert.equal(meAal2.status, 200);
    assert.equal((meAal2.json.owner as Record<string, unknown>).aal, 'aal2');
  } finally {
    await srv.close();
  }
});

test('Google OAuth reports honest unconfigured state and unconditionally rejects missing or tampered state', async () => {
  const srv = await startAuthFlowServer();
  try {
    const caps = await reqJson(srv.baseUrl, '/v1/auth/capabilities');
    assert.equal(caps.status, 200);
    const methods = caps.json.methods as Record<string, Record<string, unknown>>;
    assert.equal(typeof methods.google_oauth.operational, 'boolean');
    assert.equal(typeof caps.json.google_oauth_mode, 'string');

    // Missing state during direct code exchange must NEVER be bypassed
    const prevAppUrl = process.env.APP_URL;
    const prevId = process.env.GOOGLE_OAUTH_CLIENT_ID;
    const prevSecret = process.env.GOOGLE_OAUTH_CLIENT_SECRET;
    process.env.APP_URL = 'http://127.0.0.1:3000';
    process.env.GOOGLE_OAUTH_CLIENT_ID = 'test-client-id.apps.googleusercontent.com';
    process.env.GOOGLE_OAUTH_CLIENT_SECRET = 'test-client-secret';
    try {
      const missingState = await reqJson(srv.baseUrl, '/v1/auth/oauth/exchange', {
        method: 'POST',
        body: { provider: 'google', code: 'fake-google-code' },
      });
      assert.equal(missingState.status, 401);

      const tamperedState = await reqJson(srv.baseUrl, '/v1/auth/oauth/exchange', {
        method: 'POST',
        body: { provider: 'google', code: 'fake-google-code', state: 'tampered.jwt.value' },
      });
      assert.equal(tamperedState.status, 401);

      // Direct Google OAuth URL embeds requested canonical opener origin and nonce inside signed state
      const urlRes = await reqJson(
        srv.baseUrl,
        `/v1/auth/oauth/url?provider=google&opener_origin=${encodeURIComponent('http://127.0.0.1:3000')}`
      );
      assert.equal(urlRes.status, 200);
      const authUrl = new URL(String(urlRes.json.url));
      const stateParam = authUrl.searchParams.get('state') || '';
      assert.ok(stateParam.startsWith('google.'));
      const payloadJson = JSON.parse(Buffer.from(stateParam.slice('google.'.length).split('.')[1], 'base64url').toString('utf8')) as Record<string, unknown>;
      assert.equal(payloadJson.o, 'http://127.0.0.1:3000');
      assert.ok(typeof payloadJson.n === 'string' && String(payloadJson.n).length >= 16);
    } finally {
      if (prevAppUrl === undefined) delete process.env.APP_URL;
      else process.env.APP_URL = prevAppUrl;
      if (prevId === undefined) delete process.env.GOOGLE_OAUTH_CLIENT_ID;
      else process.env.GOOGLE_OAUTH_CLIENT_ID = prevId;
      if (prevSecret === undefined) delete process.env.GOOGLE_OAUTH_CLIENT_SECRET;
      else process.env.GOOGLE_OAUTH_CLIENT_SECRET = prevSecret;
    }

    // Demo-session issues a working refresh cookie immediately
    const demoRes = await reqJson(srv.baseUrl, '/v1/auth/demo-session', {
      method: 'POST',
      body: { user_id: 'usr_alex' },
    });
    assert.equal(demoRes.status, 200);
    assert.ok(demoRes.setCookie && demoRes.setCookie.includes('av_session='));
    const demoCookie = demoRes.setCookie!.split(';')[0];
    const demoRefresh = await reqJson(srv.baseUrl, '/v1/auth/session/refresh', {
      method: 'POST',
      cookie: demoCookie,
      body: {},
    });
    assert.equal(demoRefresh.status, 200);
    assert.equal(demoRefresh.json.restored, true);
    assert.ok(typeof demoRefresh.json.access_token === 'string');
  } finally {
    await srv.close();
  }
});

