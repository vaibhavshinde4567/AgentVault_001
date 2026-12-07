import crypto from 'node:crypto';
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { createDatabase, seedDatabaseIfEmpty } from '../../server/db/database';
import { createApiRouter } from '../../server/api/routes';
import { generateTotpToken } from '../../server/core/totp';
import { hashPasswordAsync, needsPasswordRehash, verifyPasswordAsync } from '../../server/core/crypto';

async function startTestServer() {
  const db = createDatabase(':memory:');
  seedDatabaseIfEmpty(db);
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
  const json = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
  const setCookie = resp.headers.get('set-cookie');
  return { status: resp.status, json, setCookie };
}

test('Registration enforces password policy, isolates org tenant from Judge Demo, and sets HttpOnly cookie when remembered', async () => {
  const srv = await startTestServer();
  try {
    const weakReg = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: {
        email: 'weak@org.io',
        display_name: 'Weak User',
        password: 'password123',
      },
    });
    assert.equal(weakReg.status, 400);
    assert.equal(weakReg.json.error, 'WEAK_PASSWORD');

    const reg = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: {
        email: 'owner@acme-ai.io',
        display_name: 'Acme Owner',
        password: 'AcmeOwner#2026Sec!',
        remember_me: true,
      },
    });
    assert.equal(reg.status, 201);
    const owner = reg.json.owner as Record<string, unknown>;
    assert.equal(owner.role, 'owner');
    assert.equal(owner.is_demo, false);
    assert.ok(reg.setCookie && reg.setCookie.includes('av_session=') && reg.setCookie.includes('HttpOnly'));

    const token = String(reg.json.access_token);

    // Tenant isolation: newly registered owner has 2 default workspace agents (Sentinel and ShopBot) and never sees usr_alex's demo agents
    const agentsRes = await reqJson(srv.baseUrl, '/v1/agents', { token });
    assert.equal(agentsRes.status, 200);
    assert.equal((agentsRes.json.agents as unknown[]).length, 2);

    // Session refresh via remembered cookie works cleanly
    const cookiePair = reg.setCookie!.split(';')[0];
    const refreshRes = await reqJson(srv.baseUrl, '/v1/auth/session/refresh', {
      method: 'POST',
      cookie: cookiePair,
      body: {},
    });
    assert.equal(refreshRes.status, 200);
    assert.equal((refreshRes.json.owner as Record<string, unknown>).email, 'owner@acme-ai.io');
  } finally {
    await srv.close();
  }
});

test('Brute-force lockout (5 failed logins) and single-use recovery code reset', async () => {
  const srv = await startTestServer();
  try {
    const reg = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: {
        email: 'locktest@org.io',
        display_name: 'Lock Test',
        password: 'Initial#Password1',
      },
    });
    assert.equal(reg.status, 201);
    const token = String(reg.json.access_token);

    // Enroll TOTP MFA to obtain recovery codes
    const enrollStart = await reqJson(srv.baseUrl, '/v1/auth/mfa/enroll', { method: 'POST', token, body: {} });
    assert.equal(enrollStart.status, 200);
    const secret = String(enrollStart.json.secret);
    const totpCode = generateTotpToken(secret);
    const enrollDone = await reqJson(srv.baseUrl, '/v1/auth/mfa/verify-enroll', {
      method: 'POST',
      token,
      body: { code: totpCode },
    });
    assert.equal(enrollDone.status, 200);
    const recoveryCodes = enrollDone.json.recovery_codes as string[];
    assert.equal(recoveryCodes.length, 8);

    // Trigger 5 failed password attempts -> 5th triggers 423 ACCOUNT_LOCKED
    for (let i = 1; i <= 4; i++) {
      const fail = await reqJson(srv.baseUrl, '/v1/auth/login', {
        method: 'POST',
        body: { email: 'locktest@org.io', password: 'WrongPassword#99' },
      });
      assert.equal(fail.status, 401);
    }
    const locked = await reqJson(srv.baseUrl, '/v1/auth/login', {
      method: 'POST',
      body: { email: 'locktest@org.io', password: 'WrongPassword#99' },
    });
    assert.equal(locked.status, 423);
    assert.equal(locked.json.error, 'ACCOUNT_LOCKED');

    // Recovery code resets password, clears lockout, and revokes prior sessions
    const recovered = await reqJson(srv.baseUrl, '/v1/auth/reset-password', {
      method: 'POST',
      body: {
        email: 'locktest@org.io',
        recovery_code: recoveryCodes[0],
        new_password: 'Recovered#Password2',
      },
    });
    assert.equal(recovered.status, 200);

    // Old token must now fail with 401 due to session revocation
    const staleCheck = await reqJson(srv.baseUrl, '/v1/auth/me', { token });
    assert.equal(staleCheck.status, 401);

    // Replaying the consumed recovery code fails
    const replayRecovery = await reqJson(srv.baseUrl, '/v1/auth/reset-password', {
      method: 'POST',
      body: {
        email: 'locktest@org.io',
        recovery_code: recoveryCodes[0],
        new_password: 'Another#Password3',
      },
    });
    assert.equal(replayRecovery.status, 401);

    // Login with new password succeeds and signals mfa_required: true at AAL1
    const loginNew = await reqJson(srv.baseUrl, '/v1/auth/login', {
      method: 'POST',
      body: { email: 'locktest@org.io', password: 'Recovered#Password2' },
    });
    assert.equal(loginNew.status, 200);
    assert.equal(loginNew.json.mfa_required, true);
  } finally {
    await srv.close();
  }
});

test('MFA AAL2 enforcement on sensitive admin endpoints & immediate session revocation', async () => {
  const srv = await startTestServer();
  try {
    const reg = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: {
        email: 'mfaadmin@org.io',
        display_name: 'MFA Admin',
        password: 'MfaAdmin#2026Sec!',
      },
    });
    const regToken = String(reg.json.access_token);

    const createdAgent = await reqJson(srv.baseUrl, '/v1/agents', {
      method: 'POST',
      token: regToken,
      body: { name: 'Prod Procurement', purpose: 'Bounded supplier checkout' },
    });
    assert.equal(createdAgent.status, 201);
    const agentId = String((createdAgent.json.agent as Record<string, unknown>).id);

    // Enroll TOTP MFA
    const enroll = await reqJson(srv.baseUrl, '/v1/auth/mfa/enroll', { method: 'POST', token: regToken, body: {} });
    const secret = String(enroll.json.secret);
    await reqJson(srv.baseUrl, '/v1/auth/mfa/verify-enroll', {
      method: 'POST',
      token: regToken,
      body: { code: generateTotpToken(secret, Date.now() - 30_000) },
    });

    // Fresh login produces AAL1 token (mfa_required = true)
    const loginRes = await reqJson(srv.baseUrl, '/v1/auth/login', {
      method: 'POST',
      body: { email: 'mfaadmin@org.io', password: 'MfaAdmin#2026Sec!' },
    });
    assert.equal(loginRes.status, 200);
    assert.equal(loginRes.json.mfa_required, true);
    const aal1Token = String(loginRes.json.access_token);

    // Sensitive admin action (rotate key) blocked at AAL1 with 403 MFA_REQUIRED
    const blockedRotate = await reqJson(srv.baseUrl, `/v1/agents/${agentId}/credentials/rotate`, {
      method: 'POST',
      token: aal1Token,
      body: {},
    });
    assert.equal(blockedRotate.status, 403);
    assert.equal(blockedRotate.json.error, 'MFA_REQUIRED');

    // Step up to AAL2 with fresh TOTP code -> rotation succeeds
    const stepUp = await reqJson(srv.baseUrl, '/v1/auth/mfa/verify', {
      method: 'POST',
      token: aal1Token,
      body: { code: generateTotpToken(secret, Date.now()) },
    });
    assert.equal(stepUp.status, 200);
    const aal2Token = String(stepUp.json.access_token);

    const allowedRotate = await reqJson(srv.baseUrl, `/v1/agents/${agentId}/credentials/rotate`, {
      method: 'POST',
      token: aal2Token,
      body: {},
    });
    assert.equal(allowedRotate.status, 200);
    assert.ok(allowedRotate.json.raw_api_key);

    // Logout immediately revokes session on backend
    const sessionId = String((loginRes.json.session as Record<string, unknown>).session_id);
    const rev = await reqJson(srv.baseUrl, `/v1/auth/sessions/${sessionId}/revoke`, {
      method: 'POST',
      token: aal2Token,
      body: {},
    });
    assert.equal(rev.status, 200);

    const afterRevoke = await reqJson(srv.baseUrl, '/v1/agents', { token: aal2Token });
    assert.equal(afterRevoke.status, 401);
  } finally {
    await srv.close();
  }
});

test('Backend RBAC enforces Owner vs Admin vs Member permissions and reports unconfigured SMS/OAuth honestly', async () => {
  const srv = await startTestServer();
  try {
    const reg = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: {
        email: 'ceo@rbac-org.io',
        display_name: 'Org CEO',
        password: 'OrgOwner#2026Sec!',
      },
    });
    const ownerToken = String(reg.json.access_token);

    // Owner invites a Member and an Admin
    const invMember = await reqJson(srv.baseUrl, '/v1/auth/roles/invite', {
      method: 'POST',
      token: ownerToken,
      body: {
        email: 'analyst@rbac-org.io',
        display_name: 'Read Only Analyst',
        password: 'MemberPass#2026!',
        role: 'member',
      },
    });
    assert.equal(invMember.status, 201);
    const memberId = String((invMember.json.member as Record<string, unknown>).user_id);

    const invAdmin = await reqJson(srv.baseUrl, '/v1/auth/roles/invite', {
      method: 'POST',
      token: ownerToken,
      body: {
        email: 'secops@rbac-org.io',
        display_name: 'SecOps Admin',
        password: 'AdminPass#2026!',
        role: 'admin',
      },
    });
    assert.equal(invAdmin.status, 201);

    // Member login: read-only access allowed, write/admin routes denied with 403 FORBIDDEN
    const memberLogin = await reqJson(srv.baseUrl, '/v1/auth/login', {
      method: 'POST',
      body: { email: 'analyst@rbac-org.io', password: 'MemberPass#2026!' },
    });
    const memberToken = String(memberLogin.json.access_token);

    const memberReadAgents = await reqJson(srv.baseUrl, '/v1/agents', { token: memberToken });
    assert.equal(memberReadAgents.status, 200);

    const memberCreateAgent = await reqJson(srv.baseUrl, '/v1/agents', {
      method: 'POST',
      token: memberToken,
      body: { name: 'Unauthorized Agent', purpose: 'Should be rejected' },
    });
    assert.equal(memberCreateAgent.status, 403);
    assert.equal(memberCreateAgent.json.error, 'FORBIDDEN');

    const memberRolesView = await reqJson(srv.baseUrl, '/v1/auth/roles', { token: memberToken });
    assert.equal(memberRolesView.status, 403);

    // Admin login: can register agents, cannot alter organization roles (owner-only)
    const adminLogin = await reqJson(srv.baseUrl, '/v1/auth/login', {
      method: 'POST',
      body: { email: 'secops@rbac-org.io', password: 'AdminPass#2026!' },
    });
    const adminToken = String(adminLogin.json.access_token);

    const adminCreateAgent = await reqJson(srv.baseUrl, '/v1/agents', {
      method: 'POST',
      token: adminToken,
      body: { name: 'SecOps Monitor Bot', purpose: 'Read workspace telemetry' },
    });
    assert.equal(adminCreateAgent.status, 201);

    const adminUpdateRole = await reqJson(srv.baseUrl, '/v1/auth/roles/update', {
      method: 'POST',
      token: adminToken,
      body: { user_id: memberId, role: 'owner' },
    });
    assert.equal(adminUpdateRole.status, 403);

    // Owner updates member role successfully
    const ownerUpdateRole = await reqJson(srv.baseUrl, '/v1/auth/roles/update', {
      method: 'POST',
      token: ownerToken,
      body: { user_id: memberId, role: 'admin' },
    });
    assert.equal(ownerUpdateRole.status, 200);

    // Honest capabilities & unconfigured SMS/OAuth guard
    const caps = await reqJson(srv.baseUrl, '/v1/auth/capabilities');
    assert.equal(caps.status, 200);
    const methods = caps.json.methods as Record<string, Record<string, unknown>>;
    assert.equal(methods.email_password.operational, true);
    assert.equal(methods.totp_mfa.operational, true);
    assert.equal(methods.phone_otp.operational, false);
    assert.equal(methods.google_oauth.operational, false);
    assert.equal(methods.github_oauth.operational, false);

    const smsSend = await reqJson(srv.baseUrl, '/v1/auth/phone-otp/send', {
      method: 'POST',
      body: { phone: '+14155550199' },
    });
    assert.equal(smsSend.status, 503);
    assert.equal(smsSend.json.error, 'SMS_PROVIDER_NOT_CONFIGURED');
  } finally {
    await srv.close();
  }
});

test('Free SMS Gateway Webhook E2E (zero Twilio): sends hashed 6-digit OTP, enforces rate limit & replay protection, and verifies SSRF guards', async () => {
  const { validateSmsWebhookUrl, normalizeE164Phone } = await import('../../server/services/freeDeliveryService');

  // SSRF protection blocks metadata & private IPs when local test override is disabled
  const origTestAllow = process.env.AGENTVAULT_ALLOW_LOCAL_SMS_WEBHOOK;
  const origNodeEnv = process.env.NODE_ENV;
  delete process.env.AGENTVAULT_ALLOW_LOCAL_SMS_WEBHOOK;
  process.env.NODE_ENV = 'production';
  try {
    assert.equal(validateSmsWebhookUrl('http://169.254.169.254/latest/meta-data').valid, false);
    assert.equal(validateSmsWebhookUrl('https://127.0.0.1/sms').valid, false);
    assert.equal(validateSmsWebhookUrl('http://example.com/sms').valid, false);
    assert.equal(validateSmsWebhookUrl('https://api.textbee.dev/api/v1/gateway/devices/dev1/send-sms').valid, true);
  } finally {
    process.env.NODE_ENV = origNodeEnv;
  }

  assert.equal(normalizeE164Phone(' +1 (415) 555-0177 '), '+14155550177');

  // Spin up local mock Free Android SMS Gateway receiver
  const receivedSms: Array<{ to: string; message: string; tokenHeader: string | undefined }> = [];
  const smsHookServer = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
    });
    req.on('end', () => {
      const parsed = JSON.parse(raw) as { to: string; message: string };
      receivedSms.push({
        to: parsed.to,
        message: parsed.message,
        tokenHeader: req.headers['x-api-key'] as string | undefined,
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ queued: true }));
    });
  });
  await new Promise<void>((resolve) => smsHookServer.listen(0, '127.0.0.1', () => resolve()));
  const hookAddr = smsHookServer.address();
  if (!hookAddr || typeof hookAddr === 'string') throw new Error('Failed to bind mock SMS webhook');

  const prevWebhook = process.env.FREE_SMS_WEBHOOK_URL;
  const prevWebhookToken = process.env.FREE_SMS_WEBHOOK_TOKEN;
  process.env.AGENTVAULT_ALLOW_LOCAL_SMS_WEBHOOK = '1';
  process.env.FREE_SMS_WEBHOOK_URL = `http://127.0.0.1:${hookAddr.port}/send-sms`;
  process.env.FREE_SMS_WEBHOOK_TOKEN = 'test_free_hook_secret';

  const srv = await startTestServer();
  try {
    const caps = await reqJson(srv.baseUrl, '/v1/auth/capabilities');
    assert.equal(caps.status, 200);
    const methods = caps.json.methods as Record<string, Record<string, unknown>>;
    assert.equal(methods.phone_otp.operational, true);

    const sendRes = await reqJson(srv.baseUrl, '/v1/auth/phone-otp/send', {
      method: 'POST',
      body: { phone: '+1 (415) 555-0177' },
    });
    assert.equal(sendRes.status, 200);
    assert.equal(receivedSms.length, 1);
    assert.equal(receivedSms[0].to, '+14155550177');
    assert.equal(receivedSms[0].tokenHeader, 'test_free_hook_secret');

    const match = receivedSms[0].message.match(/\b(\d{6})\b/);
    assert.ok(match, 'SMS body must contain 6-digit OTP');
    const otpCode = match![1];

    // Confirm OTP is HMAC-hashed in DB, never stored plaintext
    const dbRow = srv.db
      .prepare("SELECT code_hash FROM auth_otp_challenges WHERE channel = 'phone_otp' AND target = '+14155550177'")
      .get() as { code_hash: string };
    assert.notEqual(dbRow.code_hash, otpCode);
    assert.ok(dbRow.code_hash.length >= 32);

    // Cooldown rate limit rejects immediate duplicate send
    const sendAgain = await reqJson(srv.baseUrl, '/v1/auth/phone-otp/send', {
      method: 'POST',
      body: { phone: '+14155550177' },
    });
    assert.equal(sendAgain.status, 429);
    assert.equal(sendAgain.json.error, 'OTP_RATE_LIMITED');

    // Wrong OTP fails with 401
    const wrongVerify = await reqJson(srv.baseUrl, '/v1/auth/phone-otp/verify', {
      method: 'POST',
      body: { phone: '+14155550177', token: '000000' },
    });
    assert.equal(wrongVerify.status, 401);

    // Valid OTP verifies & establishes owner session
    const okVerify = await reqJson(srv.baseUrl, '/v1/auth/phone-otp/verify', {
      method: 'POST',
      body: { phone: '+14155550177', token: otpCode, remember_me: true },
    });
    assert.equal(okVerify.status, 200);
    const verifiedOwner = okVerify.json.owner as Record<string, unknown>;
    assert.equal(verifiedOwner.phone, '+14155550177');
    assert.equal(verifiedOwner.phone_verified, true);

    // Replay of consumed OTP must be rejected
    const replayVerify = await reqJson(srv.baseUrl, '/v1/auth/phone-otp/verify', {
      method: 'POST',
      body: { phone: '+14155550177', token: otpCode },
    });
    assert.equal(replayVerify.status, 401);
  } finally {
    await srv.close();
    await new Promise<void>((resolve) => smsHookServer.close(() => resolve()));
    if (prevWebhook !== undefined) process.env.FREE_SMS_WEBHOOK_URL = prevWebhook;
    else delete process.env.FREE_SMS_WEBHOOK_URL;
    if (prevWebhookToken !== undefined) process.env.FREE_SMS_WEBHOOK_TOKEN = prevWebhookToken;
    else delete process.env.FREE_SMS_WEBHOOK_TOKEN;
    if (origTestAllow !== undefined) process.env.AGENTVAULT_ALLOW_LOCAL_SMS_WEBHOOK = origTestAllow;
    else delete process.env.AGENTVAULT_ALLOW_LOCAL_SMS_WEBHOOK;
  }
});

test('Profile phone linking and Free Mobile-Number -> Linked-Email OTP stays enumeration-safe', async () => {
  const srv = await startTestServer();
  try {
    const reg = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: {
        email: 'mobile-linked@org.io',
        display_name: 'Mobile Linked Owner',
        password: 'LinkedOwner#2026!',
      },
    });
    assert.equal(reg.status, 201);
    const token = String(reg.json.access_token);

    // Invalid phone rejected
    const badPhone = await reqJson(srv.baseUrl, '/v1/auth/profile', {
      method: 'POST',
      token,
      body: { phone: 'not-a-phone' },
    });
    assert.equal(badPhone.status, 400);
    assert.equal(badPhone.json.error, 'INVALID_PHONE');

    // Valid E.164 phone saved cleanly
    const goodPhone = await reqJson(srv.baseUrl, '/v1/auth/profile', {
      method: 'POST',
      token,
      body: { phone: '+1 (415) 555-0188' },
    });
    assert.equal(goodPhone.status, 200);
    assert.equal((goodPhone.json.owner as Record<string, unknown>).phone, '+14155550188');

    // Verification with invalid identifier or unconfigured email provider returns honest 503 or 401 (never leaks account existence)
    const verifyMissing = await reqJson(srv.baseUrl, '/v1/auth/email-otp/verify', {
      method: 'POST',
      body: { identifier: '+14155559999', token: '123456' },
    });
    assert.equal(verifyMissing.status, 401);
  } finally {
    await srv.close();
  }
});

test('Direct Google Sign-In issues HMAC-signed state, rejects tampered state, and exchanges authorization code', async () => {
  const googleMock = http.createServer((req, res) => {
    if (req.url === '/token' && req.method === 'POST') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const params = new URLSearchParams(body);
        assert.equal(params.get('code'), 'mock_google_auth_code');
        assert.equal(params.get('client_id'), 'test_google_client_id');
        assert.equal(params.get('client_secret'), 'test_google_client_secret');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ access_token: 'mock_google_access_tok' }));
      });
      return;
    }
    if (req.url === '/userinfo' && req.method === 'GET') {
      assert.equal(req.headers.authorization, 'Bearer mock_google_access_tok');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          sub: '108899223344',
          email: 'google.owner@acme.io',
          email_verified: true,
          name: 'Google Owner',
        })
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((resolve) => googleMock.listen(0, '127.0.0.1', () => resolve()));
  const addr = googleMock.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind mock Google server');

  const prevClientId = process.env.GOOGLE_OAUTH_CLIENT_ID;
  const prevClientSecret = process.env.GOOGLE_OAUTH_CLIENT_SECRET;
  const prevTokenUrl = process.env.AGENTVAULT_GOOGLE_TOKEN_URL;
  const prevUserinfoUrl = process.env.AGENTVAULT_GOOGLE_USERINFO_URL;
  process.env.GOOGLE_OAUTH_CLIENT_ID = 'test_google_client_id';
  process.env.GOOGLE_OAUTH_CLIENT_SECRET = 'test_google_client_secret';
  process.env.AGENTVAULT_GOOGLE_TOKEN_URL = `http://127.0.0.1:${addr.port}/token`;
  process.env.AGENTVAULT_GOOGLE_USERINFO_URL = `http://127.0.0.1:${addr.port}/userinfo`;

  const srv = await startTestServer();
  try {
    const urlRes = await reqJson(srv.baseUrl, '/v1/auth/oauth/url?provider=google');
    assert.equal(urlRes.status, 200);
    const authUrl = new URL(String(urlRes.json.url));
    assert.equal(authUrl.origin, 'https://accounts.google.com');
    const signedState = authUrl.searchParams.get('state') || '';
    assert.ok(signedState.startsWith('google.'));

    // Tampered state must be rejected with 401
    const badStateRes = await reqJson(srv.baseUrl, '/v1/auth/oauth/exchange', {
      method: 'POST',
      body: { code: 'mock_google_auth_code', state: `${signedState}tamper`, provider: 'google' },
    });
    assert.equal(badStateRes.status, 401);
    assert.equal(badStateRes.json.error, 'INVALID_OAUTH_STATE');

    // Valid signed state exchanges cleanly and isolates new tenant owner
    const okRes = await reqJson(srv.baseUrl, '/v1/auth/oauth/exchange', {
      method: 'POST',
      body: { code: 'mock_google_auth_code', state: signedState, provider: 'google' },
    });
    assert.equal(okRes.status, 200);
    const owner = okRes.json.owner as Record<string, unknown>;
    assert.equal(owner.email, 'google.owner@acme.io');
    assert.equal(owner.auth_provider, 'google');
    assert.equal(owner.is_demo, false);
  } finally {
    await srv.close();
    await new Promise<void>((resolve) => googleMock.close(() => resolve()));
    if (prevClientId !== undefined) process.env.GOOGLE_OAUTH_CLIENT_ID = prevClientId;
    else delete process.env.GOOGLE_OAUTH_CLIENT_ID;
    if (prevClientSecret !== undefined) process.env.GOOGLE_OAUTH_CLIENT_SECRET = prevClientSecret;
    else delete process.env.GOOGLE_OAUTH_CLIENT_SECRET;
    if (prevTokenUrl !== undefined) process.env.AGENTVAULT_GOOGLE_TOKEN_URL = prevTokenUrl;
    else delete process.env.AGENTVAULT_GOOGLE_TOKEN_URL;
    if (prevUserinfoUrl !== undefined) process.env.AGENTVAULT_GOOGLE_USERINFO_URL = prevUserinfoUrl;
    else delete process.env.AGENTVAULT_GOOGLE_USERINFO_URL;
  }
});

test('Login verifies legacy and outdated password hashes and transparently rehashes to current scrypt v2 params', async () => {
  const srv = await startTestServer();
  try {
    const email = 'rehash.owner@acme.io';
    const password = 'Rehash#OwnerPass2026!';
    const reg = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: { email, display_name: 'Rehash Owner', password },
    });
    assert.equal(reg.status, 201);

    // Downgrade stored password_hash to legacy <salt>:<hex> format
    const salt = crypto.randomBytes(16).toString('hex');
    const legacyHash = `${salt}:${crypto.scryptSync(password, salt, 32).toString('hex')}`;
    srv.db.prepare('UPDATE users SET password_hash = ? WHERE LOWER(email) = LOWER(?)').run(legacyHash, email);

    const login1 = await reqJson(srv.baseUrl, '/v1/auth/login', {
      method: 'POST',
      body: { email, password },
    });
    assert.equal(login1.status, 200);

    const row1 = srv.db
      .prepare('SELECT password_hash FROM users WHERE LOWER(email) = LOWER(?)')
      .get(email) as { password_hash: string };
    assert.match(row1.password_hash, /^scrypt\$v2\$N=16384,r=8,p=1\$/);
    assert.equal(needsPasswordRehash(row1.password_hash), false);
    assert.equal(await verifyPasswordAsync(password, row1.password_hash), true);

    // Also test upgrading from outdated v2 cost params (N=1024 -> N=16384)
    const oldCostHash = await hashPasswordAsync(password, { N: 1024, r: 8, p: 1 });
    srv.db.prepare('UPDATE users SET password_hash = ? WHERE LOWER(email) = LOWER(?)').run(oldCostHash, email);

    const login2 = await reqJson(srv.baseUrl, '/v1/auth/login', {
      method: 'POST',
      body: { email, password },
    });
    assert.equal(login2.status, 200);

    const row2 = srv.db
      .prepare('SELECT password_hash FROM users WHERE LOWER(email) = LOWER(?)')
      .get(email) as { password_hash: string };
    assert.match(row2.password_hash, /^scrypt\$v2\$N=16384,r=8,p=1\$/);
    assert.equal(needsPasswordRehash(row2.password_hash), false);
  } finally {
    await srv.close();
  }
});

test('Spoofed Host / X-Forwarded-Host / X-Forwarded-Proto headers never override canonical APP_URL', async () => {
  const { createServerApp } = await import('../../server');
  const { getEffectiveAppUrl, getTrustProxySetting } = await import('../../server/core/env');

  const prevAppUrl = process.env.APP_URL;
  const prevTrustProxy = process.env.TRUST_PROXY;
  const prevGoogleId = process.env.GOOGLE_OAUTH_CLIENT_ID;
  const prevGoogleSecret = process.env.GOOGLE_OAUTH_CLIENT_SECRET;

  process.env.APP_URL = 'https://vault.example.com';
  process.env.TRUST_PROXY = 'false';
  process.env.GOOGLE_OAUTH_CLIENT_ID = 'test-client.apps.googleusercontent.com';
  process.env.GOOGLE_OAUTH_CLIENT_SECRET = 'test-client-secret';

  const db = createDatabase(':memory:');
  seedDatabaseIfEmpty(db);
  const app = await createServerApp({ db, serveMode: 'none' });
  const srv = http.createServer(app);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
  const addr = srv.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind ephemeral port');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    assert.equal(getEffectiveAppUrl('https://evil.attacker.example'), 'https://vault.example.com');
    assert.equal(getTrustProxySetting(), false);
    process.env.TRUST_PROXY = '1';
    assert.equal(getTrustProxySetting(), 1);
    process.env.TRUST_PROXY = 'loopback';
    assert.equal(getTrustProxySetting(), 'loopback');
    process.env.TRUST_PROXY = 'true';
    assert.equal(getTrustProxySetting(), true);

    const spoofHeaders = {
      Host: 'evil.attacker.example',
      'X-Forwarded-Host': 'evil.attacker.example',
      'X-Forwarded-Proto': 'http',
    };

    // 1. /auth/callback HTML must embed canonical APP_URL, never the spoofed Host header
    const cbResp = await fetch(`${baseUrl}/auth/callback`, { headers: spoofHeaders });
    assert.equal(cbResp.status, 200);
    const cbHtml = await cbResp.text();
    assert.ok(cbHtml.includes('var TRUSTED_OPENER_ORIGIN = "https://vault.example.com";'));
    assert.equal(cbHtml.includes('evil.attacker.example'), false);

    // 2. /v1/auth/capabilities must return canonical APP_URL callback URLs
    const capResp = await fetch(`${baseUrl}/v1/auth/capabilities`, { headers: spoofHeaders });
    assert.equal(capResp.status, 200);
    const capJson = (await capResp.json()) as { app_url: string; callback_urls: { app_oauth_callback: string } };
    assert.equal(capJson.app_url, 'https://vault.example.com');
    assert.equal(capJson.callback_urls.app_oauth_callback, 'https://vault.example.com/auth/callback');

    // 3. /v1/auth/oauth/url must reject spoofed opener_origin and Host, embedding canonical APP_URL in signed state
    const oauthResp = await fetch(
      `${baseUrl}/v1/auth/oauth/url?provider=google&opener_origin=${encodeURIComponent('https://evil.attacker.example')}`,
      { headers: spoofHeaders }
    );
    assert.equal(oauthResp.status, 200);
    const oauthJson = (await oauthResp.json()) as { url: string; callback_url: string };
    assert.equal(oauthJson.callback_url, 'https://vault.example.com/auth/callback');
    const authUrl = new URL(oauthJson.url);
    const state = authUrl.searchParams.get('state') || '';
    const payload = JSON.parse(
      Buffer.from(state.slice('google.'.length).split('.')[1], 'base64url').toString('utf8')
    ) as { o?: string; r?: string };
    assert.equal(payload.o, 'https://vault.example.com');
    assert.equal(payload.r, 'https://vault.example.com/auth/callback');
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
    db.close();
    if (prevAppUrl !== undefined) process.env.APP_URL = prevAppUrl;
    else delete process.env.APP_URL;
    if (prevTrustProxy !== undefined) process.env.TRUST_PROXY = prevTrustProxy;
    else delete process.env.TRUST_PROXY;
    if (prevGoogleId !== undefined) process.env.GOOGLE_OAUTH_CLIENT_ID = prevGoogleId;
    else delete process.env.GOOGLE_OAUTH_CLIENT_ID;
    if (prevGoogleSecret !== undefined) process.env.GOOGLE_OAUTH_CLIENT_SECRET = prevGoogleSecret;
    else delete process.env.GOOGLE_OAUTH_CLIENT_SECRET;
  }
});

