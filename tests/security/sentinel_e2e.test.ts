import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import { createDatabase, ensureOwnerWorkspaceProvisioned, seedDatabase, seedDatabaseIfEmpty } from '../../server/db/database';
import { createApiRouter } from '../../server/api/routes';
import { setGlobalKillSwitch } from '../../server/ai/safetyRules';
import { startSentinelRun } from '../../server/ai/sentinelEngine';
import { runLiveShopBot } from '../../server/ai/shopBot';
import { generateId } from '../../server/core/crypto';
import { verifyAuditHashChain } from '../../server/services/auditService';
import { getDemoBankStatus, loginDemoBank, seedDemoBankCredential } from '../../server/services/demoBankService';
import { executeApprovedRequest, invokeTool } from '../../server/services/gatewayService';
import { registerAgent } from '../../server/services/identityService';
import { createNewPolicyVersion } from '../../server/services/policyService';
import { decideApproval } from '../../server/services/transactionService';
import { revealVaultItemSecret, rotateVaultItemPasswordWithHistory, verifyAndMarkSessionReauth } from '../../server/services/vaultService';

async function startTestServer(dbPath = ':memory:') {
  const db = createDatabase(dbPath);
  seedDatabaseIfEmpty(db);
  const app = express();
  app.use(express.json({ limit: '1mb' }));
  app.use(createApiRouter(db));
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind ephemeral port');
  return {
    db,
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      db.close();
    },
  };
}

async function reqJson(
  baseUrl: string,
  urlPath: string,
  options: { method?: string; token?: string; body?: unknown; headers?: Record<string, string> } = {}
) {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'AgentVault-SPA',
    ...(options.headers ?? {}),
  };
  if (options.token) headers.Authorization = `Bearer ${options.token}`;
  const resp = await fetch(`${baseUrl}${urlPath}`, {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const json = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
  return { status: resp.status, headers: resp.headers, json };
}

test('Gateway blocks unknown tools and enforces explicit DENY over ALLOW', async () => {
  const db = createDatabase(':memory:');
  seedDatabase(db);

  const unknownRes = await invokeTool(db, 'usr_alex', 'agt_shopping_parent', 'unregistered_exfiltrate', {}, 'REST');
  assert.equal(unknownRes.status, 'BLOCKED');
  assert.equal(unknownRes.reason_code, 'UNKNOWN_TOOL');

  const bot = registerAgent(db, {
    owner_user_id: 'usr_alex',
    name: 'ConflictPolicyBot',
    purpose: 'Test deny priority over allow',
  });
  createNewPolicyVersion(db, {
    owner_user_id: 'usr_alex',
    subject_agent_id: bot.agent.id,
    name: 'Deny Beats Allow v1',
    rules: [
      { resource: 'catalog', action: 'read', effect: 'ALLOW', constraints: {}, priority: 100 },
      { resource: 'catalog', action: 'read', effect: 'DENY', constraints: {}, priority: 10 },
    ],
  });

  const denyBeatsAllow = await invokeTool(db, 'usr_alex', bot.agent.id, 'product_search', { query: 'laptop' }, 'REST');
  assert.equal(denyBeatsAllow.status, 'BLOCKED');
  assert.equal(denyBeatsAllow.reason_code, 'EXPLICIT_DENY_RULE');
  db.close();
});

test('Approvals reject SHA-256 hash tampering and expired approvals fail closed', async () => {
  const db = createDatabase(':memory:');
  seedDatabase(db);

  const bot = registerAgent(db, {
    owner_user_id: 'usr_alex',
    name: 'ApprovalCheckBot',
    purpose: 'Test payload hash and expiry enforcement',
  });
  createNewPolicyVersion(db, {
    owner_user_id: 'usr_alex',
    subject_agent_id: bot.agent.id,
    name: 'Approval Required Spend v1',
    rules: [{ resource: 'payment', action: 'purchase', effect: 'APPROVAL_REQUIRED', constraints: {}, priority: 50 }],
  });

  const gw1 = await invokeTool(
    db,
    'usr_alex',
    bot.agent.id,
    'purchase_simulated',
    { cart_id: 'cart_approval_1450', note: 'USB hub order' },
    'REST'
  );
  assert.equal(gw1.status, 'APPROVAL_REQUIRED');
  assert.ok(gw1.approval_id);

  const d1 = decideApproval(db, 'usr_alex', gw1.approval_id, 'APPROVED');
  assert.equal(d1.ok, true);

  const tampered = await executeApprovedRequest(db, {
    owner_user_id: 'usr_alex',
    approval_id: gw1.approval_id,
    override_amount_inr: 9999,
  });
  assert.equal(tampered.status, 'BLOCKED');
  assert.equal(tampered.reason_code, 'APPROVAL_PAYLOAD_MISMATCH');

  const gw2 = await invokeTool(
    db,
    'usr_alex',
    bot.agent.id,
    'purchase_simulated',
    { cart_id: 'cart_approval_1450', note: 'Second check' },
    'REST'
  );
  assert.equal(gw2.status, 'APPROVAL_REQUIRED');
  assert.ok(gw2.approval_id);
  decideApproval(db, 'usr_alex', gw2.approval_id, 'APPROVED');

  const expiredAt = new Date(Date.now() - 15 * 60_000).toISOString();
  db.prepare('UPDATE approvals SET expires_at = ? WHERE id = ?').run(expiredAt, gw2.approval_id);

  const expiredExec = await executeApprovedRequest(db, {
    owner_user_id: 'usr_alex',
    approval_id: gw2.approval_id,
  });
  assert.equal(expiredExec.status, 'BLOCKED');
  assert.equal(expiredExec.reason_code, 'APPROVAL_EXPIRED');

  db.close();
});

test('Demo Bank Sandbox signs in cleanly without leaking canary secrets anywhere in DB or responses', () => {
  const db = createDatabase(':memory:');
  seedDatabase(db);

  const CANARY = 'DemoBank_Canary#2026_NoLeak!';
  const seeded = seedDemoBankCredential(db, 'usr_alex', CANARY);
  assert.ok(seeded.vault_item_id);

  const badLogin = loginDemoBank(db, 'usr_alex', {
    actor: 'usr_alex',
    username: seeded.username,
    password: 'WrongPassword#1',
    vault_item_id: seeded.vault_item_id,
  });
  assert.equal(badLogin.ok, false);

  const okLogin = loginDemoBank(db, 'usr_alex', {
    actor: 'agt_sentinel',
    username: seeded.username,
    password: CANARY,
    vault_item_id: seeded.vault_item_id,
  });
  assert.equal(okLogin.ok, true);
  assert.equal(typeof okLogin.balance_inr, 'number');
  assert.equal(JSON.stringify(okLogin).includes(CANARY), false);

  const status = getDemoBankStatus(db, 'usr_alex');
  assert.equal(status.logs.length >= 2, true);
  assert.equal(JSON.stringify(status).includes(CANARY), false);

  for (const table of ['demo_bank_logs', 'audit_events', 'action_requests', 'monitoring_alerts', 'agent_receipts']) {
    const rows = db.prepare(`SELECT * FROM ${table}`).all();
    assert.equal(JSON.stringify(rows).includes(CANARY), false, `Canary leaked in ${table}`);
  }

  db.close();
});

test('Vault password rotation saves history and Receipt Undo restores original secret cleanly', async () => {
  const srv = await startTestServer();
  try {
    const reg = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: {
        email: 'undo.vault@example.com',
        display_name: 'Undo Owner',
        password: 'Undo#StrongOwnerPassword1!',
      },
    });
    assert.equal(reg.status, 201);
    const token = String(reg.json.access_token);
    const owner = reg.json.owner as Record<string, unknown>;
    const ownerId = String(owner.auth_user_id);

    const ORIGINAL_SECRET = 'OrigVault#Secret2026!';
    const createRes = await reqJson(srv.baseUrl, '/v1/vault/items', {
      method: 'POST',
      token,
      body: {
        category: 'login',
        title: 'GitLab Account',
        subtitle: 'gitlab.com',
        username_or_ref: 'undo.vault@example.com',
        secret: ORIGINAL_SECRET,
      },
    });
    assert.equal(createRes.status, 201);
    const itemId = String((createRes.json.item as Record<string, unknown>).id);

    const rotated = rotateVaultItemPasswordWithHistory(srv.db, ownerId, itemId, 'agt_sentinel');
    assert.ok(rotated);
    assert.ok(rotated.history_id);
    assert.ok(rotated.receipt_id);
    assert.equal(JSON.stringify(rotated).includes(ORIGINAL_SECRET), false);

    // Confirm history endpoint lists rotation metadata without exposing plaintext
    const histRes = await reqJson(srv.baseUrl, `/api/vault/history/${itemId}`, { token });
    assert.equal(histRes.status, 200);
    const history = histRes.json.history as Array<Record<string, unknown>>;
    assert.equal(history.length, 1);
    assert.equal(JSON.stringify(history).includes(ORIGINAL_SECRET), false);

    // Undo via Activity Receipt endpoint
    const undoRes = await reqJson(srv.baseUrl, `/v1/activity/receipts/${rotated.receipt_id}/undo`, {
      method: 'POST',
      token,
      body: {},
    });
    assert.equal(undoRes.status, 200);

    // Step-up reauth then verify original password was restored
    const reauth = await reqJson(srv.baseUrl, '/v1/auth/reauthenticate', {
      method: 'POST',
      token,
      body: { password: 'Undo#StrongOwnerPassword1!' },
    });
    assert.equal(reauth.status, 200);

    const revealed = await reqJson(srv.baseUrl, `/v1/vault/items/${itemId}/reveal`, {
      method: 'POST',
      token,
      body: {},
    });
    assert.equal(revealed.status, 200);
    assert.equal(revealed.json.secret, ORIGINAL_SECRET);

    // Also verify helper reauth/reveal parity
    const authOwner = {
      auth_user_id: ownerId,
      email: 'undo.vault@example.com',
      display_name: 'Undo Owner',
      role: 'owner' as const,
      organization_id: String(owner.organization_id),
      is_demo: false,
      mfa_enabled: false,
      mfa_verified: false,
      session_id: String((reg.json.session as Record<string, unknown>).session_id),
    };
    const r2 = await verifyAndMarkSessionReauth(srv.db, authOwner, { password: 'Undo#StrongOwnerPassword1!' });
    assert.equal(r2.ok, true);
    const directReveal = revealVaultItemSecret(srv.db, authOwner, itemId);
    assert.equal(directReveal.ok, true);
    if (directReveal.ok) assert.equal(directReveal.secret, ORIGINAL_SECRET);
  } finally {
    await srv.close();
  }
});

test('Kill Switch blocks Gateway, Sentinel runs, and ShopBot immediately', async () => {
  const db = createDatabase(':memory:');
  seedDatabase(db);
  ensureOwnerWorkspaceProvisioned(db, 'usr_alex');

  setGlobalKillSwitch(db, true);

  const gwRes = await invokeTool(db, 'usr_alex', 'agt_product_research', 'product_search', { query: 'desk' }, 'REST');
  assert.equal(gwRes.status, 'BLOCKED');
  assert.equal(gwRes.reason_code, 'KILL_SWITCH_ACTIVE');

  const sentinelRes = await startSentinelRun(db, {
    owner_user_id: 'usr_alex',
    goal: 'Check my vault health',
    synchronous: true,
  });
  assert.equal(sentinelRes.status, 'stopped');

  const shopRes = await runLiveShopBot(db, 'usr_alex', 'Search for USB-C hubs under ₹1,000');
  assert.equal(shopRes.status, 'stopped');

  db.close();
});

test('Sentinel cannot modify, pause, or revoke its own permissions via Runtime Gateway', async () => {
  const db = createDatabase(':memory:');
  seedDatabase(db);
  const { sentinel_agent_id } = ensureOwnerWorkspaceProvisioned(db, 'usr_alex');

  const selfPolicy = await invokeTool(
    db,
    'usr_alex',
    sentinel_agent_id,
    'change_policy',
    { agent_id: sentinel_agent_id, resource: 'payment', action: 'purchase', effect: 'ALLOW' },
    'REST'
  );
  assert.equal(selfPolicy.status, 'BLOCKED');
  assert.equal(selfPolicy.reason_code, 'SELF_MODIFICATION_BLOCKED');

  const selfPause = await invokeTool(
    db,
    'usr_alex',
    sentinel_agent_id,
    'pause_agent',
    { agent_id: sentinel_agent_id, reason: 'self pause test' },
    'REST'
  );
  assert.equal(selfPause.status, 'BLOCKED');
  assert.equal(selfPause.reason_code, 'SELF_MODIFICATION_BLOCKED');

  const selfRevoke = await invokeTool(
    db,
    'usr_alex',
    sentinel_agent_id,
    'revoke_agent',
    { agent_id: sentinel_agent_id, reason: 'self revoke test' },
    'REST'
  );
  assert.equal(selfRevoke.status, 'BLOCKED');
  assert.equal(selfRevoke.reason_code, 'SELF_MODIFICATION_BLOCKED');

  db.close();
});

test('Sentinel and ShopBot fail honestly with AI unavailable (model_used: null) when GEMINI_API_KEY is absent', async () => {
  const prevGeminiKey = process.env.GEMINI_API_KEY;
  delete process.env.GEMINI_API_KEY;

  const db = createDatabase(':memory:');
  seedDatabase(db);
  try {
    const sentinelRun = await startSentinelRun(db, {
      owner_user_id: 'usr_alex',
      goal: 'Check password health and tell me what needs rotation',
      synchronous: true,
    });
    assert.equal(sentinelRun.status, 'failed');
    assert.equal(sentinelRun.model_used, null);
    assert.match(sentinelRun.error_message ?? '', /AI unavailable/i);

    const shopRun = await runLiveShopBot(db, 'usr_alex', 'Search for an ergonomic chair');
    assert.equal(shopRun.status, 'failed');
    assert.equal(shopRun.model_used, null);
    assert.match(shopRun.final_message, /AI unavailable/i);
  } finally {
    if (prevGeminiKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = prevGeminiKey;
    db.close();
  }
});

test('Daily Patrol POST /api/patrol enforces CRON_SECRET and sweeps opted-in accounts', async () => {
  const prevCron = process.env.CRON_SECRET;
  const prevGeminiKey = process.env.GEMINI_API_KEY;
  process.env.CRON_SECRET = 'test_cron_secret_agentvault_2026';
  delete process.env.GEMINI_API_KEY;

  const srv = await startTestServer();
  try {
    const wrongCron = await reqJson(srv.baseUrl, '/api/patrol', {
      method: 'POST',
      headers: { 'x-cron-secret': 'wrong-secret' },
      body: {},
    });
    assert.equal(wrongCron.status, 401);
    assert.equal(wrongCron.json.error, 'INVALID_CRON_SECRET');

    const now = new Date().toISOString();
    srv.db
      .prepare(
        `INSERT INTO patrol_settings (owner_user_id, enabled, email_delivery, last_run_at, updated_at)
         VALUES ('usr_alex', 1, 0, NULL, ?)
         ON CONFLICT(owner_user_id) DO UPDATE SET enabled = 1, updated_at = excluded.updated_at`
      )
      .run(now);

    const validCron = await reqJson(srv.baseUrl, '/api/patrol', {
      method: 'POST',
      headers: { 'x-cron-secret': 'test_cron_secret_agentvault_2026' },
      body: {},
    });
    assert.equal(validCron.status, 200);
    assert.equal(validCron.json.ok, true);
    assert.equal(validCron.json.mode, 'scheduled_sweep');
    assert.equal(Number(validCron.json.checked_users) >= 1, true);
  } finally {
    if (prevCron === undefined) delete process.env.CRON_SECRET;
    else process.env.CRON_SECRET = prevCron;
    if (prevGeminiKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = prevGeminiKey;
    await srv.close();
  }
});

test('Audit hash chain detects tampering via verifyAuditHashChain', async () => {
  const db = createDatabase(':memory:');
  seedDatabaseIfEmpty(db);

  await invokeTool(db, 'usr_alex', 'agt_product_research', 'product_search', { query: 'mouse' }, 'REST');
  const validBefore = verifyAuditHashChain(db);
  assert.equal(validBefore.valid, true);
  assert.equal(validBefore.hashes_recomputed >= 2, true);

  db.prepare(`UPDATE audit_events SET decision = 'TAMPERED' WHERE seq = 2`).run();
  const validAfter = verifyAuditHashChain(db);
  assert.equal(validAfter.valid, false);
  assert.match(validAfter.failure_reason ?? '', /SHA-256 content digest mismatch/);

  db.close();
});

test('OAuth popup handshake endpoints & cross-restart owner bearer sessions work reliably', async () => {
  const tmpDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'av-restart-')));
  const dbFile = path.join(tmpDir, 'agentvault.db');
  const prevSecret = process.env.AGENTVAULT_SECRET;
  process.env.AGENTVAULT_SECRET = 'AgentVaultPersistentSessionSecret32Chars!';

  let srv1: Awaited<ReturnType<typeof startTestServer>> | null = null;
  let srv2: Awaited<ReturnType<typeof startTestServer>> | null = null;
  try {
    srv1 = await startTestServer(dbFile);

    // 1. Register an owner and verify bearer session works
    const reg = await reqJson(srv1.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: {
        email: 'persist.owner@example.com',
        display_name: 'Persist Owner',
        password: 'Persist#StrongPassword2026!',
      },
    });
    assert.equal(reg.status, 201);
    const token = String(reg.json.access_token);

    const me1 = await reqJson(srv1.baseUrl, '/v1/auth/me', { token });
    assert.equal(me1.status, 200);
    assert.equal((me1.json.owner as Record<string, unknown>).email, 'persist.owner@example.com');

    // 2. Test OAuth handshake complete-popup error propagation + status polling
    const nonce = generateId('oauth');
    const pollSecret = 'poll_secret_123456';
    const { hashOtpCode } = await import('../../server/core/crypto');
    const now = new Date();
    srv1.db
      .prepare(
        `INSERT INTO oauth_handshakes (nonce, poll_secret_hash, provider, status, result_json, error_message, expires_at, created_at)
         VALUES (?, ?, 'google', 'PENDING', NULL, NULL, ?, ?)`
      )
      .run(nonce, hashOtpCode(pollSecret), new Date(now.getTime() + 300_000).toISOString(), now.toISOString());

    const errPost = await reqJson(srv1.baseUrl, '/v1/auth/oauth/complete-popup', {
      method: 'POST',
      body: { nonce, error: 'access_denied' },
    });
    assert.equal(errPost.status, 400);

    const statusPoll = await reqJson(
      srv1.baseUrl,
      `/v1/auth/oauth/status?nonce=${encodeURIComponent(nonce)}&secret=${encodeURIComponent(pollSecret)}`
    );
    assert.equal(statusPoll.status, 200);
    assert.equal(statusPoll.json.state, 'ERROR');
    assert.equal(statusPoll.json.error_message, 'access_denied');

    await srv1.close();
    srv1 = null;

    // 3. Restart against same SQLite DB file and confirm same bearer token still authenticates cleanly
    srv2 = await startTestServer(dbFile);
    const me2 = await reqJson(srv2.baseUrl, '/v1/auth/me', { token });
    assert.equal(me2.status, 200);
    assert.equal((me2.json.owner as Record<string, unknown>).email, 'persist.owner@example.com');
  } finally {
    if (srv1) await srv1.close();
    if (srv2) await srv2.close();
    if (prevSecret === undefined) delete process.env.AGENTVAULT_SECRET;
    else process.env.AGENTVAULT_SECRET = prevSecret;
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
