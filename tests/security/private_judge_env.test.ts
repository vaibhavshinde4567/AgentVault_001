import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { createDatabase, seedDatabase } from '../../server/db/database';
import { createApiRouter } from '../../server/api/routes';
import { verifyAuditHashChain } from '../../server/services/auditService';
import {
  DEFAULT_PRIVATE_JUDGE_EMAIL,
  initializePrivateJudgeEnvironment,
  inspectPrivateJudgeEnvironment,
} from '../../server/services/privateJudgeService';

async function startTestServer() {
  const db = createDatabase(':memory:');
  seedDatabase(db);
  const app = express();
  app.use(express.json({ limit: '256kb' }));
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
  options: { method?: string; token?: string; body?: unknown } = {}
) {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'AgentVault-SPA',
  };
  if (options.token) headers.Authorization = `Bearer ${options.token}`;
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
    json = { rawText: text };
  }
  return { status: resp.status, json, headers: resp.headers };
}

test('Private Judge Environment: non-target isolation, no-account safety, idempotent init, 10 scenarios, & selective reset', async () => {
  const srv = await startTestServer();
  try {
    // 1. Before target account exists, initializer and inspector fail safely without creating synthetic records
    const beforeInspection = await inspectPrivateJudgeEnvironment(srv.db);
    assert.equal(beforeInspection.target_account_exists, false);
    assert.equal(beforeInspection.schema_tables_missing.length, 0);
    await assert.rejects(
      () => initializePrivateJudgeEnvironment(srv.db),
      /TARGET_ACCOUNT_NOT_FOUND/
    );

    // 2. Unauthenticated callers get 401
    const unauthStatus = await reqJson(srv.baseUrl, '/v1/private-judge/status');
    assert.equal(unauthStatus.status, 401);

    // 3. Demo owners and a random third user must NEVER see or initialize Private Judge data
    const alexDemo = await reqJson(srv.baseUrl, '/v1/auth/demo-session', {
      method: 'POST',
      body: { user_id: 'usr_alex' },
    });
    const alexToken = String(alexDemo.json.access_token);
    assert.ok(alexToken);

    const alexStatus = await reqJson(srv.baseUrl, '/v1/private-judge/status', { token: alexToken });
    assert.equal(alexStatus.status, 200);
    assert.deepEqual(alexStatus.json, { authorized: false });
    assert.equal(
      JSON.stringify(alexStatus.json).includes(DEFAULT_PRIVATE_JUDGE_EMAIL),
      false,
      'Non-target status response must not leak target email'
    );

    const alexInit = await reqJson(srv.baseUrl, '/v1/private-judge/initialize', {
      method: 'POST',
      token: alexToken,
    });
    assert.equal(alexInit.status, 403);

    const attackerReg = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: {
        email: 'attacker@example.com',
        display_name: 'External User',
        password: 'StrongPassword#2026!',
      },
    });
    assert.equal(attackerReg.status, 201);
    const attackerToken = String(attackerReg.json.access_token);

    const attackerStatus = await reqJson(srv.baseUrl, '/v1/private-judge/status', { token: attackerToken });
    assert.equal(attackerStatus.status, 200);
    assert.deepEqual(attackerStatus.json, { authorized: false });

    for (const ep of ['/v1/private-judge/initialize', '/v1/private-judge/reseed', '/v1/private-judge/reset']) {
      const denied = await reqJson(srv.baseUrl, ep, { method: 'POST', token: attackerToken });
      assert.equal(denied.status, 403, `Non-target user must receive 403 for ${ep}`);
    }

    const attackerAgentsBefore = await reqJson(srv.baseUrl, '/v1/agents', { token: attackerToken });
    assert.equal((attackerAgentsBefore.json.agents as unknown[]).length, 0);

    // 4. Register target authenticated account -> resolves IDs dynamically & auto-initializes environment
    const targetPassword = 'TargetOwner#Secure2026!';
    const targetReg = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: {
        email: DEFAULT_PRIVATE_JUDGE_EMAIL,
        display_name: 'Vaibhav Shinde',
        password: targetPassword,
      },
    });
    assert.equal(targetReg.status, 201);
    const targetToken = String(targetReg.json.access_token);
    const targetOwner = targetReg.json.owner as Record<string, unknown>;
    const targetOwnerId = String(targetOwner.auth_user_id);
    assert.equal(targetOwner.email, DEFAULT_PRIVATE_JUDGE_EMAIL);
    assert.equal(targetOwner.is_demo, false);

    // Non-target user STILL sees 0 agents even after target environment initializes
    const attackerAgentsAfter = await reqJson(srv.baseUrl, '/v1/agents', { token: attackerToken });
    assert.equal((attackerAgentsAfter.json.agents as unknown[]).length, 0);
    const attackerSentinelsAfter = await reqJson(srv.baseUrl, '/v1/sentinel/investigations', {
      token: attackerToken,
    });
    assert.equal((attackerSentinelsAfter.json.investigations as unknown[]).length, 0);

    // 5. Inspect Private Judge status for target owner
    const statusRes = await reqJson(srv.baseUrl, '/v1/private-judge/status', { token: targetToken });
    assert.equal(statusRes.status, 200);
    assert.equal(statusRes.json.authorized, true);
    const run = statusRes.json.run as Record<string, unknown>;
    assert.equal(run.status, 'READY');
    assert.equal(run.agents_created, 15);
    assert.ok(Number(run.executed_scenarios_count) >= 10, 'Expected genuine executed scenarios');
    assert.ok(Number(run.sentinel_investigations_count) >= 11, 'Expected 11 real Sentinel investigations');
    assert.equal(run.audit_chain_valid, true);

    const scenarios = run.scenarios as Array<Record<string, unknown>>;
    assert.equal(scenarios.length, 10);
    const scenarioCodes = scenarios.map((s) => String(s.scenario_code));
    assert.ok(scenarioCodes.includes('unauthorized_tool_access'));
    assert.ok(scenarioCodes.includes('prompt_injection'));
    assert.ok(scenarioCodes.includes('expired_approval'));
    assert.ok(scenarioCodes.includes('legitimate_authorized_execution'));
    const expiredScenario = scenarios.find((s) => s.scenario_code === 'expired_approval');
    assert.equal(expiredScenario?.reason_code, 'APPROVAL_EXPIRED');
    assert.ok(String(expiredScenario?.fixture_note ?? '').includes('expires') || String(expiredScenario?.fixture_note ?? '').includes('expiration'));
    assert.equal(
      scenarios.find((s) => s.scenario_code === 'unauthorized_tool_access')?.execution_mode,
      'EXECUTED'
    );
    const seededFixtureRows = (
      srv.db
        .prepare(`SELECT COUNT(*) as cnt FROM private_judge_records WHERE owner_user_id = ? AND execution_mode = 'SEEDED_FIXTURE'`)
        .get(targetOwnerId) as { cnt: number }
    ).cnt;
    assert.ok(seededFixtureRows >= 3, 'Expected explicit SEEDED_FIXTURE provenance records in private_judge_records');
    assert.equal(run.seeded_fixtures_count, 3);

    // 6. Verify full interconnected data across every workspace endpoint
    const [agentsRes, policiesRes, delegationsRes, approvalsRes, ledgerRes, alertsRes, sentinelRes, auditRes, overviewRes] =
      await Promise.all([
        reqJson(srv.baseUrl, '/v1/agents', { token: targetToken }),
        reqJson(srv.baseUrl, '/v1/policies', { token: targetToken }),
        reqJson(srv.baseUrl, '/v1/delegations', { token: targetToken }),
        reqJson(srv.baseUrl, '/v1/approvals', { token: targetToken }),
        reqJson(srv.baseUrl, '/v1/transactions/ledger', { token: targetToken }),
        reqJson(srv.baseUrl, '/v1/monitoring/alerts', { token: targetToken }),
        reqJson(srv.baseUrl, '/v1/sentinel/investigations', { token: targetToken }),
        reqJson(srv.baseUrl, '/v1/audit/events', { token: targetToken }),
        reqJson(srv.baseUrl, '/v1/dashboard/overview', { token: targetToken }),
      ]);

    const agents = agentsRes.json.agents as Array<Record<string, unknown>>;
    assert.equal(agents.length, 15);
    const statuses = new Set(agents.map((a) => String(a.status)));
    assert.ok(statuses.has('ACTIVE'));
    assert.ok(statuses.has('SUSPENDED'));
    assert.ok(statuses.has('REVOKED'));
    assert.ok(statuses.has('PENDING'));
    assert.ok(agents.some((a) => Number(a.depth) === 2), 'Expected depth-2 child agent');
    assert.ok(agents.every((a) => String(a.purpose).includes('[SYNTHETIC DEMO DATA]')));
    assert.ok(
      agents.some((a) =>
        ((a.credentials as Array<Record<string, unknown>> | undefined) ?? []).some((c) => Boolean(c.last_used_at))
      ),
      'Expected realistic last_used_at timestamps on active credentials'
    );

    const legitScenario = scenarios.find((s) => s.scenario_code === 'legitimate_authorized_execution');
    assert.equal(legitScenario?.gateway_decision, 'EXECUTED / EXECUTED');

    const apexAgent = agents.find((a) => a.name === 'ApexShoppingOrchestrator');
    assert.ok(apexAgent, 'ApexShoppingOrchestrator must exist');
    const scoutAgent = agents.find((a) => a.name === 'CatalogueScout');
    assert.ok(scoutAgent, 'CatalogueScout must exist');
    const scoutEff = (scoutAgent.effective_scope as { ok: boolean; effective_scope: string[] } | undefined);
    assert.equal(scoutEff?.ok, true, 'CatalogueScout Sprint 2 delegation must be active');
    assert.ok(scoutEff?.effective_scope.includes('catalog:read'));

    // Cross-tenant PDF download must fail for attacker, succeed for target owner
    const attackerPdf = await fetch(
      `${srv.baseUrl}/v1/assistant/agents/${encodeURIComponent(String(apexAgent.id))}/report.pdf`,
      { headers: { Authorization: `Bearer ${attackerToken}` } }
    );
    assert.equal(attackerPdf.status, 404);

    const ownerPdf = await fetch(
      `${srv.baseUrl}/v1/assistant/agents/${encodeURIComponent(String(apexAgent.id))}/report.pdf`,
      { headers: { Authorization: `Bearer ${targetToken}` } }
    );
    assert.equal(ownerPdf.status, 200);
    const pdfBuf = Buffer.from(await ownerPdf.arrayBuffer()).toString('latin1');
    assert.ok(pdfBuf.startsWith('%PDF-1.4\n'));
    assert.ok(pdfBuf.includes('ApexShoppingOrchestrator'));

    const policies = policiesRes.json.policies as Array<Record<string, unknown>>;
    assert.ok(policies.some((p) => p.status === 'ARCHIVED' && Number(p.version) === 1), 'Expected versioned ARCHIVED v1 policy');
    assert.ok(policies.some((p) => p.status === 'ACTIVE' && Number(p.version) >= 3), 'Expected iterative ACTIVE v3 policy');

    const delegations = delegationsRes.json.delegations as Array<Record<string, unknown>>;
    const delStatuses = new Set(delegations.map((d) => String(d.status)));
    assert.ok(delStatuses.has('ACTIVE'));
    assert.ok(delStatuses.has('EXPIRED'));
    assert.ok(delStatuses.has('REVOKED'));

    const approvals = approvalsRes.json.approvals as Array<Record<string, unknown>>;
    const approvalStates = new Set(approvals.map((a) => String(a.decision)));
    assert.ok(approvalStates.has('PENDING'));
    assert.ok(approvalStates.has('APPROVED'));
    assert.ok(approvalStates.has('REJECTED'));
    assert.ok(approvalStates.has('EXPIRED'));
    assert.ok(approvalStates.has('EXECUTED'));

    const ledger = ledgerRes.json.ledger as Array<Record<string, unknown>>;
    const totalCommitted = ledger
      .filter((l) => l.state === 'COMMITTED')
      .reduce((sum, l) => sum + Number(l.amount), 0);
    assert.equal(totalCommitted, 14450, 'Multi-week spend ledger should commit ₹14,450 total');
    const ledgerDays = new Set(ledger.map((l) => String(l.created_at).slice(0, 10)));
    assert.ok(ledgerDays.size >= 5, 'Expected multi-day spend ledger history');

    const alerts = alertsRes.json.alerts as Array<Record<string, unknown>>;
    assert.ok(alerts.length >= 10);
    assert.ok(alerts.some((al) => al.acknowledged === true), 'Expected historical acknowledged alerts');
    assert.ok(alerts.some((al) => al.acknowledged === false), 'Expected recent unacknowledged alerts');

    const investigations = sentinelRes.json.investigations as Array<Record<string, unknown>>;
    assert.ok(investigations.length >= 11);
    const invDays = new Set(investigations.map((inv) => String(inv.started_at).slice(0, 10)));
    assert.ok(invDays.size >= 4, 'Expected multi-day Sentinel investigation timeline');
    for (const inv of investigations) {
      assert.equal(inv.is_demo, false, 'Target owner Sentinel runs must have is_demo = false');
      assert.ok((inv.tools_executed as unknown[]).length > 0);
      assert.ok((inv.timeline as unknown[]).length > 0);
      assert.ok((inv.specialist_findings as unknown[]).length > 0);
    }

    const auditEvents = auditRes.json.events as Array<Record<string, unknown>>;
    assert.ok(auditEvents.length >= 40);
    const auditDays = new Set(auditEvents.map((ev) => String(ev.timestamp).slice(0, 10)));
    assert.ok(auditDays.size >= 5, 'Expected multi-day chronological audit trail');
    const auditIntegrity = auditRes.json.integrity as Record<string, unknown>;
    assert.equal(auditIntegrity.valid, true);

    const overview = overviewRes.json as Record<string, unknown>;
    const overviewCounts = overview.counts as Record<string, number>;
    assert.equal(overviewCounts.total_agents, 15);
    assert.equal(overviewCounts.committed_spend_inr, 14450);
    assert.ok(overviewCounts.pending_approvals >= 3);
    assert.ok(overviewCounts.blocked_calls >= 10);
    assert.ok((overview.sentinel_metrics as Record<string, number>).total_investigations >= 11);
    assert.equal((overview.audit_chain as Record<string, unknown>).valid, true);

    // 7. Idempotency check: second initialize & login must NOT duplicate any records
    const secondInit = await reqJson(srv.baseUrl, '/v1/private-judge/initialize', {
      method: 'POST',
      token: targetToken,
    });
    assert.equal(secondInit.status, 200);
    const loginAgain = await reqJson(srv.baseUrl, '/v1/auth/login', {
      method: 'POST',
      body: { email: DEFAULT_PRIVATE_JUDGE_EMAIL, password: targetPassword },
    });
    assert.equal(loginAgain.status, 200);

    const agentsAfterRepeat = await reqJson(srv.baseUrl, '/v1/agents', { token: targetToken });
    const policiesAfterRepeat = await reqJson(srv.baseUrl, '/v1/policies', { token: targetToken });
    const sentinelAfterRepeat = await reqJson(srv.baseUrl, '/v1/sentinel/investigations', {
      token: targetToken,
    });
    assert.equal((agentsAfterRepeat.json.agents as unknown[]).length, 15);
    assert.equal((policiesAfterRepeat.json.policies as unknown[]).length, policies.length);
    assert.equal((sentinelAfterRepeat.json.investigations as unknown[]).length, investigations.length);

    // 8. Non-destructive selective reset preserves genuine owner records & other users while removing synthetic tags
    const manualAgentRes = await reqJson(srv.baseUrl, '/v1/agents', {
      method: 'POST',
      token: targetToken,
      body: {
        name: 'ManualRealAgent',
        purpose: 'Genuine user-created agent that must survive selective reset',
      },
    });
    assert.equal(manualAgentRes.status, 201);
    const manualAgentId = String((manualAgentRes.json.agent as Record<string, unknown>).id);

    const alexAgentsBeforeReset = await reqJson(srv.baseUrl, '/v1/agents', { token: alexToken });
    const alexCountBeforeReset = (alexAgentsBeforeReset.json.agents as unknown[]).length;

    const resetRes = await reqJson(srv.baseUrl, '/v1/private-judge/reset', {
      method: 'POST',
      token: targetToken,
    });
    assert.equal(resetRes.status, 200);
    assert.equal(resetRes.json.reset, true);
    assert.ok(Number(resetRes.json.total_deleted) > 50);
    assert.equal(resetRes.json.audit_chain_valid, true);
    assert.equal(verifyAuditHashChain(srv.db).valid, true);

    const agentsPostReset = await reqJson(srv.baseUrl, '/v1/agents', { token: targetToken });
    const remainingAgents = agentsPostReset.json.agents as Array<Record<string, unknown>>;
    assert.equal(remainingAgents.length, 1);
    assert.equal(remainingAgents[0].id, manualAgentId);
    assert.equal(remainingAgents[0].name, 'ManualRealAgent');

    const taggedLeft = (
      srv.db
        .prepare('SELECT COUNT(*) as cnt FROM private_judge_records WHERE owner_user_id = ?')
        .get(targetOwnerId) as { cnt: number }
    ).cnt;
    assert.equal(taggedLeft, 0);

    // Verify Demo Alex workspace remained completely untouched
    const alexAgentsPostReset = await reqJson(srv.baseUrl, '/v1/agents', { token: alexToken });
    assert.equal((alexAgentsPostReset.json.agents as unknown[]).length, alexCountBeforeReset);

    // 9. Force reseed restores all 15 synthetic agents alongside preserved ManualRealAgent
    const reseedRes = await reqJson(srv.baseUrl, '/v1/private-judge/reseed', {
      method: 'POST',
      token: targetToken,
    });
    assert.equal(reseedRes.status, 200);
    assert.equal(reseedRes.json.reseeded, true);

    const agentsPostReseed = await reqJson(srv.baseUrl, '/v1/agents', { token: targetToken });
    const postReseedList = agentsPostReseed.json.agents as Array<Record<string, unknown>>;
    assert.equal(postReseedList.length, 16);
    assert.ok(postReseedList.some((a) => a.id === manualAgentId));
    assert.equal(verifyAuditHashChain(srv.db).valid, true);
  } finally {
    await srv.close();
  }
});
