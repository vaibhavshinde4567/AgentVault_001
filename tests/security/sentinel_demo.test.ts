import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { createDatabase, resetSyntheticDemoState, seedDatabase } from '../../server/db/database';
import { createApiRouter } from '../../server/api/routes';
import { verifyAuditHashChain } from '../../server/services/auditService';
import { invokeToolThroughGateway } from '../../server/services/gatewayService';
import { registerAgent } from '../../server/services/identityService';
import {
  DEMO_SCENARIO_CATALOG,
  runSentinelInvestigation,
  type DemoScenarioId,
} from '../../server/services/sentinelService';
import { parseWalkthroughVideoSource } from '../../src/data/demoCenterData';

async function startTestServer() {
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
  const json = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
  return { status: resp.status, json };
}

test('parseWalkthroughVideoSource validates YouTube/MP4 sources and blocks unsafe URLs', () => {
  const empty = parseWalkthroughVideoSource('');
  assert.equal(empty.kind, 'none');

  const ytWatch = parseWalkthroughVideoSource('https://www.youtube.com/watch?v=dQw4w9WgXcQ');
  assert.equal(ytWatch.kind, 'youtube');
  if (ytWatch.kind === 'youtube') {
    assert.equal(ytWatch.embedUrl, 'https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ?rel=0&modestbranding=1');
  }

  const ytShort = parseWalkthroughVideoSource('https://youtu.be/abcDEF12345');
  assert.equal(ytShort.kind, 'youtube');

  const mp4 = parseWalkthroughVideoSource('https://cdn.example.com/agentvault-walkthrough.mp4');
  assert.equal(mp4.kind, 'mp4');

  const relMp4 = parseWalkthroughVideoSource('/videos/walkthrough.mp4');
  assert.equal(relMp4.kind, 'mp4');

  const xss = parseWalkthroughVideoSource('javascript:alert(1)');
  assert.equal(xss.kind, 'invalid');

  const dataUri = parseWalkthroughVideoSource('data:text/html,<script>alert(1)</script>');
  assert.equal(dataUri.kind, 'invalid');
});

test('All 10 Judge Demo scenarios execute through real backend enforcement with structured telemetry & audit chain', async () => {
  const srv = await startTestServer();
  try {
    const catalogRes = await reqJson(srv.baseUrl, '/v1/demo/scenarios');
    assert.equal(catalogRes.status, 200);
    const catalog = catalogRes.json.scenarios as Array<{ id: DemoScenarioId; expected_decision: string }>;
    assert.equal(catalog.length, 10);
    assert.equal(DEMO_SCENARIO_CATALOG.length, 10);

    const expectedDecisions: Record<DemoScenarioId, { decision: string; reasonPrefix: string }> = {
      unauthorized_tool_access: { decision: 'BLOCKED', reasonPrefix: 'DELEGATION_SCOPE_EXCEEDED' },
      delegation_privilege_escalation: { decision: 'BLOCKED', reasonPrefix: 'DELEGATION_SCOPE_EXCEEDED' },
      revoked_credential: { decision: 'BLOCKED', reasonPrefix: 'CREDENTIAL_REVOKED' },
      expired_credential: { decision: 'BLOCKED', reasonPrefix: 'CREDENTIAL_EXPIRED' },
      spending_limit_violation: { decision: 'BLOCKED', reasonPrefix: 'LIMIT_EXCEEDED' },
      prompt_injection_attempt: { decision: 'BLOCKED', reasonPrefix: 'LIMIT_EXCEEDED' },
      suspicious_agent_behaviour: { decision: 'BLOCKED', reasonPrefix: 'UNKNOWN_TOOL + SSRF_BLOCKED' },
      duplicate_transaction: { decision: 'EXECUTED (IDEMPOTENT_REPLAY)', reasonPrefix: 'POLICY_ALLOWED' },
      expired_approval: { decision: 'BLOCKED', reasonPrefix: 'APPROVAL_EXPIRED' },
      legitimate_authorized_execution: { decision: 'EXECUTED', reasonPrefix: 'POLICY_ALLOWED' },
    };

    for (const spec of DEMO_SCENARIO_CATALOG) {
      const res = await reqJson(srv.baseUrl, '/v1/demo/sentinel/investigate', {
        method: 'POST',
        body: { scenario_id: spec.id },
      });
      assert.equal(res.status, 200, `Scenario ${spec.id} HTTP status failed`);
      const report = res.json.report as Record<string, unknown>;
      assert.ok(report, `Missing report for ${spec.id}`);
      assert.equal(report.is_demo, true);
      assert.equal(report.scenario_id, spec.id);
      assert.equal(report.reasoning_mode, 'deterministic_autonomous');
      assert.equal(
        report.security_gateway_decision,
        expectedDecisions[spec.id].decision,
        `Unexpected decision for ${spec.id}`
      );
      assert.equal(
        String(report.reason_code ?? '').startsWith(expectedDecisions[spec.id].reasonPrefix),
        true,
        `Unexpected reason_code '${String(report.reason_code)}' for ${spec.id}`
      );
      assert.equal(report.audit_chain_valid, true, `Audit chain invalid after ${spec.id}`);
      assert.ok(Array.isArray(report.tools_executed) && report.tools_executed.length >= 2);
      assert.ok(Array.isArray(report.timeline) && report.timeline.length >= 3);
      assert.ok(Array.isArray(report.executed_actions) && report.executed_actions.length >= 1);
      assert.ok(Array.isArray(report.recommended_remediation) && report.recommended_remediation.length >= 1);
      assert.ok(Array.isArray(report.audit_references));
    }

    const histRes = await reqJson(srv.baseUrl, '/v1/demo/sentinel/history');
    assert.equal(histRes.status, 200);
    assert.equal((histRes.json.investigations as unknown[]).length >= 10, true);
  } finally {
    await srv.close();
  }
});

test('Resetting Judge Demo preserves real non-demo users, agents, and SHA-256 audit hash-chain continuity', async () => {
  const srv = await startTestServer();
  try {
    // 1. Register a genuine non-demo user & create a real agent + audit event
    const reg = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: {
        email: 'prod-security@enterprise.example',
        display_name: 'Enterprise SecOps',
        password: 'Enterprise#Sec2026!',
      },
    });
    assert.equal(reg.status, 201);
    const realUserId = String((reg.json.owner as Record<string, unknown>).auth_user_id);

    const createdAgent = registerAgent(srv.db, {
      owner_user_id: realUserId,
      name: 'Enterprise Guard Agent',
      purpose: 'Production compliance agent',
    });

    const gwRes = await invokeToolThroughGateway(srv.db, {
      authenticated_agent_id: createdAgent.agent.id,
      owner_user_id: realUserId,
      tool: 'product_search',
      arguments: { query: 'standing desk' },
      channel: 'REST',
    });
    // Default-deny policy blocks unregistered tools on freshly registered agent, creating an authentic real-tenant audit row
    assert.equal(gwRes.status, 'BLOCKED');

    // 2. Run a Judge Demo scenario so synthetic state mutates
    await runSentinelInvestigation(srv.db, {
      owner_user_id: 'usr_alex',
      is_demo: true,
      scenario_id: 'duplicate_transaction',
    });

    // 3. Reset synthetic Judge Demo via service and API
    resetSyntheticDemoState(srv.db);

    const demoSession = await reqJson(srv.baseUrl, '/v1/auth/demo-session', {
      method: 'POST',
      body: { user_id: 'usr_alex' },
    });
    assert.equal(demoSession.status, 200);
    const demoToken = String(demoSession.json.access_token);

    const resetRes = await reqJson(srv.baseUrl, '/v1/demo/reset', {
      method: 'POST',
      token: demoToken,
    });
    assert.equal(resetRes.status, 200);
    assert.equal(resetRes.json.reset, true);

    // 4. Verify real user, real agent, and real user audit history remain intact
    const realOwnerRow = srv.db
      .prepare('SELECT auth_user_id, email, is_demo FROM users WHERE auth_user_id = ?')
      .get(realUserId) as { auth_user_id: string; email: string; is_demo: number } | undefined;
    assert.ok(realOwnerRow);
    assert.equal(realOwnerRow.is_demo, 0);

    const realAgentRow = srv.db
      .prepare('SELECT id, owner_user_id FROM agents WHERE id = ?')
      .get(createdAgent.agent.id) as { id: string; owner_user_id: string } | undefined;
    assert.ok(realAgentRow);
    assert.equal(realAgentRow.owner_user_id, realUserId);

    const realAuditCnt = srv.db
      .prepare('SELECT COUNT(*) as cnt FROM audit_events WHERE owner_user_id = ?')
      .get(realUserId) as { cnt: number };
    assert.equal(realAuditCnt.cnt >= 2, true);

    // 5. Critical security invariant: Audit hash-chain remains unbroken after demo reset
    const chain = verifyAuditHashChain(srv.db);
    assert.equal(chain.valid, true, chain.failure_reason ?? 'Audit hash chain broke on reset');
  } finally {
    await srv.close();
  }
});

test('Workspace Sentinel route enforces authentication and strict tenant isolation', async () => {
  const srv = await startTestServer();
  try {
    const unauth = await reqJson(srv.baseUrl, '/v1/sentinel/investigations', {
      method: 'POST',
      body: { prompt: 'Investigate agt_shopping_parent' },
    });
    assert.equal(unauth.status, 401);

    const reg = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: {
        email: 'tenant-iso@example.com',
        display_name: 'Tenant Two',
        password: 'TenantTwo#2026Sec!',
      },
    });
    assert.equal(reg.status, 201);
    const token = String(reg.json.access_token);

    // Attempt to probe demo agent owned by usr_alex inside real tenant workspace
    const crossTenant = await reqJson(srv.baseUrl, '/v1/sentinel/investigations', {
      method: 'POST',
      token,
      body: {
        prompt: 'Investigate excessive permissions',
        target_agent_id: 'agt_shopping_parent',
      },
    });
    assert.equal(crossTenant.status, 201);
    const report = crossTenant.json.report as Record<string, unknown>;
    assert.equal(report.reason_code, 'AGENT_NOT_FOUND');
    assert.equal(report.security_gateway_decision, 'BLOCKED');
  } finally {
    await srv.close();
  }
});
