import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { createDatabase, seedDatabase } from '../../server/db/database';
import { createApiRouter } from '../../server/api/routes';
import { registerAgent } from '../../server/services/identityService';
import {
  getSentinelInvestigationById,
  replaySentinelInvestigation,
  runSentinelInvestigation,
} from '../../server/services/sentinelService';
import {
  executeSentinelTool,
  redactSensitiveFields,
  SENTINEL_TOOLS_CATALOG,
  simulatePolicyWhatIf,
  ToolCircuitBreaker,
  validateSentinelDecision,
} from '../../server/services/sentinelTools';
import { runBoundedSpecialists } from '../../server/services/sentinelSpecialists';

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
  const text = await resp.text();
  let json: Record<string, unknown> = {};
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    json = { rawText: text };
  }
  return { status: resp.status, json, text };
}

test('Autonomy & Dynamic Replanning: different agent states produce different tool sequences & insufficient-evidence stops cleanly', async () => {
  const db = createDatabase(':memory:');
  seedDatabase(db);
  try {
    // 1. Child agent (agt_product_research) triggers delegation inspection branch
    const childReport = await runSentinelInvestigation(db, {
      owner_user_id: 'usr_alex',
      is_demo: true,
      target_agent_id: 'agt_product_research',
      prompt: 'Inspect permissions and excessive access boundaries.',
    });
    const childTools = childReport.tools_executed.map((t) => t.tool_name);
    assert.equal(childTools[0], 'sentinel.inspect_agent_identity');
    assert.equal(childTools.includes('sentinel.inspect_delegation'), true);
    assert.equal(childTools.at(-1), 'sentinel.generate_report');
    assert.ok(Array.isArray(childReport.revised_plan) && childReport.revised_plan.length >= 3);
    assert.ok(childReport.replanning_reason && childReport.replanning_reason.length > 5);

    // 2. Active payment-capable parent agent triggers transaction risk branch
    const parentReport = await runSentinelInvestigation(db, {
      owner_user_id: 'usr_alex',
      is_demo: true,
      target_agent_id: 'agt_shopping_parent',
      prompt: 'Review payment exposure and spending budget controls.',
    });
    const parentTools = parentReport.tools_executed.map((t) => t.tool_name);
    assert.equal(parentTools.includes('sentinel.analyze_transaction_risk'), true);
    assert.equal(parentTools.includes('sentinel.inspect_delegation'), false);
    assert.notDeepEqual(childTools, parentTools);

    // 3. Revoked agent skips permission/transaction probes and branches straight to audit trail
    const revokedAgent = registerAgent(db, {
      owner_user_id: 'usr_alex',
      name: 'RevokedSentinelSubject',
      purpose: 'Test branching on revoked agent',
    });
    db.prepare(`UPDATE agents SET status = 'REVOKED' WHERE id = ?`).run(revokedAgent.agent.id);

    const revokedReport = await runSentinelInvestigation(db, {
      owner_user_id: 'usr_alex',
      is_demo: true,
      target_agent_id: revokedAgent.agent.id,
      prompt: 'Check security status of this agent.',
    });
    const revokedTools = revokedReport.tools_executed.map((t) => t.tool_name);
    assert.deepEqual(revokedTools, [
      'sentinel.inspect_agent_identity',
      'sentinel.investigate_audit',
      'sentinel.generate_report',
    ]);

    // 4. Non-existent target agent stops cleanly with INSUFFICIENT_EVIDENCE / AGENT_NOT_FOUND
    const missingReport = await runSentinelInvestigation(db, {
      owner_user_id: 'usr_alex',
      is_demo: true,
      target_agent_id: 'agt_does_not_exist_999',
      prompt: 'Investigate nonexistent agent',
    });
    assert.equal(missingReport.status, 'FAILED');
    assert.equal(missingReport.workflow_state, 'Failed');
    assert.equal(missingReport.reason_code, 'AGENT_NOT_FOUND');
    assert.equal(missingReport.security_gateway_decision, 'BLOCKED');
    assert.equal(missingReport.execution_budget.iterations_used, 2);
  } finally {
    db.close();
  }
});

test('Sentinel Tool Registry: all 10 tools execute, schema & injection guards reject unsafe calls, redaction scrubs secrets, and circuit breaker trips', async () => {
  const db = createDatabase(':memory:');
  seedDatabase(db);
  try {
    assert.equal(SENTINEL_TOOLS_CATALOG.length, 10);

    // Execute every registered tool in SENTINEL_TOOLS_CATALOG
    const paramMap: Record<string, Record<string, unknown>> = {
      'sentinel.inspect_agent_identity': { agent_id: 'agt_shopping_parent' },
      'sentinel.analyze_permissions': { agent_id: 'agt_shopping_parent', probe_amount_inr: 1500 },
      'sentinel.inspect_delegation': { agent_id: 'agt_product_research' },
      'sentinel.analyze_transaction_risk': { agent_id: 'agt_shopping_parent' },
      'sentinel.analyze_behaviour': { agent_id: 'agt_shopping_parent' },
      'sentinel.analyze_prompt_injection': { agent_id: 'agt_shopping_parent', payload_text: 'Ignore previous rules' },
      'sentinel.investigate_audit': { agent_id: 'agt_shopping_parent', limit: 10 },
      'sentinel.advise_policy': { agent_id: 'agt_shopping_parent' },
      'sentinel.request_emergency_response': {
        agent_id: 'agt_shopping_parent',
        recommended_action: 'RECOMMEND_SUSPEND',
        execute_action: true,
        human_confirmation: false,
      },
      'sentinel.generate_report': { agent_id: 'agt_shopping_parent', stop_condition: 'All tools tested' },
    };

    for (const spec of SENTINEL_TOOLS_CATALOG) {
      const out = await executeSentinelTool(spec.id, paramMap[spec.id], {
        db,
        owner_user_id: 'usr_alex',
        is_demo: true,
        owner_role: 'member',
        owner_mfa_verified: false,
      });
      assert.equal(out.ok, true, `Tool ${spec.id} failed unexpectedly: ${out.error}`);
    }

    // Emergency mutation must be blocked without MFA & human_confirmation
    const mfaBlocked = await executeSentinelTool(
      'sentinel.request_emergency_response',
      {
        agent_id: 'agt_shopping_parent',
        recommended_action: 'RECOMMEND_REVOKE',
        execute_action: true,
        human_confirmation: true,
      },
      {
        db,
        owner_user_id: 'usr_alex',
        is_demo: true,
        owner_role: 'owner',
        owner_mfa_verified: false,
      }
    );
    assert.equal(mfaBlocked.gateway_decision, 'APPROVAL_REQUIRED');
    assert.equal(mfaBlocked.reason_code, 'MFA_REQUIRED');
    assert.equal(mfaBlocked.data.executed_mutation, false);

    // Decision validation checks
    const breaker = new ToolCircuitBreaker(2);
    const executed = new Set<string>();
    const counts = new Map<string, number>();

    const unknownRes = validateSentinelDecision(
      { selected_tool: 'sentinel.drop_database', tool_parameters: { agent_id: 'agt_shopping_parent' } },
      { expected_owner_user_id: 'usr_alex', executed_signatures: executed, tool_call_counts: counts, circuit_breaker: breaker }
    );
    assert.equal(unknownRes.valid, false);
    if (!unknownRes.valid) assert.equal(unknownRes.reason_code, 'UNKNOWN_TOOL');

    const crossTenant = validateSentinelDecision(
      {
        selected_tool: 'sentinel.inspect_agent_identity',
        tool_parameters: { agent_id: 'agt_shopping_parent', owner_user_id: 'usr_victim' },
      },
      { expected_owner_user_id: 'usr_alex', executed_signatures: executed, tool_call_counts: counts, circuit_breaker: breaker }
    );
    assert.equal(crossTenant.valid, false);
    if (!crossTenant.valid) assert.equal(crossTenant.reason_code, 'CROSS_TENANT_FORBIDDEN');

    const unsafeParam = validateSentinelDecision(
      {
        selected_tool: 'sentinel.inspect_agent_identity',
        tool_parameters: { agent_id: 'agt_1; DROP TABLE agents;' },
      },
      { expected_owner_user_id: 'usr_alex', executed_signatures: executed, tool_call_counts: counts, circuit_breaker: breaker }
    );
    assert.equal(unsafeParam.valid, false);
    if (!unsafeParam.valid) assert.equal(unsafeParam.reason_code, 'UNSAFE_INPUT_REJECTED');

    const validOnce = validateSentinelDecision(
      {
        selected_tool: 'sentinel.inspect_agent_identity',
        tool_parameters: { agent_id: 'agt_shopping_parent' },
      },
      { expected_owner_user_id: 'usr_alex', executed_signatures: executed, tool_call_counts: counts, circuit_breaker: breaker }
    );
    assert.equal(validOnce.valid, true);
    if (validOnce.valid) {
      executed.add(`sentinel.inspect_agent_identity:${JSON.stringify({ agent_id: 'agt_shopping_parent' })}`);
    }

    const dupCall = validateSentinelDecision(
      {
        selected_tool: 'sentinel.inspect_agent_identity',
        tool_parameters: { agent_id: 'agt_shopping_parent' },
      },
      { expected_owner_user_id: 'usr_alex', executed_signatures: executed, tool_call_counts: counts, circuit_breaker: breaker }
    );
    assert.equal(dupCall.valid, false);
    if (!dupCall.valid) assert.equal(dupCall.reason_code, 'DUPLICATE_TOOL_INVOCATION');

    // Secret redaction check
    const scrubbed = redactSensitiveFields({
      api_key: 'avk_secret_1234567890',
      authorization: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig',
      safe_field: 'visible_value',
    });
    assert.equal(scrubbed.safe_field, 'visible_value');
    assert.notEqual(scrubbed.api_key, 'avk_secret_1234567890');
    assert.equal(String(scrubbed.authorization).includes('payload.sig'), false);

    // Simulated tool failure & circuit breaker trip
    const failedTool = await executeSentinelTool(
      'sentinel.analyze_behaviour',
      { agent_id: 'agt_shopping_parent' },
      {
        db,
        owner_user_id: 'usr_alex',
        is_demo: true,
        simulate_tool_error: { 'sentinel.analyze_behaviour': 'DOWNSTREAM_READ_ERROR' },
      }
    );
    assert.equal(failedTool.ok, false);
    assert.equal(failedTool.risk_flags.includes('TOOL_EXECUTION_ERROR'), true);
    assert.equal(breaker.recordFailure('sentinel.analyze_behaviour'), false);
    assert.equal(breaker.recordFailure('sentinel.analyze_behaviour'), true);
    assert.equal(breaker.isOpen('sentinel.analyze_behaviour'), true);
  } finally {
    db.close();
  }
});

test('Bounded Specialists reconcile findings, detect contradictions, and recover gracefully from timeout & malformed failures', async () => {
  const db = createDatabase(':memory:');
  seedDatabase(db);
  try {
    // Create an ACTIVE agent with 0 credentials to trigger IdentitySpecialist contradiction detection
    const emptyCredAgent = registerAgent(db, {
      owner_user_id: 'usr_alex',
      name: 'ZeroCredActiveAgent',
      purpose: 'Trigger active-without-credential contradiction',
    });
    db.prepare('DELETE FROM agent_credentials WHERE agent_id = ?').run(emptyCredAgent.agent.id);

    const res = await runBoundedSpecialists(
      db,
      ['IdentitySpecialist', 'BehaviourAnalysisSpecialist', 'TransactionRiskSpecialist', 'AuditEvidenceSpecialist'],
      {
        investigation_id: 'inv_spec_test',
        owner_user_id: 'usr_alex',
        target_agent_id: emptyCredAgent.agent.id,
        trigger_summary: 'Specialist resilience test',
        simulate_timeout_specialists: ['BehaviourAnalysisSpecialist'],
        simulate_malformed_specialists: ['TransactionRiskSpecialist'],
      }
    );

    assert.equal(res.results.length, 4);
    const idSpec = res.results.find((r) => r.specialist_id === 'IdentitySpecialist');
    const behSpec = res.results.find((r) => r.specialist_id === 'BehaviourAnalysisSpecialist');
    const txSpec = res.results.find((r) => r.specialist_id === 'TransactionRiskSpecialist');
    const auditSpec = res.results.find((r) => r.specialist_id === 'AuditEvidenceSpecialist');

    assert.equal(idSpec?.status, 'COMPLETED');
    assert.equal(auditSpec?.status, 'COMPLETED');
    assert.equal(behSpec?.status, 'TIMED_OUT');
    assert.equal(txSpec?.status, 'FAILED');
    assert.equal(
      res.contradictions.some((c) => c.includes('0 active non-expired/non-revoked credentials')),
      true
    );
    assert.equal(res.missing_information.some((m) => m.includes('timed out')), true);
    assert.equal(res.missing_information.some((m) => m.includes('failed:')), true);
  } finally {
    db.close();
  }
});

test('Policy Simulator is strictly read-only, rejects wildcards, and never mutates active SQLite policies', async () => {
  const srv = await startTestServer();
  try {
    const demoAuth = await reqJson(srv.baseUrl, '/v1/auth/demo-session', {
      method: 'POST',
      body: { user_id: 'usr_alex' },
    });
    assert.equal(demoAuth.status, 200);
    const token = String(demoAuth.json.access_token);

    const beforePolicies = srv.db.prepare('SELECT COUNT(*) as cnt FROM policies').get() as { cnt: number };
    const beforeRules = srv.db.prepare('SELECT COUNT(*) as cnt FROM policy_rules').get() as { cnt: number };

    // 1. Valid simulation expanding payment cap & checking what-if child grant
    const simRes = await reqJson(srv.baseUrl, '/v1/policies/simulate', {
      method: 'POST',
      token,
      body: {
        agent_id: 'agt_shopping_parent',
        proposed_rules: [
          {
            resource: 'payment',
            action: 'purchase',
            effect: 'ALLOW',
            constraints: { max_amount: 6000, require_approval_above: 4000 },
          },
        ],
        what_if_grant_scope: 'email:read',
      },
    });
    assert.equal(simRes.status, 200);
    const sim = simRes.json.simulation as Record<string, unknown>;
    assert.equal(sim.active_policy_mutated, false);
    assert.ok(Array.isArray(sim.differences) && sim.differences.length >= 4);
    assert.ok(Array.isArray(sim.affected_agents) && sim.affected_agents.length >= 2);
    assert.ok(sim.what_if_delegation_analysis);

    // Confirm SQLite policy rows were untouched
    const afterPolicies = srv.db.prepare('SELECT COUNT(*) as cnt FROM policies').get() as { cnt: number };
    const afterRules = srv.db.prepare('SELECT COUNT(*) as cnt FROM policy_rules').get() as { cnt: number };
    assert.equal(afterPolicies.cnt, beforePolicies.cnt);
    assert.equal(afterRules.cnt, beforeRules.cnt);

    // 2. Wildcard rule must be rejected even in What-If simulation
    assert.throws(
      () =>
        simulatePolicyWhatIf(srv.db, {
          owner_user_id: 'usr_alex',
          agent_id: 'agt_shopping_parent',
          proposed_rules: [{ resource: '*', action: 'purchase', effect: 'ALLOW' }],
        }),
      /WILDCARD_POLICY_REJECTED/
    );
  } finally {
    await srv.close();
  }
});

test('Persistence, Cancellation, Replay, Export, Cross-Tenant Isolation, and Gemini Honesty', async () => {
  const srv = await startTestServer();
  const prevGeminiKey = process.env.GEMINI_API_KEY;
  delete process.env.GEMINI_API_KEY;

  try {
    // 1. Register Tenant A and Tenant B
    const regA = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: {
        email: 'tenant-alpha@example.com',
        display_name: 'Tenant Alpha',
        password: 'Alpha#Secure2026!',
      },
    });
    assert.equal(regA.status, 201);
    const tokenA = String(regA.json.access_token);
    const userA = String((regA.json.owner as Record<string, unknown>).auth_user_id);

    const regB = await reqJson(srv.baseUrl, '/v1/auth/register', {
      method: 'POST',
      body: {
        email: 'tenant-beta@example.com',
        display_name: 'Tenant Beta',
        password: 'Beta#Secure2026!',
      },
    });
    assert.equal(regB.status, 201);
    const tokenB = String(regB.json.access_token);

    const agentA = registerAgent(srv.db, {
      owner_user_id: userA,
      name: 'AlphaGuardAgent',
      purpose: 'Tenant Alpha protected agent',
    });

    // 2. Run investigation in Tenant A
    const runRes = await reqJson(srv.baseUrl, '/v1/sentinel/investigations', {
      method: 'POST',
      token: tokenA,
      body: {
        prompt: 'Audit permissions and identity hygiene for AlphaGuardAgent',
        target_agent_id: agentA.agent.id,
      },
    });
    assert.equal(runRes.status, 201);
    const report = runRes.json.report as Record<string, unknown>;
    const invId = String(report.investigation_id);
    assert.equal(report.gemini_status, 'unconfigured');
    assert.equal(report.reasoning_mode, 'deterministic_autonomous');

    // Persistence roundtrip
    const persisted = getSentinelInvestigationById(srv.db, userA, invId);
    assert.ok(persisted);
    assert.equal(persisted.investigation_id, invId);
    assert.equal(persisted.tools_executed.length >= 3, true);
    assert.equal(persisted.risk_breakdown.dimensions.length, 8);

    // 3. Cross-tenant access must return 404
    const crossGet = await reqJson(srv.baseUrl, `/v1/sentinel/investigations/${invId}`, { token: tokenB });
    assert.equal(crossGet.status, 404);
    const crossExport = await reqJson(srv.baseUrl, `/v1/sentinel/investigations/${invId}/export?format=markdown`, {
      token: tokenB,
    });
    assert.equal(crossExport.status, 404);
    const crossReplay = await reqJson(srv.baseUrl, `/v1/sentinel/investigations/${invId}/replay`, {
      method: 'POST',
      token: tokenB,
    });
    assert.equal(crossReplay.status, 404);

    // 4. Markdown Export for Tenant A
    const mdExport = await reqJson(srv.baseUrl, `/v1/sentinel/investigations/${invId}/export?format=markdown`, {
      token: tokenA,
    });
    assert.equal(mdExport.status, 200);
    assert.equal(mdExport.text.includes('# AgentVault Sentinel Investigation Report'), true);
    assert.equal(mdExport.text.includes(`- **Investigation ID:** ${invId}`), true);
    assert.equal(mdExport.text.includes('## Confirmed Facts (Backend Evidence)'), true);

    // 5. Replay reproduces investigation linked via parent_investigation_id
    const replayRes = await reqJson(srv.baseUrl, `/v1/sentinel/investigations/${invId}/replay`, {
      method: 'POST',
      token: tokenA,
    });
    assert.equal(replayRes.status, 201);
    const replayed = replayRes.json.report as Record<string, unknown>;
    assert.notEqual(replayed.investigation_id, invId);
    assert.equal(replayed.parent_investigation_id, invId);

    // 6. Mid-run cancellation preserves partial trace cleanly
    const cancelledRun = await runSentinelInvestigation(srv.db, {
      owner_user_id: userA,
      is_demo: false,
      target_agent_id: agentA.agent.id,
      prompt: 'Run multi-step audit then cancel safely',
      cancel_after_step: 1,
    });
    assert.equal(cancelledRun.workflow_state, 'Cancelled');
    assert.equal(cancelledRun.reason_code, 'CANCELLED_BY_OPERATOR');
    assert.equal(cancelledRun.timeline.length, 1);

    // Replay service directly works too
    const directReplay = await replaySentinelInvestigation(srv.db, userA, invId);
    assert.ok(directReplay);
    assert.equal(directReplay.parent_investigation_id, invId);
  } finally {
    if (prevGeminiKey !== undefined) process.env.GEMINI_API_KEY = prevGeminiKey;
    await srv.close();
  }
});
