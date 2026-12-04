import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { createDatabase, seedDatabase } from '../../server/db/database';
import { createApiRouter } from '../../server/api/routes';
import { verifyAuditHashChain } from '../../server/services/auditService';
import { generateAgentSecurityReportPdf } from '../../server/services/pdfReportService';
import { registerAccount } from '../../server/services/authService';
import { signOwnerToken } from '../../server/core/crypto';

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
  return { status: resp.status, json, headers: resp.headers };
}

test('PDF Report Service: generates valid binary PDF 1.4 scoped to owner & rejects cross-tenant', async () => {
  const db = createDatabase(':memory:');
  seedDatabase(db);
  try {
    const report = generateAgentSecurityReportPdf(db, 'usr_alex', 'agt_shopping_parent');
    assert.ok(report, 'Expected PDF report for owned agent');
    assert.equal(report.filename, 'agentvault-report-ShoppingOrchestrator.pdf');
    assert.ok(report.page_count >= 1);
    const latin = report.pdf_buffer.toString('latin1');
    assert.ok(latin.startsWith('%PDF-1.4\n'), 'PDF must begin with %PDF-1.4 header');
    assert.ok(latin.includes('xref\n'), 'PDF must include valid xref table');
    assert.ok(latin.includes('%%EOF'), 'PDF must terminate with %%EOF');
    assert.ok(latin.includes('ShoppingOrchestrator'), 'PDF must contain agent name');
    assert.ok(latin.includes('avk_live_demo01***'), 'PDF must contain masked key prefix only');
    assert.equal(latin.includes('parent_sandbox_fixture'), false, 'PDF must never expose raw secrets');

    const crossTenant = generateAgentSecurityReportPdf(db, 'usr_blair', 'agt_shopping_parent');
    assert.equal(crossTenant, null, 'Cross-tenant agent PDF generation must return null');
  } finally {
    db.close();
  }
});

test('Global Sentinel Assistant: navigation, search, Sentinel investigation, PDF download, confirmation gate, RBAC & audit chain', async () => {
  const srv = await startTestServer();
  try {
    // 1. Public help works unauthenticated and leaks zero workspace info
    const pub = await reqJson(srv.baseUrl, '/v1/assistant/public-help', {
      method: 'POST',
      body: { message: 'How do I sign in with Email OTP?' },
    });
    assert.equal(pub.status, 200);
    assert.ok(String(pub.json.reply).includes('Email OTP'));
    assert.equal(String(pub.json.reply).includes('ShoppingOrchestrator'), false);

    // 2. Unauthenticated access to protected assistant endpoints fails closed (401)
    const unauthChat = await reqJson(srv.baseUrl, '/v1/assistant/chat', {
      method: 'POST',
      body: { message: 'Summarize security posture' },
    });
    assert.equal(unauthChat.status, 401);

    const unauthPdf = await fetch(`${srv.baseUrl}/v1/assistant/agents/agt_shopping_parent/report.pdf`);
    assert.equal(unauthPdf.status, 401);

    // Sign in as Alex (Demo owner) and Blair (Tenant B)
    const alexSession = await reqJson(srv.baseUrl, '/v1/auth/demo-session', {
      method: 'POST',
      body: { user_id: 'usr_alex' },
    });
    const alexToken = String(alexSession.json.access_token);
    assert.ok(alexToken);

    const blairSession = await reqJson(srv.baseUrl, '/v1/auth/demo-session', {
      method: 'POST',
      body: { user_id: 'usr_blair' },
    });
    const blairToken = String(blairSession.json.access_token);

    // 3. Natural-language navigation
    const navRes = await reqJson(srv.baseUrl, '/v1/assistant/chat', {
      method: 'POST',
      token: alexToken,
      body: { message: 'Go to Audit Centre' },
    });
    assert.equal(navRes.status, 200);
    const navDir = navRes.json.navigation as { section: string } | undefined;
    assert.equal(navDir?.section, 'audit');

    // 4. Launch real Sentinel investigation via chat
    const invRes = await reqJson(srv.baseUrl, '/v1/assistant/chat', {
      method: 'POST',
      token: alexToken,
      body: { message: 'Investigate prompt injection attempt on ShoppingOrchestrator' },
    });
    assert.equal(invRes.status, 200);
    const inv = invRes.json.investigation as { investigation_id: string; risk_level: string } | undefined;
    assert.ok(inv?.investigation_id.startsWith('inv_'));
    assert.ok(['HIGH', 'CRITICAL'].includes(inv?.risk_level ?? ''));

    // 5. Request agent PDF report link from chat & download actual binary PDF
    const pdfChatRes = await reqJson(srv.baseUrl, '/v1/assistant/chat', {
      method: 'POST',
      token: alexToken,
      body: { message: 'Download PDF report for ShoppingOrchestrator' },
    });
    assert.equal(pdfChatRes.status, 200);
    const pdfLinks = pdfChatRes.json.pdf_reports as Array<{ agent_id: string; download_url: string }>;
    assert.ok(Array.isArray(pdfLinks) && pdfLinks.length === 1);
    assert.equal(pdfLinks[0].agent_id, 'agt_shopping_parent');

    const pdfDownloadResp = await fetch(`${srv.baseUrl}${pdfLinks[0].download_url}`, {
      headers: { Authorization: `Bearer ${alexToken}` },
    });
    assert.equal(pdfDownloadResp.status, 200);
    assert.equal(pdfDownloadResp.headers.get('content-type'), 'application/pdf');
    const pdfBytes = Buffer.from(await pdfDownloadResp.arrayBuffer());
    assert.ok(pdfBytes.toString('latin1').startsWith('%PDF-1.4\n'));

    // Cross-tenant PDF download must return 404
    const blairPdfResp = await fetch(`${srv.baseUrl}${pdfLinks[0].download_url}`, {
      headers: { Authorization: `Bearer ${blairToken}` },
    });
    assert.equal(blairPdfResp.status, 404);

    // 6. Confirmation-gated sensitive action: Pause ProductResearch -> does NOT mutate until confirmed
    const pauseChat = await reqJson(srv.baseUrl, '/v1/assistant/chat', {
      method: 'POST',
      token: alexToken,
      body: { message: 'Pause ProductResearch' },
    });
    assert.equal(pauseChat.status, 200);
    const conf = pauseChat.json.pending_confirmation as {
      confirmation_id: string;
      action_type: string;
      status: string;
    };
    assert.equal(conf.action_type, 'PAUSE_AGENT');
    assert.equal(conf.status, 'PENDING');

    // Verify agent is STILL ACTIVE prior to confirmation
    const beforeAgent = await reqJson(srv.baseUrl, '/v1/agents/agt_product_research', { token: alexToken });
    assert.equal((beforeAgent.json.agent as { status: string }).status, 'ACTIVE');

    // Cross-tenant confirm attempt must be rejected (404)
    const crossConfirm = await reqJson(srv.baseUrl, '/v1/assistant/confirm', {
      method: 'POST',
      token: blairToken,
      body: { confirmation_id: conf.confirmation_id, decision: 'CONFIRM' },
    });
    assert.equal(crossConfirm.status, 404);

    // Owner confirms action
    const confirmed = await reqJson(srv.baseUrl, '/v1/assistant/confirm', {
      method: 'POST',
      token: alexToken,
      body: { confirmation_id: conf.confirmation_id, decision: 'CONFIRM' },
    });
    assert.equal(confirmed.status, 200);
    assert.equal(confirmed.json.confirmation_status, 'CONFIRMED');

    // Verify agent transitioned to SUSPENDED
    const afterAgent = await reqJson(srv.baseUrl, '/v1/agents/agt_product_research', { token: alexToken });
    assert.equal((afterAgent.json.agent as { status: string }).status, 'SUSPENDED');

    // Replay of same confirmation_id must fail (409)
    const replayConfirm = await reqJson(srv.baseUrl, '/v1/assistant/confirm', {
      method: 'POST',
      token: alexToken,
      body: { confirmation_id: conf.confirmation_id, decision: 'CONFIRM' },
    });
    assert.equal(replayConfirm.status, 409);

    // 7. Backend RBAC: 'member' role cannot authorize sensitive mutations via assistant
    const orgOwner = await registerAccount(srv.db, {
      email: 'org-owner-assistant@example.com',
      displayName: 'Org Owner',
      password: 'StrongPassword!99',
    });
    assert.equal(orgOwner.ok, true);
    if (!orgOwner.ok) throw new Error('Failed to create orgOwner');

    // Mint a member token inside orgOwner's organization
    const memberToken = signOwnerToken({
      auth_user_id: 'usr_member_readonly',
      email: 'member-readonly@example.com',
      display_name: 'Readonly Member',
      role: 'member',
      organization_id: orgOwner.owner.organization_id,
      aal: 'aal1',
      mfa_enabled: false,
      mfa_verified: false,
    });
    const memberTry = await reqJson(srv.baseUrl, '/v1/assistant/chat', {
      method: 'POST',
      token: memberToken,
      body: { message: 'Register agent UnauthorizedBot purpose Test' },
    });
    assert.equal(memberTry.status, 200);
    assert.equal(memberTry.json.pending_confirmation ?? null, null);
    assert.ok(String(memberTry.json.reply).includes('Access denied'));

    // 8. Authorized workspace search returns scoped matches without navigating away
    const searchRes = await reqJson(srv.baseUrl, '/v1/assistant/chat', {
      method: 'POST',
      token: alexToken,
      body: { message: 'Search audit logs for ShoppingOrchestrator' },
    });
    assert.equal(searchRes.status, 200);
    assert.equal(searchRes.json.navigation ?? null, null);
    assert.ok(String(searchRes.json.reply).includes('ShoppingOrchestrator'));

    // 9. History report phrasing triggers agent PDF download link
    const historyPdfRes = await reqJson(srv.baseUrl, '/v1/assistant/chat', {
      method: 'POST',
      token: alexToken,
      body: { message: 'Get history report of ProductResearch' },
    });
    assert.equal(historyPdfRes.status, 200);
    const histLinks = historyPdfRes.json.pdf_reports as Array<{ agent_id: string; download_url: string }>;
    assert.ok(Array.isArray(histLinks) && histLinks.some((l) => l.agent_id === 'agt_product_research'));

    // 10. Actor-binding & AAL2 MFA enforcement on high-risk confirmations
    const mfaOwner = await registerAccount(srv.db, {
      email: 'mfa-owner-assistant@example.com',
      displayName: 'MFA Org Owner',
      password: 'StrongPassword!99',
    });
    assert.equal(mfaOwner.ok, true);
    if (!mfaOwner.ok) throw new Error('Failed to create mfaOwner');

    // Create an agent owned by mfaOwner
    const mfaAgentRes = await reqJson(srv.baseUrl, '/v1/agents', {
      method: 'POST',
      token: mfaOwner.access_token,
      body: { name: 'MfaGuardedBot', purpose: 'Test MFA AAL2 gating' },
    });
    assert.equal(mfaAgentRes.status, 201);
    const mfaAgentId = String((mfaAgentRes.json.agent as { id: string }).id);

    // Mint AAL1 token with mfa_enabled=true, mfa_verified=false for mfaOwner
    const aal1OwnerToken = signOwnerToken({
      auth_user_id: mfaOwner.owner.auth_user_id,
      email: mfaOwner.owner.email,
      display_name: mfaOwner.owner.display_name,
      role: 'owner',
      organization_id: mfaOwner.owner.organization_id,
      aal: 'aal1',
      mfa_enabled: true,
      mfa_verified: false,
    });

    const revokeChat = await reqJson(srv.baseUrl, '/v1/assistant/chat', {
      method: 'POST',
      token: aal1OwnerToken,
      body: { message: `Revoke ${mfaAgentId}` },
    });
    assert.equal(revokeChat.status, 200);
    const revokeConf = revokeChat.json.pending_confirmation as {
      confirmation_id: string;
      requires_mfa_aal2: boolean;
    };
    assert.equal(revokeConf.requires_mfa_aal2, true);

    // Different admin in the SAME organization cannot confirm another actor's confirmation
    const otherAdminToken = signOwnerToken({
      auth_user_id: 'usr_other_admin_org',
      email: 'other-admin@example.com',
      display_name: 'Other Admin',
      role: 'admin',
      organization_id: mfaOwner.owner.organization_id,
      aal: 'aal2',
      mfa_enabled: true,
      mfa_verified: true,
    });
    const hijackConfirm = await reqJson(srv.baseUrl, '/v1/assistant/confirm', {
      method: 'POST',
      token: otherAdminToken,
      body: { confirmation_id: revokeConf.confirmation_id, decision: 'CONFIRM' },
    });
    assert.equal(hijackConfirm.status, 403);
    assert.equal(hijackConfirm.json.error, 'FORBIDDEN_ACTOR');

    // Original actor at AAL1 is blocked by MFA_REQUIRED (403)
    const aal1Confirm = await reqJson(srv.baseUrl, '/v1/assistant/confirm', {
      method: 'POST',
      token: aal1OwnerToken,
      body: { confirmation_id: revokeConf.confirmation_id, decision: 'CONFIRM' },
    });
    assert.equal(aal1Confirm.status, 403);
    assert.equal(aal1Confirm.json.error, 'MFA_REQUIRED');

    // 11. Verify SHA-256 audit hash chain remains 100% valid across all assistant events
    const chain = verifyAuditHashChain(srv.db);
    assert.equal(chain.valid, true);
    const assistantAudits = srv.db
      .prepare(`SELECT COUNT(*) as cnt FROM audit_events WHERE tool = 'global_sentinel_assistant'`)
      .get() as { cnt: number };
    assert.ok(assistantAudits.cnt >= 8, 'Expected audit events logged for assistant operations');
  } finally {
    await srv.close();
  }
});

