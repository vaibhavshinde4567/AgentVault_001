import express from 'express';
import { getGeminiRuntimeStatus } from '../../ai/modelConfig.ts';
import { getDailyModelBudgetStatus, isKillSwitchActive } from '../../ai/safetyRules.ts';
import { simulatePolicyWhatIf } from '../../ai/sentinelToolsV2.ts';
import { getEffectiveAppUrl } from '../../core/env.ts';
import type { PolicyEffect } from '../../core/types.ts';
import { checkSupabaseIntegrationStatus } from '../../db/supabaseStatus.ts';
import { verifyAuditHashChain } from '../../services/auditService.ts';
import {
  createDelegation,
  getAgentEffectiveScope,
  listOwnerDelegations,
  revokeAgentCascade,
} from '../../services/delegationService.ts';
import {
  exchangeAgentApiKeyForToken,
  getOwnerAgent,
  listOwnerAgents,
  registerAgent,
  rotateAgentCredential,
  transitionAgentStatus,
} from '../../services/identityService.ts';
import {
  buildActivityTimeline,
  buildIncidentCards,
  buildPlatformStatusReport,
  computeAgentHealthStatus,
} from '../../services/monitoringUxService.ts';
import {
  confirmAndSavePlainRule,
  listOwnerPlainRules,
  previewPlainRuleCompilation,
} from '../../services/plainRuleCompiler.ts';
import {
  createNewPolicyVersion,
  evaluateRulesDeterministic,
  getActivePolicyForAgent,
  listOwnerPolicies,
} from '../../services/policyService.ts';
import { applyCheckupFix, runSecurityCheckup } from '../../services/securityCheckupService.ts';
import { getAgentSpendTotals } from '../../services/transactionService.ts';
import { type AuthedRequest, rejectUnexpectedKeys, type RouterContext } from './common.ts';

export function createAgentRoutes(ctx: RouterContext): express.Router {
  const router = express.Router();
  const { db, requireOwner, requireRoles, requireSensitiveMfa } = ctx;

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

    const runsTotalRow = db
      .prepare(`SELECT COUNT(*) as cnt FROM sentinel_runs WHERE owner_user_id = ?`)
      .get(ownerId) as { cnt: number };
    const runsDoneRow = db
      .prepare(`SELECT COUNT(*) as cnt FROM sentinel_runs WHERE owner_user_id = ? AND status = 'done'`)
      .get(ownerId) as { cnt: number };
    const runsWaitingRow = db
      .prepare(`SELECT COUNT(*) as cnt FROM sentinel_runs WHERE owner_user_id = ? AND status = 'waiting_for_approval'`)
      .get(ownerId) as { cnt: number };

    const platformStatus = await buildPlatformStatusReport(db, getEffectiveAppUrl());
    const agentHealthList = agents.map((a) => computeAgentHealthStatus(db, ownerId, a));
    const healthSummary = {
      healthy: agentHealthList.filter((h) => h.health_status === 'Healthy').length,
      needs_attention: agentHealthList.filter((h) => h.health_status === 'Needs Attention').length,
      restricted: agentHealthList.filter((h) => h.health_status === 'Restricted').length,
      suspended: agentHealthList.filter((h) => h.health_status === 'Suspended').length,
    };
    const incidents = buildIncidentCards(db, ownerId, 8);
    const recentActivity = buildActivityTimeline(db, ownerId, { limit: 12 });
    const gemini = getGeminiRuntimeStatus();
    const dailyBudget = getDailyModelBudgetStatus(db, ownerId);
    const killSwitch = isKillSwitchActive(db);

    res.json({
      counts: {
        total_agents: agents.length,
        active_agents: activeAgents,
        inactive_agents: Math.max(agents.length - activeAgents, 0),
        revoked_agents: revokedAgents,
        blocked_calls: blockedRow.cnt,
        executed_calls: executedRow.cnt,
        approval_required_calls: approvalReqRow.cnt,
        pending_approvals: pendingApprovals.cnt,
        security_alerts: openAlerts.cnt,
        committed_spend_inr: Number(totalSpendRow.total ?? 0),
      },
      health_summary: healthSummary,
      agents_needing_attention: agentHealthList.filter((h) => h.health_status !== 'Healthy'),
      incidents,
      recent_activity: recentActivity,
      platform_status: platformStatus,
      sentinel_metrics: {
        total_runs: runsTotalRow.cnt,
        completed_runs: runsDoneRow.cnt,
        waiting_for_approval: runsWaitingRow.cnt,
        gemini_configured: gemini.configured,
        model_label: gemini.label,
      },
      reason_distribution: reasonRows.map((r) => ({ reason_code: r.reason_code, count: Number(r.cnt) })),
      audit_chain: chain,
      supabase,
      gemini,
      daily_budget: dailyBudget,
      kill_switch: killSwitch,
      integrations: {
        gemini_configured: gemini.configured,
      },
    });
  });

  router.get('/v1/platform/status', requireOwner, async (_req: AuthedRequest, res) => {
    const components = await buildPlatformStatusReport(db, getEffectiveAppUrl());
    res.json({ components, checked_at: new Date().toISOString() });
  });

  router.get('/v1/activity/timeline', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agentId = typeof req.query.agent_id === 'string' && req.query.agent_id ? req.query.agent_id : undefined;
    const statusRaw = typeof req.query.status === 'string' ? req.query.status : undefined;
    const status =
      statusRaw === 'allowed' || statusRaw === 'blocked' || statusRaw === 'approval_required'
        ? statusRaw
        : undefined;
    const type = typeof req.query.type === 'string' && req.query.type ? req.query.type : undefined;
    const dateFrom = typeof req.query.date_from === 'string' && req.query.date_from ? req.query.date_from : undefined;
    const dateTo = typeof req.query.date_to === 'string' && req.query.date_to ? req.query.date_to : undefined;
    const limit = typeof req.query.limit === 'string' ? Number(req.query.limit) || 40 : 40;
    const timeline = buildActivityTimeline(db, ownerId, {
      agent_id: agentId,
      status,
      type,
      date_from: dateFrom,
      date_to: dateTo,
      limit,
    });
    res.json({ timeline });
  });

  router.get('/v1/incidents', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const limit = typeof req.query.limit === 'string' ? Math.min(Math.max(Number(req.query.limit) || 20, 1), 50) : 20;
    res.json({ incidents: buildIncidentCards(db, ownerId, limit) });
  });

  // ── Agents & Credentials ──────────────────────────────────────────────────
  router.get('/v1/agents', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agents = listOwnerAgents(db, ownerId).map((a) => ({
      ...a,
      effective_scope: getAgentEffectiveScope(db, ownerId, a.id),
      spend_totals: getAgentSpendTotals(db, ownerId, a.id),
      health: computeAgentHealthStatus(db, ownerId, a),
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

  router.get('/v1/security/checkup', requireOwner, (req: AuthedRequest, res) => {
    const report = runSecurityCheckup(db, req.workspaceOwnerId!);
    res.json(report);
  });

  router.post('/v1/security/checkup/fix/:findingId', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const keyErr = rejectUnexpectedKeys(req.body ?? {}, []);
    if (keyErr) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
      return;
    }
    const result = applyCheckupFix(
      db,
      { ...req.owner!, auth_user_id: req.workspaceOwnerId! },
      String(req.params.findingId)
    );
    res.setHeader('Cache-Control', 'no-store');
    if (!result.ok) {
      res.status(result.status).json({ error: result.error, message: result.message });
      return;
    }
    res.json(result);
  });

  router.get('/v1/policies/plain', requireOwner, (req: AuthedRequest, res) => {
    const agentId = typeof req.query.agent_id === 'string' && req.query.agent_id ? req.query.agent_id : undefined;
    res.json({ rules: listOwnerPlainRules(db, req.workspaceOwnerId!, agentId) });
  });

  router.post('/v1/policies/plain/preview', requireOwner, (req: AuthedRequest, res) => {
    const keyErr = rejectUnexpectedKeys(req.body, ['sentence']);
    if (keyErr) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
      return;
    }
    const sentence = String(req.body.sentence ?? '');
    const preview = previewPlainRuleCompilation(sentence);
    if (!preview.ok) {
      res.status(400).json(preview);
      return;
    }
    res.json(preview);
  });

  router.post('/v1/policies/plain/confirm', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const keyErr = rejectUnexpectedKeys(req.body, ['agent_id', 'sentence']);
    if (keyErr) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
      return;
    }
    const saved = confirmAndSavePlainRule(db, req.workspaceOwnerId!, {
      agent_id: String(req.body.agent_id ?? ''),
      sentence: String(req.body.sentence ?? ''),
    });
    if (!saved.ok) {
      res.status(saved.status).json({
        error: saved.error,
        message: saved.message,
        examples: saved.examples,
      });
      return;
    }
    res.status(201).json(saved);
  });

  return router;
}
