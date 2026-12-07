import express from 'express';
import { runIsolatedReader } from '../../ai/interactionsClient.ts';
import { getGeminiRuntimeStatus } from '../../ai/modelConfig.ts';
import { isKillSwitchActive } from '../../ai/safetyRules.ts';
import { getEffectiveAppUrl } from '../../core/env.ts';
import { resetSyntheticDemoState } from '../../db/database.ts';
import { checkSupabaseIntegrationStatus } from '../../db/supabaseStatus.ts';
import { queryAuditEvents, verifyAuditHashChain } from '../../services/auditService.ts';
import { runLiveIntegrationsVerification } from '../../services/integrationVerificationService.ts';
import { acknowledgeAlert, listMonitoringAlerts } from '../../services/monitoringService.ts';
import { runSecurityLabScenario, type LabScenarioId } from '../../services/securityLabService.ts';
import { runCoreTestMatrixSuite } from '../../services/testMatrixRunner.ts';
import type { AuthedRequest, RouterContext } from './common.ts';

export function createAdminRoutes(ctx: RouterContext): express.Router {
  const router = express.Router();
  const { db, requireOwner, requireRoles, requireSensitiveMfa } = ctx;

  router.get(['/health', '/api/health'], async (_req, res) => {
    try {
      const row = db.prepare('SELECT 1 as ok').get() as { ok: number };
      const [supabase, gemini] = await Promise.all([
        checkSupabaseIntegrationStatus(),
        Promise.resolve(getGeminiRuntimeStatus()),
      ]);
      res.json({
        status: row.ok === 1 ? 'ok' : 'degraded',
        service: 'agentvault-gateway',
        runtime: 'node-express-sqlite-supabase',
        database: 'connected',
        supabase_status: supabase.supabase_status,
        gemini,
        kill_switch: isKillSwitchActive(db),
        timestamp: new Date().toISOString(),
      });
    } catch {
      res.status(503).json({ status: 'error', database: 'unavailable' });
    }
  });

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
    try {
      const readerOut = await runIsolatedReader({
        sourceLabel: 'Audit log summary',
        rawText: text.slice(0, 3500) || 'No audit events recorded yet.',
      });
      const summaryParts: string[] = [];
      if (readerOut.claims.length > 0) {
        summaryParts.push(readerOut.claims.join(' '));
      }
      if (readerOut.red_flags.length > 0) {
        summaryParts.push(`Red flags: ${readerOut.red_flags.join('; ')}`);
      }
      res.json({
        provider: readerOut.reader_model,
        summary: summaryParts.join('\n\n') || 'Audit trail reviewed with no notable anomalies.',
      });
    } catch {
      res.json({
        provider: 'AI unavailable',
        summary: 'AI unavailable for summary; inspect the structured audit events and hash-chain status directly.',
      });
    }
  });

  router.get(['/v1/audit/verify', '/api/audit/verify'], requireOwner, (_req, res) => {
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
    const allowed: LabScenarioId[] = ['A', 'B', 'C', 'C_APPROVAL', 'D', 'E', 'F', 'G'];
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

  router.get('/v1/system/health', requireOwner, async (_req, res) => {
    const chain = verifyAuditHashChain(db);
    const supabase = await checkSupabaseIntegrationStatus();
    const gemini = getGeminiRuntimeStatus();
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
      gemini,
      kill_switch: isKillSwitchActive(db),
      timestamp: new Date().toISOString(),
    });
  });

  router.post('/v1/system/integrations/verify', requireOwner, requireRoles('owner', 'admin'), async (_req: AuthedRequest, res) => {
    const report = await runLiveIntegrationsVerification(getEffectiveAppUrl());
    res.setHeader('Cache-Control', 'no-store');
    res.json(report);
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

  return router;
}
