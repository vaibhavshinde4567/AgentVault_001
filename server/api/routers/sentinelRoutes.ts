import crypto from 'node:crypto';
import express from 'express';
import { getGeminiRuntimeStatus } from '../../ai/modelConfig.ts';
import {
  getPatrolSettings,
  listPatrolBriefings,
  runDailyPatrolForUser,
  runScheduledPatrolSweep,
  updatePatrolSettings,
} from '../../ai/patrolService.ts';
import {
  containsOrLeaksSecret,
  isKillSwitchActive,
  setGlobalKillSwitch,
} from '../../ai/safetyRules.ts';
import {
  getSentinelRunSync,
  getSentinelRunWithSteps,
  listSentinelRuns,
  startSentinelRun,
  stopSentinelRun,
  subscribeSentinelRunEvents,
} from '../../ai/sentinelEngine.ts';
import {
  appendMemoryEventAudit,
  collectOwnerSecretsForScrubbing,
  SENTINEL_ASK_TOOLS,
  SENTINEL_AUTO_TOOLS,
  SENTINEL_TOOL_SPECS,
} from '../../ai/sentinelToolsV2.ts';
import { generateId, getCronSecret } from '../../core/crypto.ts';
import { deleteSupabaseRows, syncRowToSupabaseBg } from '../../db/supabaseStore.ts';
import { appendAuditEvent } from '../../services/auditService.ts';
import type { AuthedRequest, RouterContext } from './common.ts';

export function createSentinelRoutes(ctx: RouterContext): express.Router {
  const router = express.Router();
  const { db, checkRateLimit, requireOwner, requireRoles, requireSensitiveMfa } = ctx;

  router.get('/api/sentinel/tools', requireOwner, (_req, res) => {
    res.json({
      tools: SENTINEL_TOOL_SPECS,
      auto_tools: Array.from(SENTINEL_AUTO_TOOLS),
      ask_tools: Array.from(SENTINEL_ASK_TOOLS),
      gemini: getGeminiRuntimeStatus(),
    });
  });

  router.get('/api/runs', requireOwner, (req: AuthedRequest, res) => {
    const limit = typeof req.query.limit === 'string' ? Math.min(Math.max(Number(req.query.limit) || 25, 1), 60) : 25;
    res.json({ runs: listSentinelRuns(db, req.workspaceOwnerId!, limit), gemini: getGeminiRuntimeStatus() });
  });

  router.post('/api/runs', requireOwner, async (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    if (!checkRateLimit(`sentinel-run:${ownerId}`, 25, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Too many Sentinel run requests. Wait a minute.' });
      return;
    }
    const goal = typeof req.body?.goal === 'string' ? req.body.goal.trim() : '';
    if (!goal) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Goal prompt is required.' });
      return;
    }
    const run = await startSentinelRun(db, {
      owner_user_id: ownerId,
      goal: goal.slice(0, 1000),
      trigger_type: 'user',
      synchronous: Boolean(req.body?.synchronous),
    });
    res.status(201).json({ run });
  });

  router.get('/api/runs/:id', requireOwner, async (req: AuthedRequest, res) => {
    const run = await getSentinelRunWithSteps(db, req.workspaceOwnerId!, String(req.params.id));
    if (!run) {
      res.status(404).json({ error: 'RUN_NOT_FOUND', message: 'Sentinel run not found.' });
      return;
    }
    res.json({ run });
  });

  router.get('/api/runs/:id/stream', requireOwner, async (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const runId = String(req.params.id);
    const run = await getSentinelRunWithSteps(db, ownerId, runId);
    if (!run) {
      res.status(404).json({ error: 'RUN_NOT_FOUND', message: 'Sentinel run not found.' });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    const writeEvent = (evt: unknown) => {
      if (!res.writableEnded) {
        res.write(`data: ${JSON.stringify(evt)}\n\n`);
      }
    };

    writeEvent({ type: 'started', run });
    for (const step of run.steps ?? []) {
      writeEvent({ type: 'step', run_id: run.id, step, status: run.status });
    }

    const emitTerminalAndClose = (curRun: typeof run) => {
      if (curRun.status === 'done') {
        writeEvent({ type: 'done', run: curRun });
      } else if (curRun.status === 'stopped') {
        writeEvent({ type: 'stopped', run: curRun });
      } else if (curRun.status === 'paused') {
        writeEvent({ type: 'paused', run: curRun });
      } else if (curRun.status === 'waiting_for_approval' && curRun.pending_approval_id) {
        writeEvent({ type: 'approval_wait', run: curRun, approval_id: curRun.pending_approval_id });
      } else if (curRun.status === 'failed') {
        writeEvent({ type: 'failed', run: curRun, message: curRun.error_message || 'Sentinel run failed.' });
      }
      if (!res.writableEnded) res.end();
    };

    if (run.status !== 'running' && run.status !== 'queued') {
      emitTerminalAndClose(run);
      return;
    }

    let unsubscribe: (() => void) | null = null;
    const heartbeat = setInterval(() => {
      if (!res.writableEnded) res.write(': keepalive\n\n');
    }, 15_000);

    const finishStream = () => {
      clearInterval(heartbeat);
      if (unsubscribe) {
        unsubscribe();
        unsubscribe = null;
      }
      if (!res.writableEnded) res.end();
    };

    unsubscribe = subscribeSentinelRunEvents(runId, (evt) => {
      writeEvent(evt);
      if (
        evt.type === 'done' ||
        evt.type === 'stopped' ||
        evt.type === 'paused' ||
        evt.type === 'failed' ||
        evt.type === 'approval_wait'
      ) {
        finishStream();
      }
    });

    const latest = getSentinelRunSync(db, ownerId, runId);
    if (latest && latest.status !== 'running' && latest.status !== 'queued') {
      emitTerminalAndClose(latest);
      clearInterval(heartbeat);
      if (unsubscribe) {
        unsubscribe();
        unsubscribe = null;
      }
      return;
    }

    req.on('close', finishStream);
  });

  router.post('/api/runs/:id/stop', requireOwner, (req: AuthedRequest, res) => {
    const run = stopSentinelRun(db, req.workspaceOwnerId!, String(req.params.id));
    if (!run) {
      res.status(404).json({ error: 'RUN_NOT_FOUND', message: 'Sentinel run not found.' });
      return;
    }
    res.json({ run });
  });

  // ── Daily Patrol & Patrol Settings ────────────────────────────────────────
  router.get('/api/settings/patrol', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    res.json({
      settings: getPatrolSettings(db, ownerId),
      briefings: listPatrolBriefings(db, ownerId),
    });
  });

  router.post('/api/settings/patrol', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const settings = updatePatrolSettings(db, req.workspaceOwnerId!, {
      enabled: typeof req.body?.enabled === 'boolean' ? req.body.enabled : undefined,
      email_delivery: typeof req.body?.email_delivery === 'boolean' ? req.body.email_delivery : undefined,
    });
    res.json({ settings });
  });

  router.post('/api/patrol', async (req: AuthedRequest, res) => {
    const configuredCron = getCronSecret();
    const cronHeader = typeof req.headers['x-cron-secret'] === 'string' ? req.headers['x-cron-secret'].trim() : '';
    const authHeader = typeof req.headers.authorization === 'string' ? req.headers.authorization.trim() : '';

    if (cronHeader) {
      if (!configuredCron) {
        res.status(503).json({ error: 'CRON_NOT_CONFIGURED', message: 'CRON_SECRET is not configured.' });
        return;
      }
      const a = Buffer.from(cronHeader, 'utf8');
      const b = Buffer.from(configuredCron, 'utf8');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        res.status(401).json({ error: 'INVALID_CRON_SECRET', message: 'Invalid CRON_SECRET.' });
        return;
      }
      const sweep = await runScheduledPatrolSweep(db);
      res.json({ ok: true, mode: 'scheduled_sweep', ...sweep });
      return;
    }

    if (configuredCron && authHeader.startsWith('Bearer ')) {
      const candidate = authHeader.slice(7).trim();
      const a = Buffer.from(candidate, 'utf8');
      const b = Buffer.from(configuredCron, 'utf8');
      if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
        const sweep = await runScheduledPatrolSweep(db);
        res.json({ ok: true, mode: 'scheduled_sweep', ...sweep });
        return;
      }
    }

    await requireOwner(req, res, async () => {
      const run = await runDailyPatrolForUser(db, req.workspaceOwnerId!, true);
      res.json({ ok: true, mode: 'manual', run });
    });
  });

  // ── Global Kill Switch & Sentinel Memory ──────────────────────────────────
  router.get('/api/kill-switch', requireOwner, (_req, res) => {
    res.json({ active: isKillSwitchActive(db) });
  });

  router.post('/api/kill-switch', requireOwner, requireRoles('owner', 'admin'), requireSensitiveMfa, (req: AuthedRequest, res) => {
    const active = Boolean(req.body?.active);
    setGlobalKillSwitch(db, active);
    appendAuditEvent(db, {
      request_id: generateId('req'),
      owner_user_id: req.workspaceOwnerId!,
      actor: req.owner!.auth_user_id,
      parent_chain: [],
      tool: 'kill_switch',
      action: active ? 'activate' : 'deactivate',
      resource: 'global_runtime',
      decision: 'EXECUTED',
      reason_code: active ? 'KILL_SWITCH_ACTIVE' : 'POLICY_ALLOWED',
      execution_status: 'SUCCEEDED',
      policy_version: null,
      channel: 'REST',
      result_summary: active
        ? 'Emergency global kill switch activated by owner; all autonomous agents stopped.'
        : 'Global kill switch cleared by owner.',
    });
    res.json({ active: isKillSwitchActive(db) });
  });

  router.get('/api/memory', requireOwner, (req: AuthedRequest, res) => {
    const rows = db
      .prepare('SELECT id, owner_user_id, source, category, fact, created_at FROM sentinel_memory WHERE owner_user_id = ? ORDER BY created_at DESC LIMIT 60')
      .all(req.workspaceOwnerId!) as Array<Record<string, unknown>>;
    res.json({
      memories: rows.map((r) => ({
        id: String(r.id),
        owner_user_id: String(r.owner_user_id),
        source: String(r.source),
        category: String(r.category),
        fact: String(r.fact),
        created_at: String(r.created_at),
      })),
    });
  });

  router.post('/api/memory', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const fact = typeof req.body?.fact === 'string' ? req.body.fact.trim().slice(0, 400) : '';
    const category = typeof req.body?.category === 'string' && req.body.category.trim() ? req.body.category.trim().slice(0, 40) : 'general';
    if (!fact) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Memory fact is required.' });
      return;
    }
    const secrets = collectOwnerSecretsForScrubbing(db, ownerId);
    if (containsOrLeaksSecret(fact, secrets)) {
      res.status(400).json({ error: 'UNSAFE_INPUT_REJECTED', message: 'Passwords or secrets cannot be stored in Sentinel Memory.' });
      return;
    }
    const id = generateId('mem');
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO sentinel_memory (id, owner_user_id, source, category, fact, created_at) VALUES (?, ?, 'user', ?, ?, ?)`
    ).run(id, ownerId, category, fact, now);
    syncRowToSupabaseBg('sentinel_memory', { id, owner_user_id: ownerId, source: 'user', category, fact, created_at: now }, 'id');
    appendMemoryEventAudit(db, ownerId, 'add_memory', id, `Owner added verified Sentinel memory entry (${category}).`);
    res.status(201).json({ memory: { id, owner_user_id: ownerId, source: 'user', category, fact, created_at: now } });
  });

  router.delete('/api/memory/:id', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const memId = String(req.params.id);
    const existing = db
      .prepare('SELECT id FROM sentinel_memory WHERE id = ? AND owner_user_id = ?')
      .get(memId, ownerId) as { id: string } | undefined;
    if (!existing) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Memory entry not found.' });
      return;
    }
    db.prepare('DELETE FROM sentinel_memory WHERE id = ? AND owner_user_id = ?').run(memId, ownerId);
    void deleteSupabaseRows('sentinel_memory', { id: memId, owner_user_id: ownerId });
    appendMemoryEventAudit(db, ownerId, 'delete_memory', memId, `Owner deleted Sentinel memory entry '${memId}'.`);
    res.json({ deleted: true, id: memId });
  });

  return router;
}
