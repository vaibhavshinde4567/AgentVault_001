import express from 'express';
import { runLiveShopBot } from '../../ai/shopBot.ts';
import { getDemoBankStatus, loginDemoBank, seedDemoBankCredential } from '../../services/demoBankService.ts';
import {
  cancelOrchestratorTask,
  listOrchestratorTasks,
  runBoundedOrchestratorTask,
} from '../../services/orchestratorService.ts';
import { listOwnerCarts, listSpendLedger } from '../../services/transactionService.ts';
import type { AuthedRequest, RouterContext } from './common.ts';

export function createShopRoutes(ctx: RouterContext): express.Router {
  const router = express.Router();
  const { db, checkRateLimit, requireOwner, requireRoles } = ctx;

  router.get('/v1/transactions/ledger', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    res.json({
      ledger: listSpendLedger(db, ownerId),
      carts: listOwnerCarts(db, ownerId),
      catalogue: db.prepare('SELECT * FROM seeded_products ORDER BY price_inr ASC').all(),
    });
  });

  router.get('/v1/orchestrator/tasks', requireOwner, (req: AuthedRequest, res) => {
    res.json({ tasks: listOrchestratorTasks(db, req.workspaceOwnerId!) });
  });

  router.post('/v1/orchestrator/tasks', requireOwner, async (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agentId = String(req.body?.agent_id ?? '');
    const goal = String(req.body?.goal ?? '').trim();
    if (!agentId || !goal) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'agent_id and goal are required.' });
      return;
    }
    try {
      const task = await runBoundedOrchestratorTask(db, {
        owner_user_id: ownerId,
        agent_id: agentId,
        goal,
        custom_steps: Array.isArray(req.body?.custom_steps) ? req.body.custom_steps : undefined,
        max_steps: typeof req.body?.max_steps === 'number' ? req.body.max_steps : 5,
        max_tool_calls: typeof req.body?.max_tool_calls === 'number' ? req.body.max_tool_calls : 5,
        use_model_planner: Boolean(req.body?.use_model_planner),
      });
      res.status(201).json({ task });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Orchestrator error';
      res.status(400).json({ error: msg, message: msg });
    }
  });

  router.post('/v1/orchestrator/tasks/:id/cancel', requireOwner, (req: AuthedRequest, res) => {
    const cancelled = cancelOrchestratorTask(db, req.workspaceOwnerId!, String(req.params.id));
    if (!cancelled) {
      res.status(404).json({ error: 'TASK_NOT_FOUND', message: 'Task not found.' });
      return;
    }
    res.json({ task: cancelled });
  });

  router.post('/api/shopbot/run', requireOwner, async (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    if (!checkRateLimit(`shopbot:${ownerId}`, 20, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Too many ShopBot runs. Wait a minute.' });
      return;
    }
    const goal = typeof req.body?.goal === 'string' ? req.body.goal.trim() : '';
    if (!goal) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'goal is required for ShopBot.' });
      return;
    }
    const result = await runLiveShopBot(db, ownerId, goal);
    res.json(result);
  });

  router.get('/api/demo-bank/status', requireOwner, (req: AuthedRequest, res) => {
    res.json(getDemoBankStatus(db, req.workspaceOwnerId!));
  });

  router.post('/api/demo-bank/seed', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const seeded = seedDemoBankCredential(
      db,
      req.workspaceOwnerId!,
      typeof req.body?.password === 'string' ? req.body.password : undefined
    );
    res.status(201).json({ ...seeded, status: getDemoBankStatus(db, req.workspaceOwnerId!) });
  });

  router.post('/api/demo-bank/login', requireOwner, (req: AuthedRequest, res) => {
    const username = String(req.body?.username ?? '').trim();
    const password = String(req.body?.password ?? '');
    const vaultItemId = typeof req.body?.vault_item_id === 'string' ? req.body.vault_item_id : undefined;
    if (!username || !password) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'username and password are required.' });
      return;
    }
    const result = loginDemoBank(db, req.workspaceOwnerId!, {
      actor: req.owner!.auth_user_id,
      username,
      password,
      vault_item_id: vaultItemId,
    });
    res.status(result.ok ? 200 : 401).json(result);
  });

  return router;
}
