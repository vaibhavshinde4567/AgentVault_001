import express, { type Request, type Response } from 'express';
import { resumeSentinelRunAfterApproval } from '../../ai/sentinelEngine.ts';
import { signAgentToken } from '../../core/crypto.ts';
import { handleMcpRequest, type McpJsonRpcRequest } from '../../mcp/mcpServer.ts';
import { executeApprovedRequest, invokeToolThroughGateway } from '../../services/gatewayService.ts';
import { getOwnerAgent, verifyAgentCredentialOrToken } from '../../services/identityService.ts';
import { syncAndListAgentReceipts, triggerOwnerPanicButton, undoAgentReceipt } from '../../services/receiptService.ts';
import { decideApproval, getApprovalById, listOwnerApprovals } from '../../services/transactionService.ts';
import { hasRecentStepUpAuth } from '../../services/vaultService.ts';
import { listRegisteredTools } from '../../tools/toolRegistry.ts';
import { type AuthedRequest, rejectUnexpectedKeys, type RouterContext } from './common.ts';

export function createGatewayRoutes(ctx: RouterContext): express.Router {
  const router = express.Router();
  const { db, checkRateLimit, requireOwner, requireRoles, requireSensitiveMfa } = ctx;

  // ── Runtime Security Gateway (Single Mandatory Execution Path) ────────────
  // Strictly authenticates the calling agent from its credential/token; never trusts body agent_id/owner_id.
  const handleAgentGatewayInvoke = async (req: Request, res: Response) => {
    const agentAuth = req.headers.authorization || String(req.headers['x-agent-key'] ?? '');
    const verified = verifyAgentCredentialOrToken(db, String(agentAuth));
    if (!verified.ok) {
      res.status(401).json({
        status: verified.reason_code === 'AGENT_REVOKED' ? 'REVOKED' : 'BLOCKED',
        reason_code: verified.reason_code,
        message: verified.message,
      });
      return;
    }

    if (!checkRateLimit(`agent:${verified.agent.id}`, 120, 60_000)) {
      res.status(429).json({
        status: 'BLOCKED',
        reason_code: 'RATE_LIMIT_EXCEEDED',
        message: 'Agent rate limit exceeded.',
      });
      return;
    }

    const body = (req.body ?? {}) as Record<string, unknown>;
    if (
      (typeof body.agent_id === 'string' && body.agent_id !== verified.agent.id) ||
      (typeof body.owner_id === 'string' && body.owner_id !== verified.agent.owner_user_id)
    ) {
      res.status(403).json({
        status: 'BLOCKED',
        reason_code: 'OWNER_MISMATCH',
        message: 'Forged agent_id or owner_id in request body rejected; credential identity is authoritative.',
      });
      return;
    }

    const gatewayRes = await invokeToolThroughGateway(db, {
      authenticated_agent_id: verified.agent.id,
      owner_user_id: verified.agent.owner_user_id,
      tool: String(body.tool ?? ''),
      action: body.action ? String(body.action) : undefined,
      resource: body.resource ? String(body.resource) : undefined,
      arguments: (body.arguments && typeof body.arguments === 'object' ? body.arguments : {}) as Record<string, unknown>,
      idempotency_key: body.idempotency_key ? String(body.idempotency_key) : undefined,
      task_scope: body.task_scope ? String(body.task_scope) : undefined,
      channel: 'REST',
    });

    const httpCode =
      gatewayRes.status === 'EXECUTED' || gatewayRes.status === 'ALLOWED'
        ? 200
        : gatewayRes.status === 'APPROVAL_REQUIRED'
          ? 202
          : gatewayRes.status === 'REVOKED'
            ? 401
            : 403;
    res.status(httpCode).json(gatewayRes);
  };

  router.post(['/v1/gateway/invoke', '/api/gateway/invoke'], handleAgentGatewayInvoke);

  // Owner-authenticated interactive simulator route for the Dashboard Workbench
  // (verifies owner owns the selected agent, then executes via the exact same RuntimeGateway)
  router.post('/v1/gateway/workbench-invoke', requireOwner, async (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agentId = String(req.body?.agent_id ?? '');
    const channel = req.body?.channel === 'MCP' ? 'MCP' : 'REST';
    const agent = getOwnerAgent(db, ownerId, agentId);
    if (!agent) {
      res.status(404).json({ error: 'AGENT_NOT_FOUND', message: 'Agent not found for authenticated owner.' });
      return;
    }

    if (!checkRateLimit(`agent:${agent.id}`, 120, 60_000)) {
      res.status(429).json({
        status: 'BLOCKED',
        reason_code: 'RATE_LIMIT_EXCEEDED',
        message: 'Agent rate limit exceeded.',
      });
      return;
    }

    if (channel === 'MCP') {
      const mcpTool = String(req.body?.tool ?? '').startsWith('agentvault.')
        ? String(req.body?.tool)
        : `agentvault.${String(req.body?.tool ?? '')}`;
      // Mint an ephemeral short-lived signed gateway JWT for the verified owner's agent
      const ephemeralJwt = signAgentToken(
        {
          sub: agent.id,
          owner_id: ownerId,
          token_version: agent.token_version,
          scopes: [],
        },
        300
      );
      const rpcRes = await handleMcpRequest(
        db,
        {
          jsonrpc: '2.0',
          id: 'workbench',
          method: 'tools/call',
          params: {
            name:
              mcpTool === 'agentvault.product_search'
                ? 'agentvault.search_products'
                : mcpTool === 'agentvault.product_compare'
                  ? 'agentvault.compare_products'
                  : mcpTool === 'agentvault.cart_add'
                    ? 'agentvault.add_to_cart'
                    : mcpTool === 'agentvault.personal_data_read'
                      ? 'agentvault.read_personal_data'
                      : mcpTool,
            arguments: (req.body?.arguments ?? {}) as Record<string, unknown>,
            idempotency_key: req.body?.idempotency_key ? String(req.body.idempotency_key) : undefined,
          },
        },
        `Bearer ${ephemeralJwt}`
      );
      const structured = (rpcRes.result as { structuredContent?: unknown } | undefined)?.structuredContent;
      if (structured) {
        res.json(structured);
        return;
      }
      res.status(401).json({
        request_id: 'mcp_auth_rejected',
        status: agent.status === 'REVOKED' ? 'REVOKED' : 'BLOCKED',
        action_status: 'BLOCKED',
        reason_code: agent.status === 'REVOKED' ? 'AGENT_REVOKED' : 'TOKEN_INVALID',
        message: (rpcRes.error as { message?: string } | undefined)?.message ?? 'MCP request rejected by gateway.',
        agent_id: agent.id,
        owner_user_id: ownerId,
        tool: String(req.body?.tool ?? ''),
        action: 'unknown',
        resource: 'unknown',
        policy_version: null,
        risk_flags: [],
        latency_ms: 0,
      });
      return;
    }

    const gatewayRes = await invokeToolThroughGateway(db, {
      authenticated_agent_id: agent.id,
      owner_user_id: ownerId,
      tool: String(req.body?.tool ?? ''),
      action: req.body?.action ? String(req.body.action) : undefined,
      resource: req.body?.resource ? String(req.body.resource) : undefined,
      arguments: (req.body?.arguments && typeof req.body.arguments === 'object' ? req.body.arguments : {}) as Record<
        string,
        unknown
      >,
      idempotency_key: req.body?.idempotency_key ? String(req.body.idempotency_key) : undefined,
      task_scope: req.body?.task_scope ? String(req.body.task_scope) : undefined,
      channel: 'REST',
    });
    res.json(gatewayRes);
  });

  // ── Approvals & Transactions ──────────────────────────────────────────────
  router.get('/v1/approvals', requireOwner, (req: AuthedRequest, res) => {
    res.json({ approvals: listOwnerApprovals(db, req.workspaceOwnerId!) });
  });

  const processApprovalDecision = async (
    req: AuthedRequest,
    res: Response,
    approvalId: string,
    decision: 'APPROVED' | 'REJECTED',
    autoExecute = true
  ) => {
    const ownerId = req.workspaceOwnerId!;
    const existing = getApprovalById(db, ownerId, approvalId);
    if (!existing) {
      res.status(404).json({ error: 'APPROVAL_NOT_FOUND', message: 'Approval request not found.' });
      return;
    }

    if (
      decision === 'APPROVED' &&
      existing.tool === 'revoke_agent' &&
      !req.owner?.is_demo &&
      !req.owner?.mfa_verified &&
      !hasRecentStepUpAuth(db, req.owner!)
    ) {
      res.status(403).json({
        error: 'STEP_UP_REQUIRED',
        message: 'Confirm your password or 2FA before approving a permanent agent revocation.',
      });
      return;
    }

    const decideRes = decideApproval(db, ownerId, approvalId, decision);
    if (!decideRes.ok) {
      res.status(400).json(decideRes);
      return;
    }

    let execRes = null;
    if (decision === 'APPROVED' && autoExecute) {
      execRes = await executeApprovedRequest(db, { owner_user_id: ownerId, approval_id: approvalId });
    }

    const resumedRun = await resumeSentinelRunAfterApproval(
      db,
      ownerId,
      approvalId,
      { decision, execution: execRes },
      { synchronous: Boolean(req.body?.synchronous) }
    );

    res.json({
      approval: getApprovalById(db, ownerId, approvalId) ?? decideRes.approval,
      execution: execRes,
      resumed_run: resumedRun,
    });
  };

  router.post(
    '/api/approvals/:id',
    requireOwner,
    requireRoles('owner', 'admin'),
    requireSensitiveMfa,
    async (req: AuthedRequest, res) => {
      const decision = String(req.body?.decision ?? '').toUpperCase();
      if (decision !== 'APPROVED' && decision !== 'REJECTED') {
        res.status(400).json({ error: 'VALIDATION_ERROR', message: "decision must be 'APPROVED' or 'REJECTED'." });
        return;
      }
      await processApprovalDecision(req, res, String(req.params.id), decision, req.body?.auto_execute !== false);
    }
  );

  router.post(
    '/v1/approvals/:id/approve',
    requireOwner,
    requireRoles('owner', 'admin'),
    requireSensitiveMfa,
    async (req: AuthedRequest, res) => {
      await processApprovalDecision(req, res, String(req.params.id), 'APPROVED', req.body?.auto_execute !== false);
    }
  );

  router.post('/v1/approvals/:id/reject', requireOwner, requireRoles('owner', 'admin'), async (req: AuthedRequest, res) => {
    await processApprovalDecision(req, res, String(req.params.id), 'REJECTED', false);
  });

  router.post(
    '/v1/approvals/:id/execute',
    requireOwner,
    requireRoles('owner', 'admin'),
    requireSensitiveMfa,
    async (req: AuthedRequest, res) => {
      const execRes = await executeApprovedRequest(db, {
        owner_user_id: req.workspaceOwnerId!,
        approval_id: String(req.params.id),
        override_amount_inr: typeof req.body?.override_amount_inr === 'number' ? req.body.override_amount_inr : undefined,
        override_merchant: req.body?.override_merchant ? String(req.body.override_merchant) : undefined,
      });
      res.status(execRes.status === 'EXECUTED' ? 200 : 403).json(execRes);
    }
  );

  router.get('/v1/tools', requireOwner, (_req, res) => {
    res.json({ tools: listRegisteredTools(db) });
  });

  router.post(
    '/v1/security/panic',
    requireOwner,
    requireRoles('owner', 'admin'),
    requireSensitiveMfa,
    (req: AuthedRequest, res) => {
      const keyErr = rejectUnexpectedKeys(req.body ?? {}, ['reason']);
      if (keyErr) {
        res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
        return;
      }
      const reason =
        typeof req.body?.reason === 'string' && req.body.reason.trim()
          ? req.body.reason.trim().slice(0, 200)
          : undefined;
      const result = triggerOwnerPanicButton(
        db,
        { ...req.owner!, auth_user_id: req.workspaceOwnerId! },
        reason
      );
      res.json(result);
    }
  );

  router.get('/v1/activity/receipts', requireOwner, (req: AuthedRequest, res) => {
    const limit = typeof req.query.limit === 'string' ? Math.min(Math.max(Number(req.query.limit) || 40, 1), 100) : 40;
    res.json({ receipts: syncAndListAgentReceipts(db, req.workspaceOwnerId!, limit) });
  });

  router.post('/v1/activity/receipts/:receiptId/undo', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const keyErr = rejectUnexpectedKeys(req.body ?? {}, []);
    if (keyErr) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
      return;
    }
    const undone = undoAgentReceipt(db, req.workspaceOwnerId!, String(req.params.receiptId));
    if (!undone.ok) {
      res.status(undone.status).json({ error: undone.error, message: undone.message });
      return;
    }
    res.json(undone);
  });

  // ── MCP JSON-RPC 2.0 Endpoint (Same Runtime Gateway) ──────────────────────
  router.post('/mcp', async (req, res) => {
    const rpc = req.body as McpJsonRpcRequest;
    const authHeader = req.headers.authorization || (req.headers['x-agent-key'] ? String(req.headers['x-agent-key']) : undefined);
    const result = await handleMcpRequest(db, rpc, authHeader);
    res.json(result);
  });

  return router;
}
