import type { DatabaseSync } from 'node:sqlite';
import { proposePlanWithModel, type ProposedPlanStep } from '../ai/geminiAdapter.ts';
import { generateId } from '../core/crypto.ts';
import type { GatewayResponse } from '../core/types.ts';
import { invokeToolThroughGateway } from './gatewayService.ts';
import { getOwnerAgent } from './identityService.ts';

export interface OrchestratorTaskRecord {
  task_id: string;
  owner_user_id: string;
  agent_id: string;
  goal: string;
  status:
    | 'PENDING'
    | 'RUNNING'
    | 'SUCCEEDED'
    | 'BLOCKED'
    | 'PARTIALLY_COMPLETED'
    | 'FAILED'
    | 'CANCELLED'
    | 'APPROVAL_REQUIRED';
  max_steps: number;
  max_tool_calls: number;
  steps_executed: number;
  tool_calls_executed: number;
  plan: ProposedPlanStep[];
  trace: GatewayResponse[];
  summary: string | null;
  created_at: string;
  updated_at: string;
}

export async function runBoundedOrchestratorTask(
  db: DatabaseSync,
  input: {
    owner_user_id: string;
    agent_id: string;
    goal: string;
    custom_steps?: ProposedPlanStep[];
    max_steps?: number;
    max_tool_calls?: number;
    use_model_planner?: boolean;
  }
): Promise<OrchestratorTaskRecord> {
  const agent = getOwnerAgent(db, input.owner_user_id, input.agent_id);
  if (!agent) {
    throw new Error('AGENT_NOT_FOUND');
  }

  const task_id = generateId('tsk');
  const max_steps = Math.min(Math.max(input.max_steps ?? 5, 1), 10);
  const max_tool_calls = Math.min(Math.max(input.max_tool_calls ?? 5, 1), 10);
  const now = new Date().toISOString();

  let planSteps: ProposedPlanStep[];
  let plannerNote = 'Custom step list';
  if (input.custom_steps && input.custom_steps.length > 0) {
    planSteps = input.custom_steps.slice(0, max_steps);
  } else if (input.use_model_planner) {
    const proposal = await proposePlanWithModel(input.goal);
    planSteps = proposal.steps.slice(0, max_steps);
    plannerNote = `${proposal.provider}: ${proposal.note}`;
  } else {
    const proposal = await proposePlanWithModel(''); // deterministic fallback when model not requested
    planSteps = proposal.steps.slice(0, max_steps);
    plannerNote = 'Deterministic bounded plan';
  }

  db.prepare(
    `INSERT INTO orchestrator_tasks (
      task_id, owner_user_id, agent_id, goal, status, max_steps, max_tool_calls,
      steps_executed, tool_calls_executed, plan_json, trace_json, summary, created_at, updated_at
    ) VALUES (?, ?, ?, ?, 'RUNNING', ?, ?, 0, 0, ?, '[]', ?, ?, ?)`
  ).run(
    task_id,
    input.owner_user_id,
    input.agent_id,
    input.goal.trim(),
    max_steps,
    max_tool_calls,
    JSON.stringify(planSteps),
    plannerNote,
    now,
    now
  );

  const trace: GatewayResponse[] = [];
  let stepsExecuted = 0;
  let toolCallsExecuted = 0;
  let finalStatus: OrchestratorTaskRecord['status'] = 'SUCCEEDED';
  let lastCreatedCartId: string | null = null;

  for (const step of planSteps) {
    // Check cancellation flag before each step
    const currentRow = db
      .prepare('SELECT status FROM orchestrator_tasks WHERE task_id = ?')
      .get(task_id) as { status: string } | undefined;
    if (currentRow?.status === 'CANCELLED') {
      finalStatus = 'CANCELLED';
      break;
    }

    if (stepsExecuted >= max_steps || toolCallsExecuted >= max_tool_calls) {
      finalStatus = trace.some((t) => t.status === 'EXECUTED') ? 'PARTIALLY_COMPLETED' : 'BLOCKED';
      break;
    }

    stepsExecuted += 1;
    toolCallsExecuted += 1;

    const effectiveArgs = { ...step.arguments };
    if (
      step.tool === 'purchase_simulated' &&
      effectiveArgs.cart_id === 'USE_LAST_CART' &&
      lastCreatedCartId
    ) {
      effectiveArgs.cart_id = lastCreatedCartId;
    }

    const res = await invokeToolThroughGateway(db, {
      authenticated_agent_id: input.agent_id,
      owner_user_id: input.owner_user_id,
      tool: step.tool,
      arguments: effectiveArgs,
      task_id,
      idempotency_key: `${task_id}_step_${stepsExecuted}`,
      channel: 'ORCHESTRATOR',
    });

    trace.push(res);

    if (
      res.status === 'EXECUTED' &&
      step.tool === 'cart_add' &&
      res.result &&
      typeof (res.result as Record<string, unknown>).cart_id === 'string'
    ) {
      lastCreatedCartId = String((res.result as Record<string, unknown>).cart_id);
    }

    if (res.status === 'APPROVAL_REQUIRED') {
      finalStatus = 'APPROVAL_REQUIRED';
      break;
    }
    if (res.status === 'BLOCKED' || res.status === 'REVOKED') {
      finalStatus = trace.some((t) => t.status === 'EXECUTED') ? 'PARTIALLY_COMPLETED' : 'BLOCKED';
      break;
    }
    if (res.status === 'FAILED') {
      finalStatus = trace.some((t) => t.status === 'EXECUTED') ? 'PARTIALLY_COMPLETED' : 'FAILED';
      break;
    }
  }

  const completedAt = new Date().toISOString();
  const summary = `${plannerNote} · Executed ${stepsExecuted}/${planSteps.length} steps -> ${finalStatus}`;
  db.prepare(
    `UPDATE orchestrator_tasks SET status = ?, steps_executed = ?, tool_calls_executed = ?, trace_json = ?, summary = ?, updated_at = ? WHERE task_id = ?`
  ).run(finalStatus, stepsExecuted, toolCallsExecuted, JSON.stringify(trace), summary, completedAt, task_id);

  return getOrchestratorTask(db, input.owner_user_id, task_id)!;
}

export function cancelOrchestratorTask(
  db: DatabaseSync,
  ownerUserId: string,
  taskId: string
): OrchestratorTaskRecord | null {
  const existing = getOrchestratorTask(db, ownerUserId, taskId);
  if (!existing) return null;
  if (existing.status === 'RUNNING' || existing.status === 'PENDING' || existing.status === 'APPROVAL_REQUIRED') {
    db.prepare(`UPDATE orchestrator_tasks SET status = 'CANCELLED', updated_at = ? WHERE task_id = ? AND owner_user_id = ?`).run(
      new Date().toISOString(),
      taskId,
      ownerUserId
    );
  }
  return getOrchestratorTask(db, ownerUserId, taskId);
}

export function getOrchestratorTask(
  db: DatabaseSync,
  ownerUserId: string,
  taskId: string
): OrchestratorTaskRecord | null {
  const r = db
    .prepare('SELECT * FROM orchestrator_tasks WHERE task_id = ? AND owner_user_id = ?')
    .get(taskId, ownerUserId) as Record<string, unknown> | undefined;
  if (!r) return null;
  return mapTaskRow(r);
}

export function listOrchestratorTasks(db: DatabaseSync, ownerUserId: string): OrchestratorTaskRecord[] {
  const rows = db
    .prepare('SELECT * FROM orchestrator_tasks WHERE owner_user_id = ? ORDER BY created_at DESC LIMIT 40')
    .all(ownerUserId) as Array<Record<string, unknown>>;
  return rows.map(mapTaskRow);
}

function mapTaskRow(r: Record<string, unknown>): OrchestratorTaskRecord {
  return {
    task_id: String(r.task_id),
    owner_user_id: String(r.owner_user_id),
    agent_id: String(r.agent_id),
    goal: String(r.goal),
    status: String(r.status) as OrchestratorTaskRecord['status'],
    max_steps: Number(r.max_steps),
    max_tool_calls: Number(r.max_tool_calls),
    steps_executed: Number(r.steps_executed),
    tool_calls_executed: Number(r.tool_calls_executed),
    plan: JSON.parse(String(r.plan_json || '[]')) as ProposedPlanStep[],
    trace: JSON.parse(String(r.trace_json || '[]')) as GatewayResponse[],
    summary: r.summary ? String(r.summary) : null,
    created_at: String(r.created_at),
    updated_at: String(r.updated_at),
  };
}
