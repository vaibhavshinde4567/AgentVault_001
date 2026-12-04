import type { DatabaseSync } from 'node:sqlite';
import { GoogleGenAI, Type } from '@google/genai';
import { getGeminiProviderStatus } from '../ai/geminiAdapter.ts';
import { generateId } from '../core/crypto.ts';
import type { PolicyEffect } from '../core/types.ts';
import { appendAuditEvent, queryAuditEvents, verifyAuditHashChain } from './auditService.ts';
import { hasRequiredRole, normalizeRole } from './authService.ts';
import {
  createDelegation,
  getAgentEffectiveScope,
  listOwnerDelegations,
  revokeAgentCascade,
} from './delegationService.ts';
import { executeApprovedRequest } from './gatewayService.ts';
import {
  getOwnerAgent,
  listOwnerAgents,
  registerAgent,
  rotateAgentCredential,
  transitionAgentStatus,
  type AgentRecord,
} from './identityService.ts';
import { acknowledgeAlert, listMonitoringAlerts } from './monitoringService.ts';
import {
  createNewPolicyVersion,
  getActivePolicyForAgent,
  listOwnerPolicies,
} from './policyService.ts';
import {
  DEMO_SCENARIO_CATALOG,
  runSentinelInvestigation,
  type DemoScenarioId,
  type SentinelInvestigationReport,
} from './sentinelService.ts';
import { simulatePolicyWhatIf } from './sentinelTools.ts';
import {
  decideApproval,
  getAgentSpendTotals,
  listOwnerApprovals,
  listOwnerCarts,
  listSpendLedger,
} from './transactionService.ts';

export type NavSectionId =
  | 'dashboard'
  | 'demo'
  | 'lab'
  | 'agents'
  | 'policies'
  | 'delegation'
  | 'transactions'
  | 'monitor'
  | 'audit'
  | 'settings';

export type DemoSubTabId = 'overview' | 'hands-on' | 'video' | 'help';

export type AssistantActionType =
  | 'PAUSE_AGENT'
  | 'ACTIVATE_AGENT'
  | 'REVOKE_AGENT'
  | 'ROTATE_CREDENTIAL'
  | 'REGISTER_AGENT'
  | 'CREATE_DELEGATION'
  | 'PUBLISH_POLICY_RULE'
  | 'APPROVE_REQUEST'
  | 'REJECT_REQUEST'
  | 'ACKNOWLEDGE_ALERT';

export interface AssistantContext {
  workspaceOwnerId: string;
  actorUserId: string;
  role: string;
  isDemo: boolean;
  mfaEnabled: boolean;
  mfaVerified: boolean;
  currentSection?: string;
}

export interface AssistantNavigationDirective {
  section: NavSectionId;
  sub_tab?: DemoSubTabId;
  start_tour?: boolean;
  label: string;
}

export interface AssistantPdfReportLink {
  agent_id: string;
  agent_name: string;
  status: string;
  filename: string;
  download_url: string;
}

export interface AssistantPendingConfirmation {
  confirmation_id: string;
  action_type: AssistantActionType;
  target_id: string | null;
  target_label: string;
  summary: string;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  requires_mfa_aal2: boolean;
  expires_at: string;
  status: 'PENDING' | 'CONFIRMED' | 'CANCELLED' | 'EXPIRED' | 'FAILED';
}

export interface AssistantInvestigationSummary {
  investigation_id: string;
  scenario_title: string;
  target_agent_id: string;
  risk_level: string;
  security_gateway_decision: string;
  reason_code: string;
  confidence_score: number;
  findings: string[];
  recommended_remediation: string[];
  audit_chain_valid: boolean;
}

export interface AssistantChatResponse {
  reply: string;
  reasoning_mode: 'gemini_assisted' | 'deterministic';
  navigation?: AssistantNavigationDirective | null;
  pdf_reports?: AssistantPdfReportLink[];
  investigation?: AssistantInvestigationSummary | null;
  pending_confirmation?: AssistantPendingConfirmation | null;
  metrics_highlights?: Array<{ label: string; value: string; tone?: 'neutral' | 'good' | 'warn' | 'bad' }>;
  suggested_prompts?: string[];
  audit_event_id?: string | null;
}

export interface PublicHelpResponse {
  reply: string;
  auth_action?: {
    type: 'navigate_auth_page' | 'launch_demo';
    auth_page?: 'sign-in' | 'create-account' | 'forgot-password';
    label: string;
  } | null;
  suggested_prompts: string[];
}

function resolveAgentMention(agents: AgentRecord[], message: string): AgentRecord | null {
  const lower = message.toLowerCase();
  // Exact ID match first
  const byId = agents.find((a) => lower.includes(a.id.toLowerCase()));
  if (byId) return byId;

  // Name match (case-insensitive)
  const byName = agents.find((a) => lower.includes(a.name.toLowerCase()));
  if (byName) return byName;

  // Friendly partial token matches
  if (lower.includes('shopping') || lower.includes('orchestrator') || lower.includes('parent')) {
    const m = agents.find((a) => a.name.toLowerCase().includes('shopping') || a.id === 'agt_shopping_parent');
    if (m) return m;
  }
  if (lower.includes('research')) {
    const m = agents.find((a) => a.name.toLowerCase().includes('research') || a.id === 'agt_product_research');
    if (m) return m;
  }
  if (lower.includes('price') || lower.includes('compare')) {
    const m = agents.find((a) => a.name.toLowerCase().includes('compare') || a.id === 'agt_price_compare');
    if (m) return m;
  }
  return null;
}

function detectNavigationRequest(message: string): AssistantNavigationDirective | null {
  const lower = message.toLowerCase().trim();
  const isDataQuery =
    /\b(search|find|analyze|analyse|query|summarize|summarise|check|list|pending|open alerts|blocked|history|report|pdf|what|how many|status of)\b/.test(
      lower
    );
  const hasExplicitNavVerb =
    /\b(go to|navigate|switch to|take me|visit|jump to)\b/.test(lower) ||
    (!isDataQuery && /\b(open|launch|show me)\b/.test(lower)) ||
    lower === 'dashboard' ||
    lower === 'demo' ||
    lower === 'demo center' ||
    lower === 'audit' ||
    lower === 'settings';

  if (!hasExplicitNavVerb) return null;

  if (lower.includes('tour') || lower.includes('walkthrough')) {
    return { section: 'demo', sub_tab: 'overview', start_tour: true, label: 'Start Guided Product Tour' };
  }
  if (lower.includes('video')) {
    return { section: 'demo', sub_tab: 'video', label: 'Demo Center — Video Walkthrough' };
  }
  if (lower.includes('help') || lower.includes('doc') || lower.includes('quick start')) {
    return { section: 'demo', sub_tab: 'help', label: 'Demo Center — Documentation & Help' };
  }
  if (lower.includes('hands-on') || lower.includes('hands on') || lower.includes('scenario')) {
    return { section: 'demo', sub_tab: 'hands-on', label: 'Demo Center — Hands-On Scenarios' };
  }
  if (lower.includes('demo')) {
    return { section: 'demo', sub_tab: 'overview', label: 'Demo Center' };
  }
  if (lower.includes('lab') || lower.includes('security lab')) {
    return { section: 'lab', label: 'Live Security Lab' };
  }
  if (lower.includes('delegat')) {
    return { section: 'delegation', label: 'Delegation Firewall' };
  }
  if (lower.includes('polic') || lower.includes('permission')) {
    return { section: 'policies', label: 'Permission Centre' };
  }
  if (lower.includes('transact') || lower.includes('spend') || lower.includes('ledger') || lower.includes('approval')) {
    return { section: 'transactions', label: 'Transaction Security' };
  }
  if (lower.includes('monitor') || lower.includes('alert') || lower.includes('orchestrator')) {
    return { section: 'monitor', label: 'Runtime Monitor' };
  }
  if (lower.includes('audit') || lower.includes('hash chain') || lower.includes('log')) {
    return { section: 'audit', label: 'Audit Centre' };
  }
  if (lower.includes('setting') || lower.includes('mfa') || lower.includes('role') || lower.includes('session')) {
    return { section: 'settings', label: 'Settings & Access Control' };
  }
  if (lower.includes('agent') && !lower.includes('report') && !lower.includes('pdf')) {
    return { section: 'agents', label: 'Agent Management' };
  }
  if (lower.includes('dashboard') || lower.includes('overview') || lower.includes('home')) {
    return { section: 'dashboard', label: 'Dashboard Overview' };
  }
  return null;
}

function createPendingConfirmation(
  db: DatabaseSync,
  ctx: AssistantContext,
  input: {
    action_type: AssistantActionType;
    target_id: string | null;
    target_label: string;
    payload: Record<string, unknown>;
    summary: string;
    risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
    requires_mfa_aal2: boolean;
  }
): AssistantPendingConfirmation {
  const confirmationId = generateId('conf');
  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 10 * 60_000).toISOString();

  db.prepare(
    `INSERT INTO assistant_confirmations (
      confirmation_id, owner_user_id, actor_user_id, action_type, target_id,
      payload_json, summary, risk_level, requires_mfa_aal2, status, expires_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)`
  ).run(
    confirmationId,
    ctx.workspaceOwnerId,
    ctx.actorUserId,
    input.action_type,
    input.target_id,
    JSON.stringify(input.payload),
    input.summary,
    input.risk_level,
    input.requires_mfa_aal2 ? 1 : 0,
    expiresAt,
    now
  );

  return {
    confirmation_id: confirmationId,
    action_type: input.action_type,
    target_id: input.target_id,
    target_label: input.target_label,
    summary: input.summary,
    risk_level: input.risk_level,
    requires_mfa_aal2: input.requires_mfa_aal2,
    expires_at: expiresAt,
    status: 'PENDING',
  };
}

function buildAuditRecordSummary(
  db: DatabaseSync,
  ctx: AssistantContext,
  action: string,
  resource: string,
  decision: string,
  reasonCode: string,
  summary: string
): string {
  const evt = appendAuditEvent(db, {
    request_id: generateId('req'),
    owner_user_id: ctx.workspaceOwnerId,
    actor: ctx.actorUserId,
    parent_chain: [],
    tool: 'global_sentinel_assistant',
    action,
    resource,
    decision,
    reason_code: reasonCode,
    execution_status: decision === 'BLOCKED' ? 'BLOCKED' : 'SUCCEEDED',
    policy_version: null,
    channel: 'REST',
    result_summary: summary,
  });
  return evt.event_id;
}

async function synthesizeOptionalGeminiInsight(
  userQuery: string,
  factualSummary: string
): Promise<{ text: string; usedGemini: boolean }> {
  const gemStatus = getGeminiProviderStatus();
  if (!gemStatus.configured || !process.env.GEMINI_API_KEY?.trim()) {
    return { text: factualSummary, usedGemini: false };
  }

  let timer: NodeJS.Timeout | undefined;
  try {
    const ai = new GoogleGenAI({
      apiKey: process.env.GEMINI_API_KEY.trim(),
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });
    const call = ai.models.generateContent({
      model: gemStatus.model,
      contents: `User question: "${userQuery.slice(0, 400)}"\n\nVerified AgentVault Backend Telemetry:\n${factualSummary.slice(0, 2600)}\n\nRewrite this as a crisp, accurate 2-4 sentence security response citing exact IDs/numbers from the telemetry above without inventing any data.`,
      config: {
        systemInstruction:
          'You are the Global Sentinel Assistant for AgentVault. Summarize ONLY the verified backend telemetry provided. Never fabricate IDs, policies, credentials, or claim authority to bypass the Security Gateway.',
      },
    });
    const res = await Promise.race([
      call,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('timeout')), 6000);
      }),
    ]);
    const txt = res.text?.trim();
    if (txt && txt.length > 12) {
      return { text: txt, usedGemini: true };
    }
  } catch {
    // Clean deterministic fallback
  } finally {
    if (timer) clearTimeout(timer);
  }
  return { text: factualSummary, usedGemini: false };
}

async function extractStructuredActionWithGemini(
  userQuery: string,
  agentNamesAndIds: string
): Promise<{
  intent: string;
  agent_hint?: string;
  secondary_agent_hint?: string;
  scopes?: string[];
  new_agent_name?: string;
  new_agent_purpose?: string;
  resource?: string;
  action?: string;
  effect?: string;
} | null> {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) return null;

  let timer: NodeJS.Timeout | undefined;
  try {
    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });
    const call = ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: `Known workspace agents: ${agentNamesAndIds}\nUser message: "${userQuery.slice(0, 400)}"\nClassify into one intent: navigate, pdf_report, investigate, pause_agent, activate_agent, revoke_agent, rotate_key, register_agent, create_delegation, publish_policy_rule, approve_request, reject_request, acknowledge_alert, what_if_policy, or analyze_search.`,
      config: {
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            intent: { type: Type.STRING },
            agent_hint: { type: Type.STRING },
            secondary_agent_hint: { type: Type.STRING },
            scopes: { type: Type.ARRAY, items: { type: Type.STRING } },
            new_agent_name: { type: Type.STRING },
            new_agent_purpose: { type: Type.STRING },
            resource: { type: Type.STRING },
            action: { type: Type.STRING },
            effect: { type: Type.STRING },
          },
          required: ['intent'],
        },
      },
    });
    const res = await Promise.race([
      call,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('timeout')), 4500);
      }),
    ]);
    return JSON.parse((res.text ?? '{}').trim()) as {
      intent: string;
      agent_hint?: string;
      secondary_agent_hint?: string;
      scopes?: string[];
      new_agent_name?: string;
      new_agent_purpose?: string;
      resource?: string;
      action?: string;
      effect?: string;
    };
  } catch {
    return null;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export function runPublicAssistantHelp(message: string): PublicHelpResponse {
  const lower = message.toLowerCase().trim();

  if (lower.includes('launch demo') || lower.includes('open demo') || lower.includes('try demo')) {
    return {
      reply:
        'You can explore the live Demo Workspace and interactive security scenarios right away. Click Launch Demo below to sign into the isolated demo workspace and open the Demo Center.',
      auth_action: { type: 'launch_demo', label: 'Launch Demo Workspace' },
      suggested_prompts: ['How does AgentVault work?', 'How do I sign in with Email OTP?'],
    };
  }

  if (lower.includes('create account') || lower.includes('register') || lower.includes('sign up')) {
    return {
      reply:
        'To create a private organization workspace, switch to Create an account on the login card and enter your name, email address, and password.',
      auth_action: { type: 'navigate_auth_page', auth_page: 'create-account', label: 'Open Create Account' },
      suggested_prompts: ['How does Email OTP work?', 'Launch Demo Workspace'],
    };
  }

  if (lower.includes('forgot') || lower.includes('reset password') || lower.includes('recovery')) {
    return {
      reply:
        'Use Forgot password? on the Sign In screen to send a password reset link or recover access using a saved MFA recovery code.',
      auth_action: { type: 'navigate_auth_page', auth_page: 'forgot-password', label: 'Open Password Reset' },
      suggested_prompts: ['How do I sign in with Email OTP?', 'What is Sentinel?'],
    };
  }

  if (lower.includes('otp') || lower.includes('email') || lower.includes('sign in') || lower.includes('login')) {
    return {
      reply:
        'On the Sign In screen, select the Email OTP tab to receive a 6-digit one-time verification code via email, or use Email & Password / Continue with Google. Need to inspect workspace agents or download PDF reports? Sign in or click Launch Demo first.',
      auth_action: { type: 'navigate_auth_page', auth_page: 'sign-in', label: 'Go to Sign In' },
      suggested_prompts: ['Launch Demo Workspace', 'What does Sentinel vs Security Gateway do?'],
    };
  }

  return {
    reply:
      'I am the Global Sentinel Assistant. Before signing in, I can guide you through Email OTP login, account creation, or AgentVault security concepts (Sentinel investigates threats while the deterministic Security Gateway enforces policies, spending caps, and delegation rules). Sign in or launch the Demo Workspace to query agents, run investigations, and download agent PDF reports.',
    auth_action: { type: 'launch_demo', label: 'Launch Demo Workspace' },
    suggested_prompts: [
      'How do I sign in with Email OTP?',
      'Open Create Account',
      'Launch Demo Workspace',
    ],
  };
}

export async function processAssistantChat(
  db: DatabaseSync,
  ctx: AssistantContext,
  input: { message: string }
): Promise<AssistantChatResponse> {
  const rawMessage = String(input.message ?? '').trim().slice(0, 800);
  if (!rawMessage) {
    return {
      reply: 'Ask me to navigate AgentVault, analyze agents or alerts, run a Sentinel investigation, download an agent PDF report, or perform a governed action.',
      reasoning_mode: 'deterministic',
      suggested_prompts: [
        'Summarize security posture',
        'Download PDF report for ShoppingOrchestrator',
        'Investigate prompt injection on ShoppingOrchestrator',
        'Go to Audit Centre',
      ],
    };
  }

  const lower = rawMessage.toLowerCase();
  const agents = listOwnerAgents(db, ctx.workspaceOwnerId);
  const matchedAgent = resolveAgentMention(agents, rawMessage);
  const roleNormalized = normalizeRole(ctx.role);
  const isAdminOrOwner = hasRequiredRole(roleNormalized, ['owner', 'admin']);

  // 1. Direct PDF / Agent History Report Request
  const wantsPdf =
    lower.includes('pdf') ||
    /\b(download|export|generate|get|give|create)\b.*\b(report|history)\b/.test(lower) ||
    /\b(report|history)\b.*\b(download|export|agent|pdf)\b/.test(lower) ||
    (Boolean(matchedAgent) && lower.includes('history'));

  if (wantsPdf) {
    if (agents.length === 0) {
      const evtId = buildAuditRecordSummary(
        db,
        ctx,
        'assistant_pdf_lookup',
        ctx.workspaceOwnerId,
        'ALLOWED',
        'POLICY_ALLOWED',
        'Assistant PDF lookup found 0 agents in workspace.'
      );
      return {
        reply: 'No agents are registered in your workspace yet. Register an agent first, then ask me to generate and download its security PDF report.',
        reasoning_mode: 'deterministic',
        navigation: { section: 'agents', label: 'Open Agent Management' },
        audit_event_id: evtId,
        suggested_prompts: ['Go to Agent Management', 'Summarize security posture'],
      };
    }

    const targets =
      matchedAgent && !lower.includes('all agent')
        ? [matchedAgent]
        : agents.slice(0, 6);

    const pdfReports: AssistantPdfReportLink[] = targets.map((a) => {
      const safeName = a.name.replace(/[^a-zA-Z0-9_-]+/g, '_').replace(/^_+|_+$/g, '') || a.id;
      return {
        agent_id: a.id,
        agent_name: a.name,
        status: a.status,
        filename: `agentvault-report-${safeName}.pdf`,
        download_url: `/v1/assistant/agents/${encodeURIComponent(a.id)}/report.pdf`,
      };
    });

    const evtId = buildAuditRecordSummary(
      db,
      ctx,
      'assistant_pdf_lookup',
      targets.map((t) => t.id).join(','),
      'EXECUTED',
      'POLICY_ALLOWED',
      `Prepared PDF security report link(s) for ${targets.map((t) => t.name).join(', ')}.`
    );

    const summaryText =
      targets.length === 1
        ? `Prepared the Security & Governance PDF report for ${targets[0].name} (${targets[0].id}, status ${targets[0].status}). It includes lifecycle identity, masked credential hygiene, effective delegation scope, active default-deny policy rules, spend ledger totals, alerts, audit history, and Sentinel findings. Click Download PDF below.`
        : `Prepared PDF Security & Governance reports for ${targets.length} workspace agent(s): ${targets.map((t) => `${t.name} (${t.status})`).join(', ')}. Click any Download PDF button below.`;

    return {
      reply: summaryText,
      reasoning_mode: 'deterministic',
      pdf_reports: pdfReports,
      audit_event_id: evtId,
      suggested_prompts: [
        'Summarize security posture',
        `Investigate ${targets[0].name}`,
        'Verify audit hash chain',
      ],
    };
  }

  // 2. Navigation Check (explicit navigation commands)
  const navDirective = detectNavigationRequest(rawMessage);
  if (navDirective && !lower.includes('investigat') && !lower.includes('verify') && !lower.includes('pause') && !lower.includes('revoke')) {
    const evtId = buildAuditRecordSummary(
      db,
      ctx,
      'assistant_navigate',
      navDirective.section,
      'EXECUTED',
      'POLICY_ALLOWED',
      `Navigated via assistant to ${navDirective.label}.`
    );
    return {
      reply: `Navigating to ${navDirective.label}.`,
      reasoning_mode: 'deterministic',
      navigation: navDirective,
      audit_event_id: evtId,
      suggested_prompts: [
        'Summarize security posture',
        'Download PDF report for ShoppingOrchestrator',
      ],
    };
  }

  // Optional Gemini structured intent helper for ambiguous natural language
  const agentListStr = agents.map((a) => `${a.name} (${a.id}, ${a.status})`).join('; ');
  const aiHint = await extractStructuredActionWithGemini(rawMessage, agentListStr);

  // 3. Controlled Mutating / Sensitive Actions (ALWAYS RBAC-checked + Confirm-gated!)
  const queueSensitiveAction = (
    actionType: AssistantActionType,
    targetId: string | null,
    targetLabel: string,
    payload: Record<string, unknown>,
    summary: string,
    riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL',
    requiresMfaAal2: boolean
  ): AssistantChatResponse => {
    if (!isAdminOrOwner) {
      const evtId = buildAuditRecordSummary(
        db,
        ctx,
        'assistant_action_denied',
        targetId ?? actionType,
        'BLOCKED',
        'FORBIDDEN_ROLE',
        `Denied ${actionType} requested by read-only member (${ctx.actorUserId}).`
      );
      return {
        reply: `Access denied: your workspace role is '${roleNormalized}'. Only workspace owners or admins can authorize '${actionType}'.`,
        reasoning_mode: 'deterministic',
        audit_event_id: evtId,
        suggested_prompts: ['Summarize security posture', 'Download PDF report for ShoppingOrchestrator'],
      };
    }

    const pending = createPendingConfirmation(db, ctx, {
      action_type: actionType,
      target_id: targetId,
      target_label: targetLabel,
      payload,
      summary,
      risk_level: riskLevel,
      requires_mfa_aal2: requiresMfaAal2,
    });

    const evtId = buildAuditRecordSummary(
      db,
      ctx,
      'assistant_confirmation_requested',
      targetId ?? actionType,
      'APPROVAL_REQUIRED',
      'CONFIRMATION_REQUIRED',
      `Queued ${actionType} confirmation ${pending.confirmation_id}: ${summary}`
    );

    return {
      reply: `Confirmation required before executing ${actionType}. Review the action details below and click Confirm & Execute to proceed${requiresMfaAal2 && ctx.mfaEnabled && !ctx.mfaVerified ? ' (MFA verification required)' : ''}.`,
      reasoning_mode: aiHint ? 'gemini_assisted' : 'deterministic',
      pending_confirmation: pending,
      audit_event_id: evtId,
    };
  };

  // 3a. Kill Switch / Revoke Agent
  if (
    /\b(revoke|kill switch|killswitch|terminate)\b/.test(lower) ||
    aiHint?.intent === 'revoke_agent'
  ) {
    const target = matchedAgent ?? (aiHint?.agent_hint ? resolveAgentMention(agents, aiHint.agent_hint) : null);
    if (!target) {
      return {
        reply: `Specify which agent to revoke (${agents.map((a) => `${a.name} / ${a.id}`).join(', ') || 'none available'}).`,
        reasoning_mode: 'deterministic',
      };
    }
    if (target.status === 'REVOKED') {
      return {
        reply: `Agent ${target.name} (${target.id}) is already REVOKED.`,
        reasoning_mode: 'deterministic',
      };
    }
    return queueSensitiveAction(
      'REVOKE_AGENT',
      target.id,
      `${target.name} (${target.id})`,
      { agent_id: target.id, reason: `Revoked via Global Sentinel Assistant by ${ctx.actorUserId}` },
      `Permanently revoke ${target.name} (${target.id}), invalidate all credentials and token versions, and cascade revocation to dependent child delegations.`,
      'CRITICAL',
      true
    );
  }

  // 3b. Pause / Suspend Agent
  if (/\b(pause|suspend|disable agent)\b/.test(lower) || aiHint?.intent === 'pause_agent') {
    const target = matchedAgent ?? (aiHint?.agent_hint ? resolveAgentMention(agents, aiHint.agent_hint) : null);
    if (!target) {
      return {
        reply: `Specify which active agent to pause (${agents.filter((a) => a.status === 'ACTIVE').map((a) => a.name).join(', ') || 'none'}).`,
        reasoning_mode: 'deterministic',
      };
    }
    if (target.status !== 'ACTIVE') {
      return {
        reply: `Agent ${target.name} (${target.id}) cannot be paused because its current status is ${target.status}.`,
        reasoning_mode: 'deterministic',
      };
    }
    return queueSensitiveAction(
      'PAUSE_AGENT',
      target.id,
      `${target.name} (${target.id})`,
      { agent_id: target.id, status: 'SUSPENDED' },
      `Suspend agent ${target.name} (${target.id}) and increment token_version to invalidate existing gateway tokens.`,
      'HIGH',
      false
    );
  }

  // 3c. Activate / Resume Agent
  if (/\b(activate|resume|unpause|enable agent)\b/.test(lower) || aiHint?.intent === 'activate_agent') {
    const target = matchedAgent ?? (aiHint?.agent_hint ? resolveAgentMention(agents, aiHint.agent_hint) : null);
    if (!target) {
      return {
        reply: `Specify which suspended agent to activate (${agents.filter((a) => a.status === 'SUSPENDED').map((a) => a.name).join(', ') || 'none suspended'}).`,
        reasoning_mode: 'deterministic',
      };
    }
    if (target.status === 'REVOKED') {
      return {
        reply: `Agent ${target.name} (${target.id}) is permanently REVOKED and cannot be reactivated.`,
        reasoning_mode: 'deterministic',
      };
    }
    if (target.status === 'ACTIVE') {
      return {
        reply: `Agent ${target.name} (${target.id}) is already ACTIVE.`,
        reasoning_mode: 'deterministic',
      };
    }
    return queueSensitiveAction(
      'ACTIVATE_AGENT',
      target.id,
      `${target.name} (${target.id})`,
      { agent_id: target.id, status: 'ACTIVE' },
      `Reactivate suspended agent ${target.name} (${target.id}) so it can exchange credentials within its active policy bounds.`,
      'MEDIUM',
      false
    );
  }

  // 3d. Rotate Agent Credential
  if (/\b(rotate)\b.*\b(key|credential|secret|token)\b/.test(lower) || aiHint?.intent === 'rotate_key') {
    const target = matchedAgent ?? (aiHint?.agent_hint ? resolveAgentMention(agents, aiHint.agent_hint) : null);
    if (!target) {
      return {
        reply: `Specify which agent credential to rotate (${agents.map((a) => a.name).join(', ')}).`,
        reasoning_mode: 'deterministic',
      };
    }
    if (target.status === 'REVOKED') {
      return {
        reply: `Cannot rotate credentials for REVOKED agent ${target.name} (${target.id}).`,
        reasoning_mode: 'deterministic',
      };
    }
    return queueSensitiveAction(
      'ROTATE_CREDENTIAL',
      target.id,
      `${target.name} (${target.id})`,
      { agent_id: target.id },
      `Rotate API key for ${target.name} (${target.id}), invalidating all previous keys and issuing a one-time secret.`,
      'HIGH',
      true
    );
  }

  // 3e. Register New Agent
  if (
    /\b(create|register|add)\b.*\bagent\b/.test(lower) ||
    aiHint?.intent === 'register_agent'
  ) {
    const nameMatch =
      rawMessage.match(/\bagent\s+(?:named\s+|called\s+)?([A-Za-z][A-Za-z0-9_-]{2,40})/i) ??
      null;
    const purposeMatch = rawMessage.match(/\bpurpose[:\s]+(.+)$/i);
    const agentName = aiHint?.new_agent_name?.trim() || nameMatch?.[1]?.trim() || '';
    const purpose =
      aiHint?.new_agent_purpose?.trim() ||
      purposeMatch?.[1]?.trim() ||
      `Controlled workspace agent registered via Global Sentinel Assistant`;

    if (!agentName || /^(new|an|a|the)$/i.test(agentName)) {
      return {
        reply: 'Provide a name to register a new agent, for example: "Register agent InventoryAuditor purpose Read-only catalogue verification".',
        reasoning_mode: 'deterministic',
      };
    }

    return queueSensitiveAction(
      'REGISTER_AGENT',
      null,
      agentName,
      {
        name: agentName,
        purpose,
        parent_agent_id: matchedAgent?.id ?? null,
        ttl_hours: 720,
      },
      `Register new agent '${agentName}' with a strict default-deny baseline policy${matchedAgent ? ` under parent ${matchedAgent.name}` : ''}.`,
      'MEDIUM',
      false
    );
  }

  // 3f. Create Delegation
  if (
    (/\b(delegate|create delegation|grant delegation)\b/.test(lower) || aiHint?.intent === 'create_delegation') &&
    !lower.includes('how') &&
    !lower.includes('show') &&
    !lower.includes('list') &&
    !lower.includes('inspect') &&
    !lower.includes('what if')
  ) {
    const scopeMatches = rawMessage.match(/\b[a-z]+:[a-z]+\b/g) ?? aiHint?.scopes ?? [];
    const fromTo = rawMessage.match(/\bfrom\s+([A-Za-z0-9_-]+)\s+to\s+([A-Za-z0-9_-]+)/i);
    const parent = fromTo ? resolveAgentMention(agents, fromTo[1]) : agents.find((a) => !a.parent_agent_id) ?? null;
    const child = fromTo ? resolveAgentMention(agents, fromTo[2]) : agents.find((a) => a.parent_agent_id !== null && a.id !== parent?.id) ?? null;

    if (!parent || !child || scopeMatches.length === 0) {
      return {
        reply: 'To create a delegation, specify parent, child, and scopes — e.g.: "Delegate catalog:read from ShoppingOrchestrator to ProductResearch". Note: the Delegation Firewall blocks any privilege escalation.',
        reasoning_mode: 'deterministic',
        navigation: { section: 'delegation', label: 'Open Delegation Firewall' },
      };
    }

    return queueSensitiveAction(
      'CREATE_DELEGATION',
      child.id,
      `${parent.name} -> ${child.name}`,
      {
        parent_agent_id: parent.id,
        child_agent_id: child.id,
        requested_scopes: scopeMatches,
        purpose: `Assistant-proposed delegation [${scopeMatches.join(', ')}]`,
        ttl_hours: 24,
      },
      `Submit delegation [${scopeMatches.join(', ')}] from ${parent.name} to ${child.name} through the Delegation Firewall (privilege escalation will be blocked deterministically).`,
      'HIGH',
      false
    );
  }

  // 3g. Publish Policy Rule (with What-If note + strict no-wildcard check)
  if (
    (/\b(add|publish|update|create)\b.*\b(policy|rule)\b/.test(lower) || aiHint?.intent === 'publish_policy_rule') &&
    !lower.includes('what if') &&
    !lower.includes('simulate') &&
    !lower.includes('show')
  ) {
    const scopePair = rawMessage.match(/\b([a-z*]+):([a-z*]+)\b/i);
    const resource = aiHint?.resource || scopePair?.[1];
    const action = aiHint?.action || scopePair?.[2];
    const effectRaw = lower.includes('deny') ? 'DENY' : lower.includes('approval') ? 'APPROVAL_REQUIRED' : 'ALLOW';

    if (!matchedAgent || !resource || !action) {
      return {
        reply: 'Specify the target agent, effect, and exact resource:action scope — e.g.: "Add policy rule DENY email:read for ProductResearch". Wildcards (*) are rejected.',
        reasoning_mode: 'deterministic',
        navigation: { section: 'policies', label: 'Open Permission Centre' },
      };
    }
    if (resource.includes('*') || action.includes('*')) {
      const evtId = buildAuditRecordSummary(
        db,
        ctx,
        'assistant_policy_rejected',
        matchedAgent.id,
        'BLOCKED',
        'WILDCARD_POLICY_REJECTED',
        `Rejected wildcard policy proposal '${resource}:${action}' for ${matchedAgent.name}.`
      );
      return {
        reply: `Policy proposal rejected: wildcard scopes (${resource}:${action}) violate AgentVault's least-privilege default-deny enforcement.`,
        reasoning_mode: 'deterministic',
        audit_event_id: evtId,
      };
    }

    return queueSensitiveAction(
      'PUBLISH_POLICY_RULE',
      matchedAgent.id,
      `${matchedAgent.name} (${resource}:${action})`,
      {
        subject_agent_id: matchedAgent.id,
        effect: effectRaw,
        resource: resource.toLowerCase(),
        action: action.toLowerCase(),
      },
      `Publish a new policy version for ${matchedAgent.name} adding rule: ${effectRaw} ${resource.toLowerCase()}:${action.toLowerCase()}.`,
      'HIGH',
      true
    );
  }

  // 3h. Approve or Reject Transaction Approval
  if (
    (/\b(approve|reject|deny approval)\b/.test(lower) ||
      aiHint?.intent === 'approve_request' ||
      aiHint?.intent === 'reject_request') &&
    !lower.includes('show') &&
    !lower.includes('list') &&
    !lower.includes('how')
  ) {
    const approvals = listOwnerApprovals(db, ctx.workspaceOwnerId);
    const idMatch = rawMessage.match(/\bapr_[a-zA-Z0-9_-]+\b/);
    const pendingList = approvals.filter((a) => a.decision === 'PENDING');
    const targetApproval = idMatch
      ? approvals.find((a) => a.id === idMatch[0])
      : pendingList[0];

    if (!targetApproval) {
      return {
        reply: 'There are no matching PENDING approval requests in your workspace right now.',
        reasoning_mode: 'deterministic',
        navigation: { section: 'transactions', label: 'Open Transaction Security' },
      };
    }
    if (targetApproval.decision !== 'PENDING') {
      return {
        reply: `Approval ${targetApproval.id} is already in state ${targetApproval.decision}.`,
        reasoning_mode: 'deterministic',
      };
    }
    const isReject = lower.includes('reject') || lower.includes('deny') || aiHint?.intent === 'reject_request';
    return queueSensitiveAction(
      isReject ? 'REJECT_REQUEST' : 'APPROVE_REQUEST',
      targetApproval.id,
      `${targetApproval.id} (INR ${targetApproval.amount_inr})`,
      { approval_id: targetApproval.id, auto_execute: !isReject },
      isReject
        ? `Reject pending approval ${targetApproval.id} (${targetApproval.tool}, INR ${targetApproval.amount_inr} at ${targetApproval.merchant ?? 'N/A'}).`
        : `Approve and execute pending transaction ${targetApproval.id} (${targetApproval.tool}, INR ${targetApproval.amount_inr} at ${targetApproval.merchant ?? 'N/A'}) via post-approval gateway revalidation.`,
      isReject ? 'MEDIUM' : 'HIGH',
      !isReject
    );
  }

  // 3i. Acknowledge Alert
  if (/\backnowledge\b.*\balert\b/.test(lower) || aiHint?.intent === 'acknowledge_alert') {
    const alerts = listMonitoringAlerts(db, ctx.workspaceOwnerId);
    const idMatch = rawMessage.match(/\balrt_[a-zA-Z0-9_-]+\b/);
    const targetAlert = idMatch ? alerts.find((a) => a.id === idMatch[0]) : alerts.find((a) => !a.acknowledged);
    if (!targetAlert) {
      return {
        reply: 'There are no unacknowledged alerts in your workspace.',
        reasoning_mode: 'deterministic',
      };
    }
    return queueSensitiveAction(
      'ACKNOWLEDGE_ALERT',
      targetAlert.id,
      `${targetAlert.id} [${targetAlert.severity}]`,
      { alert_id: targetAlert.id },
      `Acknowledge monitoring alert ${targetAlert.id} (${targetAlert.severity} ${targetAlert.alert_type}): "${targetAlert.message}".`,
      'LOW',
      false
    );
  }

  // 4. Launch Real Sentinel Investigation
  if (
    /\b(investigate|launch investigation|run sentinel|scan|check threat|prompt injection)\b/.test(lower) ||
    aiHint?.intent === 'investigate'
  ) {
    let matchedScenario: DemoScenarioId | undefined;
    for (const s of DEMO_SCENARIO_CATALOG) {
      if (
        lower.includes(s.id.replace(/_/g, ' ')) ||
        lower.includes(s.title.toLowerCase()) ||
        (s.id === 'prompt_injection_attempt' && lower.includes('injection')) ||
        (s.id === 'delegation_privilege_escalation' && lower.includes('escalat')) ||
        (s.id === 'spending_limit_violation' && lower.includes('spending limit')) ||
        (s.id === 'revoked_credential' && lower.includes('revoked credential')) ||
        (s.id === 'expired_credential' && lower.includes('expired credential')) ||
        (s.id === 'suspicious_agent_behaviour' && lower.includes('suspicious')) ||
        (s.id === 'duplicate_transaction' && lower.includes('duplicate'))
      ) {
        matchedScenario = s.id;
        break;
      }
    }

    const report: SentinelInvestigationReport = await runSentinelInvestigation(db, {
      owner_user_id: ctx.workspaceOwnerId,
      is_demo: ctx.isDemo,
      scenario_id: matchedScenario,
      prompt: rawMessage,
      target_agent_id: matchedAgent?.id,
      owner_role: ctx.role,
      owner_mfa_verified: ctx.mfaVerified,
    });

    const evtId = buildAuditRecordSummary(
      db,
      ctx,
      'assistant_launch_investigation',
      report.target_agent_id,
      'EXECUTED',
      report.reason_code,
      `Launched Sentinel investigation ${report.investigation_id} on ${report.target_agent_id}: risk=${report.risk_level}, gateway=${report.security_gateway_decision}.`
    );

    const invSummary: AssistantInvestigationSummary = {
      investigation_id: report.investigation_id,
      scenario_title: report.scenario_title,
      target_agent_id: report.target_agent_id,
      risk_level: report.risk_level,
      security_gateway_decision: report.security_gateway_decision,
      reason_code: report.reason_code,
      confidence_score: report.confidence.score,
      findings: report.findings.slice(0, 4),
      recommended_remediation: report.recommended_remediation.slice(0, 3),
      audit_chain_valid: report.audit_chain_valid,
    };

    const factualReply = `Sentinel investigation ${report.investigation_id} completed for ${report.target_agent_id}: Risk Level ${report.risk_level}, Gateway Decision ${report.security_gateway_decision} (${report.reason_code}), Confidence ${report.confidence.score}%. ${report.findings[0] ?? ''}`;
    const synthesized = await synthesizeOptionalGeminiInsight(rawMessage, factualReply);

    return {
      reply: synthesized.text,
      reasoning_mode: synthesized.usedGemini ? 'gemini_assisted' : 'deterministic',
      investigation: invSummary,
      pdf_reports: getOwnerAgent(db, ctx.workspaceOwnerId, report.target_agent_id)
        ? [
            {
              agent_id: report.target_agent_id,
              agent_name:
                agents.find((a) => a.id === report.target_agent_id)?.name ?? report.target_agent_id,
              status:
                agents.find((a) => a.id === report.target_agent_id)?.status ?? 'ACTIVE',
              filename: `agentvault-report-${report.target_agent_id}.pdf`,
              download_url: `/v1/assistant/agents/${encodeURIComponent(report.target_agent_id)}/report.pdf`,
            },
          ]
        : undefined,
      audit_event_id: evtId,
      suggested_prompts: [
        `Download PDF report for ${report.target_agent_id}`,
        'Go to Runtime Monitor',
        'Verify audit hash chain',
      ],
    };
  }

  // 5. Read-Only Policy What-If Simulation
  if (lower.includes('what if') || lower.includes('simulate')) {
    const target = matchedAgent ?? agents[0];
    if (!target) {
      return { reply: 'No agents exist in this workspace to simulate policies against.', reasoning_mode: 'deterministic' };
    }
    const scopeMatch = rawMessage.match(/\b([a-z]+:[a-z]+)\b/i);
    const sim = simulatePolicyWhatIf(db, {
      owner_user_id: ctx.workspaceOwnerId,
      agent_id: target.id,
      what_if_grant_scope: scopeMatch ? scopeMatch[1].toLowerCase() : 'email:read',
    });
    const evtId = buildAuditRecordSummary(
      db,
      ctx,
      'assistant_policy_simulation',
      target.id,
      'EXECUTED',
      'POLICY_ALLOWED',
      `Ran read-only Policy Simulator for ${target.name} (${scopeMatch?.[1] ?? 'email:read'}).`
    );
    const summary = `Read-only Policy Simulation for ${sim.agent_name} (active policy unchanged): ${sim.what_if_delegation_analysis?.consequence ?? ''} ${sim.recommendations[0] ?? ''}`;
    return {
      reply: summary,
      reasoning_mode: 'deterministic',
      audit_event_id: evtId,
      suggested_prompts: [`Inspect ${target.name}`, `Download PDF report for ${target.name}`],
    };
  }

  // 6. Search & Analyze Authorized Platform Data
  const alerts = listMonitoringAlerts(db, ctx.workspaceOwnerId);
  const openAlerts = alerts.filter((a) => !a.acknowledged);
  const approvals = listOwnerApprovals(db, ctx.workspaceOwnerId);
  const pendingApprovals = approvals.filter((a) => a.decision === 'PENDING');
  const delegations = listOwnerDelegations(db, ctx.workspaceOwnerId);
  const policies = listOwnerPolicies(db, ctx.workspaceOwnerId);
  const spendLedger = listSpendLedger(db, ctx.workspaceOwnerId);
  const carts = listOwnerCarts(db, ctx.workspaceOwnerId);
  const chain = verifyAuditHashChain(db);
  const recentAudit = queryAuditEvents(db, { owner_user_id: ctx.workspaceOwnerId, limit: 50 });

  // 6-pre. Explicit Authorized Workspace Search
  const searchMatch = rawMessage.match(/\b(?:search|find|query|look up)\s+(.+)/i);
  if (searchMatch && !lower.includes('investigat')) {
    const rawTerm = searchMatch[1]
      .replace(
        /^(?:(?:in|across|through)\s+)?(?:the\s+)?(?:audit(?:\s+trail)?|alerts?|agents?|policies?|workspace|logs?|events?|records?|history)(?:\s+(?:logs?|events?|records?))?\s+(?:for|about|matching|named|with)\s+/i,
        ''
      )
      .replace(/^(?:for|about|matching)\s+/i, '')
      .replace(/\b(?:in audit|in alerts|in agents|in policies|in workspace|audit logs?|audit events?)\b/gi, '')
      .replace(/\s+/g, ' ')
      .trim();
    const term = rawTerm.toLowerCase();
    if (term.length >= 2) {
      const matchedAgentsList = agents.filter(
        (a) =>
          a.name.toLowerCase().includes(term) ||
          a.id.toLowerCase().includes(term) ||
          a.purpose.toLowerCase().includes(term) ||
          a.status.toLowerCase().includes(term)
      );
      const matchedAgentIds = new Set(matchedAgentsList.map((a) => a.id.toLowerCase()));
      const matchedAuditList = recentAudit.filter(
        (e) =>
          matchedAgentIds.has(e.actor.toLowerCase()) ||
          matchedAgentIds.has(e.resource.toLowerCase()) ||
          e.tool.toLowerCase().includes(term) ||
          e.action.toLowerCase().includes(term) ||
          e.reason_code.toLowerCase().includes(term) ||
          e.decision.toLowerCase().includes(term) ||
          e.result_summary.toLowerCase().includes(term) ||
          e.actor.toLowerCase().includes(term)
      );
      const matchedAlertsList = alerts.filter(
        (al) =>
          al.alert_type.toLowerCase().includes(term) ||
          al.severity.toLowerCase().includes(term) ||
          al.message.toLowerCase().includes(term)
      );
      const matchedPoliciesList = policies.filter(
        (p) =>
          p.name.toLowerCase().includes(term) ||
          p.rules.some((r) => `${r.resource}:${r.action}`.toLowerCase().includes(term))
      );

      const totalHits =
        matchedAgentsList.length + matchedAuditList.length + matchedAlertsList.length + matchedPoliciesList.length;

      const factualSearch =
        totalHits === 0
          ? `Authorized workspace search for "${rawTerm}" returned 0 matches across agents, policies, alerts, and recent audit events.`
          : `Authorized search for "${rawTerm}" found ${matchedAgentsList.length} agent(s), ${matchedAuditList.length} audit event(s), ${matchedAlertsList.length} alert(s), and ${matchedPoliciesList.length} policy record(s). Top hits: ${[
              ...matchedAgentsList.slice(0, 2).map((a) => `Agent ${a.name} (${a.status})`),
              ...matchedAuditList.slice(0, 2).map((e) => `Audit #${e.seq} ${e.decision} ${e.tool} (${e.reason_code})`),
              ...matchedAlertsList.slice(0, 2).map((al) => `Alert [${al.severity}] ${al.alert_type}`),
              ...matchedPoliciesList.slice(0, 1).map((p) => `Policy ${p.name} v${p.version}`),
            ].join(' | ')}.`;

      const evtId = buildAuditRecordSummary(
        db,
        ctx,
        'assistant_workspace_search',
        ctx.workspaceOwnerId,
        'EXECUTED',
        'POLICY_ALLOWED',
        `Searched authorized workspace for "${rawTerm}" (${totalHits} match(es)).`
      );
      const syn = await synthesizeOptionalGeminiInsight(rawMessage, factualSearch);

      return {
        reply: syn.text,
        reasoning_mode: syn.usedGemini ? 'gemini_assisted' : 'deterministic',
        metrics_highlights: [
          { label: 'Agents', value: String(matchedAgentsList.length), tone: 'neutral' },
          { label: 'Audit Hits', value: String(matchedAuditList.length), tone: matchedAuditList.length > 0 ? 'warn' : 'neutral' },
          { label: 'Alert Hits', value: String(matchedAlertsList.length), tone: matchedAlertsList.length > 0 ? 'bad' : 'good' },
        ],
        pdf_reports:
          matchedAgentsList.length > 0
            ? matchedAgentsList.slice(0, 2).map((a) => ({
                agent_id: a.id,
                agent_name: a.name,
                status: a.status,
                filename: `agentvault-report-${a.name.replace(/[^a-zA-Z0-9_-]+/g, '_')}.pdf`,
                download_url: `/v1/assistant/agents/${encodeURIComponent(a.id)}/report.pdf`,
              }))
            : undefined,
        audit_event_id: evtId,
        suggested_prompts: ['Go to Audit Centre', 'Summarize security posture'],
      };
    }
  }

  // 6a. Audit / Hash Chain Verification
  if (lower.includes('audit') || lower.includes('hash chain') || lower.includes('blocked')) {
    const blocked = recentAudit.filter((e) => e.decision === 'BLOCKED' || e.decision === 'REVOKED');
    const summaryText = `Audit Hash Chain is ${chain.valid ? 'VERIFIED INTACT' : 'BROKEN'} across ${chain.checked_events} event(s) (head ${chain.head_hash?.slice(0, 12) ?? 'none'}). Recent workspace events include ${blocked.length} blocked/revoked event(s). Latest: ${recentAudit.slice(0, 3).map((e) => `#${e.seq} ${e.decision} ${e.tool}.${e.action} (${e.reason_code})`).join(' | ') || 'none'}.`;
    const evtId = buildAuditRecordSummary(
      db,
      ctx,
      'assistant_audit_analysis',
      ctx.workspaceOwnerId,
      'EXECUTED',
      'POLICY_ALLOWED',
      `Assistant analyzed ${recentAudit.length} audit events and verified hash chain (${chain.valid ? 'VALID' : 'INVALID'}).`
    );
    const syn = await synthesizeOptionalGeminiInsight(rawMessage, summaryText);
    return {
      reply: syn.text,
      reasoning_mode: syn.usedGemini ? 'gemini_assisted' : 'deterministic',
      metrics_highlights: [
        { label: 'Audit Chain', value: chain.valid ? 'INTACT' : 'BROKEN', tone: chain.valid ? 'good' : 'bad' },
        { label: 'Checked Events', value: String(chain.checked_events), tone: 'neutral' },
        { label: 'Recent Blocks', value: String(blocked.length), tone: blocked.length > 0 ? 'warn' : 'good' },
      ],
      audit_event_id: evtId,
      suggested_prompts: ['Go to Audit Centre', 'Download PDF report for ShoppingOrchestrator'],
    };
  }

  // 6b. Alerts query
  if (lower.includes('alert') || lower.includes('warning') || lower.includes('threat') || lower.includes('high-risk')) {
    const highAlerts = openAlerts.filter((a) => a.severity === 'HIGH' || a.severity === 'CRITICAL');
    const summaryText = `Workspace has ${openAlerts.length} unacknowledged alert(s) (${highAlerts.length} HIGH/CRITICAL) out of ${alerts.length} total alerts. ${openAlerts.slice(0, 3).map((a) => `[${a.severity}] ${a.alert_type}: ${a.message}`).join(' | ') || 'No open alerts right now.'}`;
    const evtId = buildAuditRecordSummary(
      db,
      ctx,
      'assistant_alert_analysis',
      ctx.workspaceOwnerId,
      'EXECUTED',
      'POLICY_ALLOWED',
      `Assistant analyzed ${alerts.length} workspace monitoring alerts.`
    );
    const syn = await synthesizeOptionalGeminiInsight(rawMessage, summaryText);
    return {
      reply: syn.text,
      reasoning_mode: syn.usedGemini ? 'gemini_assisted' : 'deterministic',
      metrics_highlights: [
        { label: 'Open Alerts', value: String(openAlerts.length), tone: openAlerts.length > 0 ? 'warn' : 'good' },
        { label: 'High/Critical', value: String(highAlerts.length), tone: highAlerts.length > 0 ? 'bad' : 'good' },
        { label: 'Total Recorded', value: String(alerts.length), tone: 'neutral' },
      ],
      audit_event_id: evtId,
      suggested_prompts: openAlerts.length > 0 ? ['Acknowledge latest open alert', 'Go to Runtime Monitor'] : ['Go to Runtime Monitor'],
    };
  }

  // 6c. Specific Agent Deep Inspection
  if (matchedAgent) {
    const eff = getAgentEffectiveScope(db, ctx.workspaceOwnerId, matchedAgent.id);
    const pol = getActivePolicyForAgent(db, ctx.workspaceOwnerId, matchedAgent.id);
    const spend = getAgentSpendTotals(db, ctx.workspaceOwnerId, matchedAgent.id);
    const agentAlerts = openAlerts.filter((a) => a.agent_id === matchedAgent.id);
    const factual = `Agent ${matchedAgent.name} (${matchedAgent.id}) is ${matchedAgent.status}, depth=${matchedAgent.depth}, token_v${matchedAgent.token_version}. Effective scope: [${eff.effective_scope.join(', ') || 'NONE'}]. Policy: ${pol ? `${pol.name} v${pol.version} (${pol.rules.length} rules)` : 'default-deny'}. Spend: INR ${spend.daily_spend_inr} daily / INR ${spend.monthly_spend_inr} monthly. Open alerts: ${agentAlerts.length}.`;
    const evtId = buildAuditRecordSummary(
      db,
      ctx,
      'assistant_agent_inspect',
      matchedAgent.id,
      'EXECUTED',
      'POLICY_ALLOWED',
      `Inspected agent ${matchedAgent.name} (${matchedAgent.id}) via assistant.`
    );
    const syn = await synthesizeOptionalGeminiInsight(rawMessage, factual);
    return {
      reply: syn.text,
      reasoning_mode: syn.usedGemini ? 'gemini_assisted' : 'deterministic',
      pdf_reports: [
        {
          agent_id: matchedAgent.id,
          agent_name: matchedAgent.name,
          status: matchedAgent.status,
          filename: `agentvault-report-${matchedAgent.name.replace(/[^a-zA-Z0-9_-]+/g, '_')}.pdf`,
          download_url: `/v1/assistant/agents/${encodeURIComponent(matchedAgent.id)}/report.pdf`,
        },
      ],
      metrics_highlights: [
        { label: 'Status', value: matchedAgent.status, tone: matchedAgent.status === 'ACTIVE' ? 'good' : 'warn' },
        { label: 'Daily Spend', value: `INR ${spend.daily_spend_inr}`, tone: 'neutral' },
        { label: 'Open Alerts', value: String(agentAlerts.length), tone: agentAlerts.length > 0 ? 'warn' : 'good' },
      ],
      audit_event_id: evtId,
      suggested_prompts: [
        `Investigate ${matchedAgent.name}`,
        matchedAgent.status === 'ACTIVE' ? `Pause ${matchedAgent.name}` : `Activate ${matchedAgent.name}`,
      ],
    };
  }

  // 6d. Approvals, Spending & Carts query
  if (lower.includes('spend') || lower.includes('approv') || lower.includes('budget') || lower.includes('cart')) {
    const committed = spendLedger.filter((s) => s.state === 'COMMITTED').reduce((sum, s) => sum + s.amount, 0);
    const factual = `Workspace has ${pendingApprovals.length} pending human approval(s), ${carts.length} simulated cart(s), and INR ${committed} committed across ${spendLedger.length} spend ledger entries.`;
    const evtId = buildAuditRecordSummary(
      db,
      ctx,
      'assistant_transaction_analysis',
      ctx.workspaceOwnerId,
      'EXECUTED',
      'POLICY_ALLOWED',
      `Assistant summarized workspace spending and approvals.`
    );
    const syn = await synthesizeOptionalGeminiInsight(rawMessage, factual);
    return {
      reply: syn.text,
      reasoning_mode: syn.usedGemini ? 'gemini_assisted' : 'deterministic',
      metrics_highlights: [
        { label: 'Pending Approvals', value: String(pendingApprovals.length), tone: pendingApprovals.length > 0 ? 'warn' : 'good' },
        { label: 'Committed Spend', value: `INR ${committed}`, tone: 'neutral' },
        { label: 'Ledger Entries', value: String(spendLedger.length), tone: 'neutral' },
      ],
      audit_event_id: evtId,
      suggested_prompts: ['Go to Transaction Security', 'Approve pending request'],
    };
  }

  // 6e. Delegations / Policies overview
  if (lower.includes('delegat') || lower.includes('polic')) {
    const activeDels = delegations.filter((d) => d.status === 'ACTIVE');
    const factual = `Workspace has ${policies.length} policy record(s) (strict default-deny, zero wildcards) and ${activeDels.length} active delegation(s) (${delegations.length} total).`;
    const evtId = buildAuditRecordSummary(
      db,
      ctx,
      'assistant_policy_delegation_summary',
      ctx.workspaceOwnerId,
      'EXECUTED',
      'POLICY_ALLOWED',
      `Assistant summarized policies and delegations.`
    );
    const syn = await synthesizeOptionalGeminiInsight(rawMessage, factual);
    return {
      reply: syn.text,
      reasoning_mode: syn.usedGemini ? 'gemini_assisted' : 'deterministic',
      metrics_highlights: [
        { label: 'Policies', value: String(policies.length), tone: 'neutral' },
        { label: 'Active Delegations', value: String(activeDels.length), tone: 'good' },
      ],
      audit_event_id: evtId,
      suggested_prompts: ['Go to Permission Centre', 'Go to Delegation'],
    };
  }

  // 6f. Default Workspace Security Posture & Help Summary
  const activeCount = agents.filter((a) => a.status === 'ACTIVE').length;
  const revokedCount = agents.filter((a) => a.status === 'REVOKED').length;
  const committedTotal = spendLedger.filter((s) => s.state === 'COMMITTED').reduce((sum, s) => sum + s.amount, 0);
  const factualPosture = `Workspace posture for ${ctx.workspaceOwnerId}: ${agents.length} agents (${activeCount} active, ${revokedCount} revoked), ${openAlerts.length} open alerts, ${pendingApprovals.length} pending approvals, INR ${committedTotal} committed spend, and audit hash chain ${chain.valid ? 'VERIFIED INTACT' : 'BROKEN'} (${chain.checked_events} events). Agents: ${agents.map((a) => `${a.name} (${a.status})`).join(', ') || 'none'}.`;

  const evtId = buildAuditRecordSummary(
    db,
    ctx,
    'assistant_posture_summary',
    ctx.workspaceOwnerId,
    'EXECUTED',
    'POLICY_ALLOWED',
    'Assistant generated authorized workspace posture summary.'
  );
  const syn = await synthesizeOptionalGeminiInsight(rawMessage, factualPosture);

  return {
    reply: syn.text,
    reasoning_mode: syn.usedGemini ? 'gemini_assisted' : 'deterministic',
    metrics_highlights: [
      { label: 'Active Agents', value: `${activeCount}/${agents.length}`, tone: activeCount > 0 ? 'good' : 'neutral' },
      { label: 'Open Alerts', value: String(openAlerts.length), tone: openAlerts.length > 0 ? 'warn' : 'good' },
      { label: 'Audit Chain', value: chain.valid ? 'INTACT' : 'BROKEN', tone: chain.valid ? 'good' : 'bad' },
    ],
    audit_event_id: evtId,
    suggested_prompts: [
      agents[0] ? `Download PDF report for ${agents[0].name}` : 'Go to Agent Management',
      'Investigate prompt injection attempt',
      'Verify audit hash chain',
    ],
  };
}

export async function resolveAssistantConfirmation(
  db: DatabaseSync,
  ctx: AssistantContext,
  input: { confirmation_id: string; decision: 'CONFIRM' | 'CANCEL' }
): Promise<{
  ok: boolean;
  status: number;
  error?: string;
  reply: string;
  confirmation_status: string;
  action_result?: Record<string, unknown>;
  one_time_secret?: { agent_name: string; key_prefix: string; raw_api_key: string };
  audit_event_id: string | null;
}> {
  const row = db
    .prepare('SELECT * FROM assistant_confirmations WHERE confirmation_id = ? AND owner_user_id = ?')
    .get(input.confirmation_id, ctx.workspaceOwnerId) as Record<string, unknown> | undefined;

  if (!row) {
    return {
      ok: false,
      status: 404,
      error: 'CONFIRMATION_NOT_FOUND',
      reply: 'Confirmation request not found for your workspace.',
      confirmation_status: 'NOT_FOUND',
      audit_event_id: null,
    };
  }

  if (String(row.actor_user_id) !== ctx.actorUserId) {
    const evtId = buildAuditRecordSummary(
      db,
      ctx,
      'assistant_action_denied',
      String(row.target_id ?? row.action_type),
      'BLOCKED',
      'FORBIDDEN_ACTOR',
      `User '${ctx.actorUserId}' attempted to resolve confirmation ${input.confirmation_id} initiated by '${String(row.actor_user_id)}'.`
    );
    return {
      ok: false,
      status: 403,
      error: 'FORBIDDEN_ACTOR',
      reply: 'Access denied: only the user who requested this confirmation may confirm or cancel it.',
      confirmation_status: String(row.status),
      audit_event_id: evtId,
    };
  }

  const roleNorm = normalizeRole(ctx.role);
  if (!hasRequiredRole(roleNorm, ['owner', 'admin'])) {
    const evtId = buildAuditRecordSummary(
      db,
      ctx,
      'assistant_action_denied',
      String(row.target_id ?? row.action_type),
      'BLOCKED',
      'FORBIDDEN_ROLE',
      `Role '${roleNorm}' denied confirming ${row.action_type}.`
    );
    return {
      ok: false,
      status: 403,
      error: 'FORBIDDEN',
      reply: `Access denied: role '${roleNorm}' cannot authorize administrative actions.`,
      confirmation_status: String(row.status),
      audit_event_id: evtId,
    };
  }

  if (String(row.status) !== 'PENDING') {
    return {
      ok: false,
      status: 409,
      error: 'CONFIRMATION_ALREADY_RESOLVED',
      reply: `This confirmation was already marked as ${String(row.status)} and cannot be replayed.`,
      confirmation_status: String(row.status),
      audit_event_id: null,
    };
  }

  const now = new Date().toISOString();
  if (String(row.expires_at) <= now) {
    db.prepare(`UPDATE assistant_confirmations SET status = 'EXPIRED', decided_at = ? WHERE confirmation_id = ?`).run(
      now,
      input.confirmation_id
    );
    return {
      ok: false,
      status: 410,
      error: 'CONFIRMATION_EXPIRED',
      reply: 'This confirmation request expired before execution. Request the action again.',
      confirmation_status: 'EXPIRED',
      audit_event_id: null,
    };
  }

  if (input.decision === 'CANCEL') {
    db.prepare(`UPDATE assistant_confirmations SET status = 'CANCELLED', decided_at = ? WHERE confirmation_id = ?`).run(
      now,
      input.confirmation_id
    );
    const evtId = buildAuditRecordSummary(
      db,
      ctx,
      'assistant_action_cancelled',
      String(row.target_id ?? row.action_type),
      'BLOCKED',
      'USER_CANCELLED',
      `User ${ctx.actorUserId} cancelled pending assistant action ${row.action_type} (${input.confirmation_id}).`
    );
    return {
      ok: true,
      status: 200,
      reply: `Cancelled ${String(row.action_type)}. No changes were made.`,
      confirmation_status: 'CANCELLED',
      audit_event_id: evtId,
    };
  }

  // Enforce MFA AAL2 before executing sensitive operations when user has MFA enabled
  if (Number(row.requires_mfa_aal2) === 1 && ctx.mfaEnabled && !ctx.mfaVerified) {
    return {
      ok: false,
      status: 403,
      error: 'MFA_REQUIRED',
      reply: 'Two-factor verification (AAL2) is required before confirming this high-risk security action.',
      confirmation_status: 'PENDING',
      audit_event_id: null,
    };
  }

  const actionType = String(row.action_type) as AssistantActionType;
  const payload = JSON.parse(String(row.payload_json || '{}')) as Record<string, unknown>;

  try {
    let reply = '';
    let actionResult: Record<string, unknown> = {};
    let oneTimeSecret: { agent_name: string; key_prefix: string; raw_api_key: string } | undefined;

    if (actionType === 'PAUSE_AGENT' || actionType === 'ACTIVATE_AGENT') {
      const targetStatus = actionType === 'PAUSE_AGENT' ? 'SUSPENDED' : 'ACTIVE';
      const res = transitionAgentStatus(db, ctx.workspaceOwnerId, String(payload.agent_id), targetStatus);
      if (!res.ok) throw new Error(res.error);
      actionResult = { agent: res.agent };
      reply = `Confirmed: agent ${res.agent.name} (${res.agent.id}) transitioned to ${res.agent.status}.`;
    } else if (actionType === 'REVOKE_AGENT') {
      const res = revokeAgentCascade(
        db,
        ctx.workspaceOwnerId,
        String(payload.agent_id),
        String(payload.reason ?? 'Revoked via Global Sentinel Assistant')
      );
      if (!res) throw new Error('AGENT_NOT_FOUND');
      actionResult = res;
      reply = `Emergency kill switch executed: revoked ${res.revoked_agent_ids.length} agent(s) and ${res.revoked_delegation_ids.length} dependent delegation(s).`;
    } else if (actionType === 'ROTATE_CREDENTIAL') {
      const agent = getOwnerAgent(db, ctx.workspaceOwnerId, String(payload.agent_id));
      const res = rotateAgentCredential(db, ctx.workspaceOwnerId, String(payload.agent_id));
      if (!agent || !res) throw new Error('AGENT_NOT_FOUND');
      oneTimeSecret = { agent_name: agent.name, key_prefix: res.key_prefix, raw_api_key: res.raw_api_key };
      actionResult = { key_prefix: res.key_prefix, token_version: res.token_version };
      reply = `Rotated credential for ${agent.name} (token_v${res.token_version}). Save the one-time API key below immediately — it will never be shown again.`;
    } else if (actionType === 'REGISTER_AGENT') {
      const res = registerAgent(db, {
        owner_user_id: ctx.workspaceOwnerId,
        name: String(payload.name),
        purpose: String(payload.purpose),
        parent_agent_id: payload.parent_agent_id ? String(payload.parent_agent_id) : null,
        ttl_hours: Number(payload.ttl_hours ?? 720),
      });
      oneTimeSecret = { agent_name: res.agent.name, key_prefix: res.key_prefix, raw_api_key: res.raw_api_key };
      actionResult = { agent: res.agent, key_prefix: res.key_prefix };
      reply = `Registered agent ${res.agent.name} (${res.agent.id}) with a strict default-deny baseline policy. Save its one-time API key below.`;
    } else if (actionType === 'CREATE_DELEGATION') {
      const res = createDelegation(db, {
        owner_user_id: ctx.workspaceOwnerId,
        parent_agent_id: String(payload.parent_agent_id),
        child_agent_id: String(payload.child_agent_id),
        requested_scopes: Array.isArray(payload.requested_scopes) ? payload.requested_scopes.map(String) : [],
        purpose: String(payload.purpose ?? 'Delegated via assistant'),
        ttl_hours: Number(payload.ttl_hours ?? 24),
      });
      if (!res.ok) {
        db.prepare(`UPDATE assistant_confirmations SET status = 'FAILED', decided_at = ? WHERE confirmation_id = ?`).run(
          now,
          input.confirmation_id
        );
        const evtId = buildAuditRecordSummary(
          db,
          ctx,
          'assistant_delegation_blocked',
          String(payload.child_agent_id),
          'BLOCKED',
          res.reason_code,
          `Delegation Firewall blocked assistant delegation: ${res.message}`
        );
        return {
          ok: false,
          status: 403,
          error: res.reason_code,
          reply: `Delegation Firewall blocked this request (${res.reason_code}): ${res.message}`,
          confirmation_status: 'FAILED',
          audit_event_id: evtId,
        };
      }
      actionResult = res;
      reply = `Delegation ${res.delegation.id} activated. Effective child scope: [${res.effective_scope.join(', ')}].`;
    } else if (actionType === 'PUBLISH_POLICY_RULE') {
      const subjectId = String(payload.subject_agent_id);
      const existing = getActivePolicyForAgent(db, ctx.workspaceOwnerId, subjectId);
      const existingRules = existing?.rules ?? [];
      const nextRules = [
        ...existingRules.map((r) => ({
          resource: r.resource,
          action: r.action,
          effect: r.effect,
          constraints: r.constraints,
          priority: r.priority,
          expires_at: r.expires_at,
        })),
        {
          resource: String(payload.resource),
          action: String(payload.action),
          effect: String(payload.effect) as PolicyEffect,
          constraints: {},
          priority: String(payload.effect) === 'DENY' ? 10 : 100,
          expires_at: null,
        },
      ];
      const published = createNewPolicyVersion(db, {
        owner_user_id: ctx.workspaceOwnerId,
        subject_agent_id: subjectId,
        name: existing ? `${existing.name.replace(/ v\d+$/i, '')} v${existing.version + 1}` : 'Assistant Policy v1',
        rules: nextRules,
      });
      actionResult = { policy: published };
      reply = `Published policy v${published.version} for ${subjectId} with ${String(payload.effect)} ${String(payload.resource)}:${String(payload.action)}.`;
    } else if (actionType === 'APPROVE_REQUEST' || actionType === 'REJECT_REQUEST') {
      const approvalId = String(payload.approval_id);
      const dec = decideApproval(
        db,
        ctx.workspaceOwnerId,
        approvalId,
        actionType === 'APPROVE_REQUEST' ? 'APPROVED' : 'REJECTED'
      );
      if (!dec.ok) throw new Error(dec.reason_code);
      if (actionType === 'APPROVE_REQUEST' && payload.auto_execute !== false) {
        const execRes = await executeApprovedRequest(db, {
          owner_user_id: ctx.workspaceOwnerId,
          approval_id: approvalId,
        });
        actionResult = { approval: dec.approval, execution: execRes };
        reply = `Approval ${approvalId} marked APPROVED; gateway post-approval execution status: ${execRes.status} (${execRes.reason_code}).`;
      } else {
        actionResult = { approval: dec.approval };
        reply = `Approval ${approvalId} marked ${dec.approval.decision}.`;
      }
    } else if (actionType === 'ACKNOWLEDGE_ALERT') {
      const ackOk = acknowledgeAlert(db, ctx.workspaceOwnerId, String(payload.alert_id));
      if (!ackOk) throw new Error('ALERT_NOT_FOUND');
      actionResult = { alert_id: payload.alert_id, acknowledged: true };
      reply = `Acknowledged monitoring alert ${String(payload.alert_id)}.`;
    }

    db.prepare(`UPDATE assistant_confirmations SET status = 'CONFIRMED', decided_at = ? WHERE confirmation_id = ?`).run(
      now,
      input.confirmation_id
    );
    const evtId = buildAuditRecordSummary(
      db,
      ctx,
      'assistant_action_confirmed',
      String(row.target_id ?? actionType),
      'EXECUTED',
      'POLICY_ALLOWED',
      `Confirmed & executed ${actionType} (${input.confirmation_id}): ${reply}`
    );

    return {
      ok: true,
      status: 200,
      reply,
      confirmation_status: 'CONFIRMED',
      action_result: actionResult,
      one_time_secret: oneTimeSecret,
      audit_event_id: evtId,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Action execution failed';
    db.prepare(`UPDATE assistant_confirmations SET status = 'FAILED', decided_at = ? WHERE confirmation_id = ?`).run(
      now,
      input.confirmation_id
    );
    const evtId = buildAuditRecordSummary(
      db,
      ctx,
      'assistant_action_failed',
      String(row.target_id ?? actionType),
      'BLOCKED',
      'POLICY_DENIED',
      `Assistant confirmed action ${actionType} failed: ${msg}`
    );
    return {
      ok: false,
      status: 400,
      error: msg,
      reply: `Unable to execute ${actionType}: ${msg}.`,
      confirmation_status: 'FAILED',
      audit_event_id: evtId,
    };
  }
}
