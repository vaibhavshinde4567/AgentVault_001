import type {
  AgentItem,
  AlertItem,
  ApprovalItem,
  AssistantChatResponse,
  AssistantConfirmResponse,
  AuditChainVerification,
  AuditEventItem,
  AuthCapabilitiesReport,
  AuthSecurityEventItem,
  AuthSessionItem,
  AuthSessionResponse,
  CartSummaryItem,
  DashboardOverview,
  DelegationItem,
  GatewayResult,
  LabScenarioId,
  LabScenarioResult,
  MatrixScenarioItem,
  OrchestratorTaskItem,
  OrganizationMemberItem,
  OwnerProfile,
  PolicyItem,
  PolicySimulationResult,
  PrivateJudgeRunSummary,
  PrivateJudgeStatusResponse,
  ProductItem,
  PublicAssistantHelpResponse,
  SpendLedgerItem,
  SentinelInvestigationReport,
  SentinelStreamEvent,
  SentinelToolSpec,
  DemoScenarioId,
  DemoScenarioSpec,
  SystemHealthReport,
  ToolMetaItem,
  UserRole,
} from '../types/agentvault';

// Token stored strictly in JS memory (never localStorage/sessionStorage).
let activeOwnerToken: string | null = null;
let onMfaRequiredListener: (() => void) | null = null;

export function setOwnerToken(token: string | null): void {
  activeOwnerToken = token;
}

export function getOwnerToken(): string | null {
  return activeOwnerToken;
}

export function setMfaRequiredHandler(handler: (() => void) | null): void {
  onMfaRequiredListener = handler;
}

export interface ApiClientError extends Error {
  status?: number;
  code?: string;
  payload?: Record<string, unknown>;
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'AgentVault-SPA',
    ...((init.headers as Record<string, string>) ?? {}),
  };
  if (activeOwnerToken && !headers.Authorization) {
    headers.Authorization = `Bearer ${activeOwnerToken}`;
  }
  const resp = await fetch(path, {
    credentials: 'include',
    ...init,
    headers,
  });
  const data = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
  if (!resp.ok) {
    const err = new Error(
      String(data.message || data.error || `HTTP ${resp.status}`)
    ) as ApiClientError;
    err.status = resp.status;
    err.code = typeof data.error === 'string' ? data.error : undefined;
    err.payload = data;
    if (err.code === 'MFA_REQUIRED' && onMfaRequiredListener) {
      onMfaRequiredListener();
    }
    throw err;
  }
  return data as T;
}

async function streamSseEndpoint(
  path: string,
  payload: unknown,
  onEvent: (event: SentinelStreamEvent) => void
): Promise<void> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'AgentVault-SPA',
  };
  if (activeOwnerToken) {
    headers.Authorization = `Bearer ${activeOwnerToken}`;
  }
  const resp = await fetch(path, {
    method: 'POST',
    credentials: 'include',
    headers,
    body: JSON.stringify(payload),
  });
  if (!resp.ok || !resp.body) {
    const data = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
    throw new Error(String(data.message || data.error || `HTTP ${resp.status}`));
  }
  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  while (true) {
    const { value, done } = await reader.read();
    if (done) {
      buffer += decoder.decode();
      break;
    }
    buffer += decoder.decode(value, { stream: true });
    const parts = buffer.split('\n\n');
    buffer = parts.pop() ?? '';
    for (const part of parts) {
      const line = part.split('\n').find((l) => l.startsWith('data:'));
      if (!line) continue;
      const raw = line.slice(5).trim();
      if (!raw) continue;
      try {
        onEvent(JSON.parse(raw) as SentinelStreamEvent);
      } catch {
        // Ignore malformed chunk
      }
    }
  }
  if (buffer.trim()) {
    const line = buffer.split('\n').find((l) => l.startsWith('data:'));
    if (line) {
      const raw = line.slice(5).trim();
      if (raw) {
        try {
          onEvent(JSON.parse(raw) as SentinelStreamEvent);
        } catch {
          // Ignore malformed trailing chunk
        }
      }
    }
  }
}

async function fetchTextEndpoint(path: string): Promise<string> {
  const headers: Record<string, string> = {
    'X-Requested-With': 'AgentVault-SPA',
  };
  if (activeOwnerToken) {
    headers.Authorization = `Bearer ${activeOwnerToken}`;
  }
  const resp = await fetch(path, {
    method: 'GET',
    credentials: 'include',
    headers,
  });
  if (!resp.ok) {
    const data = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
    throw new Error(String(data.message || data.error || `HTTP ${resp.status}`));
  }
  return resp.text();
}

export const api = {
  health: () => apiFetch<{ status: string; runtime: string; database: string; timestamp: string }>('/health'),

  authCapabilities: () => apiFetch<AuthCapabilitiesReport>('/v1/auth/capabilities'),

  demoSession: (userId: 'usr_alex' | 'usr_blair') =>
    apiFetch<{ owner: OwnerProfile; access_token: string }>('/v1/auth/demo-session', {
      method: 'POST',
      body: JSON.stringify({ user_id: userId }),
    }),

  login: (email: string, password: string, rememberMe = false) =>
    apiFetch<AuthSessionResponse>('/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password, remember_me: rememberMe }),
    }),

  registerOwner: (
    email: string,
    displayName: string,
    password: string,
    options?: { phone?: string; remember_me?: boolean }
  ) =>
    apiFetch<AuthSessionResponse>('/v1/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email,
        display_name: displayName,
        password,
        phone: options?.phone,
        remember_me: Boolean(options?.remember_me),
      }),
    }),

  refreshSession: () =>
    apiFetch<{
      restored: boolean;
      owner: OwnerProfile | null;
      access_token: string | null;
      expires_in?: number;
    }>('/v1/auth/session/refresh', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  logout: () =>
    apiFetch<{ logged_out: boolean }>('/v1/auth/logout', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  authMe: () =>
    apiFetch<{
      owner: OwnerProfile;
      sessions: AuthSessionItem[];
      security_events: AuthSecurityEventItem[];
      members: OrganizationMemberItem[];
    }>('/v1/auth/me'),

  listSessions: () => apiFetch<{ sessions: AuthSessionItem[] }>('/v1/auth/sessions'),

  revokeSession: (sessionId: string) =>
    apiFetch<{ revoked: boolean; session_id: string }>(`/v1/auth/sessions/${sessionId}/revoke`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  revokeAllOtherSessions: (keepCurrent = true) =>
    apiFetch<{ revoked_count: number }>('/v1/auth/sessions/revoke-all', {
      method: 'POST',
      body: JSON.stringify({ keep_current: keepCurrent }),
    }),

  updateProfile: (payload: { display_name?: string; phone?: string | null }) =>
    apiFetch<{ owner: OwnerProfile }>('/v1/auth/profile', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  sendEmailOtp: (identifier: string) =>
    apiFetch<{
      ok: boolean;
      message: string;
      delivery_channel?: 'email' | 'mobile_linked_email';
      delivery_engine?: string;
      expires_in_seconds: number;
      cooldown_seconds: number;
    }>('/v1/auth/email-otp/send', {
      method: 'POST',
      body: JSON.stringify({ identifier }),
    }),

  verifyEmailOtp: (identifier: string, token: string, rememberMe = false) =>
    apiFetch<AuthSessionResponse>('/v1/auth/email-otp/verify', {
      method: 'POST',
      body: JSON.stringify({ identifier, token, remember_me: rememberMe }),
    }),

  sendPhoneOtp: (phone: string) =>
    apiFetch<{ ok: boolean; message: string; expires_in_seconds: number; cooldown_seconds: number }>(
      '/v1/auth/phone-otp/send',
      {
        method: 'POST',
        body: JSON.stringify({ phone }),
      }
    ),

  verifyPhoneOtp: (phone: string, token: string, rememberMe = false) =>
    apiFetch<AuthSessionResponse>('/v1/auth/phone-otp/verify', {
      method: 'POST',
      body: JSON.stringify({ phone, token, remember_me: rememberMe }),
    }),

  getOAuthUrl: (provider: 'google' | 'github') =>
    apiFetch<{ ok: boolean; url: string; callback_url: string }>(`/v1/auth/oauth/url?provider=${provider}`),

  exchangeOAuthCallback: (payload: {
    code?: string | null;
    state?: string | null;
    access_token?: string | null;
    provider?: string;
  }) =>
    apiFetch<AuthSessionResponse>('/v1/auth/oauth/exchange', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  forgotPassword: (email: string) =>
    apiFetch<{ ok: boolean; message: string; cooldown_seconds: number }>('/v1/auth/forgot-password', {
      method: 'POST',
      body: JSON.stringify({ email }),
    }),

  resetPassword: (payload: {
    new_password: string;
    recovery_token?: string;
    email?: string;
    recovery_code?: string;
  }) =>
    apiFetch<{ ok: boolean; message: string }>('/v1/auth/reset-password', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  beginTotpEnrollment: () =>
    apiFetch<{ secret: string; otpauth_uri: string; qr_data_url: string }>('/v1/auth/mfa/enroll', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  confirmTotpEnrollment: (code: string) =>
    apiFetch<{
      ok: true;
      mfa_enabled: true;
      recovery_codes: string[];
      owner: OwnerProfile;
      access_token: string;
    }>('/v1/auth/mfa/verify-enroll', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  verifyMfaChallenge: (code: string) =>
    apiFetch<{
      ok: true;
      owner: OwnerProfile;
      access_token: string;
      used_recovery_code: boolean;
    }>('/v1/auth/mfa/verify', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  disableTotpMfa: (code: string) =>
    apiFetch<{ mfa_enabled: false }>('/v1/auth/mfa/disable', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  listOrgRoles: () =>
    apiFetch<{ organization_id: string; members: OrganizationMemberItem[] }>('/v1/auth/roles'),

  inviteOrgMember: (payload: { email: string; display_name: string; password: string; role: UserRole }) =>
    apiFetch<{ member: OrganizationMemberItem }>('/v1/auth/roles/invite', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateOrgMemberRole: (userId: string, role: UserRole) =>
    apiFetch<{ members: OrganizationMemberItem[] }>('/v1/auth/roles/update', {
      method: 'POST',
      body: JSON.stringify({ user_id: userId, role }),
    }),

  overview: () => apiFetch<DashboardOverview>('/v1/dashboard/overview'),

  listAgents: () => apiFetch<{ agents: AgentItem[] }>('/v1/agents'),

  registerAgent: (payload: { name: string; purpose: string; parent_agent_id?: string | null; ttl_hours?: number }) =>
    apiFetch<{ agent: AgentItem; raw_api_key: string; key_prefix: string }>('/v1/agents', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  rotateCredential: (agentId: string) =>
    apiFetch<{ raw_api_key: string; key_prefix: string; token_version: number }>(
      `/v1/agents/${agentId}/credentials/rotate`,
      { method: 'POST' }
    ),

  transitionAgentStatus: (agentId: string, status: 'ACTIVE' | 'SUSPENDED') =>
    apiFetch<{ agent: AgentItem }>(`/v1/agents/${agentId}/status`, {
      method: 'POST',
      body: JSON.stringify({ status }),
    }),

  revokeAgent: (agentId: string, reason?: string) =>
    apiFetch<{ revoked_agent_ids: string[]; revoked_delegation_ids: string[]; revoked_at: string }>(
      `/v1/agents/${agentId}/revoke`,
      {
        method: 'POST',
        body: JSON.stringify({ reason }),
      }
    ),

  exchangeAgentToken: (apiKey: string) =>
    apiFetch<{ access_token: string; expires_in: number; agent_id: string; token_version: number }>(
      '/v1/agents/token',
      {
        method: 'POST',
        body: JSON.stringify({ api_key: apiKey }),
      }
    ),

  listPolicies: () => apiFetch<{ policies: PolicyItem[] }>('/v1/policies'),

  publishPolicy: (payload: {
    subject_agent_id: string;
    name: string;
    rules: Array<{
      resource: string;
      action: string;
      effect: 'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED';
      constraints: Record<string, unknown>;
      priority: number;
    }>;
  }) =>
    apiFetch<{ policy: PolicyItem }>('/v1/policies', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  evaluatePolicyPreview: (payload: {
    agent_id: string;
    resource: string;
    action: string;
    amount_inr?: number;
    merchant?: string;
    task_scope?: string;
  }) =>
    apiFetch<{
      evaluation: {
        decision: string;
        reason_code: string;
        policy_version: number | null;
        message: string;
      };
    }>('/v1/policies/evaluate-preview', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listDelegations: () => apiFetch<{ delegations: DelegationItem[] }>('/v1/delegations'),

  createDelegation: (payload: {
    parent_agent_id: string;
    child_agent_id: string;
    requested_scopes: string[];
    purpose: string;
    ttl_hours: number;
  }) =>
    apiFetch<{ ok: boolean; delegation?: DelegationItem; effective_scope: string[]; reason_code?: string; message?: string }>(
      '/v1/delegations',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    ),

  workbenchInvoke: (payload: {
    agent_id: string;
    channel: 'REST' | 'MCP';
    tool: string;
    arguments: Record<string, unknown>;
    idempotency_key?: string;
  }) =>
    apiFetch<GatewayResult>('/v1/gateway/workbench-invoke', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  rawGatewayInvoke: (agentTokenOrKey: string, payload: Record<string, unknown>) =>
    fetch('/v1/gateway/invoke', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${agentTokenOrKey}`,
      },
      body: JSON.stringify(payload),
    }).then(async (r) => ({ status: r.status, body: await r.json() })),

  listApprovals: () => apiFetch<{ approvals: ApprovalItem[] }>('/v1/approvals'),

  approveRequest: (approvalId: string, autoExecute = true) =>
    apiFetch<{ approval: ApprovalItem; execution?: GatewayResult }>(`/v1/approvals/${approvalId}/approve`, {
      method: 'POST',
      body: JSON.stringify({ auto_execute: autoExecute }),
    }),

  rejectRequest: (approvalId: string) =>
    apiFetch<{ approval: ApprovalItem }>(`/v1/approvals/${approvalId}/reject`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  executeApprovalWithOptionalTamper: (
    approvalId: string,
    overrides?: { override_amount_inr?: number; override_merchant?: string }
  ) =>
    fetch(`/v1/approvals/${approvalId}/execute`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(activeOwnerToken ? { Authorization: `Bearer ${activeOwnerToken}` } : {}),
      },
      body: JSON.stringify(overrides ?? {}),
    }).then(async (r) => ({ status: r.status, body: (await r.json()) as GatewayResult })),

  getTransactionLedger: () =>
    apiFetch<{ ledger: SpendLedgerItem[]; carts: CartSummaryItem[]; catalogue: ProductItem[] }>(
      '/v1/transactions/ledger'
    ),

  listTools: () => apiFetch<{ tools: ToolMetaItem[] }>('/v1/tools'),

  listTasks: () => apiFetch<{ tasks: OrchestratorTaskItem[] }>('/v1/orchestrator/tasks'),

  runTask: (payload: { agent_id: string; goal: string; use_model_planner?: boolean; max_steps?: number }) =>
    apiFetch<{ task: OrchestratorTaskItem }>('/v1/orchestrator/tasks', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  cancelTask: (taskId: string) =>
    apiFetch<{ task: OrchestratorTaskItem }>(`/v1/orchestrator/tasks/${taskId}/cancel`, {
      method: 'POST',
    }),

  listAuditEvents: (params?: { actor?: string; tool?: string; decision?: string; search?: string }) => {
    const qs = new URLSearchParams();
    if (params?.actor) qs.set('actor', params.actor);
    if (params?.tool) qs.set('tool', params.tool);
    if (params?.decision) qs.set('decision', params.decision);
    if (params?.search) qs.set('search', params.search);
    const queryStr = qs.toString();
    return apiFetch<{
      events: AuditEventItem[];
      integrity: AuditChainVerification;
    }>(`/v1/audit/events${queryStr ? `?${queryStr}` : ''}`);
  },

  verifyAuditChain: () => apiFetch<{ integrity: AuditChainVerification }>('/v1/audit/verify'),

  summarizeAudit: () =>
    apiFetch<{ provider: string; summary: string }>('/v1/audit/summarize', { method: 'POST' }),

  listAlerts: () => apiFetch<{ alerts: AlertItem[] }>('/v1/monitoring/alerts'),

  acknowledgeAlert: (alertId: string) =>
    apiFetch<{ acknowledged: boolean }>(`/v1/monitoring/alerts/${alertId}/ack`, { method: 'POST' }),

  runLabScenario: (scenarioId: LabScenarioId) =>
    apiFetch<LabScenarioResult>(`/v1/lab/scenarios/${scenarioId}`, { method: 'POST' }),

  resetLabSandbox: () => apiFetch<{ reset: boolean; message: string }>('/v1/lab/reset', { method: 'POST' }),

  systemHealth: () => apiFetch<SystemHealthReport>('/v1/system/health'),

  runTestMatrix: () =>
    apiFetch<{
      passed_count: number;
      total_count: number;
      all_passed: boolean;
      run_at: string;
      scenarios: MatrixScenarioItem[];
    }>('/v1/test-matrix/run', { method: 'POST' }),

  resetDemo: () => apiFetch<{ reset: boolean; message: string }>('/v1/demo/reset', { method: 'POST' }),

  listDemoScenarios: () => apiFetch<{ scenarios: DemoScenarioSpec[] }>('/v1/demo/scenarios'),

  listDemoInvestigations: () =>
    apiFetch<{ investigations: SentinelInvestigationReport[] }>('/v1/demo/sentinel/history'),

  runDemoSentinelScenario: (payload: {
    scenario_id?: DemoScenarioId;
    prompt?: string;
    target_agent_id?: string;
  }) =>
    apiFetch<{ report: SentinelInvestigationReport }>('/v1/demo/sentinel/investigate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  runDemoSentinelStream: async (
    payload: { scenario_id?: DemoScenarioId; prompt?: string; target_agent_id?: string },
    onEvent: (event: SentinelStreamEvent) => void
  ): Promise<void> => streamSseEndpoint('/v1/demo/sentinel/investigate/stream', payload, onEvent),

  exportDemoSentinelInvestigation: (id: string, format: 'markdown' | 'json' = 'markdown') =>
    format === 'markdown'
      ? fetchTextEndpoint(`/v1/demo/sentinel/investigations/${id}/export?format=markdown`)
      : apiFetch<{ report: SentinelInvestigationReport }>(`/v1/demo/sentinel/investigations/${id}/export?format=json`),

  replayDemoSentinelInvestigation: (id: string) =>
    apiFetch<{ report: SentinelInvestigationReport }>(`/v1/demo/sentinel/investigations/${id}/replay`, {
      method: 'POST',
    }),

  cancelDemoSentinelInvestigation: (id: string) =>
    apiFetch<{ found: boolean; workflow_state: string }>(`/v1/demo/sentinel/investigations/${id}/cancel`, {
      method: 'POST',
    }),

  listSentinelTools: () =>
    apiFetch<{
      tools: SentinelToolSpec[];
      gemini: { configured: boolean; model: string; status_label: 'active' | 'unconfigured' };
    }>('/v1/sentinel/tools'),

  listSentinelInvestigations: () =>
    apiFetch<{ investigations: SentinelInvestigationReport[] }>('/v1/sentinel/investigations'),

  getSentinelInvestigation: (id: string) =>
    apiFetch<{ report: SentinelInvestigationReport }>(`/v1/sentinel/investigations/${id}`),

  runSentinelInvestigation: (payload: { prompt: string; target_agent_id?: string }) =>
    apiFetch<{ report: SentinelInvestigationReport }>('/v1/sentinel/investigations', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  runSentinelInvestigationStream: async (
    payload: { prompt: string; target_agent_id?: string },
    onEvent: (event: SentinelStreamEvent) => void
  ): Promise<void> => streamSseEndpoint('/v1/sentinel/investigations/stream', payload, onEvent),

  cancelSentinelInvestigation: (id: string) =>
    apiFetch<{ found: boolean; workflow_state: string }>(`/v1/sentinel/investigations/${id}/cancel`, {
      method: 'POST',
    }),

  replaySentinelInvestigation: (id: string) =>
    apiFetch<{ report: SentinelInvestigationReport }>(`/v1/sentinel/investigations/${id}/replay`, {
      method: 'POST',
    }),

  exportSentinelInvestigation: (id: string, format: 'markdown' | 'json' = 'markdown') =>
    format === 'markdown'
      ? fetchTextEndpoint(`/v1/sentinel/investigations/${id}/export?format=markdown`)
      : apiFetch<{ report: SentinelInvestigationReport }>(`/v1/sentinel/investigations/${id}/export?format=json`),

  simulatePolicyWhatIf: (payload: {
    agent_id: string;
    proposed_rules?: Array<{
      resource: string;
      action: string;
      effect: 'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED';
      constraints?: Record<string, unknown>;
      priority?: number;
    }>;
    what_if_grant_scope?: string;
  }) =>
    apiFetch<{ simulation: PolicySimulationResult }>('/v1/policies/simulate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  assistantPublicHelp: (message: string) =>
    apiFetch<PublicAssistantHelpResponse>('/v1/assistant/public-help', {
      method: 'POST',
      body: JSON.stringify({ message }),
    }),

  assistantChat: (payload: { message: string; current_section?: string }) =>
    apiFetch<AssistantChatResponse>('/v1/assistant/chat', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  assistantConfirm: (payload: { confirmation_id: string; decision: 'CONFIRM' | 'CANCEL' }) =>
    apiFetch<AssistantConfirmResponse>('/v1/assistant/confirm', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  downloadAgentPdfReport: async (agentId: string, filename?: string): Promise<void> => {
    const headers: Record<string, string> = {
      'X-Requested-With': 'AgentVault-SPA',
    };
    if (activeOwnerToken) {
      headers.Authorization = `Bearer ${activeOwnerToken}`;
    }
    const resp = await fetch(`/v1/assistant/agents/${encodeURIComponent(agentId)}/report.pdf`, {
      method: 'GET',
      credentials: 'include',
      headers,
    });
    if (!resp.ok) {
      const errBody = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
      throw new Error(String(errBody.message || errBody.error || `PDF download failed (HTTP ${resp.status})`));
    }
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename || `agentvault-report-${agentId}.pdf`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  },

  privateJudgeStatus: () => apiFetch<PrivateJudgeStatusResponse>('/v1/private-judge/status'),

  privateJudgeInitialize: () =>
    apiFetch<{ initialized: boolean; run: PrivateJudgeRunSummary }>('/v1/private-judge/initialize', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  privateJudgeReseed: () =>
    apiFetch<{ reseeded: boolean; run: PrivateJudgeRunSummary }>('/v1/private-judge/reseed', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  privateJudgeReset: () =>
    apiFetch<{
      reset: boolean;
      deleted_counts: Record<string, number>;
      total_deleted: number;
      audit_chain_valid: boolean;
      message: string;
    }>('/v1/private-judge/reset', {
      method: 'POST',
      body: JSON.stringify({}),
    }),
};
