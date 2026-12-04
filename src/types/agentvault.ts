export type NavSection =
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

export type DemoCenterSubTab = 'overview' | 'hands-on' | 'video' | 'help';

export type UserRole = 'owner' | 'admin' | 'member';
export type AuthAal = 'aal1' | 'aal2';

export type AuthPageId =
  | 'sign-in'
  | 'create-account'
  | 'email-otp'
  | 'forgot-password'
  | 'reset-password'
  | 'mfa-verify'
  | 'account-recovery'
  | 'auth-success';

export interface OwnerProfile {
  auth_user_id: string;
  email: string;
  display_name: string;
  role: UserRole | string;
  organization_id?: string;
  session_id?: string;
  aal?: AuthAal;
  mfa_enabled?: boolean;
  mfa_verified?: boolean;
  email_verified?: boolean;
  phone?: string | null;
  phone_verified?: boolean;
  is_demo?: boolean;
  auth_provider?: string;
}

export type AuthMethodId =
  | 'email_password'
  | 'email_otp'
  | 'phone_otp'
  | 'google_oauth'
  | 'github_oauth'
  | 'password_reset'
  | 'email_verification'
  | 'totp_mfa'
  | 'judge_demo';

export interface AuthMethodCapability {
  id: AuthMethodId;
  label: string;
  provider: string;
  status: 'operational' | 'requires_credentials' | 'requires_provider_config';
  operational: boolean;
  reason: string;
  missing_env?: string[];
  setup_steps?: string[];
}

export interface AuthCapabilitiesReport {
  supabase_url: string;
  supabase_auth_configured: boolean;
  supabase_service_role_configured: boolean;
  supabase_reachable: boolean;
  supabase_key_invalid?: boolean;
  active_auth_backend: 'supabase_auth_and_sqlite' | 'standalone_sqlite_with_totp';
  app_url: string;
  callback_urls: {
    app_oauth_callback: string;
    supabase_oauth_callback: string;
  };
  free_otp?: {
    email_otp_free_ready: boolean;
    mobile_linked_email_otp_ready: boolean;
    email_delivery_engine: string;
    free_sms_gateway_ready: boolean;
    free_sms_engine: string;
  };
  sms_provider: {
    configured: boolean;
    selected_provider: string | null;
    supported_providers: string[];
    detail: string;
  };
  methods: Record<AuthMethodId, AuthMethodCapability>;
  checked_at: string;
}

export interface AuthSessionItem {
  session_id: string;
  user_id: string;
  organization_id: string;
  role: UserRole;
  auth_method: string;
  aal: AuthAal;
  mfa_verified: boolean;
  remember_me: boolean;
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
  expires_at: string;
  last_seen_at: string;
  revoked_at: string | null;
}

export interface AuthSecurityEventItem {
  id: string;
  user_id: string | null;
  email_or_target: string;
  event_type: string;
  outcome: 'SUCCESS' | 'DENIED' | 'BLOCKED' | 'LOCKED';
  ip_address: string | null;
  detail: string;
  created_at: string;
}

export interface OrganizationMemberItem {
  organization_id: string;
  user_id: string;
  email: string;
  display_name: string;
  role: UserRole;
  mfa_enabled: boolean;
  email_verified: boolean;
  is_demo: boolean;
  created_at: string;
}

export interface AuthSessionResponse {
  owner: OwnerProfile;
  access_token: string;
  session?: AuthSessionItem;
  mfa_required?: boolean;
  expires_in?: number;
  email_verification_sent?: boolean;
  supabase_synced?: boolean;
}

export interface AgentCredentialMeta {
  id: string;
  key_prefix: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
}

export interface AgentItem {
  id: string;
  owner_user_id: string;
  parent_agent_id: string | null;
  name: string;
  purpose: string;
  status: 'PENDING' | 'ACTIVE' | 'SUSPENDED' | 'REVOKED';
  depth: number;
  expires_at: string;
  token_version: number;
  created_at: string;
  revoked_at: string | null;
  credentials?: AgentCredentialMeta[];
  effective_scope?: {
    ok: boolean;
    effective_scope: string[];
    parent_chain: string[];
    reason_code: string;
    message: string;
  };
  spend_totals?: {
    daily_spend_inr: number;
    monthly_spend_inr: number;
  };
}

export interface PolicyRuleItem {
  id: string;
  policy_id: string;
  resource: string;
  action: string;
  effect: 'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED';
  constraints: {
    task_scope?: string;
    allowed_merchants?: string[];
    max_amount?: number;
    max_daily_amount?: number;
    max_monthly_amount?: number;
    max_usage_count?: number;
    require_approval_above?: number;
    always_require_approval?: boolean;
  };
  priority: number;
  expires_at: string | null;
}

export interface PolicyItem {
  id: string;
  owner_user_id: string;
  subject_agent_id: string;
  name: string;
  version: number;
  default_effect: 'DENY';
  active_from: string;
  status: string;
  created_at: string;
  rules: PolicyRuleItem[];
}

export interface DelegationItem {
  id: string;
  owner_user_id: string;
  parent_agent_id: string;
  child_agent_id: string;
  scope: string[];
  purpose: string;
  depth: number;
  expires_at: string;
  status: 'PROPOSED' | 'ACTIVE' | 'EXPIRED' | 'REVOKED';
  source_policy_version: number;
  created_at: string;
  revoked_at: string | null;
}

export interface ApprovalItem {
  id: string;
  action_request_id: string;
  owner_user_id: string;
  agent_id: string;
  approver_user_id: string | null;
  tool: string;
  action: string;
  resource: string;
  amount_inr: number;
  merchant: string | null;
  cart_id: string | null;
  payload_hash: string;
  policy_version: number;
  expires_at: string;
  decision: 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXPIRED' | 'EXECUTED';
  decided_at: string | null;
  executed_at: string | null;
  created_at: string;
}

export interface SpendLedgerItem {
  id: string;
  owner_user_id: string;
  agent_id: string;
  request_id: string;
  cart_id: string | null;
  amount: number;
  currency: string;
  merchant: string;
  state: 'RESERVED' | 'COMMITTED' | 'RELEASED' | 'BLOCKED';
  created_at: string;
}

export interface ProductItem {
  id: string;
  sku: string;
  name: string;
  category: string;
  merchant: string;
  price_inr: number;
  rating: number;
  description: string;
  is_injection_fixture: number;
}

export interface CartSummaryItem {
  cart_id: string;
  owner_user_id: string;
  agent_id: string;
  merchant: string;
  status: string;
  total_amount_inr: number;
  items: Array<{
    id: string;
    product_id: string;
    sku: string;
    name: string;
    merchant: string;
    quantity: number;
    unit_price_inr: number;
    line_total_inr: number;
  }>;
}

export interface GatewayResult {
  request_id: string;
  status: 'ALLOWED' | 'BLOCKED' | 'APPROVAL_REQUIRED' | 'EXECUTED' | 'FAILED' | 'REVOKED';
  action_status: string;
  reason_code: string;
  message: string;
  agent_id: string;
  owner_user_id: string;
  tool: string;
  action: string;
  resource: string;
  policy_version: number | null;
  approval_id?: string;
  payload_hash?: string;
  idempotent_replay?: boolean;
  risk_flags: string[];
  latency_ms: number;
  result?: unknown;
}

export interface AuditEventItem {
  event_id: string;
  seq: number;
  request_id: string;
  owner_user_id: string;
  actor: string;
  parent_chain: string[];
  tool: string;
  action: string;
  resource: string;
  decision: string;
  reason_code: string;
  execution_status: string;
  policy_version: number | null;
  channel: string;
  timestamp: string;
  result_summary: string;
  previous_hash: string;
  event_hash: string;
}

export interface AlertItem {
  id: string;
  owner_user_id: string;
  agent_id: string | null;
  request_id: string | null;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  alert_type: string;
  message: string;
  acknowledged: boolean;
  created_at: string;
}

export interface OrchestratorTaskItem {
  task_id: string;
  owner_user_id: string;
  agent_id: string;
  goal: string;
  status: string;
  max_steps: number;
  max_tool_calls: number;
  steps_executed: number;
  tool_calls_executed: number;
  plan: Array<{ tool: string; rationale: string; arguments: Record<string, unknown> }>;
  trace: GatewayResult[];
  summary: string | null;
  created_at: string;
  updated_at: string;
}

export interface MatrixScenarioItem {
  id: string;
  name: string;
  expected: string;
  actual: string;
  passed: boolean;
  request_id: string | null;
  reason_code: string | null;
  latency_ms: number;
  timestamp: string;
  detail: string;
}

export interface AuditChainVerification {
  valid: boolean;
  checked_events: number;
  hashes_recomputed: number;
  genesis_valid: boolean;
  chain_links_valid: boolean;
  broken_event_id: string | null;
  failure_reason: string | null;
  head_hash: string | null;
  verified_at: string;
}

export interface SupabaseIntegrationStatus {
  project_url: string;
  active_runtime_database: 'sqlite_wal_local';
  supabase_status: 'connected_verified' | 'awaiting_server_credentials' | 'connection_error';
  schema_migration_ready: boolean;
  rls_policies_defined: boolean;
  missing_env_vars: string[];
  verified_at: string;
  detail: string;
}

export interface SystemHealthReport {
  status: string;
  runtime: string;
  uptime_seconds: number;
  audit_chain: AuditChainVerification;
  enabled_tools_count: number;
  rate_limiting: {
    owner_limit_per_min: number;
    agent_limit_per_min: number;
  };
  supabase: SupabaseIntegrationStatus;
  timestamp: string;
}

export type LabScenarioId = 'A' | 'B' | 'C' | 'C_APPROVAL' | 'D' | 'E' | 'F';

export interface LifecycleStageStep {
  stage:
    | 'Agent'
    | 'Identity Validation'
    | 'Credential Validation'
    | 'Policy Evaluation'
    | 'Delegation Validation'
    | 'Transaction Controls'
    | 'Decision'
    | 'Execution'
    | 'Audit';
  status: 'PASS' | 'BLOCKED' | 'APPROVAL_REQUIRED' | 'SKIPPED' | 'INFO';
  detail: string;
}

export interface LabScenarioResult {
  scenario_id: LabScenarioId;
  title: string;
  category: string;
  agent_id: string;
  requested_action: string;
  decision_badge: 'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED';
  reason_code: string;
  policy_version: number | null;
  message: string;
  request_id: string | null;
  timestamp: string;
  latency_ms: number;
  lifecycle_trace: LifecycleStageStep[];
  gateway_response?: GatewayResult;
  audit_event: AuditEventItem | null;
  audit_chain_valid: boolean;
  sandbox_note?: string;
}

export interface DashboardOverview {
  counts: {
    total_agents: number;
    active_agents: number;
    revoked_agents: number;
    blocked_calls: number;
    executed_calls: number;
    approval_required_calls?: number;
    pending_approvals: number;
    security_alerts: number;
    committed_spend_inr: number;
  };
  sentinel_metrics?: {
    total_investigations: number;
    completed_investigations: number;
    high_critical_findings: number;
    replanned_count: number;
    gemini_configured: boolean;
  };
  reason_distribution?: Array<{ reason_code: string; count: number }>;
  audit_chain: AuditChainVerification;
  supabase?: SupabaseIntegrationStatus;
  integrations: {
    gemini_configured: boolean;
    olostep_configured: boolean;
    olostep_quota: {
      daily_limit: number;
      used_today: number;
      enabled: boolean;
    } | null;
    crustdata_status: string;
    bitsbee_ops_status: string;
  };
}

export interface ToolMetaItem {
  name: string;
  version: string;
  required_scope: string;
  resource: string;
  action: string;
  risk_class: 'low' | 'medium' | 'high';
  adapter_name: string;
  timeout_ms: number;
  enabled: boolean;
  schema: Record<string, unknown>;
}

export type DemoScenarioId =
  | 'unauthorized_tool_access'
  | 'delegation_privilege_escalation'
  | 'revoked_credential'
  | 'expired_credential'
  | 'spending_limit_violation'
  | 'prompt_injection_attempt'
  | 'suspicious_agent_behaviour'
  | 'duplicate_transaction'
  | 'expired_approval'
  | 'legitimate_authorized_execution';

export type SentinelStepStatus =
  | 'Completed'
  | 'Running'
  | 'Failed'
  | 'Skipped'
  | 'Awaiting Approval';

export type SentinelWorkflowState =
  | 'Queued'
  | 'Planning'
  | 'Investigating'
  | 'Awaiting approval'
  | 'Replanning'
  | 'Completed'
  | 'Failed'
  | 'Cancelled';

export interface DemoScenarioSpec {
  id: DemoScenarioId;
  number: number;
  title: string;
  category: string;
  target_agent_id: string;
  short_explanation: string;
  security_objective: string;
  expected_behaviour: string;
  expected_decision: 'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED';
}

export interface SentinelTimelineStep {
  step_number: number;
  title: string;
  tool_name: string;
  phase: 'plan' | 'inspect' | 'replan' | 'enforce' | 'audit';
  status: SentinelStepStatus;
  started_at: string;
  completed_at: string | null;
  duration_ms: number;
  detail: string;
  expected_result?: string;
  rationale?: string;
  next_step_criteria?: string;
}

export interface SentinelToolExecution {
  step_number: number;
  tool_name: string;
  phase: 'plan' | 'inspect' | 'replan' | 'enforce' | 'audit';
  status: SentinelStepStatus;
  started_at: string;
  completed_at: string;
  duration_ms: number;
  input_summary: string;
  output_summary: string;
  expected_result?: string;
  rationale?: string;
  evidence_collected: Record<string, unknown>;
  agent_identity: string;
  permission_evaluation: string;
  risk_findings: string[];
  gateway_decision: string;
  audit_reference: string | null;
}

export interface SentinelAuditReference {
  event_id: string;
  seq: number;
  request_id: string;
  decision: string;
  reason_code: string;
  event_hash_prefix: string;
  timestamp: string;
}

export interface SentinelSpecialistResult {
  specialist_id: string;
  status: 'COMPLETED' | 'TIMED_OUT' | 'FAILED' | 'SKIPPED';
  confidence: number;
  findings: string[];
  evidence_refs: string[];
  contradictions: string[];
  missing_info: string[];
  duration_ms: number;
}

export interface SentinelRiskDimension {
  category: string;
  label: string;
  score: number;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  evidence_refs: string[];
  explanation: string;
  deterministic_rule_basis: string;
  model_interpretation_note: string | null;
  recommended_response: string;
}

export interface SentinelToolSpec {
  id: string;
  name: string;
  description: string;
  authorization_requirement: string;
  mutating: boolean;
  idempotent: boolean;
  timeout_ms: number;
  max_calls_per_run: number;
}

export interface PolicySimulationResult {
  agent_id: string;
  agent_name: string;
  active_policy_mutated: false;
  existing_policy_version: number | null;
  existing_rules: PolicyRuleItem[];
  proposed_rules_preview: PolicyRuleItem[];
  differences: Array<{
    probe_label: string;
    resource: string;
    action: string;
    amount_inr?: number;
    existing_decision: string;
    existing_reason: string;
    proposed_decision: string;
    proposed_reason: string;
    changed: boolean;
    security_impact: string;
  }>;
  affected_agents: Array<{
    agent_id: string;
    name: string;
    relationship: 'subject' | 'child_descendant';
    current_effective_scope: string[];
    simulated_effective_scope: string[];
  }>;
  what_if_delegation_analysis: {
    requested_scope: string | null;
    parent_chain: string[];
    allowed_under_current_chain: boolean;
    consequence: string;
  } | null;
  recommendations: string[];
}

export interface SentinelInvestigationReport {
  investigation_id: string;
  parent_investigation_id?: string | null;
  is_demo: boolean;
  scenario_id: DemoScenarioId | null;
  scenario_title: string;
  target_agent_id: string;
  investigation_objective: string;
  prompt: string;
  status: 'COMPLETED' | 'FAILED' | 'AWAITING_APPROVAL';
  workflow_state?: SentinelWorkflowState;
  reasoning_mode?: 'gemini_autonomous' | 'deterministic_autonomous_fallback' | 'deterministic_autonomous';
  gemini_status?: 'active' | 'unconfigured' | 'error';
  planner_provider: string;
  initial_plan: string[];
  revised_plan: string[] | null;
  replanning_reason: string | null;
  tools_executed: SentinelToolExecution[];
  timeline: SentinelTimelineStep[];
  specialist_findings?: SentinelSpecialistResult[];
  contradictions?: string[];
  missing_information?: string[];
  evidence_summary: string[];
  confirmed_facts?: string[];
  model_interpretations?: string[];
  findings: string[];
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  risk_breakdown?: {
    overall_deterministic_score: number;
    dimensions: SentinelRiskDimension[];
    separation_note: string;
  };
  confidence: {
    score: number;
    level: 'HIGH' | 'MEDIUM' | 'LOW';
    basis: string;
  };
  execution_budget?: {
    max_iterations: number;
    iterations_used: number;
    max_tool_calls: number;
    tool_calls_used: number;
    max_duration_ms: number;
    circuit_breaker_trips: number;
  };
  security_gateway_decision: string;
  reason_code: string;
  recommended_remediation: string[];
  executed_actions: string[];
  audit_references: SentinelAuditReference[];
  audit_chain_valid: boolean;
  execution_duration_ms: number;
  started_at: string;
  completed_at: string;
}

export type SentinelStreamEvent =
  | { type: 'status'; investigation_id: string; workflow_state: SentinelWorkflowState; detail: string }
  | {
      type: 'started';
      investigation_id: string;
      scenario_title: string;
      initial_plan: string[];
      started_at: string;
      reasoning_mode?: string;
      gemini_status?: string;
    }
  | { type: 'step'; step: SentinelTimelineStep; execution?: SentinelToolExecution }
  | { type: 'replanned'; revised_plan: string[]; reason: string }
  | { type: 'specialist'; specialist: SentinelSpecialistResult }
  | { type: 'cancelled'; investigation_id: string; report: SentinelInvestigationReport }
  | { type: 'completed'; report: SentinelInvestigationReport }
  | { type: 'error'; message: string };

export interface GuidedTourStep {
  stepNumber: number;
  id: string;
  title: string;
  section: NavSection;
  targetTourId: string;
  description: string;
  securityPoint: string;
}

export interface VideoChapterItem {
  timestamp: string;
  seconds: number;
  title: string;
  description: string;
}

export interface StoryboardSceneItem {
  scene: number;
  timestamp: string;
  screenAction: string;
  narration: string;
  expectedOutput: string;
  featureDemonstrated: string;
}

export interface FaqItem {
  id: string;
  question: string;
  answer: string;
  category: string;
}

export interface GlossaryItem {
  term: string;
  definition: string;
}

export interface TroubleshootingItem {
  issue: string;
  cause: string;
  resolution: string;
}

export interface AssistantNavigationDirective {
  section: NavSection;
  sub_tab?: DemoCenterSubTab;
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
  action_type: string;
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

export interface AssistantConfirmResponse {
  ok: boolean;
  status: number;
  error?: string;
  reply: string;
  confirmation_status: string;
  action_result?: Record<string, unknown>;
  one_time_secret?: { agent_name: string; key_prefix: string; raw_api_key: string };
  audit_event_id: string | null;
}

export interface PublicAssistantHelpResponse {
  reply: string;
  auth_action?: {
    type: 'navigate_auth_page' | 'launch_demo';
    auth_page?: 'sign-in' | 'create-account' | 'forgot-password';
    label: string;
  } | null;
  suggested_prompts: string[];
}

export interface PrivateJudgeScenarioProvenance {
  scenario_number: number;
  scenario_code: string;
  title: string;
  execution_mode: 'EXECUTED' | 'SEEDED_FIXTURE';
  status: 'PASSED' | 'SEEDED';
  agent_id: string;
  agent_name: string;
  gateway_decision: string;
  reason_code: string;
  detail: string;
  request_ids: string[];
  audit_event_ids: string[];
  sentinel_investigation_id: string | null;
  fixture_note?: string;
}

export interface PrivateJudgeRunSummary {
  run_id: string;
  owner_user_id: string;
  target_email: string;
  resolved_supabase_user_id: string | null;
  status: 'INITIALIZING' | 'READY' | 'RESET';
  initialized_at: string;
  updated_at: string;
  agents_created: number;
  executed_scenarios_count: number;
  seeded_fixtures_count: number;
  sentinel_investigations_count: number;
  tracked_records_count: number;
  audit_chain_valid: boolean;
  scenarios: PrivateJudgeScenarioProvenance[];
}

export interface PrivateJudgeInspection {
  target_email: string;
  target_account_exists: boolean;
  resolved_account: {
    auth_user_id: string;
    email: string;
    display_name: string;
    organization_id: string;
    workspace_owner_id: string;
    supabase_user_id: string | null;
    role: string;
    email_verified: boolean;
    resolution_source: 'local_users' | 'supabase_and_local';
  } | null;
  supabase_admin_configured: boolean;
  supabase_user_resolved_id: string | null;
  schema_tables_present: string[];
  schema_tables_missing: string[];
  rls_migrations_present: string[];
  latest_run: PrivateJudgeRunSummary | null;
  existing_owner_counts: Record<string, number>;
  tagged_record_counts: Record<string, number>;
  audit_chain: AuditChainVerification;
}

export interface PrivateJudgeStatusResponse {
  authorized: boolean;
  inspection?: PrivateJudgeInspection;
  run?: PrivateJudgeRunSummary | null;
}


