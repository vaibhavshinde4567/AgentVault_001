# AgentVault — Sentinel 2.0 Architecture, Tool Registry & Security Model

## 1. Overview & Separation of Authority
Sentinel 2.0 is AgentVault's bounded autonomous security investigator, built strictly under the rule:
- **Sentinel investigates, adapts its plan, reconciles specialists, and recommends actions.**
- **The deterministic Security Gateway enforces identity, default-deny policies, delegation intersections, spend limits, human MFA approvals, and SHA-256 audit logging.**

Sentinel never grants permissions, approves transactions, disables policies, mutates SQLite tables autonomously, or bypasses the Security Gateway.

## 2. Autonomous Observe–Decide–Replan Loop (`server/ai/sentinelEngine.ts`)
1. **Workflow States**: `Queued -> Planning -> Investigating -> Replanning -> Completed | Failed | Cancelled | Awaiting approval`, persisted in `sentinel_runs`, `sentinel_steps`, and legacy `sentinel_investigations`.
2. **Observation-Driven Branching**:
   - Always starts with `sentinel.inspect_agent_identity`.
   - Missing or cross-tenant target agent immediately stops with `INSUFFICIENT_EVIDENCE` (`AGENT_NOT_FOUND`).
   - Revoked or zero-credential agents branch directly to `sentinel.investigate_audit` and `sentinel.generate_report`, skipping unnecessary active-agent probes.
   - Child agents (`parent_agent_id != null`) trigger `sentinel.inspect_delegation`; active payment-capable agents trigger `sentinel.analyze_transaction_risk`; open alerts/blocked events trigger `sentinel.advise_policy`.
   - When iteration 2 deviates from the initial plan, `revised_plan` and `replanning_reason` are recorded and emitted via SSE (`replanned`).
3. **Execution Budgets & Reliability**:
   - `max_iterations` (bounded 2..12, default 8), `max_tool_calls` (bounded 2..12, default 8), `max_duration_ms` (bounded 1,000..30,000 ms, default 15,000 ms).
   - Operator cancellation (`POST /api/runs/:id/stop`), deterministic replay, and report synthesis.
4. **Gemini Integration Honesty (`server/ai/interactionsClient.ts`, `server/ai/modelConfig.ts`)**:
   - On custom workspace prompts when `GEMINI_API_KEY` is configured, calls configurable planner/reader models (`GEMINI_PLANNER_MODEL`, `GEMINI_READER_MODEL`, `GEMINI_READER_FALLBACK_MODEL`) with `FunctionDeclaration` schemas. Every model proposal passes gateway and safety validation before execution.
   - When `GEMINI_API_KEY` is absent, reports `runtime_mode: 'unconfigured'` (`AI unavailable`).
   - When Gemini fails with 404 or rate limits across fallback models, transparently transitions to `runtime_mode: 'deterministic_fallback'`.
   - Fixed **Launch Demo** scenarios always execute deterministically through the real Security Gateway.

## 3. Registered Sentinel Tool Catalog (`server/ai/sentinelToolsV2.ts`)
All 10 tools enforce schema validation, `additionalProperties`/unexpected parameter rejection, SQL/command/script pattern guards, cross-tenant `owner_user_id` override blocking, duplicate-call prevention, per-tool timeouts, `ToolCircuitBreaker`, and recursive secret redaction (`redactSensitiveFields`):

| Tool ID | Mutating | Purpose |
| --- | --- | --- |
| `sentinel.inspect_agent_identity` | No | Inspects agent lifecycle status, lineage, credential metadata, and optional synthetic revoked/expired probes |
| `sentinel.analyze_permissions` | No | Evaluates default-deny policy previews and identifies excessive privileges |
| `sentinel.inspect_delegation` | No | Computes parent-child delegation intersection and optional escalation boundary probes |
| `sentinel.analyze_transaction_risk` | No | Inspects `spend_ledger`, pending/expired approvals, and optional limit/idempotency probes |
| `sentinel.analyze_behaviour` | No | Quantifies blocked event ratio, bursts, monitoring alerts, and SSRF/unknown-tool probes |
| `sentinel.analyze_prompt_injection` | No | Scans untrusted text and catalogue fixtures for injection override patterns |
| `sentinel.investigate_audit` | No | Queries tenant audit events and verifies global SHA-256 hash-chain integrity |
| `sentinel.advise_policy` | No | Non-mutating policy What-If analysis producing least-privilege recommendations |
| `sentinel.request_emergency_response` | Yes (gated) | Gateway boundary probe or MFA + role + human-confirmation gated emergency recommendation |
| `sentinel.generate_report` | No | Finalizes loop cleanly prior to report synthesis |

## 4. Bounded Sentinel Execution & Safety Controls (`server/ai/sentinelEngine.ts`, `server/ai/safetyRules.ts`)
- 6 specialists (`IdentitySpecialist`, `PermissionDelegationSpecialist`, `BehaviourAnalysisSpecialist`, `TransactionRiskSpecialist`, `ThreatPromptInjectionSpecialist`, `AuditEvidenceSpecialist`).
- Executed with `MAX_CONCURRENT_SPECIALISTS = 2` and `SPECIALIST_TIMEOUT_MS = 2500`.
- Reconciles findings, detects contradictions (e.g., `ACTIVE` agent with 0 credentials, child policy vs delegation scope narrowing), rejects unsupported critical claims lacking `evidence_refs`, and survives specialist timeouts (`TIMED_OUT`) or schema exceptions (`FAILED`).

## 5. Read-Only Policy Simulator (`POST /v1/policies/simulate`)
- Evaluates hypothetical rule edits and `what_if_grant_scope` against 6 standard probes (`catalog:read`, ₹850, ₹1,450, ₹5,000, `email:read`, `agent:delegate`) plus descendant agent effective scopes.
- Rejects wildcards (`WILDCARD_POLICY_REJECTED`), returns `active_policy_mutated: false`, and never writes to SQLite policy tables.

## 6. Capability Classification (Verified Honest Status)
- **IMPLEMENTED AND TESTED**:
  - Bounded Sentinel 2.0 loop, dynamic replanning, tool registry + validator + circuit breaker + secret redaction, deterministic risk breakdown, Read-Only Policy Simulator, SSE streaming, cancellation, replay, tenant isolation, Launch Demo scenarios, non-destructive demo reset, Dashboard telemetry, and local SQLite persistence (`npm test` + `tsc --noEmit` + `vite build` + Chromium E2E verification).
- **CONFIGURATION / PROVIDER-DEPENDENT**:
  - Gemini LLM reasoning (`server/ai/interactionsClient.ts` & `server/ai/modelConfig.ts`): uses configurable models (`GEMINI_PLANNER_MODEL`, `GEMINI_READER_MODEL`, `GEMINI_READER_FALLBACK_MODEL`), falls back to deterministic mode when `GEMINI_API_KEY` is unconfigured or models fail/return 404, and exposes `runtime_mode` honestly.
  - Direct Google OAuth & external Free SMS webhook: implemented with HMAC state & SSRF guards; require runtime environment credentials (`GOOGLE_OAUTH_CLIENT_ID`/`GOOGLE_OAUTH_CLIENT_SECRET`, `FREE_SMS_WEBHOOK_URL`) to hit live external providers.
  - Hosted Supabase DB persistence: schema/RLS migration provided; preview runtime uses local SQLite WAL (`AWAITING_SERVER_CREDENTIALS` until server Postgres credentials are set).
