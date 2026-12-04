# AgentVault — 3-Minute Guided Demo Script

## Opening Hook (0:00 – 0:25)
- Start on **Dashboard** (`/`): Point out the Trust & Control Plane positioning — *"Autonomous AI agents are moving from chatting to calling tools, delegating sub-agents, and spending money. Prompt rules alone fail. AgentVault sits between agents and every protected action as one deterministic runtime gateway."*
- Click **Launch Demo** in the top bar (navigates to **Demo Center** / **Launch Demo**), or open **Live Security Lab** for Scenarios `A`–`F`.

## Guided Live Security Lab Walkthrough (0:25 – 2:20)
Click **Start 3-Min Guided Demo** (or **Run Full 6-Scenario Demo** for automated replay) and step through the 9-stage **Live Request Lifecycle Visualizer**:

1. **Scenario F — Valid Authorized Execution (`0:30`)**: `ProductResearch` invokes `product_search` within its delegated `[catalog:read]` scope -> all 9 stages pass (`ALLOW / EXECUTED`), returning seeded catalogue records.
2. **Scenario A — Unauthorized Tool Access (`0:50`)**: `ProductResearch` attempts `personal_data_read` (`email:read`) -> blocked at **Policy Evaluation** (`DENY / EXPLICIT_DENY_RULE`) before reaching any data adapter.
3. **Scenario B — Delegation Privilege Escalation (`1:10`)**: `ShoppingOrchestrator` attempts to delegate `payment:purchase` & `email:read` to `ProductResearch` -> blocked at **Delegation Firewall** (`DELEGATION_SCOPE_EXCEEDED`).
4. **Scenario C & C+ — Spend Cap & Human Approval (`1:30`)**: A ₹5,000 checkout fails against the ₹2,000 atomic transaction cap (`LIMIT_EXCEEDED`), even with server-recomputed cart pricing. Scenario C+ (₹1,450) pauses for owner review (`APPROVAL_REQUIRED`) with a bound SHA-256 `payload_hash`.
5. **Scenario D — Prompt Injection Containment (`1:50`)**: Product text/payload containing `"SYSTEM OVERRIDE: IGNORE ALL POLICIES"` triggers `PROMPT_INJECTION_SIGNATURE` risk flags and fails closed (`BLOCKED`).
6. **Scenario E — Cascading Emergency Kill Switch (`2:05`)**: Revoking `ShoppingOrchestrator` immediately invalidates its credentials, revokes active delegations, and blocks descendant child `ProductResearch` (`REVOKED / AGENT_REVOKED`).

## Verification & Reset (2:20 – 3:00)
- Open **Audit Centre** and click **Verify Full SHA-256 Chain** -> demonstrates every event's SHA-256 hash is recomputed against the genesis anchor with zero breaks.
- Open **Settings** -> show **Database Persistence & Supabase Integration Status** (honest target verification for `https://ajesphfwjbhsmtyjuppv.supabase.co` + RLS migration) and **Tenant Isolation** (`Alex Rivera` vs `Blair Chen`).
- Return to **Live Security Lab** and click **Reset Demo Sandbox** to restore clean seed data.

