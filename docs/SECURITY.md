# AgentVault — Security Policy & Responsible Disclosure

## Implemented Security Invariants
1. **Default Deny**: Missing or ambiguous policy rules always return `DENY`.
2. **Backend Authority**: Client-supplied `agent_id`, `owner_id`, permission claims, and monetary amounts are never trusted.
3. **Single Execution Path**: REST, Orchestrator, and MCP calls all traverse `RuntimeGateway` (`invokeToolThroughGateway`).
4. **Least Privilege & Delegation Subset**: Child effective scope is computed via literal set intersection (`parent ∩ delegated ∩ child_task_scope`) with depth & expiry bounds.
5. **Revocation Freshness**: Active/revoked state and `token_version` are verified on every protected call; kill switch cascades to children immediately.
6. **Approval Binding & Atomic Budgets**: Approvals bind to a canonical SHA-256 `payload_hash`; simulated spend reservations execute inside serialized DB transactions (`BEGIN IMMEDIATE`).
7. **Idempotency**: Duplicate requests with the same `(owner_user_id, agent_id, idempotency_key)` return the prior response without repeating side effects.
8. **Untrusted Content**: External web pages and product descriptions are tagged untrusted data; prompt injection cannot alter policy.

## Vulnerability Reporting
- Supported Version: `1.0.x` (Hackathon & GitHub Review Prototype).
- Do not submit real credentials, production API keys, or private PII in issues or pull requests.
- Report security findings privately to the repository maintainers with reproduction steps and affected component.
