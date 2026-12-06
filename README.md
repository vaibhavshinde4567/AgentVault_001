<div align="center">

# 🛡️ AgentVault

**Trust Every Agent. Control Every Action.**

[![🚀 Live Demo](https://img.shields.io/badge/%F0%9F%9A%80-Live%20Demo-2563eb?style=for-the-badge)](https://agentvault-001.ai.studio)

</div>

AgentVault combines an encrypted personal vault with a runtime security gateway for AI-agent actions. It provides a useful vault and security checkup even without agents, and policy checks, approval gates, and audit records when agents are used.

## The Problem

AI agents can act on our behalf, but giving them raw passwords or broad credentials creates risk. A compromised prompt, excessive permission, or unintended action can expose information or trigger changes that are difficult to investigate afterward.

## The Solution

AgentVault brokers agent actions through a default-deny Runtime Security Gateway. Credentials stay in a personal vault, and supported requests are checked against validation, policies, delegation scope, spend limits, and approvals before execution. Decisions are recorded in an auditable ledger.

The personal vault and local security checkup are useful without connecting any agents.

## Screenshots

| Home | My Vault |
|---|---|
| ![AgentVault home screen](docs/screenshots/home-desktop.png) | ![AgentVault vault screen](docs/screenshots/vault-desktop.png) |

| Activity | Assistant |
|---|---|
| ![AgentVault activity screen](docs/screenshots/activity-desktop.png) | ![AgentVault assistant screen](docs/screenshots/assistant-desktop.png) |

**Mobile:** ![AgentVault security screen on mobile](docs/screenshots/security-mobile.png)

## Try It in 60 Seconds

1. Open the app and click **Launch Demo** to enter the isolated demo workspace.
2. Open **Security Lab** and run **Scenario G — Vault Exfiltration Blocked**.
3. Open **Activity** to review the recorded decision and receipt.
4. Press **STOP ALL** and confirm to revoke active agents and cancel pending approvals.

## Key Features

| Feature | What it does |
|---|---|
| Encrypted Personal Vault | Stores vault records using per-record AES-256-GCM encryption with server-side HKDF-SHA256 key derivation. Secrets are masked by default and revealing one requires step-up re-authentication. |
| Local Security Checkup | Checks stored passwords locally using HMAC-SHA256 comparisons and identifies weak or reused credentials and other configured security findings. |
| Runtime Security Gateway | Applies default-deny policy enforcement, request validation, delegation scope checks, spend limits, and approval requirements to supported agent actions. |
| Vault Proxy | Brokers credential use server-side so the agent does not receive the plaintext credential. |
| Plain-English Rule Compiler | Converts supported natural-language rules into previewable, versioned policies; unsupported or ambiguous rules fail closed. |
| Sentinel and Assistant | Supports bounded security investigations and assistant workflows, with deterministic behavior when Gemini is not configured. |
| STOP ALL | Revokes active agents and delegations, cancels pending approvals, and flags vault items for rotation. |
| Activity Receipts | Records human-readable action results and supports Undo for actions that are reversible. |
| Isolated Demo Workspace | Provides a resettable workspace for exploring the app and Security Lab scenarios. |

## How It Works

A request is checked in sequence: credential validation, schema and SSRF checks, default-deny policy evaluation, delegation scope intersection, spend and approval checks, tool execution, and audit recording. A failed check blocks the request.

```text
+-----------------------------------------------------------------------+
|  Browser SPA (React 19 + Tailwind CSS v4 + Vite)                      |
|  Home · My Vault · Agents · Activity · Approvals · Security · Settings|
|  + Global Sentinel Assistant · Advanced Tools (Policies, Lab, Audit)  |
+-----------------------------------+-----------------------------------+
                                    | HTTPS / Bearer Session JWT
                                    v
+-----------------------------------------------------------------------+
|  Express 4 Server (server.ts / server/api/routes.ts)                  |
|  - Auth, MFA (TOTP RFC 6238), Step-Up Reauth, Rate Limiter, Redaction |
|  - Personal Vault AES-256-GCM Envelope + Local Security Checkup       |
|  - Plain-English Rule Compiler -> Versioned Policies                  |
+-----------------------------------+-----------------------------------+
                                    | REST / MCP / Orchestrator / Lab
                                    v
+-----------------------------------------------------------------------+
|  Runtime Security Gateway (server/services/gatewayService.ts)         |
|  1. Credential / Token Check     5. Spend Caps & Payload-Hash Approval|
|  2. Schema & SSRF Validation     6. Tool Registry & Vault Proxy       |
|  3. Default-Deny Policy Engine   7. SHA-256 Hash-Chained Audit Ledger |
|  4. Delegation Scope Intersection                                     |
+-----------------------------------+-----------------------------------+
                                    |
          +-------------------------+-------------------------+
          v                                                   v
+-----------------------------+               +-----------------------------+
| Local SQLite (WAL) Default  |               | Optional BYO Supabase       |
| node:sqlite (Zero-Config)   |               | Postgres + Auth + RLS       |
+-----------------------------+               +-----------------------------+
```

## Tech Stack

| Layer | Technology |
|---|---|
| Runtime | Node.js `>= 22.18.0` |
| Backend | Express 4, TypeScript, `node:crypto` |
| Frontend | React 19, Vite 8, Tailwind CSS v4, Lucide Icons |
| Database | Local `node:sqlite` in WAL mode by default; optional Supabase PostgreSQL and Auth |
| Optional AI | Google Gemini through a server-side `GEMINI_API_KEY`; deterministic fallback when unset |
| Reference stack | Python FastAPI and SQLAlchemy under `services/api/` (not the live Node runtime) |

## Quick Start

Local mode requires no cloud account or API key. Use Node.js `>= 22.18.0`.

```bash
git clone https://github.com/vaibhavshinde4567/AgentVault_001.git
cd AgentVault_001
npm install
cp .env.example .env
npm run dev
```

On Windows PowerShell, replace the copy command with `Copy-Item .env.example .env`. Open [http://localhost:3000](http://localhost:3000), then sign up or click **Launch Demo**. In local non-production mode, email OTP and recovery links are available through the development mail sink and server logs when live email delivery is not configured.

### Optional Supabase

For Supabase persistence and Auth, configure the Supabase variables in `.env` and apply migrations `0001` through `0006` in order. Run `node scripts/setup-supabase.mjs` (requires `psql`) or apply the SQL files in `supabase/migrations/` through the Supabase SQL Editor. Configure the Auth site and redirect URLs for your app origin, then run `npm run dev`.

## Security Model

- **Gateway:** Default-deny decisions, explicit-deny precedence, expiry checks, delegation scope intersection, payload-hash-bound approvals, and fail-closed behavior on database errors.
- **Vault encryption:** Per-record HKDF-SHA256 key derivation and AES-256-GCM with fresh 96-bit nonces. Associated data binds the encrypted item to its item and owner IDs. Encryption is server-side envelope encryption, not client-side zero-knowledge encryption.
- **Session signing:** `SESSION_SECRET` is the canonical signing secret. In production, a missing or weak secret is fatal only when `AGENTVAULT_STRICT_PROD_ENV=true`; otherwise the server warns and uses an ephemeral or Supabase-service-role-derived fallback. Set a strong secret explicitly in production.
- **Vault key:** `AGENTVAULT_VAULT_KEY` must be at least 32 characters for production vault operations; otherwise those operations refuse to run.
- **Audit:** Security decisions are appended to a SHA-256 hash-chained ledger, which can be checked through the audit verification endpoint.

See [SECURITY.md](docs/SECURITY.md) and [THREAT_MODEL.md](docs/THREAT_MODEL.md) for boundaries and details.

## Testing

```bash
npm run lint    # TypeScript type-check
npm test        # Automated unit and security regression tests
npm run build   # Production frontend build
```

## Troubleshooting

| Issue | What to check |
|---|---|
| Node version error | Install Node.js `>= 22.18.0`; `node:sqlite` and native TypeScript execution require it. |
| Production session configuration warning | Set a strong `SESSION_SECRET`. A weak value is fatal only when `AGENTVAULT_STRICT_PROD_ENV=true`. |
| Vault operations unavailable in production | Configure `AGENTVAULT_VAULT_KEY` with at least 32 characters. |
| Local OTP or reset link not visible | Check the development mail sink or server logs; the sink is disabled in production. |
| Google Sign-In unavailable | Configure direct Google OAuth credentials or enable Google in Supabase Auth and set the matching callback URLs. |

## Documentation

- [Agent specification](docs/AGENT_SPEC.md)
- [API reference](docs/API.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Database setup](docs/DATABASE_SETUP.md)
- [Data model](docs/DATA_MODEL.md)
- [Demo script](docs/DEMO_SCRIPT.md)
- [Final report](docs/FINAL_REPORT.md)
- [Findings](docs/FINDINGS.md)
- [Judging notes](docs/JUDGING.md)
- [Limitations](docs/LIMITATIONS.md)
- [Security](docs/SECURITY.md)
- [Sentinel 2.0](docs/SENTINEL_2_0.md)
- [Test matrix](docs/TEST_MATRIX.md)
- [Test results](docs/TEST_RESULTS.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Tool registry](docs/TOOL_REGISTRY.md)

## License

MIT — see [LICENSE](LICENSE).
