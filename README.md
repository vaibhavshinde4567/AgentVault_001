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

### Run AgentVault on your PC

**Requirements:** Git and Node.js `>= 22.18.0`. Check the installed Node version in a terminal with `node -v`. Install Node.js from [nodejs.org](https://nodejs.org/) if needed, then open a new terminal.

Local mode uses SQLite and does not require Supabase, Gemini, or other API keys. The `.env` file is optional for a basic local run; copying the template is recommended if you want to configure optional integrations.

#### Windows (PowerShell)

```powershell
git clone https://github.com/vaibhavshinde4567/AgentVault_001.git
Set-Location AgentVault_001
npm install
Copy-Item .env.example .env
npm run dev
```

#### macOS / Linux

```bash
git clone https://github.com/vaibhavshinde4567/AgentVault_001.git
cd AgentVault_001
npm install
cp .env.example .env
npm run dev
```

When the server is ready, open [http://localhost:3000](http://localhost:3000) in your browser. Sign up or select **Launch Demo**. To stop the local server, press **Ctrl+C** in the terminal. In non-production mode, when live email delivery is not configured, OTP and recovery links are available through the development mail sink and server logs.

### Environment variables

Edit the `.env` file in the project folder to enable optional integrations or set production secrets. For local demo mode, leave optional values blank. Never commit `.env` or share secret values. Only `VITE_*` variables are exposed to the browser bundle; the rest are server-side.

| Variable | Required? | Purpose |
|---|---|---|
| `PORT` | No | Server port; defaults to `3000`. |
| `APP_URL` | Production / OAuth | Canonical app origin used for OAuth and recovery redirects. |
| `SESSION_SECRET` | Recommended; production | HMAC-SHA256 signing secret for sessions and related tokens. Set a strong value in production. |
| `AGENTVAULT_STRICT_PROD_ENV` | No | Set to `true` to make a missing or weak `SESSION_SECRET` fatal at production startup. |
| `AGENTVAULT_VAULT_KEY` | Production vault | Master secret for vault encryption. Must be at least 32 characters for production vault operations. Do not rotate without re-encrypting existing vault records. |
| `CRON_SECRET` | No | Protects scheduled patrol requests. |
| `AGENTVAULT_SQLITE_PATH` | No | Local SQLite database path; defaults to `./data/agentvault.db`. |
| `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_DB_URL` | No | Optional Supabase Auth and PostgreSQL configuration. Apply migrations `0001`–`0006` when using this backend. Keep the service-role key server-side. |
| `GEMINI_API_KEY` | No | Enables Gemini-backed Sentinel and assistant behavior; deterministic behavior is used when not configured. |
| `GOOGLE_OAUTH_CLIENT_ID`, `GOOGLE_OAUTH_CLIENT_SECRET` | No | Optional direct Google OAuth credentials. |
| `GITHUB_OAUTH_CLIENT_ID`, `GITHUB_OAUTH_CLIENT_SECRET` | No | Optional GitHub OAuth credentials. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` | No | Optional SMTP email delivery for OTP and recovery messages. |
| `RESEND_API_KEY`, `RESEND_FROM` | No | Optional Resend email delivery configuration. |
| `DEV_MAILBOX_ENABLED` | Local development | Enables the development mail sink outside production; it is disabled in production. |
| `FREE_SMS_WEBHOOK_URL`, `FREE_SMS_WEBHOOK_TOKEN`, `TEXTBELT_API_KEY` | No | Optional SMS OTP delivery configuration. |
| `OLOSTEP_API_KEY` | No | Optional key for Olostep-backed public web search/scrape integrations where configured. |
| `PRIVATE_JUDGE_ENABLED` | No | Optional private judging environment flag; keep disabled for ordinary public deployments. |
| `VITE_WALKTHROUGH_VIDEO_URL` | No | Optional public video URL shown by the Demo Center. |

### Optional Supabase setup

1. Create a Supabase project and add `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, and `SUPABASE_DB_URL` to `.env`.
2. Apply migrations `0001` through `0006` in order. You can run `node scripts/setup-supabase.mjs` (requires `psql`) or execute the SQL files in `supabase/migrations/` with the Supabase SQL Editor.
3. Configure the Supabase Auth site URL and redirect URL for your app origin, then run `npm run dev`.

## Security Model

- **Gateway:** Default-deny decisions, explicit-deny precedence, expiry checks, delegation scope intersection, payload-hash-bound approvals, and fail-closed behavior on database errors.
- **Vault encryption:** Per-record HKDF-SHA256 key derivation and AES-256-GCM with fresh 96-bit nonces. Associated data binds the encrypted item to its item and owner IDs. Encryption is server-side envelope encryption, not client-side zero-knowledge encryption.
- **Session signing:** `SESSION_SECRET` is the canonical signing secret. In production, a missing or weak secret is fatal only when `AGENTVAULT_STRICT_PROD_ENV=true`; otherwise the server warns and uses an ephemeral or Supabase-service-role-derived fallback. Set a strong secret explicitly in production.
- **Vault key:** `AGENTVAULT_VAULT_KEY` must be at least 32 characters for production vault operations; otherwise those operations refuse to run.
- **Audit:** Security decisions are appended to a SHA-256 hash-chained ledger, which can be checked through the audit verification endpoint.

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
| `npm` is not recognized | Reinstall Node.js, ensure its installer added it to PATH, then open a fresh terminal. |
| Port 3000 is already in use | Stop the other process or set another `PORT` in `.env`. |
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
