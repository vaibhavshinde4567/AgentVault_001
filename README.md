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

Local mode uses SQLite and does not require Supabase, Gemini, or other API keys.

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

Edit `.env` with the values you want to enable. Keep all credentials server-side and never commit `.env`. Only `VITE_*` variables are exposed to the browser bundle.

| Variable | Purpose |
|---|---|
| `PORT` | Listening port for the Express and Vite server; defaults to `3000`. |
| `TRUST_PROXY` | Express `trust proxy` setting (`false` by default, or `true`, hop count like `1`, `loopback`, or CIDRs). |
| `CORS_ALLOWED_ORIGINS` | Comma-separated list of additional explicit browser origins allowed by CORS and origin checks. |
| `CSP_FRAME_ANCESTORS` | Content-Security-Policy `frame-ancestors` allowlist (defaults to `'self'`). |
| `APP_URL` | Canonical public origin used to construct OAuth and password-reset callback URLs. |
| `AGENTVAULT_SECRET` | Master server secret (`>= 32` high-entropy chars; generate with `npm run gen-secret`). HKDF-SHA256 derives isolated subkeys for sessions, agent JWTs, OAuth state, OTP HMACs, vault master encryption, TOTP encryption, reuse HMAC, audit HMAC, and cron. Required in production; in dev, persists a random secret in `data/.secret` (`0600` on POSIX) if unset. |
| `CRON_SECRET` | Optional shared secret protecting scheduled patrol requests (`deriveKey('cron')` from `AGENTVAULT_SECRET` when unset). |
| `AGENTVAULT_SQLITE_PATH` | Filesystem path for the local SQLite database and test runtime; defaults to `./data/agentvault.db`. |
| `SUPABASE_URL` | Supabase project API URL for PostgreSQL persistence and Auth. |
| `SUPABASE_ANON_KEY` | Supabase public/anonymous API key for client-facing Supabase operations. |
| `SUPABASE_SERVICE_ROLE_KEY` | Server-only Supabase service-role key used for privileged backend operations; never expose it to the browser. |
| `SUPABASE_DB_URL` | Direct PostgreSQL connection URL used by setup scripts and the Supabase database integration. |
| `GEMINI_API_KEY` | Server-side API key for Gemini-backed Sentinel and assistant features. The application uses deterministic behavior when unavailable. |
| `GEMINI_PLANNER_MODEL` | Optional override for the Sentinel/ShopBot planner model ID (defaults to `gemini-4-hydrogen`). |
| `GEMINI_READER_MODEL` | Optional override for the isolated untrusted-text reader model ID (defaults to `gemini-3.1-flash-lite`). |
| `GEMINI_READER_FALLBACK_MODEL` | Optional fallback model ID used when the primary reader or planner model returns 404/rate-limit errors (defaults to `gemini-4-hydrogen`). |
| `GOOGLE_OAUTH_CLIENT_ID` | Direct Google OAuth application client ID. |
| `GOOGLE_OAUTH_CLIENT_SECRET` | Direct Google OAuth application client secret. |
| `GITHUB_OAUTH_CLIENT_ID` | Direct GitHub OAuth application client ID. |
| `GITHUB_OAUTH_CLIENT_SECRET` | Direct GitHub OAuth application client secret. |
| `SMTP_HOST` | SMTP server hostname for email OTP and recovery delivery. |
| `SMTP_PORT` | SMTP server port. |
| `SMTP_USER` | SMTP account username. |
| `SMTP_PASS` | SMTP account password or app password. |
| `SMTP_FROM` | Sender address used for SMTP email delivery. |
| `RESEND_API_KEY` | Resend API key for email OTP and recovery delivery. |
| `RESEND_FROM` | Sender address used for Resend email delivery. |
| `DEV_MAILBOX_ENABLED` | Enables the local development mail sink outside production for OTP and recovery links. |
| `FREE_SMS_WEBHOOK_URL` | Webhook URL used to deliver SMS OTP messages through a compatible service. |
| `FREE_SMS_WEBHOOK_TOKEN` | Authentication token for the free-SMS webhook integration. |
| `TEXTBELT_API_KEY` | API key for Textbelt SMS OTP delivery. |
| `OLOSTEP_API_KEY` | **Important integration:** API key for Olostep-backed public web search and scrape capabilities used by supported research features. |
| `PRIVATE_JUDGE_ENABLED` | Enables the private judging environment integration when configured by the deployment. |
| `VITE_WALKTHROUGH_VIDEO_URL` | Public walkthrough video URL shown in the Demo Center. |

### Optional Supabase setup

1. Create a Supabase project and add `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, and `SUPABASE_DB_URL` to `.env`.
2. Apply all sorted SQL files in `supabase/migrations/` in order (`0001_agentvault_schema_and_rls.sql` through `0006_sentinel_real_agent_and_demobank.sql`, plus any later migrations). Run `node scripts/setup-supabase.mjs` (requires `psql`; discovers migrations automatically by filename and verifies expected `public` tables afterward) or execute each file in order in the Supabase SQL Editor.
3. Configure the Supabase Auth site URL and redirect URL for your app origin, then run `npm run dev`.

## Security Model

- **Gateway:** Default-deny decisions, explicit-deny precedence, expiry checks, delegation scope intersection, payload-hash-bound approvals, and fail-closed behavior on database errors.
- **Vault encryption:** Per-record HKDF-SHA256 key derivation and AES-256-GCM with fresh 96-bit nonces. Associated data binds the encrypted item to its item and owner IDs. Encryption is server-side envelope encryption, not client-side zero-knowledge encryption.
- **Master Secret & Subkey Isolation:** `AGENTVAULT_SECRET` is the sole master secret. HKDF-SHA256 derives isolated 32-byte keys per purpose (`session-jwt`, `agent-jwt`, `oauth-state`, `otp-hmac`, `vault-master`, `totp-encryption`, `secret-reuse-hmac`, `audit-hmac`, `cron`). In production (`NODE_ENV=production`), missing or weak `AGENTVAULT_SECRET` fails closed at startup; in dev, a persistent random secret is generated in `data/.secret`.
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
| Production startup exits with `AGENTVAULT_SECRET` error | Run `npm run gen-secret` and set `AGENTVAULT_SECRET` to a high-entropy value (`>= 32` characters) in `.env` or your secret manager. |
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
