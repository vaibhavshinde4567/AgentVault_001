# AgentVault

**Trust Every Agent. Control Every Action.**

> *"AgentVault is the safe vault for your digital life — and the only way an AI agent ever touches it."*

AgentVault combines an encrypted **Personal Vault** and **Security Checkup** you can use even with zero AI agents, alongside a deterministic **Runtime Security Gateway**, **Vault Proxy**, **Plain-English Rule Compiler**, **Sentinel 2.0 Autonomous Investigator**, and **Global Sentinel Assistant** for controlling AI agents safely.

---

## Core Capabilities

- **Encrypted Personal Vault (Zero Agents Required)**: Store logins, Wi-Fi keys, IDs, insurance policies, receipts, and encrypted attachments under per-record AES-256-GCM encryption (`AGENTVAULT_VAULT_KEY` -> HKDF-SHA256 + unique 96-bit nonces + associated authenticated data). Secrets are masked by default, reveal requires recent step-up re-authentication (`Cache-Control: no-store`), and every access writes to the tamper-evident audit ledger. Includes in-app expiry reminders.
- **Local Security Checkup & 1-Tap Fixes**: Detects weak or reused vault passwords locally using HMAC-SHA256 comparisons (secrets are never sent to third-party breach APIs), plus broad grants, expired credentials, and missing MFA — each paired with a real one-tap fix endpoint.
- **Vault Proxy (`vault_use_credential`)**: Agents request server-side brokered use of a credential through the Runtime Security Gateway. The server decrypts transiently in memory, executes the brokered verification, scrubs outputs, and never exposes the plaintext secret in agent responses, MCP replies, logs, or audit records.
- **Plain-English Rule Compiler**: Type rules in everyday sentences (`"Never spend over ₹500"`, `"Allow Gmail vault use for 1 hour"`, `"Require approval for payment over ₹200"`), preview the exact compiled policy constraints, and save versioned rules — wildcards and unrestricted grants fail closed with `UNPARSEABLE_RULE`.
- **Single Mandatory Runtime Security Gateway**: Every REST (`POST /v1/gateway/invoke`), Orchestrator, Security Lab, Vault Proxy, and MCP (`POST /mcp`) tool call routes through one default-deny policy enforcement point (`invokeToolThroughGateway`) with strict schema validation, SSRF guards, spend caps, idempotency keys, and payload-hash-bound approvals.
- **Emergency Panic Button (`STOP ALL`)**: One confirmed action triggers the kill switch across all your active agents, invalidates credentials, cascades revocation to delegations, cancels pending approvals, and marks vault secrets `rotate recommended`.
- **Human-Readable Activity Receipts with Tested Undo**: Plain-English summary of every agent action (`"ProductResearch read product listings..."`) with real Undo support where reversible (`delegation` revocation, `approval` cancellation) and honest `"Can't be undone"` labels elsewhere.
- **Sentinel 2.0 & Global Sentinel Assistant**: Bounded multi-step security investigations and a persistent natural-language security assistant with single-use SHA-256 payload-hash-bound confirmations and PDF agent reports. Falls back cleanly to deterministic security logic when `GEMINI_API_KEY` is unset.
- **Isolated Demo Mode**: Explore realistic workflows, 10 Sentinel scenarios, and 7 Live Security Lab attacks (including Scenario G: Live Vault Exfiltration Blocked) inside an isolated workspace (`usr_alex`) with one-click reset.

---

## Architecture Overview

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

---

## Tech Stack & Requirements

- **Runtime**: Node.js `>= 22.18.0` (verified on Linux with `v22.23.5` and `npm 10.9.9` — required for `node:sqlite` and native TypeScript type-stripping on `server.ts`)
- **Backend**: Express 4, TypeScript, `node:crypto`, `@google/genai` (optional), `nodemailer` (optional)
- **Frontend**: React 19, Vite 8, Tailwind CSS v4, Lucide Icons
- **Database**: Local `node:sqlite` (WAL mode) by default; optional Supabase PostgreSQL (`supabase/migrations/0001..0005`)
- **Optional Python Reference**: FastAPI + SQLAlchemy (`services/api/`, not the live Node runtime)

Check your Node.js version first:

```bash
node -v
```

---

## Option A: Zero-Config Local Mode (SQLite, Fastest Start)

Run AgentVault completely locally with zero cloud accounts, databases, or API keys:

### macOS / Linux

```bash
git clone <your-repo-url>
cd agentvault
npm install
cp .env.example .env
npm run dev
```

### Windows (PowerShell)

```powershell
git clone <your-repo-url>
Set-Location agentvault
npm install
Copy-Item .env.example .env
npm run dev
```

Open **`http://localhost:3000`**.
- **Sign up** with a new personal account (email OTP and password-reset links appear in the built-in non-production Dev Mail Sink and server logs when SMTP/Resend are unset), **or** click **Launch Demo** to enter the isolated demo workspace immediately.

> **Important Note on OS Verification**: Linux clean-install, lint, tests, build, and runtime smoke verification were executed directly. Windows PowerShell and macOS commands follow standard platform syntax and are tracked in CI (`ubuntu-latest`, `windows-latest`, `macos-latest`), not directly run inside this Linux build host.

---

## Option B: Bring-Your-Own-Supabase Mode (PostgreSQL + Supabase Auth)

Connect your own independent Supabase project without relying on any external shared backend:

1. **Create a Supabase project** in the Supabase Dashboard (`https://supabase.com/dashboard`).
2. **Apply ordered SQL migrations** (`0001` through `0005` in `supabase/migrations/`):
   - Copy `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, and `SUPABASE_DB_URL` into `.env`.
   - If you have `psql` installed, run:
     ```bash
     node scripts/setup-supabase.mjs
     ```
   - Or run each SQL file in order inside the **Supabase SQL Editor**:
     1. `supabase/migrations/0001_agentvault_schema_and_rls.sql`
     2. `supabase/migrations/0002_auth_rbac_mfa_rls.sql`
     3. `supabase/migrations/0003_sentinel_2_schema_and_rls.sql`
     4. `supabase/migrations/0004_private_judge_environment.sql`
     5. `supabase/migrations/0005_vault_and_protection.sql`
3. **Configure Supabase Auth URLs**:
   - In **Authentication -> URL Configuration**, set **Site URL** to `http://localhost:3000` (or your production URL).
   - Add `http://localhost:3000/auth/callback` (and your production `/auth/callback`) to **Redirect URLs**.
   - Enable the **Email** auth provider.
4. **Optional Google Sign-In**:
   - Either set `GOOGLE_OAUTH_CLIENT_ID` and `GOOGLE_OAUTH_CLIENT_SECRET` in `.env` (Direct Google OAuth, callback `${APP_URL}/auth/callback`), **or** leave those blank and enable Google inside Supabase Auth (`https://<your-project>.supabase.co/auth/v1/callback`).
   - When neither is configured, the Google Sign-In button stays clearly disabled and Email & Password / Email OTP / TOTP continue working.
5. **Start AgentVault**:
   ```bash
   npm run dev
   ```

---

## Production Build & Local Production Start

In production (`NODE_ENV=production`), AgentVault **fails closed** on startup if `AGENTVAULT_JWT_SECRET` is missing/weak, and disables Personal Vault operations if `AGENTVAULT_VAULT_KEY` is under 32 characters.

### macOS / Linux

```bash
npm run build
export NODE_ENV=production
export APP_URL="http://localhost:3000"
export AGENTVAULT_JWT_SECRET="$(openssl rand -hex 32)"
export AGENTVAULT_VAULT_KEY="$(openssl rand -hex 32)"
npm start
```

### Windows (PowerShell)

```powershell
npm run build
$env:NODE_ENV="production"
$env:APP_URL="http://localhost:3000"
$env:AGENTVAULT_JWT_SECRET=-join ((1..32) | ForEach-Object { "{0:x2}" -f (Get-Random -Maximum 256) })
$env:AGENTVAULT_VAULT_KEY=-join ((1..32) | ForEach-Object { "{0:x2}" -f (Get-Random -Maximum 256) })
npm start
```

Verify server health:

```bash
curl http://localhost:3000/health
```

---

## Environment Variables Reference

All server-side secrets live strictly in `.env`. Only `VITE_*` variables are exposed to the browser bundle. See [`.env.example`](.env.example) for full notes.

| Variable | Required | Exposure | Purpose |
|---|---|---|---|
| `PORT` | No | Server | Listening port (defaults to `3000`) |
| `APP_URL` | Prod | Server | Canonical public origin for OAuth & reset redirects |
| `AGENTVAULT_JWT_SECRET` | Prod (`>=32` chars) | Server | HMAC-SHA256 signing key for owner/agent JWTs & OTP hashes |
| `AGENTVAULT_VAULT_KEY` | Prod (`>=32` chars) | Server | Master secret for HKDF-SHA256 + AES-256-GCM Personal Vault encryption |
| `AGENTVAULT_SQLITE_PATH` | No | Server | SQLite WAL file path (default `./data/agentvault.db`) |
| `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_DB_URL` | No | Server | Optional BYO Supabase Auth + PostgreSQL backend |
| `GOOGLE_OAUTH_CLIENT_ID`, `GOOGLE_OAUTH_CLIENT_SECRET` | No | Server | Optional direct Google OAuth credentials |
| `GITHUB_OAUTH_CLIENT_ID`, `GITHUB_OAUTH_CLIENT_SECRET` | No | Server | Optional GitHub OAuth credentials |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` / `RESEND_API_KEY` | No | Server | Optional live email OTP & recovery delivery |
| `DEV_MAILBOX_ENABLED` | No | Server | Local non-production mail sink (`true` by default outside `production`) |
| `FREE_SMS_WEBHOOK_URL`, `FREE_SMS_WEBHOOK_TOKEN`, `TEXTBELT_API_KEY` | No | Server | Optional webhook SMS OTP delivery |
| `GEMINI_API_KEY` | No | Server | Optional Gemini API key for Assistant & Sentinel synthesis (deterministic fallback when unset) |
| `OLOSTEP_API_KEY` | No | Server | Optional public web search/scrape API key (quota-guarded) |
| `PRIVATE_JUDGE_ENABLED` | No (`false`) | Server | Keep `false` on public self-hosted deployments |
| `VITE_WALKTHROUGH_VIDEO_URL` | No | Browser | Optional public YouTube or `.mp4` walkthrough URL in Demo Center |

---

## Verification & Testing

```bash
# TypeScript type-check (server, client, and tests)
npm run lint

# Full automated unit & security regression suite (13 suites, 51 tests)
npm test

# Production Vite client bundle
npm run build
```

---

## Security Model Summary

- **Gateway Enforcement**: Default `DENY`, explicit `DENY` precedence, expired rule/credential checks, delegation scope intersection (`parent ∩ delegated ∩ task_scope`, depth `<= 3`, expiry clamped), canonical SHA-256 payload-hash approval binding, atomic spend ledger reservation (`BEGIN IMMEDIATE`), and fail-closed DB error handling.
- **Personal Vault Cryptography**: Per-record HKDF-SHA256 keys derived from `AGENTVAULT_VAULT_KEY`, AES-256-GCM with fresh random 96-bit nonces and `itemId:ownerId` AAD. Server-side envelope encryption (not end-to-end client zero-knowledge so Vault Proxy & Security Checkup can run safely server-side — see [`docs/SECURITY.md`](docs/SECURITY.md)).
- **Audit Integrity**: Every security, auth, vault, approval, plain-rule, and panic decision appends to a SHA-256 hash-chained ledger (`GET /v1/audit/verify`).

---

## Troubleshooting

- **Node version error on startup**: AgentVault uses `node:sqlite` (`DatabaseSync`) and native `.ts` type-stripping, requiring **Node.js `>= 22.18.0`**. Upgrade Node (`nvm install 22` or download Node 22 LTS).
- **`AGENTVAULT_VAULT_KEY` / `AGENTVAULT_JWT_SECRET` error in production**: Set 32+ character random values in your environment (`openssl rand -hex 32`). Placeholder strings like `REPLACE_WITH_...` or `MY_GEMINI_API_KEY` are rejected at startup.
- **Email OTP / Password Reset links in local mode**: Look for the **Dev Mail Sink** inside the Auth Portal or check server console logs (disabled automatically when `NODE_ENV=production`).
- **Google Sign-In shows disabled / "app blocked"**: If unconfigured, configure Google OAuth credentials with `${APP_URL}/auth/callback` (direct mode) or `https://<your-project>.supabase.co/auth/v1/callback` (Supabase mode). Ensure your OAuth consent screen adds test users while in Testing status.

---

## Deployment & Reference Stack

- **Docker / Cloud Run**: Use the root application with `npm run build` and `NODE_ENV=production npm start` behind TLS.
- **FastAPI + PostgreSQL Reference Stack**: See `infra/docker-compose.yml` and `services/api/`.

---

## Additional Documentation

- [`docs/SECURITY.md`](docs/SECURITY.md) — Personal Vault encryption model, Vault Proxy isolation, threat boundaries
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — End-to-end architecture & Runtime Security Gateway stages
- [`docs/DATABASE_SETUP.md`](docs/DATABASE_SETUP.md) — Detailed PostgreSQL & Supabase RLS guide
- [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) — 3-minute live demo narrative & reset checklist
- [`docs/JUDGING.md`](docs/JUDGING.md) — Judging criteria mapping, real-vs-simulated table, Q&A
- [`docs/FINDINGS.md`](docs/FINDINGS.md) — Root-cause defect audit & verification tracker
- [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) — Scope boundaries and honest deployment constraints

## License

MIT — see [`LICENSE`](LICENSE).
