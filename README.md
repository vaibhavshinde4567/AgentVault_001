# AgentVault

**Trust Every Agent. Control Every Action.**

AgentVault is an autonomous AI agent security and governance platform. It sits between autonomous AI agents and the external tools, APIs, data, and financial actions they invoke—combining an autonomous AI security investigator (**Sentinel 2.0**) with a deterministic, default-deny **Runtime Security Gateway**.

> No autonomous AI agent executes a protected action without passing through AgentVault's Security Gateway.

---

## Core Capabilities

- **Single Mandatory Security Gateway**: Every REST (`POST /v1/gateway/invoke`), Orchestrator, Security Lab, and MCP (`POST /mcp`) tool call passes through one centralized, deterministic policy enforcement point.
- **Sentinel 2.0 Autonomous Investigator**: Executes a bounded observe–plan–select–execute–replan loop (`max_iterations`, `max_tool_calls`, `max_duration_ms`, `ToolCircuitBreaker`, and secret redaction) across 10 security tools and 6 bounded specialists (`MAX_CONCURRENT_SPECIALISTS = 2`). Supports Gemini reasoning when `GEMINI_API_KEY` is configured and falls back transparently to deterministic autonomous investigation when unset. Never overrides gateway `DENY` decisions.
- **Default-Deny Deterministic Policy Engine**: Unmatched requests fail closed (`DENY`); explicit `DENY` always overrides `ALLOW`; expired rules are rejected; wildcards are disallowed.
- **Delegation Firewall**: Computes child agent effective scopes via literal set intersection (`parent_effective ∩ explicit_delegated ∩ child_task_scope`) with maximum depth (`<= 3`) and expiry clamping.
- **Transaction Guardian & Human Approvals**: Recomputes cart totals server-side, enforces per-transaction/daily/monthly spend caps with atomic SQLite/PostgreSQL reservations (`BEGIN IMMEDIATE`), enforces idempotency keys, and binds human approvals to canonical SHA-256 payload hashes.
- **Emergency Kill Switch & Tamper-Evident Audit Ledger**: Revoking an agent immediately invalidates credentials and cascades to child delegations, recorded in a SHA-256 hash-chained ledger (`GET /v1/audit/verify`).
- **Security Policy Simulator (What-If Analyzer)**: Read-only analyzer (`POST /v1/policies/simulate`) that evaluates policy rule previews and delegation scope impact without mutating live policies.
- **Interactive Demo Center ("Launch Demo")**: Includes an 11-step interactive Guided Product Tour, a 9-chapter Walkthrough Center, and 10 live synthetic security investigation scenarios with SSE progress streaming, replay, cancellation, and Markdown/JSON export.
- **Authentication & Workspace Isolation**: Supports **Email & Password**, **Email OTP** verification and login, **Google Sign-In**, password recovery, optional **TOTP Authenticator MFA** (RFC 6238), and per-organization tenant isolation.

---

## Tech Stack

- **Frontend**: React 19, TypeScript, Tailwind CSS v4, Vite, Lucide Icons
- **Backend Runtime**: Node.js 22+ (native `node:sqlite` + TypeScript), Express 4
- **Optional Production Database & Auth**: Supabase (PostgreSQL + Row-Level Security migrations in `supabase/migrations/`)
- **Optional Python Reference Backend**: FastAPI, SQLAlchemy, Alembic, MCP SDK (`services/api/`)
- **AI Reasoning Adapter (Optional)**: `@google/genai` (server-side only, with deterministic fallback)

---

## Prerequisites

- **Node.js** `v22.0.0` or higher (recommended: `v22.x LTS` — uses built-in `node:sqlite` and native TypeScript execution)
- **npm** `v10+`
- **Git**
- *(Optional)* **Docker & Docker Compose** if you want to run the Python FastAPI + PostgreSQL reference stack

Check your Node.js version:

```bash
node -v
```

---

## Quick Start (Local Development)

### 1. Clone the repository

```bash
git clone <your-github-repo-url>
cd agentvault
```

### 2. Install dependencies

```bash
npm install
```

### 3. Configure environment variables

Copy the example environment file:

```bash
cp .env.example .env
```

AgentVault runs out of the box in **local SQLite mode** with zero paid external services required. Edit `.env` only for optional integrations (see [Environment Variables](#environment-variables) below).

### 4. Start the development server

```bash
npm run dev
```

Open **`http://localhost:3000`** in your browser.
Click **Launch Demo** or **Explore Demo** to launch the Interactive Demo Center, or open the **Auth Portal** to create an account or sign in.

---

## Production Build & Run

Build the frontend bundle and start the production server:

```bash
npm run build
NODE_ENV=production npm start
```

By default the server listens on port `3000` (or `process.env.PORT` if set by your hosting provider).
Verify server health:

```bash
curl http://localhost:3000/health
```

---

## Running Tests & Type Checks

Run the full automated unit and security test suite (28 tests across policy evaluation, delegation firewall, auth security, gateway enforcement, Sentinel 2.0 autonomy, and Demo Center isolation):

```bash
npm test
```

Run TypeScript type checking:

```bash
npm run lint
```

---

## Environment Variables

All secrets remain strictly server-side in `.env`. Never commit `.env` to Git.

| Variable | Required | Description |
| --- | --- | --- |
| `PORT` | No | Server port (defaults to `3000`) |
| `APP_URL` | No | Public URL of your deployment (default: `http://localhost:3000`) |
| `AGENTVAULT_JWT_SECRET` | Recommended in prod | Server-side HMAC secret (>= 32 chars) for signing gateway & session tokens |
| `AGENTVAULT_SQLITE_PATH` | No | SQLite file path (default: `./data/agentvault.db`) |
| `GEMINI_API_KEY` | No | Optional Gemini API key for live Sentinel LLM planning & audit summarization; falls back deterministically when unset |
| `RESEND_API_KEY` | No | Optional Resend API key for live Email OTP delivery |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` | No | Optional SMTP credentials (e.g., Gmail App Password) for live Email OTP delivery |
| `GOOGLE_OAUTH_CLIENT_ID`, `GOOGLE_OAUTH_CLIENT_SECRET` | No | Optional Google OAuth credentials for Google Sign-In |
| `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_DB_URL` | No | Optional Supabase project credentials for external Auth & PostgreSQL persistence |
| `OLOSTEP_API_KEY` | No | Optional API key for bounded read-only `public_web_search` / `public_web_scrape` tools |
| `VITE_WALKTHROUGH_VIDEO_URL` | No | Optional MP4 or YouTube URL for the Demo Center Walkthrough player |

### Enabling Live Email OTP & Google Sign-In

- **Email OTP**: Configure either SMTP (`SMTP_HOST`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`) or Resend (`RESEND_API_KEY`), or configure Supabase email auth (`SUPABASE_URL`, `SUPABASE_ANON_KEY`).
- **Google Sign-In**: Set `GOOGLE_OAUTH_CLIENT_ID` and `GOOGLE_OAUTH_CLIENT_SECRET` with authorized redirect URI `${APP_URL}/auth/callback` (or enable Google provider in Supabase Auth).

---

## Repository Structure

```text
.
├── server.ts                  # Express entrypoint (API, auth callback, Vite dev / static dist)
├── server/
│   ├── ai/                    # Server-side Gemini adapter + deterministic fallback
│   ├── api/                   # REST API routes (/v1/*, /health, /mcp)
│   ├── core/                  # Crypto, canonical payload hashing, secret redaction, TOTP
│   ├── db/                    # SQLite WAL schema, migrations, deterministic demo seeding
│   ├── mcp/                   # Model Context Protocol JSON-RPC server
│   ├── services/              # Gateway, policy, delegation, Sentinel 2.0, auth, audit services
│   └── tools/                 # Allow-listed tool registry + SSRF/injection guards
├── src/
│   ├── api/                   # Typed frontend API client
│   ├── components/
│   │   ├── auth/              # Sign-in (Google, Email & Password, Email OTP), Sign-up, MFA
│   │   ├── demo/              # Demo Center, Guided Tour, Walkthrough Video, Launch Demo
│   │   └── views/             # Dashboard, Security Lab, Agents, Policies, Delegation, Audit, Settings
│   └── types/                 # Shared TypeScript interfaces
├── supabase/migrations/       # PostgreSQL schema & Row-Level Security (RLS) SQL
├── services/api/              # Optional Python FastAPI + SQLAlchemy reference backend
├── infra/                     # Docker Compose configuration for PostgreSQL + FastAPI stack
├── tests/                     # Automated unit & security test suites
└── docs/                      # Architecture, threat model, API spec, test matrix & setup guides
```

---

## Optional: Supabase & Docker Reference Stack

- **Supabase PostgreSQL & RLS**: Apply `supabase/migrations/0001_agentvault_schema_and_rls.sql` following `docs/DATABASE_SETUP.md`.
- **Docker Compose (FastAPI + PostgreSQL)**:
  ```bash
  docker compose -f infra/docker-compose.yml up --build
  ```

---

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — System architecture & Security Gateway data flow
- [`docs/SENTINEL_2_0.md`](docs/SENTINEL_2_0.md) — Sentinel 2.0 bounded loop, 10 tools & 6 specialists
- [`docs/API.md`](docs/API.md) — REST & MCP endpoints reference
- [`docs/SECURITY.md`](docs/SECURITY.md) — Security controls, SSRF guards & audit chain integrity
- [`docs/DATABASE_SETUP.md`](docs/DATABASE_SETUP.md) — PostgreSQL / Supabase migration & RLS setup
- [`docs/TEST_RESULTS.md`](docs/TEST_RESULTS.md) — Verification matrix and security test coverage
- [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) — Scope boundaries and runtime notes
