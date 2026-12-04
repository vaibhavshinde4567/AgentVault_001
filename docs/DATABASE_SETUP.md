# AgentVault — Database & Supabase Setup Guide

## 1. Current Runtime Persistence vs. Supabase Target

- **Active Local Runtime Database**: SQLite (`node:sqlite`, `data/agentvault.db`, `WAL` mode, `PRAGMA foreign_keys = ON`, `BEGIN IMMEDIATE` atomic spend locks). This powers the live port-3000 application immediately with zero external dependencies.
- **Target Supabase Project**: `https://ajesphfwjbhsmtyjuppv.supabase.co`
- **Honest Verification Status**: `awaiting_server_credentials` until `SUPABASE_SERVICE_ROLE_KEY` and `SUPABASE_DB_URL` are supplied in the server-side environment. `server/db/supabaseStatus.ts` probes the target URL only when credentials exist and reports exact missing variables via `GET /v1/system/health` and the **Settings -> Database Persistence & Supabase Integration Status** panel.

## 2. Required Server-Side Environment Variables

Never place service role keys or database connection strings in `VITE_*` client variables or browser storage. Configure these strictly server-side (`.env` or hosting secret manager):

```env
SUPABASE_URL="https://ajesphfwjbhsmtyjuppv.supabase.co"
SUPABASE_SERVICE_ROLE_KEY="<your-supabase-service-role-key>"
SUPABASE_DB_URL="postgresql://postgres:<password>@db.ajesphfwjbhsmtyjuppv.supabase.co:5432/postgres?sslmode=require"
AGENTVAULT_DATABASE_URL="postgresql://postgres:<password>@db.ajesphfwjbhsmtyjuppv.supabase.co:5432/postgres?sslmode=require"
```

## 3. Non-Destructive Schema & Row-Level Security (RLS) Migration

The PostgreSQL/Supabase migration file is ready at:
- `supabase/migrations/0001_agentvault_schema_and_rls.sql`

It uses `CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`, and `DROP TRIGGER/POLICY IF EXISTS` only for idempotent creation—no destructive table drops—and provisions:
1. All core AgentVault tables (`owners`, `agents`, `agent_credentials`, `policies`, `policy_rules`, `delegations`, `action_requests`, `approvals`, `simulated_products`, `simulated_carts`, `simulated_cart_items`, `spend_ledger`, `audit_events`, `security_alerts`, `orchestrator_tasks`, `integration_quotas`).
2. `ENABLE ROW LEVEL SECURITY` on every tenant-owned table with `auth.uid()::text = owner_user_id` isolation policies.
3. Append-only database protection via `prevent_audit_mutation()` trigger on `audit_events` blocking `UPDATE` and `DELETE`.

### Applying to Supabase (via Supabase SQL Editor or `psql`)

```bash
psql "$SUPABASE_DB_URL" -f supabase/migrations/0001_agentvault_schema_and_rls.sql
```

Or paste the contents of `supabase/migrations/0001_agentvault_schema_and_rls.sql` into the SQL Editor of project `ajesphfwjbhsmtyjuppv` and click **Run**.

### Connecting the Python Reference Backend (`services/api/`)

```bash
export AGENTVAULT_DATABASE_URL="$SUPABASE_DB_URL"
cd services/api
alembic upgrade head
uvicorn app.main:app --host 0.0.0.0 --port 8000
```
