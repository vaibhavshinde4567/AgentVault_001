-- AgentVault — Persistent Rate Limit Buckets Migration
-- Safe, idempotent migration (preserves 0001..0006). Server-only table protected by strict RLS.

CREATE TABLE IF NOT EXISTS rate_limit_buckets (
  bucket_key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  reset_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pg_rate_limit_reset ON rate_limit_buckets (reset_at);

ALTER TABLE rate_limit_buckets ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rate_limit_buckets_server_only ON rate_limit_buckets;
CREATE POLICY rate_limit_buckets_server_only ON rate_limit_buckets FOR ALL USING (FALSE) WITH CHECK (FALSE);
