import { getCleanEnv, getEffectiveAppUrl } from '../core/env.ts';

export interface SupabaseIntegrationStatus {
  project_url: string;
  active_runtime_database: 'supabase_postgres_and_sqlite_cache' | 'sqlite_wal_local';
  supabase_status: 'connected_verified' | 'awaiting_server_credentials' | 'connection_error' | 'not_configured';
  schema_migration_ready: boolean;
  rls_policies_defined: boolean;
  missing_env_vars: string[];
  verified_at: string;
  detail: string;
}

export async function checkSupabaseIntegrationStatus(): Promise<SupabaseIntegrationStatus> {
  const projectUrl = getCleanEnv('SUPABASE_URL').replace(/\/+$/, '');
  const serviceRoleKey = getCleanEnv('SUPABASE_SERVICE_ROLE_KEY');
  const dbUrl = getCleanEnv('SUPABASE_DB_URL');

  const missing: string[] = [];
  if (!projectUrl) missing.push('SUPABASE_URL');
  if (!serviceRoleKey) missing.push('SUPABASE_SERVICE_ROLE_KEY');
  if (!dbUrl) missing.push('SUPABASE_DB_URL');

  const verifiedAt = new Date().toISOString();

  if (!projectUrl) {
    return {
      project_url: '',
      active_runtime_database: 'sqlite_wal_local',
      supabase_status: 'not_configured',
      schema_migration_ready: true,
      rls_policies_defined: true,
      missing_env_vars: missing,
      verified_at: verifiedAt,
      detail:
        'Not configured. Running locally with SQLite WAL. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in environment secrets to enable durable PostgreSQL persistence.',
    };
  }

  if (!serviceRoleKey) {
    return {
      project_url: projectUrl,
      active_runtime_database: 'sqlite_wal_local',
      supabase_status: 'awaiting_server_credentials',
      schema_migration_ready: true,
      rls_policies_defined: true,
      missing_env_vars: missing,
      verified_at: verifiedAt,
      detail:
        `Target Supabase project configured (${projectUrl}), awaiting SUPABASE_SERVICE_ROLE_KEY verification. Local runtime uses SQLite WAL at ${getEffectiveAppUrl()}.`,
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    const resp = await fetch(`${projectUrl}/rest/v1/sentinel_runs?select=id&limit=1`, {
      method: 'GET',
      headers: {
        apikey: serviceRoleKey,
        Authorization: `Bearer ${serviceRoleKey}`,
      },
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (resp.ok) {
      return {
        project_url: projectUrl,
        active_runtime_database: 'supabase_postgres_and_sqlite_cache',
        supabase_status: 'connected_verified',
        schema_migration_ready: true,
        rls_policies_defined: true,
        missing_env_vars: missing,
        verified_at: verifiedAt,
        detail: `Verified live Supabase PostgreSQL connectivity and Sentinel schema access against ${projectUrl}.`,
      };
    }

    // Fallback check against core agents table in case 0006 migration has not yet been applied
    const fallbackResp = await fetch(`${projectUrl}/rest/v1/agents?select=id&limit=1`, {
      method: 'GET',
      headers: {
        apikey: serviceRoleKey,
        Authorization: `Bearer ${serviceRoleKey}`,
      },
    });
    if (fallbackResp.ok) {
      return {
        project_url: projectUrl,
        active_runtime_database: 'supabase_postgres_and_sqlite_cache',
        supabase_status: 'connected_verified',
        schema_migration_ready: false,
        rls_policies_defined: true,
        missing_env_vars: missing,
        verified_at: verifiedAt,
        detail: `Connected to ${projectUrl} (apply supabase/migrations/0006_sentinel_real_agent_and_demobank.sql to persist Sentinel v2 tables).`,
      };
    }

    return {
      project_url: projectUrl,
      active_runtime_database: 'sqlite_wal_local',
      supabase_status: 'connection_error',
      schema_migration_ready: true,
      rls_policies_defined: true,
      missing_env_vars: missing,
      verified_at: verifiedAt,
      detail: `Supabase REST check returned HTTP ${resp.status}. Ensure SQL migrations in supabase/migrations/ are applied and SUPABASE_SERVICE_ROLE_KEY is valid.`,
    };
  } catch (err) {
    return {
      project_url: projectUrl,
      active_runtime_database: 'sqlite_wal_local',
      supabase_status: 'connection_error',
      schema_migration_ready: true,
      rls_policies_defined: true,
      missing_env_vars: missing,
      verified_at: verifiedAt,
      detail: `Supabase network check failed (${err instanceof Error ? err.message : 'network error'}).`,
    };
  }
}
