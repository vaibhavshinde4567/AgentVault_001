export interface SupabaseIntegrationStatus {
  project_url: string;
  active_runtime_database: 'sqlite_wal_local';
  supabase_status: 'connected_verified' | 'awaiting_server_credentials' | 'connection_error';
  schema_migration_ready: boolean;
  rls_policies_defined: boolean;
  missing_env_vars: string[];
  verified_at: string;
  detail: string;
}

const DEFAULT_PROJECT_URL = 'https://ajesphfwjbhsmtyjuppv.supabase.co';

export async function checkSupabaseIntegrationStatus(): Promise<SupabaseIntegrationStatus> {
  const projectUrl = (process.env.SUPABASE_URL?.trim() || DEFAULT_PROJECT_URL).replace(/\/+$/, '');
  const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim() || '';
  const dbUrl = process.env.SUPABASE_DB_URL?.trim() || '';

  const missing: string[] = [];
  if (!process.env.SUPABASE_URL?.trim()) missing.push('SUPABASE_URL');
  if (!serviceRoleKey) missing.push('SUPABASE_SERVICE_ROLE_KEY');
  if (!dbUrl) missing.push('SUPABASE_DB_URL');

  const verifiedAt = new Date().toISOString();

  // Only claim connected if server-side service-role key is present AND a real API check succeeds.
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
        'Live runtime currently uses local SQLite WAL persistence. Supply SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, and SUPABASE_DB_URL server-side and apply supabase/migrations/0001_agentvault_schema_and_rls.sql to enable live Supabase verification.',
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    const resp = await fetch(`${projectUrl}/rest/v1/agents?select=id&limit=1`, {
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
        active_runtime_database: 'sqlite_wal_local',
        supabase_status: 'connected_verified',
        schema_migration_ready: true,
        rls_policies_defined: true,
        missing_env_vars: missing,
        verified_at: verifiedAt,
        detail: `Verified live HTTPS connectivity and schema table access against ${projectUrl}.`,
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
      detail: `Supabase REST check returned HTTP ${resp.status}. Ensure supabase/migrations/0001_agentvault_schema_and_rls.sql has been applied and the service-role key is valid.`,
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
