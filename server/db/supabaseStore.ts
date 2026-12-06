import type { DatabaseSync } from 'node:sqlite';
import type { SupabaseClient } from '@supabase/supabase-js';
import { createSupabaseAdminClient, getSupabaseConfig } from '../services/supabaseAuthService.ts';

let loggedMissingTableWarning = false;

function getAdminClient(): SupabaseClient | null {
  return createSupabaseAdminClient();
}

export function isSupabaseStoreConfigured(): boolean {
  const cfg = getSupabaseConfig();
  return Boolean(cfg.url && cfg.serviceRoleKey);
}

function handleStoreError(context: string, err: unknown): void {
  const msg = err instanceof Error ? err.message : String(err ?? '');
  if (!loggedMissingTableWarning && msg) {
    loggedMissingTableWarning = true;
    console.warn(`[supabaseStore] ${context}: ${msg.slice(0, 180)}`);
  }
}

export async function upsertSupabaseRow(
  table: string,
  row: Record<string, unknown>,
  onConflict = 'id'
): Promise<boolean> {
  const client = getAdminClient();
  if (!client) return false;
  try {
    const { error } = await client.from(table).upsert(row, { onConflict });
    if (error) {
      handleStoreError(`upsert ${table}`, error.message);
      return false;
    }
    return true;
  } catch (err) {
    handleStoreError(`upsert ${table}`, err);
    return false;
  }
}

export async function deleteSupabaseRows(
  table: string,
  filters: Record<string, string | number | boolean>
): Promise<boolean> {
  const client = getAdminClient();
  if (!client) return false;
  try {
    let query = client.from(table).delete();
    for (const [k, v] of Object.entries(filters)) {
      query = query.eq(k, v);
    }
    const { error } = await query;
    if (error) {
      handleStoreError(`delete ${table}`, error.message);
      return false;
    }
    return true;
  } catch (err) {
    handleStoreError(`delete ${table}`, err);
    return false;
  }
}

export function syncRowToSupabaseBg(
  table: string,
  row: Record<string, unknown>,
  onConflict = 'id'
): void {
  if (!isSupabaseStoreConfigured()) return;
  void upsertSupabaseRow(table, row, onConflict);
}

export async function syncUserAndOrgToSupabase(db: DatabaseSync, userId: string): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const user = db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as
      | Record<string, unknown>
      | undefined;
    if (!user) return;
    await client.from('users').upsert(
      {
        auth_user_id: user.auth_user_id,
        email: user.email,
        display_name: user.display_name,
        password_hash: user.password_hash,
        role: user.role,
        phone: user.phone ?? null,
        email_verified: Boolean(user.email_verified),
        phone_verified: Boolean(user.phone_verified),
        mfa_enabled: Boolean(user.mfa_enabled),
        organization_id: user.organization_id,
        auth_provider: user.auth_provider,
        supabase_user_id: user.supabase_user_id ?? null,
        is_demo: Boolean(user.is_demo),
        created_at: user.created_at,
      },
      { onConflict: 'auth_user_id' }
    );

    const org = db
      .prepare('SELECT * FROM organizations WHERE id = ?')
      .get(String(user.organization_id)) as Record<string, unknown> | undefined;
    if (org) {
      await client.from('organizations').upsert(
        {
          id: org.id,
          name: org.name,
          owner_user_id: org.owner_user_id,
          is_demo: Boolean(org.is_demo),
          created_at: org.created_at,
        },
        { onConflict: 'id' }
      );
    }

    const member = db
      .prepare('SELECT * FROM organization_members WHERE organization_id = ? AND user_id = ?')
      .get(String(user.organization_id), userId) as Record<string, unknown> | undefined;
    if (member) {
      await client.from('organization_members').upsert(
        {
          organization_id: member.organization_id,
          user_id: member.user_id,
          role: member.role,
          invited_by: member.invited_by ?? null,
          created_at: member.created_at,
        },
        { onConflict: 'organization_id,user_id' }
      );
    }
  } catch (err) {
    handleStoreError('syncUserAndOrgToSupabase', err);
  }
}

export async function hydrateUserFromSupabase(
  db: DatabaseSync,
  lookup: { userId?: string; email?: string }
): Promise<boolean> {
  const client = getAdminClient();
  if (!client) return false;
  try {
    let query = client.from('users').select('*');
    if (lookup.userId) query = query.eq('auth_user_id', lookup.userId);
    else if (lookup.email) query = query.eq('email', lookup.email.toLowerCase());
    else return false;

    const { data, error } = await query.maybeSingle();
    if (error || !data) return false;

    const u = data as Record<string, unknown>;
    const orgId = String(u.organization_id || `org_${u.auth_user_id}`);
    db.prepare(
      `INSERT INTO users (
        auth_user_id, email, display_name, password_hash, role, phone,
        email_verified, phone_verified, mfa_enabled, organization_id,
        auth_provider, supabase_user_id, is_demo, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(auth_user_id) DO UPDATE SET
        email = excluded.email,
        display_name = excluded.display_name,
        password_hash = excluded.password_hash,
        role = excluded.role,
        phone = excluded.phone,
        email_verified = excluded.email_verified,
        phone_verified = excluded.phone_verified,
        mfa_enabled = excluded.mfa_enabled,
        organization_id = excluded.organization_id,
        auth_provider = excluded.auth_provider,
        supabase_user_id = excluded.supabase_user_id,
        is_demo = excluded.is_demo`
    ).run(
      String(u.auth_user_id),
      String(u.email).toLowerCase(),
      String(u.display_name),
      String(u.password_hash || ''),
      String(u.role || 'owner'),
      u.phone ? String(u.phone) : null,
      u.email_verified ? 1 : 0,
      u.phone_verified ? 1 : 0,
      u.mfa_enabled ? 1 : 0,
      orgId,
      String(u.auth_provider || 'password'),
      u.supabase_user_id ? String(u.supabase_user_id) : null,
      u.is_demo ? 1 : 0,
      String(u.created_at || new Date().toISOString())
    );

    db.prepare(
      'INSERT OR IGNORE INTO organizations (id, name, owner_user_id, is_demo, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(
      orgId,
      `${String(u.display_name)} Workspace`,
      String(u.auth_user_id),
      u.is_demo ? 1 : 0,
      String(u.created_at || new Date().toISOString())
    );
    db.prepare(
      'INSERT OR IGNORE INTO organization_members (organization_id, user_id, role, invited_by, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(
      orgId,
      String(u.auth_user_id),
      String(u.role || 'owner'),
      String(u.auth_user_id),
      String(u.created_at || new Date().toISOString())
    );
    return true;
  } catch (err) {
    handleStoreError('hydrateUserFromSupabase', err);
    return false;
  }
}

export async function syncSessionToSupabase(db: DatabaseSync, sessionId: string): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const s = db.prepare('SELECT * FROM auth_sessions WHERE session_id = ?').get(sessionId) as
      | Record<string, unknown>
      | undefined;
    if (!s) return;
    await syncUserAndOrgToSupabase(db, String(s.user_id));
    await client.from('auth_sessions').upsert(
      {
        session_id: s.session_id,
        user_id: s.user_id,
        organization_id: s.organization_id,
        role: s.role,
        auth_method: s.auth_method,
        aal: s.aal,
        mfa_verified: Boolean(s.mfa_verified),
        remember_me: Boolean(s.remember_me),
        ip_address: s.ip_address ?? null,
        user_agent: s.user_agent ?? null,
        created_at: s.created_at,
        expires_at: s.expires_at,
        last_seen_at: s.last_seen_at,
        revoked_at: s.revoked_at ?? null,
        reauth_at: s.reauth_at ?? null,
      },
      { onConflict: 'session_id' }
    );
  } catch (err) {
    handleStoreError('syncSessionToSupabase', err);
  }
}

export async function hydrateSessionFromSupabase(
  db: DatabaseSync,
  sessionId: string
): Promise<boolean> {
  const client = getAdminClient();
  if (!client) return false;
  try {
    const { data, error } = await client
      .from('auth_sessions')
      .select('*')
      .eq('session_id', sessionId)
      .maybeSingle();
    if (error || !data) return false;
    const s = data as Record<string, unknown>;
    await hydrateUserFromSupabase(db, { userId: String(s.user_id) });
    db.prepare(
      `INSERT INTO auth_sessions (
        session_id, user_id, organization_id, role, auth_method, aal, mfa_verified,
        remember_me, refresh_token_hash, ip_address, user_agent, created_at,
        expires_at, last_seen_at, revoked_at, reauth_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(session_id) DO UPDATE SET
        aal = excluded.aal,
        mfa_verified = excluded.mfa_verified,
        expires_at = excluded.expires_at,
        last_seen_at = excluded.last_seen_at,
        revoked_at = excluded.revoked_at,
        reauth_at = excluded.reauth_at`
    ).run(
      String(s.session_id),
      String(s.user_id),
      String(s.organization_id),
      String(s.role),
      String(s.auth_method),
      String(s.aal || 'aal1'),
      s.mfa_verified ? 1 : 0,
      s.remember_me ? 1 : 0,
      s.ip_address ? String(s.ip_address) : null,
      s.user_agent ? String(s.user_agent) : null,
      String(s.created_at),
      String(s.expires_at),
      String(s.last_seen_at),
      s.revoked_at ? String(s.revoked_at) : null,
      s.reauth_at ? String(s.reauth_at) : null
    );
    return true;
  } catch (err) {
    handleStoreError('hydrateSessionFromSupabase', err);
    return false;
  }
}

export async function syncOtpChallengeToSupabase(
  row: {
    id: string;
    user_id: string | null;
    channel: string;
    target: string;
    code_hash: string;
    attempts: number;
    max_attempts: number;
    expires_at: string;
    consumed_at: string | null;
    created_at: string;
  }
): Promise<void> {
  await upsertSupabaseRow('auth_otp_challenges', row, 'id');
}

export async function hydrateOtpChallengeFromSupabase(
  db: DatabaseSync,
  challengeId: string
): Promise<boolean> {
  const client = getAdminClient();
  if (!client) return false;
  try {
    const { data, error } = await client
      .from('auth_otp_challenges')
      .select('*')
      .eq('id', challengeId)
      .maybeSingle();
    if (error || !data) return false;
    const c = data as Record<string, unknown>;
    db.prepare(
      `INSERT INTO auth_otp_challenges (
        id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, consumed_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        attempts = excluded.attempts,
        consumed_at = excluded.consumed_at`
    ).run(
      String(c.id),
      c.user_id ? String(c.user_id) : null,
      String(c.channel),
      String(c.target),
      String(c.code_hash),
      Number(c.attempts ?? 0),
      Number(c.max_attempts ?? 5),
      String(c.expires_at),
      c.consumed_at ? String(c.consumed_at) : null,
      String(c.created_at)
    );
    return true;
  } catch (err) {
    handleStoreError('hydrateOtpChallengeFromSupabase', err);
    return false;
  }
}

export async function syncOAuthHandshakeToSupabase(row: {
  nonce: string;
  poll_secret_hash: string;
  provider: string;
  status: string;
  result_json: Record<string, unknown> | null;
  error_message: string | null;
  expires_at: string;
  created_at: string;
}): Promise<void> {
  await upsertSupabaseRow('oauth_handshakes', row, 'nonce');
}

export async function hydrateOAuthHandshakeFromSupabase(
  db: DatabaseSync,
  nonce: string
): Promise<boolean> {
  const client = getAdminClient();
  if (!client) return false;
  try {
    const { data, error } = await client
      .from('oauth_handshakes')
      .select('*')
      .eq('nonce', nonce)
      .maybeSingle();
    if (error || !data) return false;
    const h = data as Record<string, unknown>;
    db.prepare(
      `INSERT INTO oauth_handshakes (
        nonce, poll_secret_hash, provider, status, result_json, error_message, expires_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(nonce) DO UPDATE SET
        status = excluded.status,
        result_json = excluded.result_json,
        error_message = excluded.error_message`
    ).run(
      String(h.nonce),
      String(h.poll_secret_hash),
      String(h.provider),
      String(h.status),
      h.result_json ? JSON.stringify(h.result_json) : null,
      h.error_message ? String(h.error_message) : null,
      String(h.expires_at),
      String(h.created_at)
    );
    return true;
  } catch (err) {
    handleStoreError('hydrateOAuthHandshakeFromSupabase', err);
    return false;
  }
}

export async function syncSentinelRunToSupabase(db: DatabaseSync, runId: string): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const run = db.prepare('SELECT * FROM sentinel_runs WHERE id = ?').get(runId) as
      | Record<string, unknown>
      | undefined;
    if (!run) return;
    await syncUserAndOrgToSupabase(db, String(run.owner_user_id));
    await client.from('sentinel_runs').upsert(
      {
        id: run.id,
        owner_user_id: run.owner_user_id,
        goal: run.goal,
        trigger_type: run.trigger_type,
        status: run.status,
        model_used: run.model_used ?? null,
        last_interaction_id: run.last_interaction_id ?? null,
        pending_approval_id: run.pending_approval_id ?? null,
        pending_tool_call_id: run.pending_tool_call_id ?? null,
        pending_tool_name: run.pending_tool_name ?? null,
        pending_tool_args_json: run.pending_tool_args_json
          ? JSON.parse(String(run.pending_tool_args_json))
          : null,
        model_turns_used: Number(run.model_turns_used ?? 0),
        tool_calls_used: Number(run.tool_calls_used ?? 0),
        final_report_json: run.final_report_json
          ? JSON.parse(String(run.final_report_json))
          : null,
        error_message: run.error_message ?? null,
        stop_requested: Boolean(run.stop_requested),
        created_at: run.created_at,
        updated_at: run.updated_at,
      },
      { onConflict: 'id' }
    );

    const steps = db
      .prepare('SELECT * FROM sentinel_steps WHERE run_id = ? ORDER BY step_index ASC')
      .all(runId) as Array<Record<string, unknown>>;
    if (steps.length > 0) {
      await client.from('sentinel_steps').upsert(
        steps.map((st) => ({
          id: st.id,
          run_id: st.run_id,
          owner_user_id: st.owner_user_id,
          step_index: Number(st.step_index),
          kind: st.kind,
          title: st.title,
          detail_json: st.detail_json ? JSON.parse(String(st.detail_json)) : {},
          duration_ms: Number(st.duration_ms ?? 0),
          created_at: st.created_at,
        })),
        { onConflict: 'id' }
      );
    }
  } catch (err) {
    handleStoreError('syncSentinelRunToSupabase', err);
  }
}

export async function hydrateSentinelRunFromSupabase(
  db: DatabaseSync,
  runId: string
): Promise<boolean> {
  const client = getAdminClient();
  if (!client) return false;
  try {
    const { data: run, error } = await client
      .from('sentinel_runs')
      .select('*')
      .eq('id', runId)
      .maybeSingle();
    if (error || !run) return false;
    const r = run as Record<string, unknown>;
    await hydrateUserFromSupabase(db, { userId: String(r.owner_user_id) });
    db.prepare(
      `INSERT INTO sentinel_runs (
        id, owner_user_id, goal, trigger_type, status, model_used, last_interaction_id,
        pending_approval_id, pending_tool_call_id, pending_tool_name, pending_tool_args_json,
        model_turns_used, tool_calls_used, final_report_json, error_message, stop_requested,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        status = excluded.status,
        model_used = excluded.model_used,
        last_interaction_id = excluded.last_interaction_id,
        pending_approval_id = excluded.pending_approval_id,
        pending_tool_call_id = excluded.pending_tool_call_id,
        pending_tool_name = excluded.pending_tool_name,
        pending_tool_args_json = excluded.pending_tool_args_json,
        model_turns_used = excluded.model_turns_used,
        tool_calls_used = excluded.tool_calls_used,
        final_report_json = excluded.final_report_json,
        error_message = excluded.error_message,
        stop_requested = excluded.stop_requested,
        updated_at = excluded.updated_at`
    ).run(
      String(r.id),
      String(r.owner_user_id),
      String(r.goal),
      String(r.trigger_type),
      String(r.status),
      r.model_used ? String(r.model_used) : null,
      r.last_interaction_id ? String(r.last_interaction_id) : null,
      r.pending_approval_id ? String(r.pending_approval_id) : null,
      r.pending_tool_call_id ? String(r.pending_tool_call_id) : null,
      r.pending_tool_name ? String(r.pending_tool_name) : null,
      r.pending_tool_args_json ? JSON.stringify(r.pending_tool_args_json) : null,
      Number(r.model_turns_used ?? 0),
      Number(r.tool_calls_used ?? 0),
      r.final_report_json ? JSON.stringify(r.final_report_json) : null,
      r.error_message ? String(r.error_message) : null,
      r.stop_requested ? 1 : 0,
      String(r.created_at),
      String(r.updated_at)
    );

    const { data: steps } = await client
      .from('sentinel_steps')
      .select('*')
      .eq('run_id', runId)
      .order('step_index', { ascending: true });
    if (Array.isArray(steps)) {
      for (const s of steps as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO sentinel_steps (
            id, run_id, owner_user_id, step_index, kind, title, detail_json, duration_ms, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            title = excluded.title,
            detail_json = excluded.detail_json`
        ).run(
          String(s.id),
          String(s.run_id),
          String(s.owner_user_id),
          Number(s.step_index),
          String(s.kind),
          String(s.title),
          s.detail_json ? JSON.stringify(s.detail_json) : '{}',
          Number(s.duration_ms ?? 0),
          String(s.created_at)
        );
      }
    }
    return true;
  } catch (err) {
    handleStoreError('hydrateSentinelRunFromSupabase', err);
    return false;
  }
}

export async function syncVaultItemToSupabase(db: DatabaseSync, itemId: string): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const item = db.prepare('SELECT * FROM vault_items WHERE id = ?').get(itemId) as
      | Record<string, unknown>
      | undefined;
    if (!item) return;
    await syncUserAndOrgToSupabase(db, String(item.owner_user_id));
    await client.from('vault_items').upsert(
      {
        id: item.id,
        owner_user_id: item.owner_user_id,
        category: item.category,
        title: item.title,
        subtitle: item.subtitle,
        username_or_ref: item.username_or_ref ?? null,
        encrypted_secret: item.encrypted_secret ?? null,
        secret_nonce: item.secret_nonce ?? null,
        secret_tag: item.secret_tag ?? null,
        secret_hmac: item.secret_hmac ?? null,
        key_version: Number(item.key_version ?? 1),
        notes: item.notes ?? '',
        attachment_name: item.attachment_name ?? null,
        attachment_mime: item.attachment_mime ?? null,
        attachment_encrypted: item.attachment_encrypted ?? null,
        attachment_nonce: item.attachment_nonce ?? null,
        attachment_tag: item.attachment_tag ?? null,
        expires_at: item.expires_at ?? null,
        rotate_recommended: Boolean(item.rotate_recommended),
        last_revealed_at: item.last_revealed_at ?? null,
        created_at: item.created_at,
        updated_at: item.updated_at,
      },
      { onConflict: 'id' }
    );
  } catch (err) {
    handleStoreError('syncVaultItemToSupabase', err);
  }
}

export async function hydrateOwnerWorkspaceFromSupabase(
  db: DatabaseSync,
  ownerUserId: string
): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    await hydrateUserFromSupabase(db, { userId: ownerUserId });

    const { data: runs } = await client
      .from('sentinel_runs')
      .select('id')
      .eq('owner_user_id', ownerUserId)
      .order('created_at', { ascending: false })
      .limit(15);
    if (Array.isArray(runs)) {
      for (const r of runs as Array<{ id: string }>) {
        await hydrateSentinelRunFromSupabase(db, r.id);
      }
    }

    const { data: mems } = await client
      .from('sentinel_memory')
      .select('*')
      .eq('owner_user_id', ownerUserId);
    if (Array.isArray(mems)) {
      for (const m of mems as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT OR IGNORE INTO sentinel_memory (id, owner_user_id, source, category, fact, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`
        ).run(
          String(m.id),
          String(m.owner_user_id),
          String(m.source),
          String(m.category),
          String(m.fact),
          String(m.created_at)
        );
      }
    }

    const { data: vaultRows } = await client
      .from('vault_items')
      .select('*')
      .eq('owner_user_id', ownerUserId);
    if (Array.isArray(vaultRows)) {
      for (const v of vaultRows as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT OR IGNORE INTO vault_items (
            id, owner_user_id, category, title, subtitle, username_or_ref,
            encrypted_secret, secret_nonce, secret_tag, secret_hmac, key_version,
            notes, attachment_name, attachment_mime, attachment_encrypted,
            attachment_nonce, attachment_tag, expires_at, rotate_recommended,
            last_revealed_at, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          String(v.id),
          String(v.owner_user_id),
          String(v.category),
          String(v.title),
          String(v.subtitle || ''),
          v.username_or_ref ? String(v.username_or_ref) : null,
          v.encrypted_secret ? String(v.encrypted_secret) : null,
          v.secret_nonce ? String(v.secret_nonce) : null,
          v.secret_tag ? String(v.secret_tag) : null,
          v.secret_hmac ? String(v.secret_hmac) : null,
          Number(v.key_version ?? 1),
          String(v.notes || ''),
          v.attachment_name ? String(v.attachment_name) : null,
          v.attachment_mime ? String(v.attachment_mime) : null,
          v.attachment_encrypted ? String(v.attachment_encrypted) : null,
          v.attachment_nonce ? String(v.attachment_nonce) : null,
          v.attachment_tag ? String(v.attachment_tag) : null,
          v.expires_at ? String(v.expires_at) : null,
          v.rotate_recommended ? 1 : 0,
          v.last_revealed_at ? String(v.last_revealed_at) : null,
          String(v.created_at),
          String(v.updated_at)
        );
      }
    }

    const { data: briefings } = await client
      .from('patrol_briefings')
      .select('*')
      .eq('owner_user_id', ownerUserId)
      .order('created_at', { ascending: false })
      .limit(10);
    if (Array.isArray(briefings)) {
      for (const b of briefings as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT OR IGNORE INTO patrol_briefings (id, owner_user_id, run_id, summary, findings_json, emailed, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        ).run(
          String(b.id),
          String(b.owner_user_id),
          b.run_id ? String(b.run_id) : null,
          String(b.summary),
          JSON.stringify(b.findings_json ?? []),
          b.emailed ? 1 : 0,
          String(b.created_at)
        );
      }
    }
  } catch (err) {
    handleStoreError('hydrateOwnerWorkspaceFromSupabase', err);
  }
}
