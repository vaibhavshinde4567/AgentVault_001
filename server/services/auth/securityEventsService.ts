import type { DatabaseSync } from 'node:sqlite';
import { generateId } from '../../core/crypto.ts';

export function recordAuthSecurityEvent(
  db: DatabaseSync,
  input: {
    user_id?: string | null;
    email_or_target: string;
    event_type: string;
    outcome: 'SUCCESS' | 'DENIED' | 'BLOCKED' | 'LOCKED';
    ip_address?: string | null;
    detail: string;
  }
): void {
  db.prepare(
    `INSERT INTO auth_security_events (id, user_id, email_or_target, event_type, outcome, ip_address, detail, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    generateId('ase'),
    input.user_id ?? null,
    input.email_or_target,
    input.event_type,
    input.outcome,
    input.ip_address ?? null,
    input.detail,
    new Date().toISOString()
  );
}

export function listUserSecurityEvents(db: DatabaseSync, userId: string, limit = 25) {
  return db
    .prepare(
      `SELECT id, user_id, email_or_target, event_type, outcome, ip_address, detail, created_at
       FROM auth_security_events
       WHERE user_id = ?
       ORDER BY created_at DESC
       LIMIT ?`
    )
    .all(userId, limit);
}
