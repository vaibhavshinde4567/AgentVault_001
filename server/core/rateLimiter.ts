import type { DatabaseSync } from 'node:sqlite';

export interface RateLimitTimerHandle {
  stop: () => void;
}

export function checkRateLimit(
  db: DatabaseSync,
  key: string,
  maxRequests: number,
  windowMs: number,
  nowMs: number = Date.now()
): boolean {
  const nextReset = nowMs + windowMs;
  const startedTx = !db.isTransaction;
  if (startedTx) {
    db.exec('BEGIN IMMEDIATE');
  }
  try {
    const existing = db
      .prepare('SELECT count, reset_at FROM rate_limit_buckets WHERE bucket_key = ?')
      .get(key) as { count: number; reset_at: number } | undefined;

    if (!existing || existing.reset_at <= nowMs) {
      db.prepare(
        `INSERT INTO rate_limit_buckets (bucket_key, count, reset_at)
         VALUES (?, 1, ?)
         ON CONFLICT(bucket_key) DO UPDATE SET count = 1, reset_at = excluded.reset_at`
      ).run(key, nextReset);
      if (startedTx) db.exec('COMMIT');
      return true;
    }

    if (existing.count >= maxRequests) {
      if (startedTx) db.exec('COMMIT');
      return false;
    }

    db.prepare('UPDATE rate_limit_buckets SET count = count + 1 WHERE bucket_key = ?').run(key);
    if (startedTx) db.exec('COMMIT');
    return true;
  } catch (err) {
    if (startedTx) {
      try {
        db.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure on aborted transaction
      }
    }
    throw err;
  }
}

export function cleanupExpiredRateLimits(db: DatabaseSync, nowMs: number = Date.now()): number {
  if (!db.isOpen) return 0;
  const result = db.prepare('DELETE FROM rate_limit_buckets WHERE reset_at <= ?').run(nowMs);
  return Number(result.changes || 0);
}

export function startRateLimitCleanupTimer(
  db: DatabaseSync,
  intervalMs: number = 60_000
): RateLimitTimerHandle {
  const timer = setInterval(() => {
    try {
      if (!db.isOpen) {
        clearInterval(timer);
        return;
      }
      cleanupExpiredRateLimits(db);
    } catch {
      // Ignore transient cleanup failure on shutdown
    }
  }, intervalMs);
  timer.unref();
  return {
    stop: () => clearInterval(timer),
  };
}
