import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import express from 'express';
import { createApiRouter } from '../../server/api/routes.ts';
import {
  checkRateLimit,
  cleanupExpiredRateLimits,
  startRateLimitCleanupTimer,
} from '../../server/core/rateLimiter.ts';
import { createDatabase, seedDatabaseIfEmpty } from '../../server/db/database.ts';

test('DB-backed rate limiter persists counts across simulated server/DB restarts and cleans expired buckets', async () => {
  const tmpDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'av-ratelimit-')));
  const dbPath = path.join(tmpDir, 'ratelimit.db');

  try {
    // Phase 1: open DB & express router, exhaust login rate limit? Wait: test both direct helper & HTTP route persistence across restart
    const db1 = createDatabase(dbPath);
    seedDatabaseIfEmpty(db1);
    const now = Date.now();
    assert.equal(checkRateLimit(db1, 'ip:203.0.113.10', 3, 60_000, now), true);
    assert.equal(checkRateLimit(db1, 'ip:203.0.113.10', 3, 60_000, now + 100), true);
    assert.equal(checkRateLimit(db1, 'ip:203.0.113.10', 3, 60_000, now + 200), true);
    assert.equal(checkRateLimit(db1, 'ip:203.0.113.10', 3, 60_000, now + 300), false);
    db1.close();

    // Phase 2: reopen fresh DB handle (simulating process restart) -> bucket count remains exhausted
    const db2 = createDatabase(dbPath);
    assert.equal(checkRateLimit(db2, 'ip:203.0.113.10', 3, 60_000, now + 500), false);

    // Distinct key succeeds independently
    assert.equal(checkRateLimit(db2, 'owner:usr_other', 3, 60_000, now + 500), true);

    // Window expiry allows fresh requests and cleanup removes expired buckets
    assert.equal(checkRateLimit(db2, 'ip:203.0.113.10', 3, 60_000, now + 61_000), true);

    assert.equal(checkRateLimit(db2, 'expired:bucket', 2, 1_000, now), true);
    const deleted = cleanupExpiredRateLimits(db2, now + 2_000);
    assert.ok(deleted >= 1, 'Expected expired rate limit bucket to be deleted by cleanup');

    // HTTP-level restart test: 10 forgot-password calls succeed -> restart app on same DB -> 11th returns 429
    const router1 = createApiRouter(db2);
    const app1 = express();
    app1.use(express.json({ limit: '128kb' }));
    app1.use(router1);
    const srv1 = http.createServer(app1);
    await new Promise<void>((resolve) => srv1.listen(0, '127.0.0.1', () => resolve()));
    const port1 = (srv1.address() as { port: number }).port;
    try {
      for (let i = 0; i < 10; i++) {
        const resp = await fetch(`http://127.0.0.1:${port1}/v1/auth/forgot-password`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: `nobody-${i}@example.com` }),
        });
        assert.notEqual(resp.status, 429);
      }
    } finally {
      (router1 as express.Router & { stopRateLimiter?: () => void }).stopRateLimiter?.();
      await new Promise<void>((resolve) => srv1.close(() => resolve()));
      db2.close();
    }

    // Reopen fresh DB + fresh router -> 11th request hits 429 RATE_LIMIT_EXCEEDED
    const db3 = createDatabase(dbPath);
    const router2 = createApiRouter(db3);
    const app2 = express();
    app2.use(express.json({ limit: '128kb' }));
    app2.use(router2);
    const srv2 = http.createServer(app2);
    await new Promise<void>((resolve) => srv2.listen(0, '127.0.0.1', () => resolve()));
    const port2 = (srv2.address() as { port: number }).port;
    const handle = startRateLimitCleanupTimer(db3, 50);
    try {
      const blocked = await fetch(`http://127.0.0.1:${port2}/v1/auth/forgot-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'nobody-10@example.com' }),
      });
      assert.equal(blocked.status, 429);
      const body = (await blocked.json()) as Record<string, unknown>;
      assert.equal(body.error, 'RATE_LIMIT_EXCEEDED');
    } finally {
      handle.stop();
      (router2 as express.Router & { stopRateLimiter?: () => void }).stopRateLimiter?.();
      await new Promise<void>((resolve) => srv2.close(() => resolve()));
      db3.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
