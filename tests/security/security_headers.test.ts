import http from 'node:http';
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createServerApp } from '../../server.ts';
import { createDatabase, seedDatabaseIfEmpty } from '../../server/db/database.ts';
import { getCspFrameAncestors } from '../../server/core/env.ts';

async function startFullApp(serveMode: 'auto' | 'none' = 'none') {
  const db = createDatabase(':memory:');
  seedDatabaseIfEmpty(db);
  const app = await createServerApp({ db, serveMode });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind ephemeral port');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      if (app.locals.vite && typeof app.locals.vite.close === 'function') {
        await app.locals.vite.close();
      }
      db.close();
    },
  };
}

test('Security headers enforce strict CSP without unsafe-inline scripts, HSTS in production, COOP/CORP/Permissions-Policy, and configurable frame-ancestors', async () => {
  const prevNodeEnv = process.env.NODE_ENV;
  const prevSecret = process.env.AGENTVAULT_SECRET;
  const prevFrame = process.env.CSP_FRAME_ANCESTORS;
  try {
    process.env.NODE_ENV = 'production';
    process.env.AGENTVAULT_SECRET = 'phase2-item5-test-secret-with-plenty-of-entropy-0123456789abcdef';
    delete process.env.CSP_FRAME_ANCESTORS;

    const srv = await startFullApp('none');
    try {
      const resp1 = await fetch(`${srv.baseUrl}/api/health`);
      assert.equal(resp1.status, 200);
      const csp1 = resp1.headers.get('content-security-policy') || '';
      const scriptSrc = csp1.match(/script-src\s+([^;]+)/)?.[1] || '';
      assert.ok(scriptSrc.includes("'self'"), `expected script-src to include 'self', got: ${scriptSrc}`);
      assert.ok(scriptSrc.includes("'nonce-"), `expected script-src to include per-request nonce, got: ${scriptSrc}`);
      assert.equal(scriptSrc.includes("'unsafe-inline'"), false, 'script-src must never allow unsafe-inline');
      assert.equal(scriptSrc.includes("'unsafe-eval'"), false, 'script-src must never allow unsafe-eval');
      assert.ok(csp1.includes("object-src 'none'"));
      assert.ok(csp1.includes("base-uri 'self'"));
      assert.ok(csp1.includes("frame-ancestors 'self'"));

      assert.equal(resp1.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(resp1.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
      assert.equal(resp1.headers.get('strict-transport-security'), 'max-age=31536000; includeSubDomains');
      assert.equal(resp1.headers.get('cross-origin-opener-policy'), 'same-origin-allow-popups');
      assert.equal(resp1.headers.get('cross-origin-resource-policy'), 'same-origin');
      assert.equal(resp1.headers.get('x-frame-options'), 'SAMEORIGIN');
      const perm = resp1.headers.get('permissions-policy') || '';
      assert.ok(perm.includes('camera=()') && perm.includes('microphone=()') && perm.includes('geolocation=()'));

      // /auth/callback inline script and style carry the exact response CSP nonce
      const cbResp = await fetch(`${srv.baseUrl}/auth/callback`);
      assert.equal(cbResp.status, 200);
      const cbCsp = cbResp.headers.get('content-security-policy') || '';
      const cbNonceMatch = cbCsp.match(/'nonce-([^']+)'/);
      assert.ok(cbNonceMatch && cbNonceMatch[1], 'Expected nonce in /auth/callback CSP header');
      assert.notEqual(cbCsp, csp1, 'Expected unique per-request CSP nonces');
      const cbHtml = await cbResp.text();
      assert.ok(cbHtml.includes(`<script nonce="${cbNonceMatch[1]}">`));
      assert.ok(cbHtml.includes(`<style nonce="${cbNonceMatch[1]}">`));

      // Configurable CSP_FRAME_ANCESTORS updates frame-ancestors and omits X-Frame-Options SAMEORIGIN when external ancestor is configured
      process.env.CSP_FRAME_ANCESTORS = "'self' https://aistudio.google.com";
      assert.equal(getCspFrameAncestors(), "'self' https://aistudio.google.com");
      const resp2 = await fetch(`${srv.baseUrl}/api/health`);
      const csp2 = resp2.headers.get('content-security-policy') || '';
      assert.ok(csp2.includes("frame-ancestors 'self' https://aistudio.google.com"));
      assert.equal(resp2.headers.get('x-frame-options'), null);

      // Invalid wildcard '*' in CSP_FRAME_ANCESTORS is ignored and fails closed to 'self'
      process.env.CSP_FRAME_ANCESTORS = '*';
      assert.equal(getCspFrameAncestors(), "'self'");
    } finally {
      await srv.close();
    }
  } finally {
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
    if (prevSecret === undefined) delete process.env.AGENTVAULT_SECRET;
    else process.env.AGENTVAULT_SECRET = prevSecret;
    if (prevFrame === undefined) delete process.env.CSP_FRAME_ANCESTORS;
    else process.env.CSP_FRAME_ANCESTORS = prevFrame;
  }
});

test('CORS middleware enforces explicit allowlist and rejects disallowed origins', async () => {
  const prevAppUrl = process.env.APP_URL;
  const prevCors = process.env.CORS_ALLOWED_ORIGINS;
  try {
    process.env.APP_URL = 'https://vault.example.com';
    process.env.CORS_ALLOWED_ORIGINS = 'https://console.example.com';

    const srv = await startFullApp('none');
    try {
      // Disallowed Origin preflight fails 403 and exposes no ACAO
      const badPreflight = await fetch(`${srv.baseUrl}/api/health`, {
        method: 'OPTIONS',
        headers: { Origin: 'https://evil.attacker.invalid' },
      });
      assert.equal(badPreflight.status, 403);
      assert.equal(badPreflight.headers.get('access-control-allow-origin'), null);

      // Disallowed Origin simple GET never receives Access-Control-Allow-Origin
      const badGet = await fetch(`${srv.baseUrl}/api/health`, {
        headers: { Origin: 'https://evil.attacker.invalid' },
      });
      assert.equal(badGet.status, 200);
      assert.equal(badGet.headers.get('access-control-allow-origin'), null);
      assert.ok((badGet.headers.get('vary') || '').toLowerCase().includes('origin'));

      // Explicit allowlisted origin succeeds on preflight & GET with exact ACAO
      const goodPreflight = await fetch(`${srv.baseUrl}/api/health`, {
        method: 'OPTIONS',
        headers: { Origin: 'https://console.example.com' },
      });
      assert.equal(goodPreflight.status, 204);
      assert.equal(goodPreflight.headers.get('access-control-allow-origin'), 'https://console.example.com');
      assert.equal(goodPreflight.headers.get('access-control-allow-credentials'), 'true');
    } finally {
      await srv.close();
    }
  } finally {
    if (prevAppUrl === undefined) delete process.env.APP_URL;
    else process.env.APP_URL = prevAppUrl;
    if (prevCors === undefined) delete process.env.CORS_ALLOWED_ORIGINS;
    else process.env.CORS_ALLOWED_ORIGINS = prevCors;
  }
});

test('Production build index.html contains no inline scripts incompatible with strict CSP', () => {
  const distIndex = path.resolve(process.cwd(), 'dist', 'index.html');
  if (!fs.existsSync(distIndex)) {
    return;
  }
  const html = fs.readFileSync(distIndex, 'utf8');
  const scriptTags = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  for (const [, attrs, body] of scriptTags) {
    assert.ok(/\bsrc=/i.test(attrs), 'Production index.html must load only external module scripts');
    assert.equal(body.trim(), '', 'Production index.html must not embed inline script bodies');
  }
});
