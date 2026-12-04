import 'dotenv/config';
import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApiRouter } from './server/api/routes.ts';
import { getDb } from './server/db/database.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function startServer() {
  const app = express();
  const PORT = Number(process.env.PORT) || 3000;
  app.set('trust proxy', 1);

  // Enforce bounded JSON body size (128KB) to prevent oversized payload abuse
  app.use(express.json({ limit: '128kb' }));

  // Basic security headers (no X-Frame-Options so embedded workspace previews function cleanly)
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // Sign-in callback handler (supports popup postMessage, BroadcastChannel, and same-tab redirect)
  app.get(['/auth/callback', '/auth/callback/'], (_req, res) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(`<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>AgentVault Sign-In</title>
  </head>
  <body style="background:#060a13;color:#e2e8f0;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;">
    <div style="text-align:center;max-width:360px;padding:24px;border:1px solid #1e293b;border-radius:8px;background:#0a101f;">
      <p style="margin:0 0 8px;font-weight:600;">Completing AgentVault sign-in...</p>
      <p style="margin:0;font-size:13px;color:#94a3b8;">This window will close automatically.</p>
    </div>
    <script>
      (function () {
        var search = new URLSearchParams(window.location.search);
        var hash = new URLSearchParams((window.location.hash || '').replace(/^#/, ''));
        var stateVal = search.get('state') || null;
        var providerVal = search.get('provider') || (stateVal && stateVal.indexOf('google.') === 0 ? 'google' : 'oauth');
        var payload = {
          type: 'AGENTVAULT_OAUTH_CALLBACK',
          code: search.get('code') || null,
          state: stateVal,
          access_token: hash.get('access_token') || search.get('access_token') || null,
          refresh_token: hash.get('refresh_token') || null,
          flow: search.get('flow') || hash.get('type') || 'oauth',
          provider: providerVal,
          error: search.get('error_description') || search.get('error') || hash.get('error_description') || hash.get('error') || null
        };
        try {
          if (typeof BroadcastChannel !== 'undefined') {
            var ch = new BroadcastChannel('agentvault_auth');
            ch.postMessage(payload);
            ch.close();
          }
        } catch (_) {}
        if (window.opener) {
          try {
            window.opener.postMessage(payload, '*');
          } catch (_) {}
          window.close();
        } else {
          var nextParams = new URLSearchParams();
          var hashParams = new URLSearchParams();
          if (payload.flow === 'recovery' && payload.access_token) {
            nextParams.set('auth_page', 'reset-password');
            nextParams.set('recovery_token', payload.access_token);
          } else if (payload.error) {
            nextParams.set('auth_error', payload.error);
          } else if (payload.access_token || payload.code) {
            nextParams.set('auth_page', 'sign-in');
            if (payload.access_token) hashParams.set('auth_access_token', payload.access_token);
            if (payload.code) hashParams.set('auth_code', payload.code);
            if (payload.state) hashParams.set('auth_state', payload.state);
            if (payload.provider) hashParams.set('auth_provider', payload.provider);
          }
          var dest = '/' + (nextParams.toString() ? '?' + nextParams.toString() : '') + (hashParams.toString() ? '#' + hashParams.toString() : '');
          window.location.replace(dest);
        }
      })();
    </script>
  </body>
</html>`);
  });

  const db = getDb();
  app.use(createApiRouter(db));

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`AgentVault Runtime Gateway & Console listening on http://localhost:${PORT}`);
  });
}

startServer();
