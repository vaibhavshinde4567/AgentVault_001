import 'dotenv/config';
import fs from 'node:fs';
import express from 'express';
import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createApiRouter } from './server/api/routes.ts';
import { runCryptoSelfTest, verifyJwt } from './server/core/crypto.ts';
import {
  getEffectiveAppUrl,
  getTrustProxySetting,
  isAllowedOrigin,
  validateRuntimeEnv,
} from './server/core/env.ts';
import {
  createCorsAllowlistMiddleware,
  createSecurityHeadersMiddleware,
} from './server/core/securityHeaders.ts';
import { getDb } from './server/db/database.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export async function createServerApp(options: {
  db?: DatabaseSync;
  serveMode?: 'auto' | 'none';
} = {}) {
  const app = express();
  app.set('trust proxy', getTrustProxySetting());

  // Enforce bounded JSON body size (128KB) to prevent oversized payload abuse
  app.use(express.json({ limit: '128kb' }));

  // Security headers (strict CSP with per-request script nonce, HSTS in prod, COOP/CORP, Permissions-Policy, frame-ancestors)
  app.use(createSecurityHeadersMiddleware());

  // Explicit CORS allowlist (APP_URL + CORS_ALLOWED_ORIGINS, never wildcard '*')
  app.use(createCorsAllowlistMiddleware());

  // Sign-in & password recovery callback handler (uses canonical APP_URL + verified opener origin)
  app.get(['/auth/callback', '/auth/callback/'], (req, res) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');

    const cspNonce = typeof res.locals.cspNonce === 'string' ? res.locals.cspNonce : '';
    const rawState = typeof req.query.state === 'string' ? req.query.state : '';
    let trustedOpenerOrigin = getEffectiveAppUrl();
    let stateNonce = '';

    if (rawState.startsWith('google.')) {
      const verified = verifyJwt<{ o?: string; n?: string }>(
        rawState.slice('google.'.length),
        'agentvault-google-state',
        'google'
      );
      if (verified.valid) {
        if (typeof verified.payload.o === 'string' && isAllowedOrigin(verified.payload.o)) {
          trustedOpenerOrigin = new URL(verified.payload.o).origin;
        }
        if (typeof verified.payload.n === 'string' && /^[a-zA-Z0-9_-]{8,64}$/.test(verified.payload.n)) {
          stateNonce = verified.payload.n;
        }
      }
    }

    const safeOriginLiteral = JSON.stringify(trustedOpenerOrigin).replace(/</g, '\\u003c');
    const safeNonceLiteral = JSON.stringify(stateNonce).replace(/</g, '\\u003c');

    res.send(`<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>AgentVault Sign-In</title>
    <style nonce="${cspNonce}">
      body { background:#060a13;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px; }
      .card { text-align:center;max-width:420px;width:100%;padding:24px;border:1px solid #1e293b;border-radius:8px;background:#0a101f; }
      #status-title { margin:0 0 8px;font-weight:600;font-size:15px; }
      #status-detail { margin:0;font-size:13px;color:#94a3b8;line-height:1.5; }
      #error-box { display:none;margin-top:16px;padding:12px;border-radius:6px;background:rgba(136,19,55,0.45);border:1px solid rgba(244,63,94,0.45);color:#fecdd3;font-size:12px;line-height:1.5;text-align:left;word-break:break-word; }
      #actions { display:none;margin-top:16px;gap:8px;justify-content:center;flex-wrap:wrap; }
      #fallback-btn { display:none;padding:8px 14px;border-radius:6px;border:none;background:#2563eb;color:#ffffff;font-size:12px;font-weight:600;cursor:pointer; }
      #close-btn { padding:8px 14px;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#e2e8f0;font-size:12px;font-weight:500;cursor:pointer; }
    </style>
  </head>
  <body>
    <div class="card">
      <p id="status-title">Completing AgentVault sign-in...</p>
      <p id="status-detail">Verifying session with the main AgentVault window.</p>
      <div id="error-box"></div>
      <div id="actions">
        <button id="fallback-btn" type="button">Continue Here</button>
        <button id="close-btn" type="button">Close Window</button>
      </div>
    </div>
    <script nonce="${cspNonce}">
      (function () {
        var TRUSTED_OPENER_ORIGIN = ${safeOriginLiteral};
        var STATE_NONCE = ${safeNonceLiteral};
        var search = new URLSearchParams(window.location.search);
        var hash = new URLSearchParams((window.location.hash || '').replace(/^#/, ''));
        var stateVal = search.get('state') || hash.get('state') || null;
        var providerVal = search.get('provider') || (stateVal && stateVal.indexOf('google.') === 0 ? 'google' : 'oauth');
        var recoveryToken = hash.get('recovery_token') || hash.get('access_token') || null;
        var isRecoveryFlow = search.get('flow') === 'recovery' || search.get('type') === 'recovery' || hash.get('type') === 'recovery';
        var recoveryCode = isRecoveryFlow ? (search.get('code') || null) : null;
        var flowVal = isRecoveryFlow ? 'recovery' : (search.get('flow') || hash.get('type') || (recoveryToken && hash.get('recovery_token') ? 'recovery' : 'oauth'));
        function safeGetPendingNonce() {
          try {
            return window.localStorage.getItem('agentvault_pending_oauth_nonce') || '';
          } catch (_) {
            return '';
          }
        }
        function safeClearPendingNonce() {
          try {
            window.localStorage.removeItem('agentvault_pending_oauth_nonce');
          } catch (_) {}
        }

        var callbackNonce = STATE_NONCE || search.get('av_nonce') || (isRecoveryFlow ? '' : safeGetPendingNonce()) || '';
        var payload = {
          type: 'AGENTVAULT_OAUTH_CALLBACK',
          callback_nonce: callbackNonce || null,
          handshake_completed: false,
          code: search.get('code') || null,
          state: stateVal,
          access_token: recoveryToken || search.get('access_token') || null,
          refresh_token: hash.get('refresh_token') || null,
          flow: flowVal,
          provider: providerVal,
          error: search.get('error_description') || search.get('error') || hash.get('error_description') || hash.get('error') || null
        };

        var titleEl = document.getElementById('status-title');
        var detailEl = document.getElementById('status-detail');
        var errorBox = document.getElementById('error-box');
        var actionsEl = document.getElementById('actions');
        var closeBtn = document.getElementById('close-btn');
        var fallbackBtn = document.getElementById('fallback-btn');

        function buildRedirectDest() {
          var nextParams = new URLSearchParams();
          var hashParams = new URLSearchParams();
          if (payload.flow === 'recovery' && (recoveryToken || recoveryCode)) {
            nextParams.set('auth_page', 'reset-password');
            if (recoveryToken) hashParams.set('recovery_token', recoveryToken);
            if (payload.refresh_token) hashParams.set('recovery_refresh_token', payload.refresh_token);
            if (recoveryCode) hashParams.set('recovery_code', recoveryCode);
          } else if (payload.error) {
            nextParams.set('auth_error', payload.error);
          } else if (payload.access_token || payload.code) {
            nextParams.set('auth_page', 'sign-in');
            if (payload.access_token) hashParams.set('auth_access_token', payload.access_token);
            if (payload.code) hashParams.set('auth_code', payload.code);
            if (payload.state) hashParams.set('auth_state', payload.state);
            if (payload.provider) hashParams.set('auth_provider', payload.provider);
          }
          return '/' + (nextParams.toString() ? '?' + nextParams.toString() : '') + (hashParams.toString() ? '#' + hashParams.toString() : '');
        }

        function showPopupError(heading, msg, allowFallback) {
          if (titleEl) titleEl.textContent = heading;
          if (detailEl) detailEl.textContent = 'Review the error below before closing this window.';
          if (errorBox) {
            errorBox.textContent = msg;
            errorBox.style.display = 'block';
          }
          if (actionsEl) actionsEl.style.display = 'flex';
          if (fallbackBtn && allowFallback) {
            fallbackBtn.style.display = 'inline-block';
          }
        }

        function finishPopupSuccess() {
          safeClearPendingNonce();
          if (titleEl) titleEl.textContent = 'Sign-in confirmed';
          if (detailEl) detailEl.textContent = 'Returning to AgentVault...';
          try { window.close(); } catch (_) {}
          window.setTimeout(function () {
            if (actionsEl) actionsEl.style.display = 'flex';
          }, 500);
        }

        if (closeBtn) {
          closeBtn.addEventListener('click', function () {
            window.close();
          });
        }
        if (fallbackBtn) {
          fallbackBtn.addEventListener('click', function () {
            window.location.replace(buildRedirectDest());
          });
        }

        var ackChannel = null;
        try {
          if (typeof BroadcastChannel !== 'undefined') {
            ackChannel = new BroadcastChannel('agentvault_auth');
          }
        } catch (_) {}

        function dispatchToOpener() {
          var targets = [];
          if (TRUSTED_OPENER_ORIGIN) targets.push(TRUSTED_OPENER_ORIGIN);
          if (window.location.origin && targets.indexOf(window.location.origin) === -1) {
            targets.push(window.location.origin);
          }
          if (window.opener) {
            for (var i = 0; i < targets.length; i += 1) {
              try {
                window.opener.postMessage(payload, targets[i]);
              } catch (_) {}
            }
          }
          try {
            if (ackChannel) ackChannel.postMessage(payload);
          } catch (_) {}
        }

        // Primary path for OAuth login popups (works even when COOP/iframe severs window.opener)
        if (callbackNonce && !isRecoveryFlow && (payload.code || payload.access_token || payload.error)) {
          fetch('/v1/auth/oauth/complete-popup', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              nonce: callbackNonce,
              code: payload.code,
              state: payload.state,
              access_token: payload.access_token,
              provider: payload.provider,
              error: payload.error
            })
          })
            .then(function (r) {
              return r.json().catch(function () { return {}; }).then(function (j) {
                return { ok: r.ok, body: j };
              });
            })
            .then(function (res) {
              if (res.ok && res.body && res.body.ok) {
                payload.handshake_completed = true;
                dispatchToOpener();
                finishPopupSuccess();
              } else if (payload.error || (res.body && res.body.message)) {
                dispatchToOpener();
                showPopupError('Google sign-in failed', payload.error || res.body.message || 'Sign-in did not complete.', false);
              } else {
                showPopupError('Sign-in did not complete', 'Please close this window and try again.', false);
              }
            })
            .catch(function () {
              if (window.opener) {
                dispatchToOpener();
              } else {
                window.location.replace(buildRedirectDest());
              }
            });
          return;
        }

        if (!window.opener) {
          window.location.replace(buildRedirectDest());
          return;
        }

        var settled = false;
        var ackTimeoutId = null;

        function handleAck(ackData) {
          if (!ackData || ackData.type !== 'AGENTVAULT_OAUTH_ACK' || settled) return;
          if (ackData.callback_nonce && callbackNonce && ackData.callback_nonce !== callbackNonce) return;
          settled = true;
          if (ackTimeoutId) clearTimeout(ackTimeoutId);
          try { if (ackChannel) ackChannel.close(); } catch (_) {}
          if (ackData.ok) {
            finishPopupSuccess();
          } else {
            showPopupError(
              'Sign-in did not complete',
              ackData.error || 'AgentVault could not verify your sign-in session. Please close this window and try again.',
              false
            );
          }
        }

        window.addEventListener('message', function (ev) {
          var allowed = ev.origin === window.location.origin || (TRUSTED_OPENER_ORIGIN && ev.origin === TRUSTED_OPENER_ORIGIN);
          if (!allowed) return;
          handleAck(ev.data);
        });

        if (ackChannel) {
          ackChannel.onmessage = function (ev) {
            handleAck(ev.data);
          };
        }

        if (payload.error) {
          dispatchToOpener();
          showPopupError('Google sign-in failed', payload.error, false);
          return;
        }

        if (!payload.code && !payload.access_token) {
          showPopupError(
            'Missing sign-in response',
            'No authorization code or recovery token was returned in the callback URL.',
            false
          );
          return;
        }

        dispatchToOpener();
        ackTimeoutId = window.setTimeout(function () {
          if (settled) return;
          settled = true;
          try { if (ackChannel) ackChannel.close(); } catch (_) {}
          showPopupError(
            'Waiting on main window',
            'The original AgentVault window did not confirm this login in time. Click Continue Here to finish signing in directly in this window.',
            true
          );
        }, 5000);
      })();
    </script>
  </body>
</html>`);
  });

  const db = options.db ?? getDb();
  app.use(createApiRouter(db));

  if (options.serveMode !== 'none') {
    if (process.env.NODE_ENV !== 'production') {
      const { createServer: createViteServer } = await import('vite');
      const vite = await createViteServer({
        server: { middlewareMode: true },
        appType: 'custom',
      });
      app.locals.vite = vite;
      app.use(vite.middlewares);
      const rawHtml = fs.readFileSync(path.resolve(__dirname, 'index.html'), 'utf8');
      app.use('*', async (req, res, next) => {
        if (req.method !== 'GET' || req.path.startsWith('/api/') || req.path.startsWith('/v1/')) {
          return next();
        }
        try {
          let html = await vite.transformIndexHtml(req.originalUrl, rawHtml);
          const nonce = typeof res.locals.cspNonce === 'string' ? res.locals.cspNonce : '';
          if (nonce) {
            html = html.replace(/<script(?![^>]*\bnonce=)([^>]*)>/gi, `<script nonce="${nonce}"$1>`);
            html = html.replace(/<style(?![^>]*\bnonce=)([^>]*)>/gi, `<style nonce="${nonce}"$1>`);
          }
          res.status(200).set({ 'Content-Type': 'text/html; charset=utf-8' }).end(html);
        } catch (err) {
          next(err);
        }
      });
    } else {
      const distDir = path.resolve(__dirname, 'dist');
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  return app;
}

export async function startServer() {
  const envCheck = validateRuntimeEnv();
  for (const warning of envCheck.warnings) {
    console.warn(`[AgentVault Config] ${warning}`);
  }
  if (!envCheck.ok) {
    for (const err of envCheck.fatalErrors) {
      console.error(`[AgentVault Startup Error] ${err}`);
    }
    process.exit(1);
  }

  try {
    runCryptoSelfTest();
  } catch (err) {
    console.error(
      `[AgentVault Startup Error] Crypto self-test failed: ${err instanceof Error ? err.message : String(err)}`
    );
    process.exit(1);
  }

  const PORT = process.env.PORT !== undefined && process.env.PORT !== '' ? Number(process.env.PORT) : 3000;
  const app = await createServerApp({ serveMode: 'auto' });

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`AgentVault Runtime Gateway & Console listening on http://localhost:${PORT}`);
  });
}

const isEntrypoint =
  typeof process.argv[1] === 'string' &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isEntrypoint) {
  startServer();
}
