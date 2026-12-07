# AgentVault Roadmap & Progress Tracker

**Repository:** AgentVault (Control Plane for Autonomous AI Agents)  
**Initialized:** 2026-12-07  
**Rule Set:** AgentVault Prompt Pack v2  
**Baseline Test Results:**
- `npm run lint` (`tsc --noEmit`): PASS (0 errors)
- `npm test` (11 test files): PASS (55 tests passing in 7.78s)
- `npm run build` (`vite build`): PASS (1675 modules transformed in 576ms)
- `npm ci`: FAILED (EUSAGE: package-lock.json missing from repository, scheduled for Phase 2 item 7)

---

## Roadmap

### Prompt 0: Guide & Baseline Audit
- [x] Baseline audit of `npm ci`, `npm run lint`, `npm test`, `npm run build` (2026-12-07)
- [x] Verification of Rule 7 items (a–e) with live code & npm evidence (2026-12-07)
- [x] Initialize `PROGRESS.md` with full unchecked roadmap (2026-12-07)

### Phase 1: Single Secret AGENTVAULT_SECRET
- [x] Add `deriveKey(purpose: string): Buffer` via HKDF-SHA256 in `server/core/crypto.ts` (2026-12-07; 9 distinct purposes verified in `tests/unit/single_secret.test.ts`)
- [x] Purge `SUPABASE_SERVICE_ROLE_KEY` signing fallback (2026-12-07; verified via grep across `server/`)
- [x] Fail-closed production validation for `AGENTVAULT_SECRET` (min 32 chars, entropy check) (2026-12-07; `validateSecretQuality` in `server/core/env.ts`, non-zero exit verified for missing and weak secrets)
- [x] Local dev fallback: persistent `data/.secret` (0600) with clear warning (2026-12-07; verified in `server/core/crypto.ts` and `tests/unit/single_secret.test.ts`)
- [x] Backward compatibility: `key_version` and legacy decryption path for old ciphertext (2026-12-07; new items use `key_version = 2`, `key_version = 1` items decrypt via legacy path and lazily migrate to `key_version = 2` on reveal and proxy use)
- [x] Add `npm run gen-secret` and startup self-test (round-trip + subkey isolation) (2026-12-07; `scripts/gen-secret.ts` + `runCryptoSelfTest()` in `server.ts`)
- [x] Derive `CRON_SECRET` from `deriveKey('cron')` (2026-12-07; `getCronSecret()` defaults to `deriveKey('cron')` with optional override documented in `.env.example`, `README.md`, `docs/SECURITY.md`)
- [x] Update `.env.example`, `README.md`, `docs/SECURITY.md`, `docs/JUDGING.md`, `infra/docker-compose.yml`, and `server/core/env.ts` (2026-12-07; grep confirms old secret names appear only in legacy-migration code & tests; `validateRuntimeEnv` warns on unknown `AGENTVAULT_*`)
- [x] Phase 1 test verification & phase report (2026-12-07; `npm run lint`: PASS, `npm test`: PASS 63/63 across 12 test files, `npm run build`: PASS; `npm ci`: NOT VERIFIED / blocked on missing `package-lock.json` scheduled for Phase 2 item 7)

### Phase 1.5: Fix Red CI & Close Phase 1 Gaps
- [x] Reproduce `npm ci` failure (`EUSAGE`, missing `package-lock.json`) in `/tmp/av-ci` and audit `.github/workflows/ci.yml` causes 3a–3f (2026-12-07)
- [x] Generate & commit `package-lock.json` (`npm install --package-lock-only`), verified 225 packages resolve with 0 audit vulnerabilities (2026-12-07)
- [x] Update `.github/workflows/ci.yml` (`node-version: "22.18.0"`, `cache: "npm"`, cross-platform per-run `AGENTVAULT_SECRET`, python job unchanged) (2026-12-07)
- [x] Replace Unix-only `rm -rf` in `package.json` `clean` script with cross-platform Node `fs.rmSync` and add `.gitattributes` LF rules (2026-12-07)
- [x] Harden `tests/unit/single_secret.test.ts` (`data/.secret` isolated temp-dir persistence test + Windows NTFS note in `docs/LIMITATIONS.md` + 15s timeout) (2026-12-07)
- [x] Verify `npm ci && npm run lint && npm test && npm run build` in clean copy `/tmp/av-ci-verify` (PASS 63/63) (2026-12-07)

### Phase 1.6: Fix Red macOS & Windows CI Failures
- [x] Perform full static audit (items 2a–2h) across `package-lock.json`, `package.json`, `.github/workflows/ci.yml`, `server/`, `scripts/`, and `tests/` (2026-12-07; remote macOS/Windows logs were blank so audit was static + clean-copy verified)
- [x] Regenerate `package-lock.json` cleanly without existing `node_modules` (`rm -rf package-lock.json node_modules && npm install` on `npm 10.9.9`) so all optional binaries (`darwin-arm64`, `darwin-x64`, `win32-x64*`, `linux-x64*`) for `@esbuild`, `@rolldown/binding`, `@tailwindcss/oxide`, `@typescript/typescript-*`, and `lightningcss` are locked (307 packages, 0 vulnerabilities) (2026-12-07)
- [x] Harden cross-platform test & CI hygiene: `fs.realpathSync(os.tmpdir()...)`, `fs.rmSync(..., { maxRetries: 5, retryDelay: 100 })`, ephemeral `PORT=0`, 30s subprocess timeouts in `tests/unit/single_secret.test.ts` and `tests/security/sentinel_e2e.test.ts`; `PORT=0` fix in `server.ts`; `fail-fast: false`, `timeout-minutes: 15`, and runner OS/Node/npm logging in `.github/workflows/ci.yml` (2026-12-07)
- [ ] Verify real GitHub Actions `macos-latest` and `windows-latest` runners after push (NOT VERIFIED locally — awaiting GitHub Actions push result)

### Phase 2: Fix Every Confirmed Defect
- [x] 2.1 Purge stale references to `AGENTVAULT_JWT_SECRET` and `AGENTVAULT_VAULT_SECRET` (2026-12-07; verified 0 hits in repo for `AGENTVAULT_JWT_SECRET`/`AGENTVAULT_VAULT_SECRET`; removed reverted `SESSION_SECRET`/`AGENTVAULT_VAULT_KEY`/`AGENTVAULT_STRICT_PROD_ENV` references in `README.md`; only `server/core/crypto.ts:348-357` and `tests/unit/single_secret.test.ts` retain `AGENTVAULT_VAULT_KEY`/`SESSION_SECRET` for legacy key_version 1 migration)
- [x] 2.2 Supabase migrations discovery: dynamic sorted runner including `0006` migration (2026-12-07; `scripts/setup-supabase.mjs` discovers all sorted `*.sql` migrations, extracts expected tables, verifies via `psql`, tested in `tests/unit/setup_supabase.test.ts`; live Supabase execution NOT VERIFIED locally without live DB)
- [x] 2.3 Password hashing: async scrypt/argon2id with versioned parameters & concurrency limit (2026-12-07; switched runtime password hashing/verification to async `crypto.scrypt` with `scrypt$v2$N=16384,r=8,p=1$salt$hash`, concurrency limit `PASSWORD_HASH_MAX_CONCURRENCY = 8`, legacy `salt:hex` & outdated-cost verification + transparent upgrade on login; tested in `tests/unit/totp_password.test.ts` and `tests/security/auth_security.test.ts`)
- [x] 2.4 Host-header trust: canonical `APP_URL` and explicit `trust proxy` setting (2026-12-07; `getEffectiveAppUrl()` ignores request Host/X-Forwarded-Host/Proto, `TRUST_PROXY` configures `app.set('trust proxy', ...)` defaulting to `false`, `server.ts` `/auth/callback` & `routes.ts` use canonical `APP_URL` and `isAllowedOrigin()`; spoofed Host test passes in `tests/security/auth_security.test.ts`)
- [x] 2.5 Security headers: strict CSP, HSTS, frame-ancestors, Permissions-Policy, COOP, CORP, CORS (2026-12-07; `server/core/securityHeaders.ts` sets per-request nonce `script-src` without `unsafe-inline`, HSTS in prod, COOP/CORP, `Permissions-Policy`, configurable `CSP_FRAME_ANCESTORS`, and `CORS_ALLOWED_ORIGINS` allowlist; verified in `tests/security/security_headers.test.ts`)
- [x] 2.6 Rate limiting: persistent database-backed rate limiter across restarts (2026-12-07; `server/core/rateLimiter.ts` + `rate_limit_buckets` table in SQLite & `0007_rate_limit_buckets.sql` with `unref()` cleanup timer; restart-persistence verified in `tests/unit/rate_limiter.test.ts`)
- [x] 2.7 Lockfile & npm hygiene: generate `package-lock.json` and verify dependencies (2026-12-07; `npm install --package-lock-only` + `npm ci` verified in `/tmp/av-ci-verify`, 0 vulnerabilities)
- [x] 2.8 Gemini model IDs: configurable env vars, valid models, deterministic fallback on 404 (2026-12-07; `GEMINI_PLANNER_MODEL`, `GEMINI_READER_MODEL` defaulting to valid `gemini-3.1-flash-lite`, `GEMINI_READER_FALLBACK_MODEL` in `server/ai/modelConfig.ts`; 404 fallback & honest `runtime_mode: 'deterministic_fallback'` in `interactionsClient.ts`, `monitoringUxService.ts`, and UI; mocked 404 test in `tests/unit/gemini_model_config.test.ts`, live Gemini API NOT VERIFIED without live key)
- [x] 2.9 Correct docs vs real view/service file names (2026-12-07; reconciled phantom view/service/test paths across `docs/FINAL_REPORT.md`, `docs/FINDINGS.md`, `docs/SENTINEL_2_0.md`, `docs/TEST_RESULTS.md`, and `docs/JUDGING.md` with actual files under `src/components/views/`, `server/ai/`, and `tests/`)
- [x] 2.10 Test counts: remove hardcoded test counts from documentation (2026-12-07; removed hardcoded test/suite/module counts across `docs/FINAL_REPORT.md`, `docs/FINDINGS.md`, `docs/TEST_RESULTS.md`, `docs/SENTINEL_2_0.md`, and `docs/JUDGING.md` in favor of qualitative descriptions referencing `npm test`)
- [x] 2.11 Repo hygiene: clean duplicate favicons and stale artifacts (2026-12-07; removed root duplicate `favicon.ico`, compressed `public/favicon.ico` under 50KB, verified git ignore tree)
- [x] 2.12 Refactor: modularize large `authService.ts` and `routes.ts` (2026-12-07; pure move-and-split refactor with zero behavior changes: baseline route and export snapshots committed in `7d52d7e`; `authService` decomposed into `server/services/auth/{types,securityEventsService,passwordAuthService,sessionService,mfaTotpService,oauthService}.ts` with facade re-exporting all 32 public exports; `server/api/routes.ts` decomposed into `server/api/routers/{adminRoutes,shopRoutes,authRoutes,vaultRoutes,agentRoutes,sentinelRoutes,gatewayRoutes,common}.ts` with byte-for-byte critical gateway preservation; verified 0 circular dependencies, route and export snapshot diffs 100% empty, all 76 tests passing green)
- [x] 2.13 Dead code & config drift: unify env vars between code and `.env.example` (2026-12-07; added `scripts/check-env-docs.ts` + `npm run check:env` + unit test verifying 100% code vs `.env.example` env var parity)
- [x] 2.14 Python reference API: align with tests or relocate to `/reference` (2026-12-07; aligned `services/api/app/policy_engine.py` and `services/api/tests/test_policy_engine.py`, verified Python unittest passes 3/3 and `compileall -q` exits 0)
- [x] 2.15 Extra findings & self-audit (2026-12-07; verified cross-platform CI compliance, 0 git diff on route and export snapshots, 0 circular dependencies, clean `/tmp` clone install and build)

### Phase 3: Verify Everything Honestly
- [ ] 3.1 Clean-room install in `/tmp`
- [ ] 3.2 Production smoke test (`NODE_ENV=production` secret validation & health checks)
- [ ] 3.3 Security regression test matrix confirmation
- [ ] 3.4 Secret and credential scan across workspace & `dist/`
- [ ] 3.5 npm audit resolution
- [ ] 3.6 Type safety audit (`no @ts-ignore` / `@ts-nocheck`)
- [ ] 3.7 CI workflow validation
- [ ] 3.8 Real browser layout & console audit (1440x900 & 390x844)
- [ ] 3.9 Write `VERIFICATION.md` with honest NOT VERIFIED list
- [ ] 3.10 Write `CHANGELOG.md`

### Phase 4: Product Features and Developer Experience
- [ ] 4.1 Policy simulator and policy versioning with diff view & rollback
- [ ] 4.2 Signed tamper-evident audit export (JSON/PDF) & offline verifier (`npm run audit:verify`)
- [ ] 4.3 WebAuthn Passkeys (registration, passwordless login, MFA, replay defense)
- [ ] 4.4 Agent SDKs (TypeScript & Python minimal clients) + OpenAPI 3.1 contract spec & framework wrappers
- [ ] 4.4b Observability (/metrics Prometheus endpoint, structured logs, Dockerfile)
- [ ] 4.5 E2E Playwright tests & WCAG AA accessibility audit

### Phase 5A: MCP Firewall for Real Upstream Servers
- [ ] 5A.1 Upstream server registry (`upstream_servers` table, SSRF-safe SSE/HTTP transport)
- [ ] 5A.2 Tool discovery, namespacing (`<server>__<tool>`), default-deny
- [ ] 5A.3 Tool pinning (canonical SHA-256 hash, rug-pull alert, prompt-injection scan)
- [ ] 5A.4 Argument-level deterministic constraints
- [ ] 5A.5 Result handling, circuit breaker, egress tagging
- [ ] 5A.6 Gateway enforcement for all MCP tool calls

### Phase 5B: Session Data-Flow Control (Anti-Exfiltration)
- [ ] 5B.1 Session tracking (`session_id`, owner and agent isolation)
- [ ] 5B.2 Deterministic security labels: `PRIVATE`, `SECRET`, `UNTRUSTED`, `PII`
- [ ] 5B.3 Lethal trifecta & taint egress enforcement (`LETHAL_TRIFECTA_BLOCKED`, `SECRET_EGRESS_BLOCKED`)
- [ ] 5B.4 Session timeline UI with label badges & declassification approvals
- [ ] 5B.5 Automated test suite: Scenario H (Lethal Trifecta Blocked)

### Phase 5C: Real Credential Brokering, Honeytokens, Leak Detection v2
- [ ] 5C.1 Credential broker interface (static, basic, oauth2_refresh) & domain allowlists
- [ ] 5C.2 Brokered HTTP tool (`http_request_with_credential`) via `safeFetch`
- [ ] 5C.3 Short-lived just-in-time credential leases (`vault_lease_credential`)
- [ ] 5C.4 Honeytokens (fake realistic keys) with auto-pause & alerting on detection
- [ ] 5C.5 Leak detector v2 (transient encodings: base64, hex, reversed, chunked, zero-width)

### Phase 5D: Evaluation Harness and Public Scorecard
- [ ] 5D.1 Scenario runner (`evals/` corpus with structured invariants)
- [ ] 5D.2 Corpus: 60+ attack scenarios + 40+ benign utility workflows
- [ ] 5D.3 Two-tier execution (Tier 1 deterministic CI gate, Tier 2 LLM-driven)
- [ ] 5D.4 Metrics output, `evals/results/latest.json`, and generated `docs/SCORECARD.md`
- [ ] 5D.5 `docs/EVAL_METHODOLOGY.md` & `docs/COMPLIANCE_MAP.md`
- [ ] 5D.6 Mutation testing to prove evaluation harness sensitivity

### Phase 5E: Passkey-Signed Approvals
- [ ] 5E.1 WebAuthn challenge-bound signed approvals over canonical payload hash
- [ ] 5E.2 "What you see is what you sign" deterministic rendering
- [ ] 5E.3 Standing narrow grants with time/count/amount constraints
- [ ] 5E.4 Anti-fatigue batching, rate limits, and auto-pause on spam
- [ ] 5E.5 Pluggable notification dispatch (email, Web Push VAPID)

### Phase 5F: Smarter Sentinel (Advisory Only)
- [ ] 5F.1 Multi-provider abstraction (`LlmProvider`: Gemini, Anthropic, OpenAI, Ollama)
- [ ] 5F.2 Quarantined reader without tools & untrusted label propagation
- [ ] 5F.3 Memory with provenance, trust levels, and user editing
- [ ] 5F.4 Least-privilege recommender over audit log with one-click audited apply
- [ ] 5F.5 Behavioral anomaly detection & conservative step-down
- [ ] 5F.6 Continuous red-team mode via policy simulator
- [ ] 5F.7 Trace viewer with timing, step cost, and redacted parameters
- [ ] 5F.8 Strict non-authority enforcement

### Phase 5G: Production Foundation
- [ ] 5G.1 Async `Db` interface with SQLite and PostgreSQL implementations
- [ ] 5G.2 DPoP sender-constrained tokens (RFC 9449)
- [ ] 5G.3 Comprehensive `safeFetch` hardening across all outbound network calls
- [ ] 5G.4 Performance profiling & reproducible gateway benchmark (`npm run bench`)
- [ ] 5G.5 Encrypted backup/restore tooling & graceful shutdown

### Phase 5H: Packaging, Onboarding, Compliance, Supply Chain
- [ ] 5H.1 AgentVault CLI (`npx agentvault` / `npm run av`)
- [ ] 5H.2 Pre-packaged least-privilege policy packs
- [ ] 5H.3 60-second interactive onboarding flow
- [ ] 5H.4 Trust documentation & architecture diagrams
- [ ] 5H.5 Supply chain hardening (SBOM, pinned Actions, lockfile verification)
- [ ] 5H.6 Final polish & zero-leak demo state
