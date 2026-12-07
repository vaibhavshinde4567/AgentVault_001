# AgentVault Security & Encryption Architecture

AgentVault separates **Personal Vault storage**, **Deterministic Runtime Security Gateway**, **Step-Up Authentication**, and **Tamper-Evident Audit Logging** so AI agents can help you without ever seeing raw secrets or bypassing access limits.

---

## 1. Personal Vault Envelope Encryption (Honest Architecture)

Vault item secrets (`vault_items.encrypted_secret`) and optional file attachments (`vault_items.attachment_encrypted`) are protected using authenticated **AES-256-GCM envelope encryption** implemented with Node.js `crypto`:

- **Single Root Secret (`AGENTVAULT_SECRET`) & HKDF-SHA256 Subkey Separation**:
  - `AGENTVAULT_SECRET` is the sole AgentVault-owned cryptographic root secret. Nothing outside `server/core/crypto.ts` and startup validation reads the raw secret.
  - `deriveKey(purpose)` uses **HKDF-SHA256** (`crypto.hkdfSync`) with distinct `agentvault:<purpose>` info labels to derive independent 256-bit keys for `session-jwt`, `agent-jwt`, `oauth-state`, `otp-hmac`, `vault-master`, `totp-encryption`, `secret-reuse-hmac`, `audit-hmac`, and `cron` (used as the default `CRON_SECRET` unless an external scheduler overrides it).
  - At startup, `runCryptoSelfTest()` verifies key separation across all purposes and runs an encrypt/decrypt round-trip self-test.
- **Algorithm**: `aes-256-gcm` (Authenticated Encryption with Associated Data).
- **Per-Item Key Derivation**: For every stored vault item and `key_version`, the server derives a unique 256-bit data encryption key (`DEK`) using **HKDF-SHA256** over `deriveKey('vault-master')`, bound to:
  - Salt: `${owner_user_id}:kv${key_version}`
  - Info: `agentvault-vault:${item_id}:${owner_user_id}:v${key_version}`
- **Unique 96-Bit Nonce Per Write**: Every encryption generates a fresh 12-byte random IV (`crypto.randomBytes(12)`). New items use `key_version = 2`; rotating or editing increments `key_version` and generates a new nonce.
- **Legacy Backward Compatibility**: Existing `key_version = 1` items encrypted prior to the single-secret unification are decrypted via the legacy fallback path (if old migration env vars are present) and lazily re-encrypted under `key_version = 2` on access.
- **Additional Authenticated Data (AAD)**: Encryption and decryption bind `${item_id}:${owner_user_id}` as AAD so ciphertext cannot be copied or replayed across items or users.
- **Production vs. Local Dev Secret Handling**:
  - In **production** (`NODE_ENV=production`), `AGENTVAULT_SECRET` must be set to at least 32 high-entropy characters (no placeholders or repeated sequences). Startup fails closed with a non-zero exit code if missing or weak (`MISSING_AGENTVAULT_SECRET` / `INSECURE_PRODUCTION_SECRET`).
  - In **local development** only, if `AGENTVAULT_SECRET` is unset, the server generates a 256-bit random secret once, persists it to `data/.secret` (file mode `0600`, gitignored), and logs a warning so dev sessions and vault items survive restarts.

### What Is Encrypted vs What Is Server-Held (No False Claims)

- **Encrypted at rest in SQLite / Postgres**:
  - All vault item secrets (`encrypted_secret`, `secret_nonce`, `secret_tag`)
  - All vault file attachments (`attachment_encrypted`, `attachment_nonce`, `attachment_tag`)
  - TOTP MFA secrets (`users.mfa_secret_enc`)
  - Local weak/reused password checks use keyed HMAC-SHA256 digests (`secret_hmac`) computed locally on your server and never transmitted externally.
- **Not end-to-end zero-knowledge from the server**:
  - AgentVault uses **server-side encryption at rest**, NOT client-side zero-knowledge encryption. This design is intentional so that:
    1. Authorized agents can execute **Vault Proxy Use (`vault_use_credential`)** server-side without ever sending raw passwords to an AI model or returning them in REST/MCP responses.
    2. **Security Checkup** can inspect locally for weak or reused passwords without calling third-party breach APIs.
  - Item titles, categories, and non-secret subtitles remain queryable metadata so search and expiry reminders work without decrypting secrets.

---

## 2. Vault Proxy Protection (`vault_use_credential`)

When an explicitly authorized AI agent invokes `vault_use_credential` through the **Runtime Security Gateway** (`REST /v1/gateway/invoke` or `MCP /mcp`):

1. Identity, active credential expiry, default-deny policy (`vault:use`), time-boxed rule expiry (`expires_at`), delegation ancestry, and SSRF domain rules (`169.254.169.254`, `127.0.0.1`, private IPs blocked) are evaluated **before** touching the vault.
2. Only if allowed does the server briefly decrypt the item in memory inside `executeVaultProxyUse`, check the target domain allowlist, clear the plaintext reference immediately, and return a redacted metadata confirmation (`secret_exposed: false`).
3. Every tool response, audit log, and error message is verified not to contain the plaintext secret.

---

## 3. Step-Up Re-Authentication & Cache Headers

- Revealing a vault secret (`POST /v1/vault/items/:itemId/reveal`) requires a **recent step-up verification** (`auth_sessions.reauth_at` within the last 5 minutes via `POST /v1/auth/reauthenticate`). Otherwise the server returns `403 STEP_UP_REQUIRED`.
- Sensitive endpoints (`reveal`, checkup fixes, PDF exports) set `Cache-Control: no-store`.
- Global Panic Button (`POST /v1/security/panic`) requires Owner/Admin role, AAL2 step-up when MFA is enabled, double UI confirmation, immediately revokes every agent and delegation, cancels pending approvals, marks all vault secrets as `rotate_recommended = 1`, and writes a SHA-256 hash-chained audit event.
