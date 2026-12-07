import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  decryptVaultField,
  deriveKey,
  deriveVaultItemKey,
  encryptVaultField,
  getCronSecret,
  runCryptoSelfTest,
  validateSecretQuality,
} from '../../server/core/crypto.ts';
import { validateRuntimeEnv } from '../../server/core/env.ts';
import { createDatabase, seedDatabase } from '../../server/db/database.ts';
import { revealVaultItemSecret } from '../../server/services/vaultService.ts';

test('Single Secret Phase 1: HKDF subkey derivation produces distinct 32-byte keys for all 9 purposes', () => {
  const purposes = [
    'session-jwt',
    'agent-jwt',
    'oauth-state',
    'otp-hmac',
    'vault-master',
    'totp-encryption',
    'secret-reuse-hmac',
    'audit-hmac',
    'cron',
  ];

  const derivedKeys = new Map<string, string>();
  for (const purpose of purposes) {
    const keyBuf = deriveKey(purpose);
    assert.ok(Buffer.isBuffer(keyBuf), `Purpose '${purpose}' must produce a Buffer`);
    assert.equal(keyBuf.length, 32, `Purpose '${purpose}' must produce exactly 32 bytes`);
    const hex = keyBuf.toString('hex');
    assert.equal(
      derivedKeys.has(hex),
      false,
      `Key collision detected: purpose '${purpose}' produced duplicate key of '${derivedKeys.get(hex)}'`
    );
    derivedKeys.set(hex, purpose);
  }

  // Self test function must execute with zero exceptions
  assert.doesNotThrow(() => runCryptoSelfTest());
});

test('Single Secret Phase 1: validateSecretQuality rejects short, placeholder, and low-entropy secrets', () => {
  // Too short
  assert.equal(validateSecretQuality('').valid, false);
  assert.equal(validateSecretQuality('abc').valid, false);
  assert.equal(validateSecretQuality('short_secret_under_32_chars!').valid, false);

  // Template placeholders
  assert.equal(validateSecretQuality('REPLACE_WITH_YOUR_OWN_AGENTVAULT_SECRET_KEY_HERE_123').valid, false);
  assert.equal(validateSecretQuality('change_me_super_secret_production_key_1234567890123').valid, false);
  assert.equal(validateSecretQuality('password_password_password_password_password_123').valid, false);

  // Low entropy / repeated characters
  assert.equal(validateSecretQuality('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa').valid, false);
  assert.equal(validateSecretQuality('1212121212121212121212121212121212121212').valid, false);
  assert.equal(validateSecretQuality('abcdabcdabcdabcdabcdabcdabcdabcdabcdabcd').valid, false);

  // High entropy / valid 64-hex random secret
  const validSecret = crypto.randomBytes(32).toString('hex');
  assert.equal(validateSecretQuality(validSecret).valid, true);
});

test('Single Secret Phase 1: Production boot without or with weak AGENTVAULT_SECRET exits non-zero (fail-closed)', () => {
  const resultMissing = spawnSync(
    process.execPath,
    ['--import', 'tsx', 'server.ts'],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        NODE_ENV: 'production',
        PORT: '0',
        AGENTVAULT_SECRET: '',
      },
      timeout: 30000,
      encoding: 'utf8',
    }
  );

  assert.notEqual(
    resultMissing.status,
    0,
    `Production startup without AGENTVAULT_SECRET must exit non-zero (got status ${resultMissing.status})`
  );
  assert.match(
    resultMissing.stderr + resultMissing.stdout,
    /AGENTVAULT_SECRET is missing in production|Startup Error/
  );

  const resultWeak = spawnSync(
    process.execPath,
    ['--import', 'tsx', 'server.ts'],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        NODE_ENV: 'production',
        PORT: '0',
        AGENTVAULT_SECRET: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      },
      timeout: 30000,
      encoding: 'utf8',
    }
  );

  assert.notEqual(resultWeak.status, 0, 'Production startup with low-entropy AGENTVAULT_SECRET must exit non-zero');
  assert.match(resultWeak.stderr + resultWeak.stdout, /insufficient entropy|Startup Error/);
});

test('Single Secret Phase 1: Local dev mode creates persistent data/.secret (file mode 0600 on POSIX)', () => {
  const tmpDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'av-dev-secret-')));
  try {
    const cryptoModuleUrl = new URL('../../server/core/crypto.ts', import.meta.url).href;
    const probeScript = `process.chdir(${JSON.stringify(tmpDir)}); const { getRawSecret } = await import(${JSON.stringify(cryptoModuleUrl)}); console.log(getRawSecret());`;
    const runEnv = {
      ...process.env,
      NODE_ENV: 'development',
      AGENTVAULT_SECRET: '',
    };

    const first = spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', probeScript], {
      cwd: process.cwd(),
      env: runEnv,
      timeout: 30000,
      encoding: 'utf8',
    });
    assert.equal(first.status, 0, `Dev getRawSecret probe failed: ${first.stderr}`);

    const second = spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', probeScript], {
      cwd: process.cwd(),
      env: runEnv,
      timeout: 30000,
      encoding: 'utf8',
    });
    assert.equal(second.status, 0, `Second dev getRawSecret probe failed: ${second.stderr}`);

    const secret1 = first.stdout.trim().split(/\r?\n/).pop() ?? '';
    const secret2 = second.stdout.trim().split(/\r?\n/).pop() ?? '';
    assert.ok(secret1.length >= 32, 'Generated dev secret must be at least 32 characters');
    assert.equal(secret1, secret2, 'Persisted data/.secret must survive across restarts');

    const devSecretFile = path.join(tmpDir, 'data', '.secret');
    assert.equal(fs.existsSync(devSecretFile), true, 'data/.secret file must be created in dev mode');
    if (process.platform !== 'win32') {
      const stat = fs.statSync(devSecretFile);
      const mode = stat.mode & 0o777;
      assert.equal(mode, 0o600, 'data/.secret file mode must be 0600 on POSIX');
    } else {
      // Windows NTFS does not enforce POSIX 0o600 chmod bits; documented in docs/LIMITATIONS.md.
      const secretContent = fs.readFileSync(devSecretFile, 'utf8').trim();
      assert.equal(secretContent, secret1);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('Single Secret Phase 1: Backward compatibility decrypts legacy ciphertext and re-encrypts under key_version 2', () => {
  // Simulate an item encrypted under the legacy AGENTVAULT_VAULT_KEY (key_version 1)
  const legacyMasterKey = 'LegacyVaultMasterKey32Characters!';
  const itemId = 'vlt_legacy_migration_test';
  const ownerId = 'usr_migration_test';
  const secretPlaintext = 'MyLegacyApiKeySuperSecret#999';

  // Construct legacy key_version 1 ciphertext as previous AgentVault version did
  const legacyItemKey = deriveVaultItemKey(legacyMasterKey, itemId, ownerId, 1);
  const nonce = crypto.randomBytes(12);
  const aad = Buffer.from(`${itemId}:${ownerId}`, 'utf8');
  const cipher = crypto.createCipheriv('aes-256-gcm', legacyItemKey, nonce);
  cipher.setAAD(aad);
  const encrypted = Buffer.concat([cipher.update(secretPlaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();

  const legacyEncryptedField = {
    ciphertext: encrypted.toString('base64url'),
    nonce: nonce.toString('base64url'),
    tag: tag.toString('base64url'),
    key_version: 1,
  };

  // Set legacy env var temporarily to prove legacy-decrypt path works
  const prevLegacyKey = process.env.AGENTVAULT_VAULT_KEY;
  try {
    process.env.AGENTVAULT_VAULT_KEY = legacyMasterKey;

    // Decrypting legacy field must successfully retrieve original plaintext
    const decrypted = decryptVaultField(legacyEncryptedField, itemId, ownerId);
    assert.equal(decrypted, secretPlaintext, 'Legacy ciphertext must decrypt cleanly');

    // Re-encrypt under new derived key (key_version 2)
    const migratedField = encryptVaultField(decrypted, itemId, ownerId, 2);
    assert.equal(migratedField.key_version, 2, 'New encryption must use key_version 2');

    // Remove legacy env var to prove migrated field decrypts with AGENTVAULT_SECRET alone
    delete process.env.AGENTVAULT_VAULT_KEY;
    const decryptedMigrated = decryptVaultField(migratedField, itemId, ownerId);
    assert.equal(decryptedMigrated, secretPlaintext, 'Migrated field must decrypt under AGENTVAULT_SECRET alone');
  } finally {
    if (prevLegacyKey === undefined) delete process.env.AGENTVAULT_VAULT_KEY;
    else process.env.AGENTVAULT_VAULT_KEY = prevLegacyKey;
  }
});

test('Single Secret Phase 1: DB vault reveal lazily migrates key_version 1 rows to key_version 2', () => {
  const db = createDatabase(':memory:');
  seedDatabase(db);
  const prevLegacyKey = process.env.AGENTVAULT_VAULT_KEY;
  const prevSessionSecret = process.env.SESSION_SECRET;
  try {
    const ownerId = 'usr_alex';
    const sessionId = 'sess_legacy_mig';
    const now = new Date().toISOString();
    const future = new Date(Date.now() + 3600_000).toISOString();
    db.prepare(
      `INSERT INTO auth_sessions (session_id, user_id, organization_id, role, auth_method, aal, reauth_at, expires_at, last_seen_at, created_at)
       VALUES (?, ?, 'org_default', 'owner', 'password', 'aal1', ?, ?, ?, ?)`
    ).run(sessionId, ownerId, now, future, now, now);

    const legacyVaultKey = 'OldVaultMasterSecret32CharsLong!!';
    const itemId = 'vlt_db_legacy_1';
    const plaintext = 'LegacyBankSecret!2025';
    const legacyKey = deriveVaultItemKey(legacyVaultKey, itemId, ownerId, 1);
    const nonce = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', legacyKey, nonce);
    cipher.setAAD(Buffer.from(`${itemId}:${ownerId}`, 'utf8'));
    const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();

    db.prepare(
      `INSERT INTO vault_items (
        id, owner_user_id, category, title, subtitle, username_or_ref,
        encrypted_secret, secret_nonce, secret_tag, secret_hmac, key_version,
        notes, created_at, updated_at
      ) VALUES (?, ?, 'login', 'Legacy Bank', 'bank.example', 'alex', ?, ?, ?, NULL, 1, '', ?, ?)`
    ).run(itemId, ownerId, enc.toString('base64url'), nonce.toString('base64url'), tag.toString('base64url'), now, now);

    process.env.AGENTVAULT_VAULT_KEY = legacyVaultKey;
    const owner = {
      auth_user_id: ownerId,
      email: 'alex@agentvault.demo',
      display_name: 'Alex',
      role: 'owner' as const,
      organization_id: 'org_default',
      session_id: sessionId,
    };

    const firstReveal = revealVaultItemSecret(db, owner, itemId);
    assert.equal(firstReveal.ok, true);
    if (firstReveal.ok) {
      assert.equal(firstReveal.secret, plaintext);
      assert.equal(firstReveal.key_version, 2);
    }

    // Remove legacy key and verify DB row now decrypts with AGENTVAULT_SECRET alone
    delete process.env.AGENTVAULT_VAULT_KEY;
    delete process.env.SESSION_SECRET;
    const rowAfter = db.prepare('SELECT key_version FROM vault_items WHERE id = ?').get(itemId) as { key_version: number };
    assert.equal(rowAfter.key_version, 2);

    const secondReveal = revealVaultItemSecret(db, owner, itemId);
    assert.equal(secondReveal.ok, true);
    if (secondReveal.ok) {
      assert.equal(secondReveal.secret, plaintext);
      assert.equal(secondReveal.key_version, 2);
    }
  } finally {
    if (prevLegacyKey === undefined) delete process.env.AGENTVAULT_VAULT_KEY;
    else process.env.AGENTVAULT_VAULT_KEY = prevLegacyKey;
    if (prevSessionSecret === undefined) delete process.env.SESSION_SECRET;
    else process.env.SESSION_SECRET = prevSessionSecret;
    db.close();
  }
});

test('Single Secret Phase 1: validateRuntimeEnv warns on unknown AGENTVAULT_* variables', () => {
  const prevUnknown = process.env.AGENTVAULT_UNKNOWN_LEGACY_VAR;
  try {
    process.env.AGENTVAULT_UNKNOWN_LEGACY_VAR = 'legacy';
    const check = validateRuntimeEnv();
    assert.ok(
      check.warnings.some((w) => w.includes('AGENTVAULT_UNKNOWN_LEGACY_VAR')),
      'Expected warning for unknown AGENTVAULT_* variable'
    );
  } finally {
    if (prevUnknown === undefined) delete process.env.AGENTVAULT_UNKNOWN_LEGACY_VAR;
    else process.env.AGENTVAULT_UNKNOWN_LEGACY_VAR = prevUnknown;
  }
});

test('Single Secret Phase 1: CRON_SECRET defaults to deriveKey("cron") and respects explicit override', () => {
  const prevCron = process.env.CRON_SECRET;
  try {
    delete process.env.CRON_SECRET;
    const derivedCron = getCronSecret();
    assert.equal(derivedCron, deriveKey('cron').toString('hex'));

    process.env.CRON_SECRET = 'explicit_cron_secret_override_456';
    assert.equal(getCronSecret(), 'explicit_cron_secret_override_456');
  } finally {
    if (prevCron === undefined) delete process.env.CRON_SECRET;
    else process.env.CRON_SECRET = prevCron;
  }
});
