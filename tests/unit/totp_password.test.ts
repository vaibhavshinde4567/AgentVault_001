import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildOtpAuthUri,
  computeTotpAtStep,
  decodeBase32,
  encodeBase32,
  generateRecoveryCodes,
  generateTotpSecret,
  generateTotpToken,
  verifyTotpToken,
} from '../../server/core/totp';
import crypto from 'node:crypto';
import {
  decryptSecret,
  encryptSecret,
  getPasswordHashConcurrencyStats,
  hashOtpCode,
  hashPasswordAsync,
  needsPasswordRehash,
  PASSWORD_HASH_MAX_CONCURRENCY,
  validatePasswordPolicy,
  verifyOtpCode,
  verifyPasswordAsync,
} from '../../server/core/crypto';
import { evaluatePasswordStrength } from '../../src/utils/passwordStrength';

test('Base32 encode/decode round-trip and RFC 6238 known test vector', () => {
  const secret = encodeBase32(Buffer.from('12345678901234567890', 'utf8'));
  assert.equal(secret, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  assert.equal(decodeBase32(secret).toString('utf8'), '12345678901234567890');

  // RFC 6238 SHA1 vector at T=59s (step 1) -> 287082 (6 digits of 94287082)
  assert.equal(computeTotpAtStep(secret, 1, 6), '287082');
});

test('TOTP token verification supports valid drift window and blocks replay within same step', () => {
  const secret = generateTotpSecret(20);
  const nowMs = 1_700_000_010_000;
  const token = generateTotpToken(secret, nowMs, 30);
  assert.match(token, /^\d{6}$/);

  const uri = buildOtpAuthUri({ secret, accountEmail: 'sec@agentvault.io' });
  assert.match(uri, /^otpauth:\/\/totp\//);
  assert.match(uri, /issuer=AgentVault/);

  const first = verifyTotpToken(secret, token, { nowMs, windowSteps: 1 });
  assert.equal(first.valid, true);
  assert.ok(typeof first.matchedStep === 'number');

  // Replaying same step token with lastAcceptedStep recorded must fail with REPLAY
  const replay = verifyTotpToken(secret, token, {
    nowMs,
    windowSteps: 1,
    lastAcceptedStep: first.matchedStep,
  });
  assert.equal(replay.valid, false);
  assert.equal(replay.reason, 'REPLAY');

  // Format error rejected cleanly
  const badFmt = verifyTotpToken(secret, '12ab', { nowMs });
  assert.equal(badFmt.valid, false);
  assert.equal(badFmt.reason, 'FORMAT');
});

test('AES-256-GCM secret encryption, OTP HMAC hashing, and recovery codes', () => {
  const raw = generateTotpSecret(20);
  const enc = encryptSecret(raw);
  assert.notEqual(enc, raw);
  assert.equal(decryptSecret(enc), raw);

  const codes = generateRecoveryCodes(8);
  assert.equal(codes.length, 8);
  assert.equal(new Set(codes).size, 8);
  for (const rc of codes) {
    assert.match(rc, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
  }

  const hash = hashOtpCode(codes[0]);
  assert.equal(verifyOtpCode(codes[0], hash), true);
  assert.equal(verifyOtpCode(codes[0].toLowerCase(), hash), true);
  assert.equal(verifyOtpCode(codes[1], hash), false);
});

test('Server and client password strength validators enforce identical security rules', () => {
  const weakSamples = ['short', 'alllowercase12!', 'ALLUPPERCASE12!', 'NoDigitsHere!!', 'NoSpecialChar123'];
  for (const pw of weakSamples) {
    assert.equal(validatePasswordPolicy(pw).valid, false);
    assert.equal(evaluatePasswordStrength(pw).valid, false);
  }

  const strong = 'AgentVault#2026Sec';
  const srv = validatePasswordPolicy(strong);
  const cli = evaluatePasswordStrength(strong);
  assert.equal(srv.valid, true);
  assert.equal(cli.valid, true);
  assert.equal(srv.label, cli.label);
});

test('Async versioned scrypt hashing supports legacy verification, rehash detection, and concurrency bounding', async () => {
  const password = 'AgentVault#AsyncScrypt2026!';
  const v2Hash = await hashPasswordAsync(password);
  assert.match(v2Hash, /^scrypt\$v2\$N=16384,r=8,p=1\$[0-9a-f]+\$[0-9a-f]{64}$/);
  assert.equal(await verifyPasswordAsync(password, v2Hash), true);
  assert.equal(await verifyPasswordAsync('WrongPassword!2026', v2Hash), false);
  assert.equal(needsPasswordRehash(v2Hash), false);

  // Legacy salt:hex format must keep verifying and trigger transparent rehash
  const legacySalt = crypto.randomBytes(16).toString('hex');
  const legacyDerived = crypto.scryptSync(password, legacySalt, 32).toString('hex');
  const legacyHash = `${legacySalt}:${legacyDerived}`;
  assert.equal(await verifyPasswordAsync(password, legacyHash), true);
  assert.equal(needsPasswordRehash(legacyHash), true);

  // Older cost parameters (N=1024) verify cleanly and trigger upgrade to N=16384
  const lowCostHash = await hashPasswordAsync(password, { N: 1024, r: 8, p: 1 });
  assert.match(lowCostHash, /^scrypt\$v2\$N=1024,r=8,p=1\$/);
  assert.equal(await verifyPasswordAsync(password, lowCostHash), true);
  assert.equal(needsPasswordRehash(lowCostHash), true);

  // Concurrency flood must stay bounded by PASSWORD_HASH_MAX_CONCURRENCY
  await Promise.all(
    Array.from({ length: 20 }, (_, i) => hashPasswordAsync(`${password}_${i}`, { N: 1024, r: 8, p: 1 }))
  );
  const stats = getPasswordHashConcurrencyStats();
  assert.equal(stats.active, 0);
  assert.equal(stats.queued, 0);
  assert.ok(stats.peakActive <= PASSWORD_HASH_MAX_CONCURRENCY);
});
