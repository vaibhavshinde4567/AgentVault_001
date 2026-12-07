import QRCode from 'qrcode';
import type { DatabaseSync } from 'node:sqlite';
import {
  encryptSecret,
  decryptSecret,
  hashOtpCode,
  verifyOtpCode,
  signOwnerToken,
} from '../../core/crypto.ts';
import {
  buildOtpAuthUri,
  generateRecoveryCodes,
  generateTotpSecret,
  verifyTotpToken,
} from '../../core/totp.ts';
import type { AuthenticatedOwner } from '../../core/types.ts';
import { rowToAuthenticatedOwner } from './types.ts';
import { recordAuthSecurityEvent } from './securityEventsService.ts';

export async function beginTotpEnrollment(
  db: DatabaseSync,
  userId: string
): Promise<{ secret: string; otpauth_uri: string; qr_data_url: string }> {
  const row = db
    .prepare('SELECT auth_user_id, email, is_demo FROM users WHERE auth_user_id = ?')
    .get(userId) as Record<string, unknown> | undefined;
  if (!row) throw new Error('USER_NOT_FOUND');

  const secret = generateTotpSecret(20);
  const otpauthUri = buildOtpAuthUri({
    secret,
    accountEmail: String(row.email),
    issuer: 'AgentVault',
  });
  const qrDataUrl = await QRCode.toDataURL(otpauthUri, {
    width: 220,
    margin: 1,
    color: { dark: '#e2e8f0', light: '#070b14' },
  });

  db.prepare('UPDATE users SET mfa_secret_enc = ? WHERE auth_user_id = ?').run(
    encryptSecret(secret),
    userId
  );

  return { secret, otpauth_uri: otpauthUri, qr_data_url: qrDataUrl };
}

export function confirmTotpEnrollment(
  db: DatabaseSync,
  userId: string,
  sessionId: string | undefined,
  code: string
):
  | {
      ok: true;
      mfa_enabled: true;
      recovery_codes: string[];
      owner: AuthenticatedOwner;
      access_token: string;
    }
  | { ok: false; status: number; error: string; message: string } {
  const row = db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as
    | Record<string, unknown>
    | undefined;
  if (!row || !row.mfa_secret_enc) {
    return {
      ok: false,
      status: 400,
      error: 'MFA_NOT_INITIALIZED',
      message: 'Start authenticator setup before verifying a code.',
    };
  }

  const secret = decryptSecret(String(row.mfa_secret_enc));
  const lastStep = typeof row.mfa_last_totp_step === 'number' ? row.mfa_last_totp_step : null;
  const check = verifyTotpToken(secret, code, { windowSteps: 1, lastAcceptedStep: lastStep });
  if (!check.valid || check.matchedStep === null) {
    return {
      ok: false,
      status: 400,
      error: check.reason === 'REPLAY' ? 'TOTP_CODE_REPLAYED' : 'INVALID_TOTP_CODE',
      message:
        check.reason === 'REPLAY'
          ? 'This 6-digit code was already used. Wait for the next 30-second code.'
          : 'Invalid 6-digit authenticator code.',
    };
  }

  const recoveryCodes = generateRecoveryCodes(8);
  const recoveryHashes = recoveryCodes.map((rc) => hashOtpCode(rc));

  db.prepare(
    'UPDATE users SET mfa_enabled = 1, mfa_last_totp_step = ?, mfa_recovery_codes_json = ? WHERE auth_user_id = ?'
  ).run(check.matchedStep, JSON.stringify(recoveryHashes), userId);

  if (sessionId) {
    db.prepare('UPDATE auth_sessions SET aal = ?, mfa_verified = 1 WHERE session_id = ? AND user_id = ?').run(
      'aal2',
      sessionId,
      userId
    );
  }

  const updatedRow = db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as Record<
    string,
    unknown
  >;
  const owner = rowToAuthenticatedOwner(updatedRow, {
    session_id: sessionId,
    aal: 'aal2',
    mfa_verified: true,
  });

  recordAuthSecurityEvent(db, {
    user_id: userId,
    email_or_target: owner.email,
    event_type: 'MFA_ENROLLED',
    outcome: 'SUCCESS',
    detail: 'Authenticator TOTP MFA activated and recovery codes issued.',
  });

  return {
    ok: true,
    mfa_enabled: true,
    recovery_codes: recoveryCodes,
    owner,
    access_token: signOwnerToken(owner),
  };
}

export function verifyMfaChallenge(
  db: DatabaseSync,
  userId: string,
  sessionId: string | undefined,
  codeOrRecovery: string
):
  | { ok: true; owner: AuthenticatedOwner; access_token: string; used_recovery_code: boolean }
  | { ok: false; status: number; error: string; message: string } {
  const row = db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as
    | Record<string, unknown>
    | undefined;
  if (!row || Number(row.mfa_enabled ?? 0) !== 1 || !row.mfa_secret_enc) {
    return {
      ok: false,
      status: 400,
      error: 'MFA_NOT_ENABLED',
      message: 'MFA is not enabled on this account.',
    };
  }

  const trimmed = codeOrRecovery.trim();
  let usedRecoveryCode = false;

  if (/^\d{6}$/.test(trimmed.replace(/\s+/g, ''))) {
    const secret = decryptSecret(String(row.mfa_secret_enc));
    const lastStep = typeof row.mfa_last_totp_step === 'number' ? row.mfa_last_totp_step : null;
    const check = verifyTotpToken(secret, trimmed, { windowSteps: 1, lastAcceptedStep: lastStep });
    if (!check.valid || check.matchedStep === null) {
      recordAuthSecurityEvent(db, {
        user_id: userId,
        email_or_target: String(row.email),
        event_type: 'MFA_VERIFY',
        outcome: 'DENIED',
        detail: check.reason === 'REPLAY' ? 'Rejected replayed TOTP token.' : 'Invalid TOTP verification code.',
      });
      return {
        ok: false,
        status: 401,
        error: check.reason === 'REPLAY' ? 'TOTP_CODE_REPLAYED' : 'INVALID_TOTP_CODE',
        message:
          check.reason === 'REPLAY'
            ? 'Code already used. Wait for the next 30-second code.'
            : 'Invalid 6-digit authenticator code.',
      };
    }
    db.prepare('UPDATE users SET mfa_last_totp_step = ? WHERE auth_user_id = ?').run(
      check.matchedStep,
      userId
    );
  } else {
    const storedHashes: string[] = row.mfa_recovery_codes_json
      ? (JSON.parse(String(row.mfa_recovery_codes_json)) as string[])
      : [];
    const matchIdx = storedHashes.findIndex((h) => verifyOtpCode(trimmed, h));
    if (matchIdx === -1) {
      return {
        ok: false,
        status: 401,
        error: 'INVALID_MFA_CODE',
        message: 'Invalid 6-digit TOTP code or recovery code.',
      };
    }
    usedRecoveryCode = true;
    storedHashes.splice(matchIdx, 1);
    db.prepare('UPDATE users SET mfa_recovery_codes_json = ? WHERE auth_user_id = ?').run(
      JSON.stringify(storedHashes),
      userId
    );
  }

  if (sessionId) {
    db.prepare('UPDATE auth_sessions SET aal = ?, mfa_verified = 1 WHERE session_id = ? AND user_id = ?').run(
      'aal2',
      sessionId,
      userId
    );
  }

  const owner = rowToAuthenticatedOwner(row, {
    session_id: sessionId,
    aal: 'aal2',
    mfa_verified: true,
  });

  recordAuthSecurityEvent(db, {
    user_id: userId,
    email_or_target: owner.email,
    event_type: 'MFA_VERIFY',
    outcome: 'SUCCESS',
    detail: usedRecoveryCode
      ? 'Session elevated to AAL2 using single-use recovery code.'
      : 'Session elevated to AAL2 via TOTP authenticator.',
  });

  return {
    ok: true,
    owner,
    access_token: signOwnerToken(owner),
    used_recovery_code: usedRecoveryCode,
  };
}

export function disableTotpMfa(
  db: DatabaseSync,
  userId: string,
  code: string
): { ok: true } | { ok: false; status: number; error: string; message: string } {
  const verified = verifyMfaChallenge(db, userId, undefined, code);
  if (!verified.ok) {
    return verified;
  }
  db.prepare(
    'UPDATE users SET mfa_enabled = 0, mfa_secret_enc = NULL, mfa_last_totp_step = NULL, mfa_recovery_codes_json = NULL WHERE auth_user_id = ?'
  ).run(userId);
  db.prepare('UPDATE auth_sessions SET aal = ?, mfa_verified = 0 WHERE user_id = ?').run('aal1', userId);
  recordAuthSecurityEvent(db, {
    user_id: userId,
    email_or_target: verified.owner.email,
    event_type: 'MFA_DISABLED',
    outcome: 'SUCCESS',
    detail: 'TOTP MFA disabled after code confirmation.',
  });
  return { ok: true };
}
