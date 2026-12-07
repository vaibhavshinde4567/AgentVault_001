export type { AuthSessionRecord, OrganizationMemberRecord } from './auth/types.ts';
export { normalizeRole, hasRequiredRole } from './auth/types.ts';
export { recordAuthSecurityEvent, listUserSecurityEvents } from './auth/securityEventsService.ts';
export {
  createOwnerSession,
  verifyOwnerSessionToken,
  verifyOwnerSessionTokenAsync,
  refreshOwnerSessionFromCookie,
  refreshOwnerSessionFromCookieAsync,
  listOwnerSessions,
  revokeOwnerSession,
  revokeAllOwnerSessions,
  updateOrganizationMemberRole,
  updateOwnerProfile,
} from './auth/sessionService.ts';
export {
  loginWithEmailPassword,
  registerAccount,
  syncExternalUserIntoLocalDb,
  recoverAccountWithRecoveryCode,
  verifyOwnerStepUpReauth,
  hasRecentOwnerReauth,
  listOrganizationMembers,
  createOrInviteOrgMember,
} from './auth/passwordAuthService.ts';
export {
  beginTotpEnrollment,
  confirmTotpEnrollment,
  verifyMfaChallenge,
  disableTotpMfa,
} from './auth/mfaTotpService.ts';
export {
  checkOtpSendRateLimit,
  dispatchEmailOtp,
  verifyEmailOtp,
  dispatchPhoneOtp,
  verifyPhoneOtp,
  listDevMailboxMessages,
  dispatchPasswordResetEmail,
  completePasswordReset,
  completePasswordResetWithSupabaseToken,
  createOAuthHandshakeRecord,
  completeOAuthHandshakeRecord,
  getOAuthHandshakeStatus,
  buildOAuthProviderUrl,
  exchangeDirectGoogleCode,
  finalizeSupabaseAccessTokenLogin,
} from './auth/oauthService.ts';
