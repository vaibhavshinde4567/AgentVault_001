import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  Copy,
  Database,
  KeyRound,
  LogOut,
  MonitorSmartphone,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  UserPlus,
  Users,
} from 'lucide-react';
import { api, setOwnerToken } from '../../api/client';
import type {
  AuthCapabilitiesReport,
  AuthSecurityEventItem,
  AuthSessionItem,
  DashboardOverview,
  OrganizationMemberItem,
  OwnerProfile,
  PrivateJudgeStatusResponse,
  SystemHealthReport,
  UserRole,
} from '../../types/agentvault';
import { evaluatePasswordStrength } from '../../utils/passwordStrength';
import { StatusLabel } from '../StatusBadge';

interface SettingsViewProps {
  owner: OwnerProfile | null;
  overview: DashboardOverview | null;
  onOwnerChanged: (owner: OwnerProfile) => Promise<void>;
  onResetComplete: () => Promise<void>;
  onOpenAuthPortal: () => void;
  onSignOut: () => Promise<void>;
}

export function SettingsView({
  owner,
  overview,
  onOwnerChanged,
  onResetComplete,
  onOpenAuthPortal,
  onSignOut,
}: SettingsViewProps) {
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [healthReport, setHealthReport] = useState<SystemHealthReport | null>(null);
  const [checkingHealth, setCheckingHealth] = useState(false);

  const [capabilities, setCapabilities] = useState<AuthCapabilitiesReport | null>(null);
  const [sessions, setSessions] = useState<AuthSessionItem[]>([]);
  const [securityEvents, setSecurityEvents] = useState<AuthSecurityEventItem[]>([]);
  const [members, setMembers] = useState<OrganizationMemberItem[]>([]);

  // TOTP MFA enrollment state
  const [mfaEnrollData, setMfaEnrollData] = useState<{
    secret: string;
    otpauth_uri: string;
    qr_data_url: string;
  } | null>(null);
  const [mfaEnrollCode, setMfaEnrollCode] = useState('');
  const [issuedRecoveryCodes, setIssuedRecoveryCodes] = useState<string[]>([]);
  const [mfaStepUpCode, setMfaStepUpCode] = useState('');
  const [mfaDisableCode, setMfaDisableCode] = useState('');

  // Invite organization member state
  const [inviteName, setInviteName] = useState('');
  const [inviteEmail, setInviteEmail] = useState('');
  const [invitePassword, setInvitePassword] = useState('');
  const [inviteRole, setInviteRole] = useState<UserRole>('member');

  // Profile state
  const [profileName, setProfileName] = useState(owner?.display_name ?? '');
  const [savingProfile, setSavingProfile] = useState(false);

  // Target-owner-only Private Judge Environment state
  const [privateJudge, setPrivateJudge] = useState<PrivateJudgeStatusResponse | null>(null);
  const [judgeBusy, setJudgeBusy] = useState(false);

  useEffect(() => {
    setProfileName(owner?.display_name ?? '');
  }, [owner?.auth_user_id, owner?.display_name]);

  const loadSecurityContext = useCallback(async () => {
    try {
      const [capRes, meRes, pjRes] = await Promise.all([
        api.authCapabilities(),
        api.authMe(),
        api.privateJudgeStatus().catch(() => ({ authorized: false })),
      ]);
      setCapabilities(capRes);
      setSessions(meRes.sessions);
      setSecurityEvents(meRes.security_events);
      setMembers(meRes.members);
      setPrivateJudge(pjRes);
    } catch {
      // ignore if session expired or transient error
    }
  }, []);

  const loadSystemHealth = useCallback(async () => {
    setCheckingHealth(true);
    try {
      const res = await api.systemHealth();
      setHealthReport(res);
    } catch {
      // ignore transient error
    } finally {
      setCheckingHealth(false);
    }
  }, []);

  useEffect(() => {
    void loadSystemHealth();
    void loadSecurityContext();
  }, [loadSystemHealth, loadSecurityContext, owner?.auth_user_id, owner?.aal, owner?.mfa_enabled]);

  const switchDemoOwner = async (userId: 'usr_alex' | 'usr_blair') => {
    setErrorMsg(null);
    setStatusMsg(null);
    setMfaEnrollData(null);
    setIssuedRecoveryCodes([]);
    const res = await api.demoSession(userId);
    setOwnerToken(res.access_token);
    await onOwnerChanged(res.owner);
    setStatusMsg(`Switched authenticated owner session to ${res.owner.display_name} (${res.owner.auth_user_id}).`);
  };

  const handleResetDemo = async () => {
    setErrorMsg(null);
    setStatusMsg(null);
    await api.resetDemo();
    await onResetComplete();
    await loadSystemHealth();
    await loadSecurityContext();
    setStatusMsg('Sandbox database reset to clean synthetic seed state.');
  };

  const handlePrivateJudgeAction = async (action: 'initialize' | 'reseed' | 'reset') => {
    setErrorMsg(null);
    setStatusMsg(null);
    setJudgeBusy(true);
    try {
      if (action === 'initialize') {
        const res = await api.privateJudgeInitialize();
        setStatusMsg(
          `Private Judge environment ready (${res.run.agents_created} agents, ${res.run.executed_scenarios_count} executed scenarios, ${res.run.sentinel_investigations_count} Sentinel investigations).`
        );
      } else if (action === 'reseed') {
        const res = await api.privateJudgeReseed();
        setStatusMsg(
          `Private Judge environment reseeded cleanly (${res.run.executed_scenarios_count} executed scenarios verified).`
        );
      } else {
        const res = await api.privateJudgeReset();
        setStatusMsg(`${res.message} Removed ${res.total_deleted} tagged record(s).`);
      }
      await onResetComplete();
      await loadSystemHealth();
      await loadSecurityContext();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Private Judge action failed');
    } finally {
      setJudgeBusy(false);
    }
  };

  const handleBeginMfaEnroll = async () => {
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const data = await api.beginTotpEnrollment();
      setMfaEnrollData(data);
      setIssuedRecoveryCodes([]);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to start MFA enrollment');
    }
  };

  const handleConfirmMfaEnroll = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await api.confirmTotpEnrollment(mfaEnrollCode.trim());
      setOwnerToken(res.access_token);
      setIssuedRecoveryCodes(res.recovery_codes);
      setMfaEnrollData(null);
      setMfaEnrollCode('');
      await onOwnerChanged(res.owner);
      await loadSecurityContext();
      setStatusMsg('TOTP Authenticator MFA enabled and session elevated to AAL2. Save your recovery codes below.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Invalid TOTP confirmation code');
    }
  };

  const handleStepUpVerify = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await api.verifyMfaChallenge(mfaStepUpCode.trim());
      setOwnerToken(res.access_token);
      setMfaStepUpCode('');
      await onOwnerChanged(res.owner);
      await loadSecurityContext();
      setStatusMsg('Session elevated to AAL2.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to verify MFA code');
    }
  };

  const handleDisableMfa = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      await api.disableTotpMfa(mfaDisableCode.trim());
      setMfaDisableCode('');
      setIssuedRecoveryCodes([]);
      const me = await api.authMe();
      await onOwnerChanged(me.owner);
      await loadSecurityContext();
      setStatusMsg('Authenticator App MFA disabled.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to disable MFA');
    }
  };

  const handleRevokeSession = async (sessionId: string) => {
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      await api.revokeSession(sessionId);
      if (sessionId === owner?.session_id) {
        await onSignOut();
        return;
      }
      await loadSecurityContext();
      setStatusMsg(`Revoked session ${sessionId}.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to revoke session');
    }
  };

  const handleRevokeOtherSessions = async () => {
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await api.revokeAllOtherSessions(true);
      await loadSecurityContext();
      setStatusMsg(`Revoked ${res.revoked_count} other active session(s).`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to revoke sessions');
    }
  };

  const handleInviteMember = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    const pwCheck = evaluatePasswordStrength(invitePassword);
    if (!pwCheck.valid) {
      setErrorMsg(`Member password policy requires: ${pwCheck.errors.join(', ')}.`);
      return;
    }
    try {
      const res = await api.inviteOrgMember({
        email: inviteEmail.trim(),
        display_name: inviteName.trim(),
        password: invitePassword,
        role: inviteRole,
      });
      setInviteName('');
      setInviteEmail('');
      setInvitePassword('');
      await loadSecurityContext();
      setStatusMsg(`Added ${res.member.display_name} (${res.member.role}) to organization ${res.member.organization_id}.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to invite member');
    }
  };

  const handleRoleChange = async (userId: string, nextRole: UserRole) => {
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await api.updateOrgMemberRole(userId, nextRole);
      setMembers(res.members);
      setStatusMsg(`Updated member role to ${nextRole}.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to update role');
    }
  };

  const handleSaveProfile = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    setSavingProfile(true);
    try {
      const res = await api.updateProfile({
        display_name: profileName.trim(),
      });
      await onOwnerChanged(res.owner);
      await loadSecurityContext();
      setStatusMsg('Profile updated.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to save profile');
    } finally {
      setSavingProfile(false);
    }
  };

  const copyText = (text: string, label: string) => {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(text);
      setStatusMsg(`Copied ${label} to clipboard.`);
    }
  };

  const integrations = overview?.integrations;
  const supabaseStatus = healthReport?.supabase ?? overview?.supabase;
  const normalizedRole = String(owner?.role ?? 'owner').toLowerCase();
  const canManageMembers = normalizedRole === 'owner' || normalizedRole === 'admin';
  const canUpdateRoles = normalizedRole === 'owner';

  return (
    <div className="space-y-8">
      <div className="border-b border-slate-800 pb-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">
            Settings, Authentication Security &amp; Tenant Isolation
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Manage your profile, authenticator verification, active sessions, team roles, and workspace security.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={onOpenAuthPortal}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-cyan-300 bg-[#0D1424] border border-cyan-500/40 rounded-md hover:bg-blue-600/15 whitespace-nowrap"
          >
            <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Open Sign-In Portal</span>
          </button>
          <button
            type="button"
            onClick={() => void onSignOut()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-rose-300 bg-[#0D1424] border border-slate-700 rounded-md hover:border-rose-500/60 whitespace-nowrap"
          >
            <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Sign Out</span>
          </button>
        </div>
      </div>

      {statusMsg && (
        <div role="status" className="px-4 py-3 bg-emerald-950/50 border border-emerald-500/40 rounded-md text-xs text-emerald-200">
          {statusMsg}
        </div>
      )}
      {errorMsg && (
        <div role="alert" className="px-4 py-3 bg-rose-950/60 border border-rose-500/40 rounded-md text-xs text-rose-200">
          {errorMsg}
        </div>
      )}

      {/* Account Profile */}
      <section aria-label="Account Profile" className="ops-surface rounded-lg p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Account Profile
            </h2>
            <p className="text-xs text-slate-400">
              Manage your workspace display name and view your registered sign-in email.
            </p>
          </div>
          <span className="font-mono text-xs text-slate-400">{owner?.email}</span>
        </div>

        {owner?.is_demo ? (
          <div className="p-3 rounded-md bg-[#070B14] border border-slate-800 text-xs text-slate-300">
            Currently viewing isolated Demo workspace (<span className="font-mono text-cyan-300">{owner.auth_user_id}</span>). Open the Auth Portal to create or sign in to a personal account.
          </div>
        ) : (
          <form onSubmit={handleSaveProfile} className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-end">
            <div>
              <label htmlFor="profile-display-name" className="block text-[11px] text-slate-400 mb-1">
                Display Name
              </label>
              <input
                id="profile-display-name"
                type="text"
                required
                minLength={2}
                value={profileName}
                onChange={(e) => setProfileName(e.target.value)}
                className="w-full px-3 py-2 text-xs border border-slate-700 rounded bg-[#070B14] text-slate-100"
              />
            </div>
            <button
              type="submit"
              disabled={savingProfile}
              className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 rounded hover:bg-blue-500 disabled:opacity-50 whitespace-nowrap sm:justify-self-start"
            >
              {savingProfile ? 'Saving...' : 'Save Profile'}
            </button>
          </form>
        )}
      </section>

      {/* TOTP Authenticator MFA & AAL2 Step-Up */}
      <section aria-label="Authenticator App MFA" className="ops-surface rounded-lg p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                Authenticator App MFA (TOTP · RFC 6238)
              </h2>
              <p className="text-xs text-slate-400">
                When enabled, sensitive admin actions (key rotation, delegation, approvals, role updates, and session revocation) enforce AAL2 verification.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-3 text-xs font-mono">
            <span className={owner?.mfa_enabled ? 'text-emerald-400' : 'text-amber-300'}>
              MFA: {owner?.mfa_enabled ? 'ENABLED' : 'NOT ENROLLED'}
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className={owner?.aal === 'aal2' ? 'text-emerald-400' : 'text-slate-300'}>
              {String(owner?.aal ?? 'aal1').toUpperCase()}
            </span>
          </div>
        </div>

        {!owner?.mfa_enabled ? (
          <div className="space-y-4">
            {!mfaEnrollData ? (
              <button
                type="button"
                onClick={() => void handleBeginMfaEnroll()}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 ops-focus-glow"
              >
                <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Enable Authenticator TOTP MFA</span>
              </button>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-12 gap-5 p-4 rounded-md bg-[#070B14] border border-slate-800">
                <div className="md:col-span-4 flex flex-col items-center justify-center bg-[#060A13] border border-slate-800 rounded-md p-4">
                  <img
                    src={mfaEnrollData.qr_data_url}
                    alt="AgentVault TOTP QR Code"
                    className="w-44 h-44 rounded"
                  />
                  <span className="text-[11px] text-slate-400 mt-2 text-center">
                    Scan with Google Authenticator, 1Password, or Authy
                  </span>
                </div>
                <div className="md:col-span-8 space-y-3">
                  <div>
                    <div className="text-xs font-medium text-slate-300 mb-1">Manual Setup Secret (Base32)</div>
                    <div className="flex items-center gap-2">
                      <code className="flex-1 px-3 py-2 text-xs font-mono bg-[#0A101F] border border-slate-800 rounded text-cyan-300 break-all">
                        {mfaEnrollData.secret}
                      </code>
                      <button
                        type="button"
                        onClick={() => copyText(mfaEnrollData.secret, 'TOTP secret')}
                        aria-label="Copy TOTP secret"
                        className="px-2.5 py-2 text-xs text-slate-300 bg-[#0D1424] border border-slate-700 rounded hover:border-slate-500"
                      >
                        <Copy className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>

                  <form onSubmit={handleConfirmMfaEnroll} className="space-y-3">
                    <div>
                      <label htmlFor="enroll-totp-code" className="block text-xs font-medium text-slate-300 mb-1">
                        Enter 6-Digit Code from Authenticator App to Activate
                      </label>
                      <input
                        id="enroll-totp-code"
                        type="text"
                        inputMode="numeric"
                        maxLength={6}
                        required
                        value={mfaEnrollCode}
                        onChange={(e) => setMfaEnrollCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                        placeholder="123456"
                        className="w-full sm:w-48 px-3 py-2 text-sm font-mono tracking-widest border border-slate-700 rounded-md bg-[#0A101F] text-slate-100"
                      />
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="submit"
                        disabled={mfaEnrollCode.length !== 6}
                        className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-50"
                      >
                        Verify &amp; Activate MFA
                      </button>
                      <button
                        type="button"
                        onClick={() => setMfaEnrollData(null)}
                        className="px-3 py-2 text-xs text-slate-300 bg-[#0D1424] border border-slate-700 rounded-md"
                      >
                        Cancel
                      </button>
                    </div>
                  </form>
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {!owner.mfa_verified && (
              <form onSubmit={handleStepUpVerify} className="p-4 rounded-md bg-[#070B14] border border-amber-500/40 space-y-3">
                <div className="text-xs font-semibold text-amber-300">
                  Current session is AAL1 — Step up to AAL2 for sensitive actions
                </div>
                <div className="flex items-center gap-2">
                  <input
                    aria-label="AAL2 verification code"
                    type="text"
                    required
                    value={mfaStepUpCode}
                    onChange={(e) => setMfaStepUpCode(e.target.value)}
                    placeholder="6-digit TOTP or recovery code"
                    className="flex-1 px-3 py-2 text-xs font-mono border border-slate-700 rounded-md bg-[#0A101F] text-slate-100"
                  />
                  <button
                    type="submit"
                    className="px-3 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 whitespace-nowrap"
                  >
                    Elevate AAL2
                  </button>
                </div>
              </form>
            )}

            <form onSubmit={handleDisableMfa} className="p-4 rounded-md bg-[#070B14] border border-slate-800 space-y-3">
              <div className="text-xs font-medium text-slate-300">Disable TOTP MFA (Requires AAL2 &amp; Current Code)</div>
              <div className="flex items-center gap-2">
                <input
                  aria-label="TOTP code to disable MFA"
                  type="text"
                  required
                  value={mfaDisableCode}
                  onChange={(e) => setMfaDisableCode(e.target.value)}
                  placeholder="6-digit TOTP or recovery code"
                  className="flex-1 px-3 py-2 text-xs font-mono border border-slate-700 rounded-md bg-[#0A101F] text-slate-100"
                />
                <button
                  type="submit"
                  className="px-3 py-2 text-xs font-medium text-rose-300 bg-[#0D1424] border border-slate-700 rounded-md hover:border-rose-500/60 whitespace-nowrap"
                >
                  Disable MFA
                </button>
              </div>
            </form>
          </div>
        )}

        {issuedRecoveryCodes.length > 0 && (
          <div className="p-4 rounded-md bg-emerald-950/30 border border-emerald-500/40 space-y-2">
            <div className="text-xs font-semibold text-emerald-300">
              One-Time Account Recovery Codes (Save these securely — shown once)
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 font-mono text-xs text-slate-100">
              {issuedRecoveryCodes.map((rc) => (
                <div key={rc} className="px-2.5 py-1.5 rounded bg-[#070B14] border border-slate-800 text-center">
                  {rc}
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* Active Sessions & Revocation */}
      <section aria-label="Active Sessions" className="ops-surface rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <MonitorSmartphone className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <div>
              <h2 className="text-base font-semibold text-slate-100">Active Sessions &amp; Revocation</h2>
              <p className="text-xs text-slate-400">
                Server-tracked sessions support immediate revocation across devices.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void handleRevokeOtherSessions()}
            className="px-3 py-1.5 text-xs font-medium text-rose-300 bg-[#0D1424] border border-slate-700 rounded-md hover:border-rose-500/60 whitespace-nowrap shrink-0"
          >
            Revoke All Other Sessions
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                <th className="py-2.5 px-4 font-medium">Session ID</th>
                <th className="py-2.5 px-4 font-medium">Method / AAL</th>
                <th className="py-2.5 px-4 font-medium">Remember Cookie</th>
                <th className="py-2.5 px-4 font-medium">Last Seen</th>
                <th className="py-2.5 px-4 font-medium">Status</th>
                <th className="py-2.5 px-4 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {sessions.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-4 px-4 text-slate-400">
                    No server session records found.
                  </td>
                </tr>
              ) : (
                sessions.slice(0, 8).map((ses) => {
                  const isCurrent = ses.session_id === owner?.session_id;
                  const isRevoked = Boolean(ses.revoked_at);
                  return (
                    <tr key={ses.session_id}>
                      <td className="py-2.5 px-4 font-mono text-slate-200">
                        {ses.session_id}
                        {isCurrent && <span className="ml-2 text-cyan-300 text-[11px]">(current)</span>}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-300 uppercase">
                        {ses.auth_method} · {ses.aal}
                      </td>
                      <td className="py-2.5 px-4 text-slate-400">
                        {ses.remember_me ? '14d Cookie' : 'Ephemeral'}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400">
                        {new Date(ses.last_seen_at).toLocaleString()}
                      </td>
                      <td className="py-2.5 px-4">
                        <StatusLabel value={isRevoked ? 'REVOKED' : 'ACTIVE'} />
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        {!isRevoked && (
                          <button
                            type="button"
                            onClick={() => void handleRevokeSession(ses.session_id)}
                            className="px-2.5 py-1 text-[11px] font-medium text-rose-300 bg-[#0D1424] border border-slate-700 rounded hover:border-rose-500/60"
                          >
                            {isCurrent ? 'Revoke & Sign Out' : 'Revoke'}
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Organization RBAC & Members */}
      <section aria-label="Organization RBAC" className="ops-surface rounded-lg p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Users className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                Organization Members &amp; Role-Based Access Control (RBAC)
              </h2>
              <p className="text-xs text-slate-400">
                Roles (<code className="text-cyan-300">owner</code>, <code className="text-cyan-300">admin</code>, <code className="text-cyan-300">member</code>) are enforced on every server request.
              </p>
            </div>
          </div>
          <div className="font-mono text-xs text-cyan-300">
            Org: {owner?.organization_id ?? 'org_default'} · Role: {normalizedRole.toUpperCase()}
          </div>
        </div>

        {canManageMembers ? (
          <div className="space-y-4">
            <div className="overflow-x-auto border border-slate-800 rounded-md">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Member</th>
                    <th className="py-2.5 px-4 font-medium">Email</th>
                    <th className="py-2.5 px-4 font-medium">MFA</th>
                    <th className="py-2.5 px-4 font-medium">Role</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {members.map((m) => (
                    <tr key={m.user_id}>
                      <td className="py-2.5 px-4 font-medium text-slate-100">{m.display_name}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-300">{m.email}</td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400">
                        {m.mfa_enabled ? 'TOTP ON' : 'OFF'}
                      </td>
                      <td className="py-2.5 px-4">
                        {canUpdateRoles ? (
                          <select
                            aria-label={`Role for ${m.email}`}
                            value={m.role}
                            onChange={(e) => void handleRoleChange(m.user_id, e.target.value as UserRole)}
                            className="px-2 py-1 text-xs font-mono rounded bg-[#070B14] border border-slate-700 text-cyan-300"
                          >
                            <option value="owner">owner</option>
                            <option value="admin">admin</option>
                            <option value="member">member</option>
                          </select>
                        ) : (
                          <span className="font-mono uppercase text-cyan-300">{m.role}</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <form
              onSubmit={handleInviteMember}
              className="p-4 rounded-md bg-[#070B14] border border-slate-800 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 items-end"
            >
              <div>
                <label htmlFor="invite-name" className="block text-[11px] text-slate-400 mb-1">
                  Member Name
                </label>
                <input
                  id="invite-name"
                  type="text"
                  required
                  value={inviteName}
                  onChange={(e) => setInviteName(e.target.value)}
                  placeholder="Morgan Lin"
                  className="w-full px-2.5 py-2 text-xs border border-slate-700 rounded bg-[#0A101F] text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="invite-email" className="block text-[11px] text-slate-400 mb-1">
                  Member Email
                </label>
                <input
                  id="invite-email"
                  type="email"
                  required
                  value={inviteEmail}
                  onChange={(e) => setInviteEmail(e.target.value)}
                  placeholder="morgan@org.io"
                  className="w-full px-2.5 py-2 text-xs border border-slate-700 rounded bg-[#0A101F] text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="invite-pw" className="block text-[11px] text-slate-400 mb-1">
                  Initial Password (10+ strong)
                </label>
                <input
                  id="invite-pw"
                  type="password"
                  required
                  value={invitePassword}
                  onChange={(e) => setInvitePassword(e.target.value)}
                  placeholder="Strong#Pass123"
                  className="w-full px-2.5 py-2 text-xs border border-slate-700 rounded bg-[#0A101F] text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="invite-role" className="block text-[11px] text-slate-400 mb-1">
                  Assigned Role
                </label>
                <select
                  id="invite-role"
                  value={inviteRole}
                  onChange={(e) => setInviteRole(e.target.value as UserRole)}
                  className="w-full px-2.5 py-2 text-xs border border-slate-700 rounded bg-[#0A101F] text-slate-100 font-mono"
                >
                  <option value="member">member (read-only)</option>
                  <option value="admin">admin (policy &amp; agents)</option>
                  {canUpdateRoles && <option value="owner">owner (full control)</option>}
                </select>
              </div>
              <button
                type="submit"
                className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-white bg-blue-600 rounded hover:bg-blue-500 whitespace-nowrap"
              >
                <UserPlus className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Add Member</span>
              </button>
            </form>
          </div>
        ) : (
          <div className="p-3 rounded bg-[#070B14] border border-slate-800 text-xs text-slate-300">
            Signed in as <span className="font-mono text-cyan-300">member</span> (read-only governance view). Member mutations are denied on the server (<code className="font-mono text-rose-300">403 FORBIDDEN</code>).
          </div>
        )}
      </section>

      {/* Clean Enabled Workspace Sign-In Methods */}
      {capabilities && (
        <section aria-label="Workspace Sign-In Methods" className="ops-surface rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800">
            <h2 className="text-base font-semibold text-slate-100">
              AgentVault Sign-In Methods
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Supported ways members can sign in to this AgentVault workspace.
            </p>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-slate-800/80 text-xs">
            <div className="p-4 space-y-1">
              <div className="font-medium text-slate-100">Email &amp; Password</div>
              <div className="text-slate-400">Standard sign-in with account lockout protection</div>
            </div>
            <div className="p-4 space-y-1">
              <div className="font-medium text-slate-100">Email OTP</div>
              <div className="text-slate-400">One-time verification code sent to your email by AgentVault</div>
            </div>
            <div className="p-4 space-y-1">
              <div className="font-medium text-slate-100">Google Sign-In</div>
              <div className="text-slate-400">Fast sign-in with your Google account</div>
            </div>
          </div>
        </section>
      )}

      {/* System Health & Honest Supabase PostgreSQL Status */}
      <section aria-label="Database and System Health" className="ops-surface rounded-lg p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Database className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                Database Persistence &amp; Supabase Integration Status
              </h2>
              <p className="text-xs text-slate-400">
                Reports actual runtime database state and target Supabase verification honestly—never hardcodes secrets in client code.
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={checkingHealth}
            onClick={() => void loadSystemHealth()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500 whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${checkingHealth ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>Re-verify Health</span>
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="bg-[#070B14] border border-slate-800 rounded-md p-4 space-y-2 min-w-0">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-slate-400">Active Runtime Persistence</span>
              <StatusLabel value="ACTIVE" />
            </div>
            <div className="font-mono text-slate-100 break-words">
              SQLite WAL Local ({healthReport?.runtime ?? 'node-express'})
            </div>
            <div className="font-mono text-[11px] text-slate-400 tabular-nums break-words">
              Tools enabled: {healthReport?.enabled_tools_count ?? 8} · Rate limit:{' '}
              {healthReport?.rate_limiting.owner_limit_per_min ?? 240}/min owner,{' '}
              {healthReport?.rate_limiting.agent_limit_per_min ?? 60}/min agent
            </div>
            <div className="font-mono text-[11px] text-emerald-400 break-words">
              SHA-256 Audit Chain: {healthReport?.audit_chain.valid ? 'VERIFIED' : 'CHECK PENDING'} (
              {healthReport?.audit_chain.hashes_recomputed ?? overview?.audit_chain.hashes_recomputed ?? 0} hashes)
            </div>
          </div>

          <div className="bg-[#070B14] border border-slate-800 rounded-md p-4 space-y-2 min-w-0">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-slate-400">Supabase PostgreSQL Target</span>
              {supabaseStatus && <StatusLabel value={supabaseStatus.supabase_status} />}
            </div>
            <div className="font-mono text-cyan-300 break-all">
              {supabaseStatus?.project_url ?? 'https://ajesphfwjbhsmtyjuppv.supabase.co'}
            </div>
            <p className="text-slate-300 leading-relaxed break-words">
              {supabaseStatus?.detail ?? 'Checking server-side Supabase environment configuration...'}
            </p>
            {supabaseStatus && supabaseStatus.missing_env_vars.length > 0 && (
              <div className="font-mono text-[11px] text-amber-300 break-words">
                Missing server env: {supabaseStatus.missing_env_vars.join(', ')}
              </div>
            )}
            <div className="font-mono text-[11px] text-slate-400 break-all">
              Migrations: 0001_agentvault_schema_and_rls.sql, 0002_auth_rbac_mfa_rls.sql, 0004_private_judge_environment.sql
            </div>
          </div>
        </div>
      </section>

      {/* Exclusive Owner-Only Private Judge Environment (Hidden for all non-target users) */}
      {privateJudge?.authorized && (
        <section
          aria-label="Private Judge Evaluation Environment"
          className="ops-surface rounded-lg p-6 space-y-5 border border-cyan-500/35"
        >
          <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-cyan-400" aria-hidden="true" />
                <h2 className="text-base font-semibold text-slate-100">
                  Private Judge Evaluation Environment
                </h2>
                <span className="px-2 py-0.5 text-[10px] font-mono rounded bg-cyan-950/70 border border-cyan-500/40 text-cyan-300">
                  SYNTHETIC DEMO DATA
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Exclusively bound to authenticated owner{' '}
                <span className="font-mono text-cyan-300">
                  {privateJudge.inspection?.resolved_account?.email ?? owner?.email}
                </span>{' '}
                (workspace{' '}
                <span className="font-mono text-slate-200">
                  {privateJudge.inspection?.resolved_account?.auth_user_id ?? owner?.auth_user_id}
                </span>
                , org{' '}
                <span className="font-mono text-slate-200">
                  {privateJudge.inspection?.resolved_account?.organization_id ?? owner?.organization_id}
                </span>
                ). Non-target accounts never see or query these records.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={judgeBusy}
                onClick={() => void handlePrivateJudgeAction('initialize')}
                className="px-3 py-1.5 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-50 whitespace-nowrap"
              >
                {judgeBusy ? 'Working...' : 'Initialize / Verify Idempotency'}
              </button>
              <button
                type="button"
                disabled={judgeBusy}
                onClick={() => void handlePrivateJudgeAction('reseed')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-cyan-200 bg-[#0D1424] border border-cyan-500/40 rounded-md hover:border-cyan-400 disabled:opacity-50 whitespace-nowrap"
              >
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Force Reseed</span>
              </button>
              <button
                type="button"
                disabled={judgeBusy}
                onClick={() => void handlePrivateJudgeAction('reset')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-rose-200 bg-rose-950/50 border border-rose-500/40 rounded-md hover:bg-rose-900/50 disabled:opacity-50 whitespace-nowrap"
              >
                <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Selective Reset (Tagged Only)</span>
              </button>
            </div>
          </div>

          {privateJudge.run && (
            <>
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs">
                <div className="bg-[#070B14] border border-slate-800 rounded p-3">
                  <div className="text-slate-400">Registered Agents</div>
                  <div className="font-mono text-sm font-semibold text-slate-100 mt-0.5 tabular-nums">
                    {privateJudge.run.agents_created}
                  </div>
                </div>
                <div className="bg-[#070B14] border border-slate-800 rounded p-3">
                  <div className="text-slate-400">Executed Scenarios</div>
                  <div className="font-mono text-sm font-semibold text-emerald-400 mt-0.5 tabular-nums">
                    {privateJudge.run.executed_scenarios_count}
                  </div>
                </div>
                <div className="bg-[#070B14] border border-slate-800 rounded p-3">
                  <div className="text-slate-400">Seeded Fixtures</div>
                  <div className="font-mono text-sm font-semibold text-amber-300 mt-0.5 tabular-nums">
                    {privateJudge.run.seeded_fixtures_count}
                  </div>
                </div>
                <div className="bg-[#070B14] border border-slate-800 rounded p-3">
                  <div className="text-slate-400">Sentinel Runs</div>
                  <div className="font-mono text-sm font-semibold text-cyan-300 mt-0.5 tabular-nums">
                    {privateJudge.run.sentinel_investigations_count}
                  </div>
                </div>
                <div className="bg-[#070B14] border border-slate-800 rounded p-3">
                  <div className="text-slate-400">Tagged DB Records</div>
                  <div className="font-mono text-sm font-semibold text-slate-100 mt-0.5 tabular-nums">
                    {privateJudge.run.tracked_records_count}
                  </div>
                </div>
              </div>

              {privateJudge.run.scenarios.length > 0 && (
                <div className="overflow-x-auto border border-slate-800 rounded-md max-h-72 overflow-y-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                        <th className="py-2 px-3 font-medium">#</th>
                        <th className="py-2 px-3 font-medium">Scenario</th>
                        <th className="py-2 px-3 font-medium">Provenance</th>
                        <th className="py-2 px-3 font-medium">Agent</th>
                        <th className="py-2 px-3 font-medium">Decision / Reason</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80">
                      {privateJudge.run.scenarios.map((sc) => (
                        <tr key={sc.scenario_code}>
                          <td className="py-2 px-3 font-mono text-slate-400 tabular-nums">
                            {sc.scenario_number}
                          </td>
                          <td className="py-2 px-3 text-slate-100">
                            <div className="font-medium">{sc.title}</div>
                            <div className="text-[11px] text-slate-400">{sc.detail}</div>
                          </td>
                          <td className="py-2 px-3 font-mono whitespace-nowrap">
                            <StatusLabel value={sc.execution_mode === 'EXECUTED' ? 'EXECUTED' : 'SEEDED'} />
                          </td>
                          <td className="py-2 px-3 font-mono text-cyan-300">{sc.agent_name}</td>
                          <td className="py-2 px-3 font-mono text-[11px] text-slate-300">
                            <div>{sc.gateway_decision}</div>
                            <div className="text-slate-400">{sc.reason_code}</div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}
        </section>
      )}

      {/* Isolated Demo Owner Switcher & Sandbox Reset */}
      <section className="ops-surface rounded-lg p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Isolated Demo Workspaces &amp; Sandbox Reset</h2>
            <p className="text-xs text-slate-400">
              Active principal:{' '}
              <span className="font-mono text-cyan-300">
                {owner?.display_name} ({owner?.auth_user_id})
              </span>{' '}
              · {owner?.is_demo ? 'Isolated Demo Sandbox' : 'Registered Organization Workspace'}.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void switchDemoOwner('usr_alex')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md border whitespace-nowrap ${
                owner?.auth_user_id === 'usr_alex'
                  ? 'bg-blue-600 text-white border-blue-500'
                  : 'bg-[#0D1424] text-slate-200 border-slate-700 hover:border-slate-500'
              }`}
            >
              Demo Tenant A (Alex Rivera)
            </button>
            <button
              type="button"
              onClick={() => void switchDemoOwner('usr_blair')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md border whitespace-nowrap ${
                owner?.auth_user_id === 'usr_blair'
                  ? 'bg-blue-600 text-white border-blue-500'
                  : 'bg-[#0D1424] text-slate-200 border-slate-700 hover:border-slate-500'
              }`}
            >
              Demo Tenant B (Blair Chen)
            </button>
            <button
              type="button"
              onClick={() => void handleResetDemo()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500 whitespace-nowrap"
            >
              <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Reset Sandbox Seed</span>
            </button>
          </div>
        </div>
      </section>

      {/* Security Event Feed */}
      {securityEvents.length > 0 && (
        <section aria-label="Authentication Security Events" className="ops-surface rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800">
            <h2 className="text-base font-semibold text-slate-100">Recent Authentication Security Events</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Event</th>
                  <th className="py-2.5 px-4 font-medium">Outcome</th>
                  <th className="py-2.5 px-4 font-medium">Detail</th>
                  <th className="py-2.5 px-4 font-medium">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {securityEvents.slice(0, 10).map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-2.5 px-4 font-mono text-cyan-300">{ev.event_type}</td>
                    <td className="py-2.5 px-4">
                      <StatusLabel value={ev.outcome === 'SUCCESS' ? 'VERIFIED' : ev.outcome} />
                    </td>
                    <td className="py-2.5 px-4 text-slate-300">{ev.detail}</td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400">
                      {new Date(ev.created_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* External Connectors & Zero-Cost Guardrails */}
      <section className="ops-surface rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800">
          <h2 className="text-base font-semibold text-slate-100">Provider Integrations &amp; Zero-Cost Guardrails</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                <th className="py-2.5 px-4 font-medium">Connector / Service</th>
                <th className="py-2.5 px-4 font-medium">Role in AgentVault</th>
                <th className="py-2.5 px-4 font-medium">Server Status / Quota</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              <tr>
                <td className="py-3 px-4 font-medium text-slate-100">Gemini Adapter (@google/genai)</td>
                <td className="py-3 px-4 text-slate-400">Non-authoritative plan proposal &amp; audit summary (synthetic data only)</td>
                <td className="py-3 px-4 font-mono text-slate-200">
                  {integrations?.gemini_configured ? 'GEMINI_API_KEY configured server-side' : 'Deterministic fallback active (key unset)'}
                </td>
              </tr>
              <tr>
                <td className="py-3 px-4 font-medium text-slate-100">Olostep Connector</td>
                <td className="py-3 px-4 text-slate-400">Optional bounded public_web_search / public_web_scrape (SSRF &amp; quota guarded)</td>
                <td className="py-3 px-4 font-mono text-slate-200 tabular-nums">
                  {integrations?.olostep_configured ? 'Configured' : 'Unconfigured (0 credits spent)'} · Quota {integrations?.olostep_quota?.used_today ?? 0}/{integrations?.olostep_quota?.daily_limit ?? 25} today
                </td>
              </tr>
              <tr>
                <td className="py-3 px-4 font-medium text-slate-100">Crustdata</td>
                <td className="py-3 px-4 text-slate-400">B2B enrichment only (never used for agent identity or auth)</td>
                <td className="py-3 px-4 font-mono text-slate-400">Deferred per Blueprint Stage 14</td>
              </tr>
              <tr>
                <td className="py-3 px-4 font-medium text-slate-100">Bitsbee Ops</td>
                <td className="py-3 px-4 text-slate-400">Optional external task relay (never replaces AgentVault approval store)</td>
                <td className="py-3 px-4 font-mono text-slate-400">Deferred (internal testing)</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
