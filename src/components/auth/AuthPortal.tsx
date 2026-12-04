import { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowLeft, Compass, Shield } from 'lucide-react';
import { api, setOwnerToken } from '../../api/client';
import type { AuthCapabilitiesReport, AuthPageId, OwnerProfile } from '../../types/agentvault';
import {
  CreateAccountPage,
  ForgotPasswordPage,
  ResetPasswordPage,
  SignInPage,
} from './AuthCredentialsPages';
import {
  AccountRecoveryPage,
  AuthSuccessPage,
  MfaVerificationPage,
} from './AuthOtpMfaPages';

interface AuthPortalProps {
  initialPage?: AuthPageId;
  initialRecoveryToken?: string;
  initialError?: string | null;
  activeOwner: OwnerProfile | null;
  onSessionEstablished: (owner: OwnerProfile, token: string, navigateToConsole: boolean) => Promise<void>;
  onLaunchDemo: () => Promise<void>;
  onSignOut: () => Promise<void>;
  onReturnToConsole?: () => void;
}

export function AuthPortal({
  initialPage = 'sign-in',
  initialRecoveryToken = '',
  initialError = null,
  activeOwner,
  onSessionEstablished,
  onLaunchDemo,
  onSignOut,
  onReturnToConsole,
}: AuthPortalProps) {
  const [page, setPage] = useState<AuthPageId>(initialPage);
  const [capabilities, setCapabilities] = useState<AuthCapabilitiesReport | null>(null);
  const [pendingOwner, setPendingOwner] = useState<OwnerProfile | null>(activeOwner);
  const [pendingToken, setPendingToken] = useState<string | null>(null);
  const [successSummary, setSuccessSummary] = useState<string | null>(null);
  const [emailVerificationSent, setEmailVerificationSent] = useState(false);
  const [googleBusy, setGoogleBusy] = useState(false);
  const [portalError, setPortalError] = useState<string | null>(initialError);
  const oauthPopupRef = useRef<Window | null>(null);

  useEffect(() => {
    setPage(initialPage);
  }, [initialPage]);

  useEffect(() => {
    let cancelled = false;
    api
      .authCapabilities()
      .then((report) => {
        if (!cancelled) setCapabilities(report);
      })
      .catch(() => {
        // Ignore transient readiness check errors
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const processCallbackPayload = useCallback(
    async (data: {
      type?: string;
      code?: string | null;
      state?: string | null;
      access_token?: string | null;
      flow?: string;
      provider?: string;
      error?: string | null;
    }) => {
      if (!data || data.type !== 'AGENTVAULT_OAUTH_CALLBACK') return;
      setGoogleBusy(false);
      if (data.error) {
        setPortalError('Unable to complete Google sign-in. Please try again.');
        return;
      }
      if (data.flow === 'recovery' && data.access_token) {
        setPage('reset-password');
        return;
      }
      if (data.code || data.access_token) {
        try {
          const res = await api.exchangeOAuthCallback({
            code: data.code,
            state: data.state,
            access_token: data.access_token,
            provider: data.provider || 'google',
          });
          setOwnerToken(res.access_token);
          setPendingOwner(res.owner);
          setPendingToken(res.access_token);
          if (res.mfa_required) {
            setPage('mfa-verify');
          } else {
            setSuccessSummary(`Signed in as ${res.owner.display_name}.`);
            setPage('auth-success');
            await onSessionEstablished(res.owner, res.access_token, false);
          }
        } catch (err) {
          setPortalError(err instanceof Error ? err.message : 'Unable to complete sign-in. Please try again.');
        }
      }
    },
    [onSessionEstablished]
  );

  useEffect(() => {
    const onMessage = (event: MessageEvent) => {
      void processCallbackPayload(event.data);
    };
    window.addEventListener('message', onMessage);

    let channel: BroadcastChannel | null = null;
    try {
      if (typeof BroadcastChannel !== 'undefined') {
        channel = new BroadcastChannel('agentvault_auth');
        channel.onmessage = (event) => {
          void processCallbackPayload(event.data);
        };
      }
    } catch {
      // BroadcastChannel unavailable in restricted contexts
    }

    return () => {
      window.removeEventListener('message', onMessage);
      channel?.close();
    };
  }, [processCallbackPayload]);

  const handleAuthenticated = async (
    owner: OwnerProfile,
    token: string,
    opts?: { mfaRequired?: boolean; summaryMessage?: string; emailVerificationSent?: boolean }
  ) => {
    setPortalError(null);
    setPendingOwner(owner);
    setPendingToken(token);
    setSuccessSummary(opts?.summaryMessage ?? null);
    setEmailVerificationSent(Boolean(opts?.emailVerificationSent));

    if (opts?.mfaRequired) {
      setPage('mfa-verify');
      return;
    }

    setPage('auth-success');
    await onSessionEstablished(owner, token, false);
  };

  const handleLaunchGoogle = async () => {
    setPortalError(null);
    setGoogleBusy(true);
    try {
      const res = await api.getOAuthUrl('google');
      const popup = window.open(
        res.url,
        'agentvault_google_signin',
        'width=520,height=660,resizable=yes,scrollbars=yes'
      );
      if (!popup) {
        setGoogleBusy(false);
        setPortalError('Please allow pop-ups in your browser to sign in with Google.');
        return;
      }
      oauthPopupRef.current = popup;
    } catch (err) {
      setGoogleBusy(false);
      setPortalError(err instanceof Error ? err.message : 'Google sign-in is currently unavailable.');
    }
  };

  const isSignInOtpRoute = page === 'email-otp';
  const effectivePage: AuthPageId = isSignInOtpRoute ? 'sign-in' : page;

  return (
    <div className="min-h-screen bg-[#060A13] text-slate-100 flex flex-col">
      {/* Clean 3-Zone Top Bar */}
      <header className="border-b border-slate-800/90 bg-[#0A101F]/95 px-4 sm:px-8 py-3.5 flex items-center justify-between gap-6">
        <div className="flex items-center gap-2.5 whitespace-nowrap shrink-0">
          <div className="w-8 h-8 rounded-md bg-blue-600/20 border border-cyan-400/40 text-cyan-300 flex items-center justify-center font-mono font-semibold text-xs">
            AV
          </div>
          <span className="text-base font-bold tracking-tight text-slate-100 whitespace-nowrap">
            AgentVault
          </span>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          {onReturnToConsole && activeOwner && (
            <button
              type="button"
              onClick={onReturnToConsole}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500 whitespace-nowrap"
            >
              <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Back to Console</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => void onLaunchDemo()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 transition-colors ops-focus-glow whitespace-nowrap"
          >
            <Compass className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Launch Demo</span>
          </button>
        </div>
      </header>

      {/* Main Centered Split Layout */}
      <main className="flex-1 max-w-5xl w-full mx-auto px-4 sm:px-8 py-8 sm:py-12 grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-center">
        {/* Left Clean Brand Overview */}
        <section
          aria-label="AgentVault Access Overview"
          className="lg:col-span-5 order-2 lg:order-1 space-y-5"
        >
          <div className="space-y-3">
            <div className="inline-flex items-center gap-2 text-xs font-medium text-cyan-400">
              <Shield className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Autonomous Agent Security</span>
            </div>
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-slate-100 [text-wrap:balance]">
              Simple, secure sign-in for your AgentVault workspace
            </h1>
            <p className="text-sm text-slate-400 leading-relaxed">
              Manage agent permissions, spending limits, approvals, and audit trails in one control plane.
            </p>
          </div>

          <ul className="space-y-2.5 text-xs text-slate-300 border-t border-slate-800/80 pt-4">
            <li>• Sign in with Google, Email &amp; Password, or Email OTP</li>
            <li>• Isolated organization workspaces for your agents and policies</li>
            <li>• Built-in lockout and optional authenticator verification</li>
          </ul>
        </section>

        {/* Right Clean Auth Card */}
        <section className="lg:col-span-7 order-1 lg:order-2 w-full max-w-[480px] mx-auto space-y-4">
          {portalError && (
            <div role="alert" className="px-4 py-3 rounded-md bg-rose-950/60 border border-rose-500/40 text-xs text-rose-200">
              {portalError}
            </div>
          )}

          <div className="ops-surface rounded-lg p-6 sm:p-7">
            {effectivePage === 'sign-in' && (
              <SignInPage
                capabilities={capabilities}
                initialSignInTab={isSignInOtpRoute ? 'otp' : 'password'}
                onNavigate={(next) => {
                  setPortalError(null);
                  setPage(next);
                }}
                onAuthenticated={handleAuthenticated}
                onLaunchGoogle={handleLaunchGoogle}
                googleBusy={googleBusy}
              />
            )}
            {effectivePage === 'create-account' && (
              <CreateAccountPage
                capabilities={capabilities}
                onNavigate={(next) => {
                  setPortalError(null);
                  setPage(next);
                }}
                onAuthenticated={handleAuthenticated}
                onLaunchGoogle={handleLaunchGoogle}
                googleBusy={googleBusy}
              />
            )}
            {effectivePage === 'forgot-password' && (
              <ForgotPasswordPage
                capabilities={capabilities}
                onNavigate={(next) => {
                  setPortalError(null);
                  setPage(next);
                }}
              />
            )}
            {effectivePage === 'reset-password' && (
              <ResetPasswordPage
                initialRecoveryToken={initialRecoveryToken}
                onNavigate={(next) => {
                  setPortalError(null);
                  setPage(next);
                }}
              />
            )}
            {effectivePage === 'mfa-verify' && (
              <MfaVerificationPage
                pendingOwner={pendingOwner}
                onNavigate={(next) => {
                  setPortalError(null);
                  setPage(next);
                }}
                onAuthenticated={handleAuthenticated}
              />
            )}
            {effectivePage === 'account-recovery' && (
              <AccountRecoveryPage
                onNavigate={(next) => {
                  setPortalError(null);
                  setPage(next);
                }}
              />
            )}
            {effectivePage === 'auth-success' && (
              <AuthSuccessPage
                pendingOwner={pendingOwner}
                successSummary={successSummary}
                emailVerificationSent={emailVerificationSent}
                onNavigate={(next) => {
                  setPortalError(null);
                  setPage(next);
                }}
                onEnterConsole={() => {
                  if (pendingOwner && pendingToken) {
                    void onSessionEstablished(pendingOwner, pendingToken, true);
                  } else if (onReturnToConsole) {
                    onReturnToConsole();
                  }
                }}
                onSignOut={async () => {
                  setPendingOwner(null);
                  setPendingToken(null);
                  await onSignOut();
                  setPage('sign-in');
                }}
              />
            )}
          </div>
        </section>
      </main>
    </div>
  );
}
