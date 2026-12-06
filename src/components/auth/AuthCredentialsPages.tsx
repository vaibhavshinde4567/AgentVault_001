import { useState, type FormEvent } from 'react';
import { ArrowLeft, ArrowRight, Check, ChevronDown, Copy, KeyRound, Lock, Mail, ShieldAlert, UserPlus } from 'lucide-react';
import { api, setOwnerToken } from '../../api/client';
import type { AuthCapabilitiesReport, AuthPageId, OwnerProfile } from '../../types/agentvault';
import { evaluatePasswordStrength } from '../../utils/passwordStrength';
import { OtpSignInPanel } from './AuthOtpMfaPages';
import { PasswordFieldGroup } from './PasswordStrengthField';

export function GoogleLogoIcon() {
  return (
    <svg className="w-4 h-4 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
      <path
        fill="#EA4335"
        d="M12 5.04c1.64 0 3.12.56 4.28 1.66l3.2-3.2C17.53 1.69 14.97.6 12 .6 7.42.6 3.47 3.23 1.54 7.06l3.73 2.9C6.15 7.26 8.84 5.04 12 5.04z"
      />
      <path
        fill="#4285F4"
        d="M23.49 12.27c0-.79-.07-1.55-.2-2.27H12v4.51h6.45c-.28 1.49-1.12 2.75-2.38 3.6l3.67 2.85c2.14-1.97 3.75-4.88 3.75-8.69z"
      />
      <path
        fill="#FBBC05"
        d="M5.27 14.04A7.13 7.13 0 0 1 4.9 12c0-.71.13-1.4.37-2.04l-3.73-2.9A11.37 11.37 0 0 0 .6 12c0 1.84.44 3.58 1.24 5.14l3.43-3.1z"
      />
      <path
        fill="#34A853"
        d="M12 23.4c3.24 0 5.96-1.07 7.95-2.91l-3.67-2.85c-1.08.72-2.46 1.15-4.28 1.15-3.16 0-5.85-2.22-6.73-5.15l-3.43 3.1C3.78 20.77 7.6 23.4 12 23.4z"
      />
    </svg>
  );
}

interface CredentialsPageProps {
  capabilities: AuthCapabilitiesReport | null;
  initialSignInTab?: 'password' | 'otp';
  onNavigate: (page: AuthPageId) => void;
  onAuthenticated: (
    owner: OwnerProfile,
    token: string,
    opts?: { mfaRequired?: boolean; summaryMessage?: string; emailVerificationSent?: boolean }
  ) => void;
  onLaunchGoogle: () => Promise<void>;
  googleBusy: boolean;
  initialRecoveryToken?: string;
  initialRecoveryCode?: string;
  initialRecoveryRefreshToken?: string;
}

function GoogleButtonBlock({
  capabilities,
  googleBusy,
  label,
  onLaunchGoogle,
}: {
  capabilities: AuthCapabilitiesReport | null;
  googleBusy: boolean;
  label: string;
  onLaunchGoogle: () => Promise<void>;
}) {
  const [showSetupDetails, setShowSetupDetails] = useState(false);
  const [copiedUri, setCopiedUri] = useState(false);
  const [showRedirectHelp, setShowRedirectHelp] = useState(false);
  const googleCap = capabilities?.methods.google_oauth;
  const configured = googleCap ? googleCap.operational : true;

  if (googleCap && !configured) {
    return (
      <div className="rounded-md border border-slate-800 bg-[#070B14] px-3.5 py-2.5 space-y-2">
        <div className="flex items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 text-slate-400">
            <GoogleLogoIcon />
            <span>Google Sign-In is not configured</span>
          </div>
          <button
            type="button"
            onClick={() => setShowSetupDetails((prev) => !prev)}
            className="inline-flex items-center gap-1 text-[11px] text-slate-300 hover:text-white"
          >
            <span>Details</span>
            <ChevronDown className={`w-3 h-3 transition-transform ${showSetupDetails ? 'rotate-180' : ''}`} aria-hidden="true" />
          </button>
        </div>
        {showSetupDetails && (
          <div className="border-t border-slate-800/80 pt-2 text-[11px] text-slate-400 space-y-1.5">
            <p>{googleCap.reason}</p>
            {googleCap.setup_steps?.map((step, i) => (
              <p key={i} className="text-slate-500">
                {i + 1}. {step}
              </p>
            ))}
          </div>
        )}
      </div>
    );
  }

  const activeRedirectUri =
    capabilities?.google_oauth_mode === 'supabase_oauth'
      ? capabilities?.callback_urls.supabase_oauth_callback
      : capabilities?.callback_urls.app_oauth_callback;

  const copyRedirectUri = () => {
    if (!activeRedirectUri || !navigator.clipboard) return;
    void navigator.clipboard.writeText(activeRedirectUri);
    setCopiedUri(true);
    window.setTimeout(() => setCopiedUri(false), 1800);
  };

  return (
    <div className="space-y-1.5">
      <button
        type="button"
        disabled={googleBusy}
        onClick={() => void onLaunchGoogle()}
        className="w-full min-h-[44px] inline-flex items-center justify-center gap-2.5 px-4 py-2.5 text-xs font-medium rounded-md border border-slate-700 bg-[#070B14] text-slate-100 hover:border-slate-500 hover:bg-[#0D1424] disabled:opacity-60 transition-colors whitespace-nowrap"
      >
        <GoogleLogoIcon />
        <span>{googleBusy ? 'Connecting to Google...' : label}</span>
      </button>
      {activeRedirectUri && (
        <div className="flex flex-col items-end">
          <button
            type="button"
            onClick={() => setShowRedirectHelp((prev) => !prev)}
            className="text-[11px] text-slate-500 hover:text-slate-300 transition-colors"
          >
            {showRedirectHelp ? 'Hide Google redirect URI' : 'Need Authorized Redirect URI?'}
          </button>
          {showRedirectHelp && (
            <div className="mt-1.5 w-full rounded-md border border-slate-800 bg-[#070B14] p-2.5 text-[11px] text-slate-400 space-y-1.5">
              <p>
                Add this exact Authorized Redirect URI in Google Cloud Console for your OAuth Client ID to prevent <code className="text-slate-200">redirect_uri_mismatch</code>:
              </p>
              <div className="flex items-center justify-between gap-2 rounded bg-[#0A101F] border border-slate-800 px-2 py-1.5">
                <code className="text-[10px] font-mono text-cyan-300 break-all">{activeRedirectUri}</code>
                <button
                  type="button"
                  onClick={copyRedirectUri}
                  aria-label="Copy Google Redirect URI"
                  className="shrink-0 inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-700 text-[10px] text-slate-200 hover:border-cyan-500/50"
                >
                  {copiedUri ? <Check className="w-3 h-3 text-emerald-400" aria-hidden="true" /> : <Copy className="w-3 h-3" aria-hidden="true" />}
                  <span>{copiedUri ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function SignInPage({
  capabilities,
  initialSignInTab = 'password',
  onNavigate,
  onAuthenticated,
  onLaunchGoogle,
  googleBusy,
}: CredentialsPageProps) {
  const [loginTab, setLoginTab] = useState<'password' | 'otp'>(initialSignInTab);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handlePasswordSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSubmitting(true);
    try {
      const res = await api.login(email.trim(), password, rememberMe);
      setOwnerToken(res.access_token);
      onAuthenticated(res.owner, res.access_token, {
        mfaRequired: Boolean(res.mfa_required),
        summaryMessage: res.mfa_required
          ? 'Enter your 6-digit authenticator code to finish signing in.'
          : `Welcome back, ${res.owner.display_name}.`,
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to sign in. Check your email and password.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold tracking-tight text-slate-100">Sign in to AgentVault</h2>
        <p className="text-xs text-slate-400 mt-1">
          Use your email and password, a one-time email code, or Google when enabled.
        </p>
      </div>

      <GoogleButtonBlock
        capabilities={capabilities}
        googleBusy={googleBusy}
        label="Continue with Google"
        onLaunchGoogle={onLaunchGoogle}
      />

      <div className="relative flex items-center py-0.5">
        <div className="flex-grow border-t border-slate-800" />
        <span className="shrink-0 px-3 text-[11px] text-slate-500">or sign in with</span>
        <div className="flex-grow border-t border-slate-800" />
      </div>

      {/* Segmented Login Method Toggle: Password vs Email OTP */}
      <div
        role="tablist"
        aria-label="Sign-in method"
        className="grid grid-cols-2 gap-1 p-1 rounded-md bg-[#070B14] border border-slate-800"
      >
        <button
          type="button"
          role="tab"
          aria-selected={loginTab === 'password'}
          onClick={() => {
            setErrorMsg(null);
            setLoginTab('password');
          }}
          className={`min-h-[40px] px-3 py-2 text-xs font-medium rounded transition-colors whitespace-nowrap ${
            loginTab === 'password'
              ? 'bg-blue-600/25 text-cyan-200 border border-cyan-500/40'
              : 'text-slate-400 hover:text-slate-200 border border-transparent'
          }`}
        >
          Email &amp; Password
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={loginTab === 'otp'}
          onClick={() => {
            setErrorMsg(null);
            setLoginTab('otp');
          }}
          className={`min-h-[40px] px-3 py-2 text-xs font-medium rounded transition-colors whitespace-nowrap ${
            loginTab === 'otp'
              ? 'bg-blue-600/25 text-cyan-200 border border-cyan-500/40'
              : 'text-slate-400 hover:text-slate-200 border border-transparent'
          }`}
        >
          Email OTP
        </button>
      </div>

      {loginTab === 'password' ? (
        <div className="space-y-4">
          {errorMsg && (
            <div
              role="alert"
              className="px-3.5 py-2.5 rounded-md bg-rose-950/60 border border-rose-500/40 text-xs text-rose-200 flex items-start gap-2"
            >
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" aria-hidden="true" />
              <span>{errorMsg}</span>
            </div>
          )}

          <form onSubmit={handlePasswordSubmit} className="space-y-4">
            <div>
              <label htmlFor="signin-email" className="block text-xs font-medium text-slate-300 mb-1.5">
                Email Address
              </label>
              <input
                id="signin-email"
                type="email"
                required
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="name@company.com"
                className="w-full px-3 py-2.5 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
              />
            </div>

            <PasswordFieldGroup
              id="signin-password"
              label="Password"
              value={password}
              onChange={setPassword}
              autoComplete="current-password"
            />

            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <label className="inline-flex items-center gap-2 text-slate-300 cursor-pointer min-h-[36px]">
                <input
                  type="checkbox"
                  checked={rememberMe}
                  onChange={(e) => setRememberMe(e.target.checked)}
                  className="rounded border-slate-600 bg-[#070B14] text-cyan-500"
                />
                <span>Keep me signed in</span>
              </label>
              <button
                type="button"
                onClick={() => onNavigate('forgot-password')}
                className="min-h-[36px] text-cyan-400 hover:text-cyan-300 font-medium whitespace-nowrap"
              >
                Forgot password?
              </button>
            </div>

            <button
              type="submit"
              disabled={submitting}
              aria-busy={submitting}
              className="w-full min-h-[44px] inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-60 transition-colors ops-focus-glow whitespace-nowrap"
            >
              <Lock className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{submitting ? 'Signing In...' : 'Sign In'}</span>
            </button>
          </form>
        </div>
      ) : (
        <OtpSignInPanel
          capabilities={capabilities}
          onAuthenticated={onAuthenticated}
        />
      )}

      <div className="border-t border-slate-800 pt-4 flex items-center justify-between gap-2 text-xs">
        <span className="text-slate-400">New to AgentVault?</span>
        <button
          type="button"
          onClick={() => onNavigate('create-account')}
          className="min-h-[36px] inline-flex items-center gap-1.5 text-cyan-300 hover:text-cyan-200 font-medium whitespace-nowrap"
        >
          <UserPlus className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Create an account</span>
        </button>
      </div>
    </div>
  );
}

export function CreateAccountPage({
  capabilities,
  onNavigate,
  onAuthenticated,
  onLaunchGoogle,
  googleBusy,
}: CredentialsPageProps) {
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const policy = evaluatePasswordStrength(password);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (!policy.valid) {
      setErrorMsg(`Password must include: ${policy.errors.join(', ')}.`);
      return;
    }
    if (password !== confirmPassword) {
      setErrorMsg('Password and confirmation do not match.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await api.registerOwner(email.trim(), displayName.trim(), password, {
        remember_me: rememberMe,
      });
      setOwnerToken(res.access_token);
      onAuthenticated(res.owner, res.access_token, {
        mfaRequired: false,
        emailVerificationSent: res.email_verification_sent,
        summaryMessage: res.email_verification_sent
          ? 'Your AgentVault account is created. Check your inbox for a verification link.'
          : 'Your AgentVault account and private workspace are ready.',
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to create account');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold tracking-tight text-slate-100">Create your AgentVault account</h2>
        <p className="text-xs text-slate-400 mt-1">
          Set up your private vault and workspace in seconds.
        </p>
      </div>

      <GoogleButtonBlock
        capabilities={capabilities}
        googleBusy={googleBusy}
        label="Sign up with Google"
        onLaunchGoogle={onLaunchGoogle}
      />

      <div className="relative flex items-center py-0.5">
        <div className="flex-grow border-t border-slate-800" />
        <span className="shrink-0 px-3 text-[11px] text-slate-500">or create with email</span>
        <div className="flex-grow border-t border-slate-800" />
      </div>

      {errorMsg && (
        <div role="alert" className="px-3.5 py-2.5 rounded-md bg-rose-950/60 border border-rose-500/40 text-xs text-rose-200">
          {errorMsg}
        </div>
      )}

      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label htmlFor="reg-display-name" className="block text-xs font-medium text-slate-300 mb-1.5">
            Full Name
          </label>
          <input
            id="reg-display-name"
            type="text"
            required
            minLength={2}
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            placeholder="Maya Lin"
            className="w-full px-3 py-2.5 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
          />
        </div>

        <div>
          <label htmlFor="reg-work-email" className="block text-xs font-medium text-slate-300 mb-1.5">
            Email Address
          </label>
          <input
            id="reg-work-email"
            type="email"
            required
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="name@company.com"
            className="w-full px-3 py-2.5 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
          />
        </div>

        <PasswordFieldGroup
          id="reg-password"
          label="Password"
          value={password}
          onChange={setPassword}
          autoComplete="new-password"
          showStrength
          confirmValue={confirmPassword}
          onConfirmChange={setConfirmPassword}
        />

        <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
          <input
            type="checkbox"
            checked={rememberMe}
            onChange={(e) => setRememberMe(e.target.checked)}
            className="rounded border-slate-600 bg-[#070B14] text-cyan-500"
          />
          <span>Keep me signed in on this device</span>
        </label>

        <button
          type="submit"
          disabled={submitting}
          aria-busy={submitting}
          className="w-full min-h-[44px] inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-60 transition-colors ops-focus-glow whitespace-nowrap"
        >
          <UserPlus className="w-3.5 h-3.5" aria-hidden="true" />
          <span>{submitting ? 'Creating Account...' : 'Create Account'}</span>
        </button>
      </form>

      <div className="border-t border-slate-800 pt-4 flex items-center justify-between text-xs">
        <span className="text-slate-400">Already have an account?</span>
        <button
          type="button"
          onClick={() => onNavigate('sign-in')}
          className="min-h-[36px] text-cyan-300 hover:text-cyan-200 font-medium inline-flex items-center gap-1 whitespace-nowrap"
        >
          <span>Sign in</span>
          <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}

export function ForgotPasswordPage({
  capabilities,
  onNavigate,
}: Pick<CredentialsPageProps, 'capabilities' | 'onNavigate'>) {
  const [email, setEmail] = useState('');
  const [sending, setSending] = useState(false);
  const [cooldown, setCooldown] = useState(0);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const devSinkActive = capabilities?.free_otp?.email_delivery_engine === 'dev_mailbox';

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    setSending(true);
    try {
      const res = await api.forgotPassword(email.trim());
      setStatusMsg(res.message);
      setCooldown(res.cooldown_seconds || 60);
      const timer = window.setInterval(() => {
        setCooldown((prev) => {
          if (prev <= 1) {
            window.clearInterval(timer);
            return 0;
          }
          return prev - 1;
        });
      }, 1000);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to send reset instructions right now.');
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <button
          type="button"
          onClick={() => onNavigate('sign-in')}
          className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-slate-200 mb-3"
        >
          <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Back to Sign In</span>
        </button>
        <h2 className="text-xl font-semibold tracking-tight text-slate-100">Reset your password</h2>
        <p className="text-xs text-slate-400 mt-1">
          Enter your email address and we will send a single-use reset link if an account exists.
        </p>
      </div>

      {statusMsg && (
        <div role="status" className="px-3.5 py-2.5 rounded-md bg-emerald-950/50 border border-emerald-500/40 text-xs text-emerald-200 space-y-1.5">
          <div>{statusMsg}</div>
          {devSinkActive && (
            <div className="text-[11px] text-emerald-300/90">
              Local dev mode active: inspect the generated link via <span className="font-mono">/v1/dev/mailbox</span>.
            </div>
          )}
        </div>
      )}
      {errorMsg && (
        <div role="alert" className="px-3.5 py-2.5 rounded-md bg-rose-950/60 border border-rose-500/40 text-xs text-rose-200">
          {errorMsg}
        </div>
      )}

      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label htmlFor="forgot-email" className="block text-xs font-medium text-slate-300 mb-1.5">
            Email Address
          </label>
          <input
            id="forgot-email"
            type="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="name@company.com"
            className="w-full px-3 py-2.5 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
          />
        </div>

        <button
          type="submit"
          disabled={sending || cooldown > 0}
          aria-busy={sending}
          className="w-full min-h-[44px] inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-50 transition-colors whitespace-nowrap"
        >
          <Mail className="w-3.5 h-3.5" aria-hidden="true" />
          <span>
            {sending
              ? 'Sending Instructions...'
              : cooldown > 0
                ? `Resend in ${cooldown}s`
                : 'Send Reset Link'}
          </span>
        </button>
      </form>

      <div className="border-t border-slate-800 pt-4 flex flex-wrap items-center justify-between gap-2 text-xs">
        <button
          type="button"
          onClick={() => onNavigate('sign-in')}
          className="text-slate-400 hover:text-slate-200"
        >
          Back to Sign In
        </button>
        <button
          type="button"
          onClick={() => onNavigate('account-recovery')}
          className="text-cyan-300 hover:text-cyan-200"
        >
          Use a recovery code instead
        </button>
      </div>
    </div>
  );
}

export function ResetPasswordPage({
  initialRecoveryToken = '',
  initialRecoveryCode = '',
  initialRecoveryRefreshToken = '',
  onNavigate,
}: Pick<
  CredentialsPageProps,
  'initialRecoveryToken' | 'initialRecoveryCode' | 'initialRecoveryRefreshToken' | 'onNavigate'
>) {
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const hasValidLinkCredential = Boolean(initialRecoveryToken.trim() || initialRecoveryCode.trim());
  const policy = evaluatePasswordStrength(newPassword);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    if (!hasValidLinkCredential) {
      setErrorMsg('Your password reset link is missing or expired. Request a new reset link.');
      return;
    }
    if (!policy.valid) {
      setErrorMsg(`Password must include: ${policy.errors.join(', ')}.`);
      return;
    }
    if (newPassword !== confirmPassword) {
      setErrorMsg('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.resetPassword({
        recovery_token: initialRecoveryToken.trim() || undefined,
        code: initialRecoveryCode.trim() || undefined,
        recovery_refresh_token: initialRecoveryRefreshToken.trim() || undefined,
        new_password: newPassword,
      });
      setStatusMsg(res.message);
      setNewPassword('');
      setConfirmPassword('');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to reset password');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <button
          type="button"
          onClick={() => onNavigate('sign-in')}
          className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-slate-200 mb-3"
        >
          <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Back to Sign In</span>
        </button>
        <h2 className="text-xl font-semibold tracking-tight text-slate-100">Choose a new password</h2>
        <p className="text-xs text-slate-400 mt-1">
          Set a new password for your AgentVault account. Existing sessions will be signed out.
        </p>
      </div>

      {statusMsg && (
        <div role="status" className="px-3.5 py-2.5 rounded-md bg-emerald-950/50 border border-emerald-500/40 text-xs text-emerald-200 space-y-2">
          <div>{statusMsg}</div>
          <button
            type="button"
            onClick={() => onNavigate('sign-in')}
            className="text-cyan-300 underline font-medium"
          >
            Sign in with your new password
          </button>
        </div>
      )}
      {errorMsg && (
        <div role="alert" className="px-3.5 py-2.5 rounded-md bg-rose-950/60 border border-rose-500/40 text-xs text-rose-200">
          {errorMsg}
        </div>
      )}

      {!hasValidLinkCredential && !statusMsg ? (
        <div className="rounded-md border border-amber-500/35 bg-amber-950/30 p-4 space-y-3 text-xs">
          <p className="text-amber-200">
            This password reset page needs an active reset link from your email. Request a fresh link or use an MFA recovery code.
          </p>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => onNavigate('forgot-password')}
              className="min-h-[40px] px-3.5 py-2 rounded-md bg-blue-600 text-white font-semibold hover:bg-blue-500"
            >
              Request Reset Link
            </button>
            <button
              type="button"
              onClick={() => onNavigate('account-recovery')}
              className="min-h-[40px] px-3.5 py-2 rounded-md border border-slate-700 bg-[#070B14] text-slate-200 hover:border-slate-500"
            >
              Use Recovery Code
            </button>
          </div>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="space-y-4">
          <PasswordFieldGroup
            id="reset-new-password"
            label="New Password"
            value={newPassword}
            onChange={setNewPassword}
            autoComplete="new-password"
            showStrength
            confirmValue={confirmPassword}
            onConfirmChange={setConfirmPassword}
          />

          <button
            type="submit"
            disabled={submitting || Boolean(statusMsg)}
            aria-busy={submitting}
            className="w-full min-h-[44px] inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-60 transition-colors whitespace-nowrap"
          >
            <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{submitting ? 'Updating Password...' : 'Update Password'}</span>
          </button>
        </form>
      )}

      <div className="border-t border-slate-800 pt-4 flex items-center justify-between text-xs">
        <button
          type="button"
          onClick={() => onNavigate('account-recovery')}
          className="text-cyan-300 hover:text-cyan-200"
        >
          Use a recovery code instead
        </button>
        <button
          type="button"
          onClick={() => onNavigate('sign-in')}
          className="text-slate-300 hover:text-white"
        >
          Sign in
        </button>
      </div>
    </div>
  );
}
