import { useState, type FormEvent } from 'react';
import { ArrowLeft, ArrowRight, KeyRound, Lock, Mail, ShieldAlert, UserPlus } from 'lucide-react';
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
          Use your email and password, a one-time email code, or your Google account.
        </p>
      </div>

      {/* Primary Option 1: Continue with Google */}
      <button
        type="button"
        disabled={googleBusy}
        onClick={() => void onLaunchGoogle()}
        className="w-full min-h-[42px] inline-flex items-center justify-center gap-2.5 px-4 py-2.5 text-xs font-medium rounded-md border border-slate-700 bg-[#070B14] text-slate-100 hover:border-slate-500 hover:bg-[#0D1424] disabled:opacity-60 transition-colors whitespace-nowrap"
      >
        <GoogleLogoIcon />
        <span>{googleBusy ? 'Connecting to Google...' : 'Continue with Google'}</span>
      </button>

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
          className={`px-3 py-2 text-xs font-medium rounded transition-colors whitespace-nowrap ${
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
          className={`px-3 py-2 text-xs font-medium rounded transition-colors whitespace-nowrap ${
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
              <label className="inline-flex items-center gap-2 text-slate-300 cursor-pointer">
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
                className="text-cyan-400 hover:text-cyan-300 font-medium whitespace-nowrap"
              >
                Forgot password?
              </button>
            </div>

            <button
              type="submit"
              disabled={submitting}
              aria-busy={submitting}
              className="w-full min-h-[42px] inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-60 transition-colors ops-focus-glow whitespace-nowrap"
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
          className="inline-flex items-center gap-1.5 text-cyan-300 hover:text-cyan-200 font-medium whitespace-nowrap"
        >
          <UserPlus className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Create an account</span>
        </button>
      </div>
    </div>
  );
}

export function CreateAccountPage({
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
          Set up your private workspace in seconds.
        </p>
      </div>

      <button
        type="button"
        disabled={googleBusy}
        onClick={() => void onLaunchGoogle()}
        className="w-full min-h-[42px] inline-flex items-center justify-center gap-2.5 px-4 py-2.5 text-xs font-medium rounded-md border border-slate-700 bg-[#070B14] text-slate-100 hover:border-slate-500 hover:bg-[#0D1424] disabled:opacity-60 transition-colors whitespace-nowrap"
      >
        <GoogleLogoIcon />
        <span>{googleBusy ? 'Connecting to Google...' : 'Sign up with Google'}</span>
      </button>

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
            placeholder="Jordan Patel"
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
          className="w-full min-h-[42px] inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-60 transition-colors ops-focus-glow whitespace-nowrap"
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
          className="text-cyan-300 hover:text-cyan-200 font-medium inline-flex items-center gap-1 whitespace-nowrap"
        >
          <span>Sign in</span>
          <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}

export function ForgotPasswordPage({
  onNavigate,
}: Pick<CredentialsPageProps, 'capabilities' | 'onNavigate'>) {
  const [email, setEmail] = useState('');
  const [sending, setSending] = useState(false);
  const [cooldown, setCooldown] = useState(0);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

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
          Enter your email address and AgentVault will send password reset instructions if an account exists.
        </p>
      </div>

      {statusMsg && (
        <div role="status" className="px-3.5 py-2.5 rounded-md bg-emerald-950/50 border border-emerald-500/40 text-xs text-emerald-200">
          {statusMsg}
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
          className="w-full min-h-[42px] inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-50 transition-colors whitespace-nowrap"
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
          onClick={() => onNavigate('reset-password')}
          className="text-cyan-300 hover:text-cyan-200"
        >
          Have a reset token?
        </button>
        <button
          type="button"
          onClick={() => onNavigate('account-recovery')}
          className="text-slate-300 hover:text-white"
        >
          Use a recovery code instead
        </button>
      </div>
    </div>
  );
}

export function ResetPasswordPage({
  initialRecoveryToken = '',
  onNavigate,
}: Pick<CredentialsPageProps, 'initialRecoveryToken' | 'onNavigate'>) {
  const [recoveryToken, setRecoveryToken] = useState(initialRecoveryToken);
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const policy = evaluatePasswordStrength(newPassword);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    if (!recoveryToken.trim()) {
      setErrorMsg('Enter the reset token from your email, or use a recovery code.');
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
        recovery_token: recoveryToken.trim(),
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

      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label htmlFor="reset-token" className="block text-xs font-medium text-slate-300 mb-1.5">
            Reset Token
          </label>
          <input
            id="reset-token"
            type="text"
            required
            value={recoveryToken}
            onChange={(e) => setRecoveryToken(e.target.value)}
            placeholder="Paste reset token from your email"
            className="w-full px-3 py-2.5 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100 font-mono placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
          />
        </div>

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
          disabled={submitting}
          aria-busy={submitting}
          className="w-full min-h-[42px] inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-60 transition-colors whitespace-nowrap"
        >
          <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
          <span>{submitting ? 'Updating Password...' : 'Update Password'}</span>
        </button>
      </form>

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
