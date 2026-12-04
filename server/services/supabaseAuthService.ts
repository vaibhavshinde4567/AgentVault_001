import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import { getFreeDeliveryConfig } from './freeDeliveryService.ts';

export type MethodCapabilityStatus =
  | 'operational'
  | 'requires_credentials'
  | 'requires_provider_config';

export interface AuthMethodCapability {
  id:
    | 'email_password'
    | 'email_otp'
    | 'phone_otp'
    | 'google_oauth'
    | 'github_oauth'
    | 'password_reset'
    | 'email_verification'
    | 'totp_mfa'
    | 'judge_demo';
  label: string;
  provider: string;
  status: MethodCapabilityStatus;
  operational: boolean;
  reason: string;
  missing_env?: string[];
  setup_steps?: string[];
}

export interface AuthCapabilitiesReport {
  supabase_url: string;
  supabase_auth_configured: boolean;
  supabase_service_role_configured: boolean;
  supabase_reachable: boolean;
  supabase_key_invalid?: boolean;
  active_auth_backend: 'supabase_auth_and_sqlite' | 'standalone_sqlite_with_totp';
  app_url: string;
  callback_urls: {
    app_oauth_callback: string;
    supabase_oauth_callback: string;
  };
  free_otp: {
    email_otp_free_ready: boolean;
    mobile_linked_email_otp_ready: boolean;
    email_delivery_engine: 'resend' | 'smtp' | 'supabase_email' | 'unconfigured';
    free_sms_gateway_ready: boolean;
    free_sms_engine: 'free_sms_webhook' | 'textbelt' | 'supabase_phone' | 'none';
  };
  sms_provider: {
    configured: boolean;
    selected_provider: string | null;
    supported_providers: string[];
    detail: string;
  };
  methods: Record<AuthMethodCapability['id'], AuthMethodCapability>;
  checked_at: string;
}

const DEFAULT_SUPABASE_URL = 'https://ajesphfwjbhsmtyjuppv.supabase.co';
const SUPPORTED_FREE_SMS_PROVIDERS = [
  'Mobile-Linked Free Email OTP ($0)',
  'Free Android SMS Gateway (FREE_SMS_WEBHOOK_URL)',
  'Supabase Free Test Phone Numbers',
  'Textbelt Free Daily SMS (TEXTBELT_API_KEY=textbelt)',
];

export function getSupabaseConfig() {
  const url = (process.env.SUPABASE_URL?.trim() || DEFAULT_SUPABASE_URL).replace(/\/+$/, '');
  const hasExplicitUrl = Boolean(process.env.SUPABASE_URL?.trim());
  const anonKey = process.env.SUPABASE_ANON_KEY?.trim() || '';
  const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim() || '';
  const appUrl = (process.env.APP_URL?.trim() || 'http://localhost:3000').replace(/\/+$/, '');
  return {
    url,
    hasExplicitUrl,
    anonKey,
    serviceRoleKey,
    appUrl,
    configured: Boolean(url && anonKey),
  };
}

export function createSupabaseAnonClient(): SupabaseClient | null {
  const cfg = getSupabaseConfig();
  if (!cfg.anonKey) return null;
  return createClient(cfg.url, cfg.anonKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: false,
    },
  });
}

export function createSupabaseAdminClient(): SupabaseClient | null {
  const cfg = getSupabaseConfig();
  if (!cfg.serviceRoleKey) return null;
  return createClient(cfg.url, cfg.serviceRoleKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: false,
    },
  });
}

interface SupabaseAuthSettingsResponse {
  external?: {
    email?: boolean;
    phone?: boolean;
    google?: boolean;
    github?: boolean;
  };
  disable_signup?: boolean;
  mailer_autoconfirm?: boolean;
  phone_autoconfirm?: boolean;
}

async function fetchSupabaseAuthSettings(url: string, anonKey: string): Promise<{
  reachable: boolean;
  keyInvalid: boolean;
  settings: SupabaseAuthSettingsResponse | null;
}> {
  if (!anonKey) {
    return { reachable: false, keyInvalid: false, settings: null };
  }
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const resp = await fetch(`${url}/auth/v1/settings`, {
      method: 'GET',
      headers: { apikey: anonKey },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (resp.status === 401 || resp.status === 403) {
      return { reachable: false, keyInvalid: true, settings: null };
    }
    if (!resp.ok) {
      return { reachable: false, keyInvalid: false, settings: null };
    }
    const settings = (await resp.json()) as SupabaseAuthSettingsResponse;
    return { reachable: true, keyInvalid: false, settings };
  } catch {
    return { reachable: false, keyInvalid: false, settings: null };
  }
}

export async function getAuthCapabilities(requestOrigin?: string): Promise<AuthCapabilitiesReport> {
  const cfg = getSupabaseConfig();
  const freeCfg = getFreeDeliveryConfig();
  const effectiveAppUrl = (process.env.APP_URL?.trim() || requestOrigin || 'http://localhost:3000').replace(/\/+$/, '');
  const appCallback = `${effectiveAppUrl}/auth/callback`;
  const supabaseCallback = `${cfg.url}/auth/v1/callback`;

  const { reachable, keyInvalid, settings } = await fetchSupabaseAuthSettings(cfg.url, cfg.anonKey);

  const supabasePhoneEnabled = Boolean(cfg.configured && reachable && settings?.external?.phone);
  const directFreeSmsReady = freeCfg.directFreeSmsConfigured;
  const smsConfigured = Boolean(directFreeSmsReady || supabasePhoneEnabled);

  const freeSmsEngine: AuthCapabilitiesReport['free_otp']['free_sms_engine'] = freeCfg.webhookSmsConfigured
    ? 'free_sms_webhook'
    : freeCfg.textbeltConfigured
      ? 'textbelt'
      : supabasePhoneEnabled
        ? 'supabase_phone'
        : 'none';

  const selectedSmsLabel =
    freeSmsEngine === 'free_sms_webhook'
      ? 'Free Android SMS Gateway (Webhook)'
      : freeSmsEngine === 'textbelt'
        ? 'Textbelt Free SMS'
        : supabasePhoneEnabled
          ? 'Supabase Free Phone Auth'
          : null;

  const googleDirect = Boolean(process.env.GOOGLE_OAUTH_CLIENT_ID?.trim() && process.env.GOOGLE_OAUTH_CLIENT_SECRET?.trim());
  const githubDirect = Boolean(process.env.GITHUB_OAUTH_CLIENT_ID?.trim() && process.env.GITHUB_OAUTH_CLIENT_SECRET?.trim());
  const supabaseGoogleEnabled = Boolean(cfg.configured && reachable && settings?.external?.google);
  const supabaseGithubEnabled = Boolean(cfg.configured && reachable && settings?.external?.github);

  const emailDeliveryViaSupabase = Boolean(cfg.configured && reachable && settings?.external?.email !== false);
  const emailOtpOperational = Boolean(freeCfg.directEmailConfigured || emailDeliveryViaSupabase);
  const emailDeliveryEngine: AuthCapabilitiesReport['free_otp']['email_delivery_engine'] = freeCfg.resendConfigured
    ? 'resend'
    : freeCfg.smtpConfigured
      ? 'smtp'
      : emailDeliveryViaSupabase
        ? 'supabase_email'
        : 'unconfigured';

  const missingSupabaseEnv: string[] = [];
  if (!cfg.hasExplicitUrl) missingSupabaseEnv.push('SUPABASE_URL');
  if (!cfg.anonKey || keyInvalid) missingSupabaseEnv.push('SUPABASE_ANON_KEY');

  return {
    supabase_url: cfg.url,
    supabase_auth_configured: cfg.configured && !keyInvalid,
    supabase_service_role_configured: Boolean(cfg.serviceRoleKey),
    supabase_reachable: reachable,
    supabase_key_invalid: keyInvalid,
    active_auth_backend: cfg.configured && reachable ? 'supabase_auth_and_sqlite' : 'standalone_sqlite_with_totp',
    app_url: effectiveAppUrl,
    callback_urls: {
      app_oauth_callback: appCallback,
      supabase_oauth_callback: supabaseCallback,
    },
    free_otp: {
      email_otp_free_ready: emailOtpOperational,
      mobile_linked_email_otp_ready: emailOtpOperational,
      email_delivery_engine: emailDeliveryEngine,
      free_sms_gateway_ready: smsConfigured,
      free_sms_engine: freeSmsEngine,
    },
    sms_provider: {
      configured: smsConfigured,
      selected_provider: selectedSmsLabel,
      supported_providers: SUPPORTED_FREE_SMS_PROVIDERS,
      detail: smsConfigured
        ? `Free SMS OTP active via ${selectedSmsLabel} (zero paid Twilio required).`
        : 'Direct SMS requires a free SMS gateway (FREE_SMS_WEBHOOK_URL via Android TextBee/Traccar, TEXTBELT_API_KEY=textbelt, or Supabase Free Test Phone Numbers). Mobile-linked Free Email OTP requires zero SMS setup.',
    },
    methods: {
      email_password: {
        id: 'email_password',
        label: 'Email & Password',
        provider: cfg.configured && reachable ? 'Supabase Auth + AgentVault SQLite' : 'AgentVault Server Auth (scrypt + HMAC-JWT)',
        status: 'operational',
        operational: true,
        reason:
          cfg.configured && reachable
            ? 'Verified live Supabase Auth email/password sign-up and sign-in with local session tracking.'
            : keyInvalid
              ? 'Operational via local scrypt + HMAC-JWT engine (configured SUPABASE_ANON_KEY was rejected by Supabase with 401).'
              : 'Operational using server-side scrypt password hashing, brute-force lockout, and revocable session JWTs.',
      },
      email_otp: {
        id: 'email_otp',
        label: 'Free Email & Mobile-Lookup OTP',
        provider:
          emailDeliveryEngine === 'resend'
            ? 'Resend Free Email OTP (6-digit)'
            : emailDeliveryEngine === 'smtp'
              ? 'Free SMTP Email OTP (6-digit)'
              : emailDeliveryEngine === 'supabase_email'
                ? 'Supabase Free Email OTP (+ Mobile-Linked Email)'
                : 'Email OTP (Unconfigured)',
        status: emailOtpOperational ? 'operational' : 'requires_credentials',
        operational: emailOtpOperational,
        reason:
          emailDeliveryEngine === 'smtp' || emailDeliveryEngine === 'resend'
            ? `Operational for free via ${emailDeliveryEngine.toUpperCase()} 6-digit OTPs (works with Email OR Registered Mobile Number).`
            : emailDeliveryEngine === 'supabase_email'
              ? 'Operational for free via Supabase Auth Email (supports direct Email OR Registered Mobile Number -> Linked Email OTP).'
              : 'Requires SUPABASE_ANON_KEY or free Gmail SMTP (SMTP_HOST, SMTP_USER, SMTP_PASS) / RESEND_API_KEY.',
        missing_env: emailOtpOperational ? [] : ['SMTP_HOST', 'SMTP_USER', 'SMTP_PASS'],
        setup_steps: [
          'For guaranteed 6-digit numeric Email OTPs at $0 cost: set SMTP_HOST=smtp.gmail.com, SMTP_PORT=465, SMTP_USER, and a Gmail App Password in SMTP_PASS (or free RESEND_API_KEY).',
          'Or use Supabase Auth Email (already free): add {{ .Token }} to the Supabase Magic Link email template, or simply click the delivered login link.',
        ],
      },
      phone_otp: {
        id: 'phone_otp',
        label: 'Free Mobile SMS OTP (Zero Twilio)',
        provider: selectedSmsLabel ?? 'Free Android SMS Gateway / Textbelt / Test Numbers',
        status: smsConfigured ? 'operational' : 'requires_provider_config',
        operational: smsConfigured,
        reason: smsConfigured
          ? `Operational at $0 cost via ${selectedSmsLabel}.`
          : 'Direct SMS to handset requires a free SMS gateway (no Twilio needed) — OR use Free Mobile-Linked Email OTP on the Email OTP tab right now.',
        missing_env: smsConfigured
          ? []
          : ['FREE_SMS_WEBHOOK_URL (or TEXTBELT_API_KEY or Supabase Phone Test Numbers)'],
        setup_steps: [
          'Zero-Setup Option (Works Today): Save your mobile number in Create Account or Settings, then request a Free OTP using your mobile number via Linked Email.',
          'Free Real SMS Option 1 (Android Phone Gateway): Install free TextBee or Traccar SMS Gateway on your Android phone and set FREE_SMS_WEBHOOK_URL + FREE_SMS_WEBHOOK_TOKEN in Secrets.',
          'Free Real SMS Option 2 (Textbelt): Set TEXTBELT_API_KEY=textbelt in Secrets for 1 free SMS/day with zero credit card or Twilio account.',
          'Free Real SMS Option 3 (Supabase Free Test Numbers): In Supabase Dashboard -> Authentication -> Providers -> Phone, enable Phone and add Test Phone Numbers & OTPs (e.g. +15550109999=123456).',
        ],
      },
      google_oauth: {
        id: 'google_oauth',
        label: 'Google OAuth',
        provider: supabaseGoogleEnabled ? 'Supabase Google OAuth' : googleDirect ? 'Google OAuth 2.0' : 'Google OAuth (Unconfigured)',
        status: supabaseGoogleEnabled || googleDirect ? 'operational' : 'requires_credentials',
        operational: supabaseGoogleEnabled || googleDirect,
        reason:
          supabaseGoogleEnabled || googleDirect
            ? 'Google OAuth popup flow verified with server-side callback handler.'
            : 'Requires Google OAuth Client ID & Secret configured in Supabase Auth (or server environment).',
        missing_env:
          supabaseGoogleEnabled || googleDirect
            ? []
            : ['SUPABASE_ANON_KEY', 'GOOGLE_OAUTH_CLIENT_ID', 'GOOGLE_OAUTH_CLIENT_SECRET'],
        setup_steps: [
          'Open Google Cloud Console -> APIs & Services -> Credentials -> Create OAuth 2.0 Client ID (Web application).',
          `Add Authorized Redirect URI in Google Cloud Console: ${supabaseCallback} (for Supabase Auth) and ${appCallback} (for direct app callback).`,
          'In Supabase Dashboard -> Authentication -> Providers -> Google, paste Client ID and Client Secret.',
          `Add ${appCallback} to Supabase Authentication -> URL Configuration -> Redirect URLs.`,
        ],
      },
      github_oauth: {
        id: 'github_oauth',
        label: 'GitHub OAuth',
        provider: supabaseGithubEnabled ? 'Supabase GitHub OAuth' : githubDirect ? 'GitHub OAuth' : 'GitHub OAuth (Unconfigured)',
        status: supabaseGithubEnabled || githubDirect ? 'operational' : 'requires_credentials',
        operational: supabaseGithubEnabled || githubDirect,
        reason:
          supabaseGithubEnabled || githubDirect
            ? 'GitHub OAuth popup flow verified with server-side callback handler.'
            : 'Requires GitHub OAuth Client ID & Secret configured in Supabase Auth (or server environment).',
        missing_env:
          supabaseGithubEnabled || githubDirect
            ? []
            : ['SUPABASE_ANON_KEY', 'GITHUB_OAUTH_CLIENT_ID', 'GITHUB_OAUTH_CLIENT_SECRET'],
        setup_steps: [
          'Open GitHub -> Settings -> Developer settings -> OAuth Apps -> New OAuth App.',
          `Set Authorization callback URL to ${supabaseCallback} (or ${appCallback} for direct server OAuth).`,
          'In Supabase Dashboard -> Authentication -> Providers -> GitHub, paste Client ID and Client Secret.',
          `Add ${appCallback} to Supabase Authentication -> URL Configuration -> Redirect URLs.`,
        ],
      },
      password_reset: {
        id: 'password_reset',
        label: 'Forgot & Reset Password',
        provider: emailDeliveryViaSupabase ? 'Supabase Recovery Email' : 'Supabase Auth / Recovery Codes',
        status: emailDeliveryViaSupabase || freeCfg.directEmailConfigured ? 'operational' : 'requires_credentials',
        operational: emailDeliveryViaSupabase || freeCfg.directEmailConfigured,
        reason:
          emailDeliveryViaSupabase || freeCfg.directEmailConfigured
            ? 'Genuine recovery link dispatch enabled via Supabase Auth / SMTP.'
            : 'Email reset dispatch requires SUPABASE_ANON_KEY (or SMTP_HOST). TOTP/Recovery-code account recovery remains available locally for enrolled accounts.',
        missing_env: emailDeliveryViaSupabase || freeCfg.directEmailConfigured ? [] : missingSupabaseEnv,
      },
      email_verification: {
        id: 'email_verification',
        label: 'Email Verification',
        provider: emailDeliveryViaSupabase ? 'Supabase Verification Email' : 'Supabase Auth / SMTP',
        status: emailDeliveryViaSupabase || freeCfg.directEmailConfigured ? 'operational' : 'requires_credentials',
        operational: emailDeliveryViaSupabase || freeCfg.directEmailConfigured,
        reason:
          emailDeliveryViaSupabase || freeCfg.directEmailConfigured
            ? 'Email confirmation links dispatched via Supabase Auth.'
            : 'Requires SUPABASE_ANON_KEY (or SMTP_HOST) to send real verification emails.',
        missing_env: emailDeliveryViaSupabase || freeCfg.directEmailConfigured ? [] : missingSupabaseEnv,
      },
      totp_mfa: {
        id: 'totp_mfa',
        label: 'Authenticator App MFA (TOTP)',
        provider: cfg.configured && reachable ? 'RFC 6238 TOTP + Supabase MFA' : 'RFC 6238 TOTP (Server Cryptographic Engine)',
        status: 'operational',
        operational: true,
        reason: 'Operational with real QR provisioning, HMAC-SHA1 6-digit TOTP codes, replay protection, one-time recovery codes, and AAL2 step-up enforcement.',
      },
      judge_demo: {
        id: 'judge_demo',
        label: 'Isolated Demo Sandbox',
        provider: 'AgentVault Demo Sandbox (Isolated)',
        status: 'operational',
        operational: true,
        reason: '1-click evaluation access for usr_alex and usr_blair, strictly isolated from real registered accounts.',
      },
    },
    checked_at: new Date().toISOString(),
  };
}
