import net from 'node:net';
import nodemailer from 'nodemailer';

export function normalizeE164Phone(raw: string): string {
  const cleaned = raw.trim().replace(/[\s\-().]/g, '');
  if (cleaned.startsWith('00')) {
    return `+${cleaned.slice(2)}`;
  }
  return cleaned;
}

export function isValidE164Phone(phone: string): boolean {
  return /^\+[1-9]\d{6,14}$/.test(phone);
}

export function maskEmailAddress(email: string): string {
  const [local, domain] = email.split('@');
  if (!local || !domain) return '***';
  const visible = local.slice(0, Math.min(2, local.length));
  return `${visible}***@${domain}`;
}

function isPrivateOrMetadataHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (lower === 'localhost' || lower === '::1' || lower.endsWith('.local')) {
    return true;
  }
  if (net.isIPv4(lower)) {
    const parts = lower.split('.').map(Number);
    const [a, b] = parts;
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
  }
  if (net.isIPv6(lower)) {
    if (lower === '::1' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80:')) {
      return true;
    }
  }
  return false;
}

export function validateSmsWebhookUrl(rawUrl: string): { valid: true; url: URL } | { valid: false; reason: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { valid: false, reason: 'FREE_SMS_WEBHOOK_URL is not a valid URL.' };
  }
  const allowLocalTest = process.env.NODE_ENV === 'test' || process.env.AGENTVAULT_ALLOW_LOCAL_SMS_WEBHOOK === '1';
  if (parsed.protocol !== 'https:' && !(allowLocalTest && parsed.protocol === 'http:' && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost'))) {
    return { valid: false, reason: 'FREE_SMS_WEBHOOK_URL must use https://.' };
  }
  if (!allowLocalTest && isPrivateOrMetadataHost(parsed.hostname)) {
    return { valid: false, reason: 'FREE_SMS_WEBHOOK_URL cannot point to private or metadata network addresses.' };
  }
  return { valid: true, url: parsed };
}

export function getFreeDeliveryConfig() {
  const smtpHost = process.env.SMTP_HOST?.trim() || '';
  const smtpPort = Number(process.env.SMTP_PORT?.trim() || '465');
  const smtpUser = process.env.SMTP_USER?.trim() || '';
  const smtpPass = process.env.SMTP_PASS?.trim() || '';
  const smtpFrom = process.env.SMTP_FROM?.trim() || smtpUser || 'no-reply@agentvault.local';
  const resendKey = process.env.RESEND_API_KEY?.trim() || '';
  const resendFrom = process.env.RESEND_FROM?.trim() || smtpFrom || 'AgentVault <onboarding@resend.dev>';

  const freeSmsWebhookUrl = process.env.FREE_SMS_WEBHOOK_URL?.trim() || '';
  const freeSmsWebhookToken = process.env.FREE_SMS_WEBHOOK_TOKEN?.trim() || '';
  const textbeltKey = process.env.TEXTBELT_API_KEY?.trim() || '';

  const smtpConfigured = Boolean(smtpHost && smtpUser && smtpPass);
  const resendConfigured = Boolean(resendKey);
  const webhookValid = freeSmsWebhookUrl ? validateSmsWebhookUrl(freeSmsWebhookUrl).valid : false;
  const textbeltConfigured = Boolean(textbeltKey);

  return {
    smtpConfigured,
    smtpHost,
    smtpPort: Number.isFinite(smtpPort) && smtpPort > 0 ? smtpPort : 465,
    smtpUser,
    smtpPass,
    smtpFrom,
    resendConfigured,
    resendKey,
    resendFrom,
    directEmailConfigured: smtpConfigured || resendConfigured,
    freeSmsWebhookUrl,
    freeSmsWebhookToken,
    webhookSmsConfigured: webhookValid,
    textbeltKey,
    textbeltConfigured,
    directFreeSmsConfigured: webhookValid || textbeltConfigured,
  };
}

export async function sendDirectEmailOtp(input: {
  to: string;
  otpCode: string;
  ttlMinutes: number;
  mobileContext?: string | null;
}): Promise<{ ok: true; provider: 'smtp' | 'resend' } | { ok: false; message: string }> {
  const cfg = getFreeDeliveryConfig();
  const subject = `Your AgentVault Verification Code: ${input.otpCode}`;
  const contextLine = input.mobileContext
    ? `Use this one-time code to sign in with your mobile number (${input.mobileContext}).`
    : 'Use this one-time code to sign in to your AgentVault account.';
  const textBody = [
    `Your AgentVault verification code is: ${input.otpCode}`,
    '',
    contextLine,
    `This code expires in ${input.ttlMinutes} minutes and can only be used once.`,
    'If you did not request this code, you can safely ignore this email.',
  ].join('\n');
  const htmlBody = `
    <div style="font-family:system-ui,sans-serif;background:#060a13;color:#e2e8f0;padding:24px;border-radius:8px;max-width:480px;">
      <div style="font-size:12px;letter-spacing:0.06em;text-transform:uppercase;color:#38bdf8;margin-bottom:8px;">AgentVault</div>
      <h2 style="margin:0 0 12px;font-size:18px;color:#f8fafc;">Your Verification Code</h2>
      <p style="margin:0 0 16px;font-size:13px;color:#94a3b8;">${contextLine}</p>
      <div style="font-family:ui-monospace,monospace;font-size:28px;font-weight:700;letter-spacing:0.25em;padding:14px 18px;background:#0a101f;border:1px solid #1e293b;border-radius:6px;text-align:center;color:#38bdf8;">
        ${input.otpCode}
      </div>
      <p style="margin:16px 0 0;font-size:12px;color:#64748b;">Expires in ${input.ttlMinutes} minutes · Single-use code from AgentVault.</p>
    </div>
  `;

  if (cfg.resendConfigured) {
    try {
      const resp = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${cfg.resendKey}`,
        },
        body: JSON.stringify({
          from: cfg.resendFrom,
          to: [input.to],
          subject,
          text: textBody,
          html: htmlBody,
        }),
      });
      if (!resp.ok) {
        const body = await resp.text().catch(() => '');
        return { ok: false, message: `Email delivery failed (${resp.status}): ${body.slice(0, 160)}` };
      }
      return { ok: true, provider: 'resend' };
    } catch (err) {
      return { ok: false, message: err instanceof Error ? err.message : 'Email delivery request failed' };
    }
  }

  if (cfg.smtpConfigured) {
    try {
      const transporter = nodemailer.createTransport({
        host: cfg.smtpHost,
        port: cfg.smtpPort,
        secure: cfg.smtpPort === 465,
        auth: {
          user: cfg.smtpUser,
          pass: cfg.smtpPass,
        },
      });
      await transporter.sendMail({
        from: cfg.smtpFrom,
        to: input.to,
        subject,
        text: textBody,
        html: htmlBody,
      });
      return { ok: true, provider: 'smtp' };
    } catch (err) {
      return { ok: false, message: err instanceof Error ? err.message : 'Email delivery failed' };
    }
  }

  return { ok: false, message: 'Email verification delivery is not available right now.' };
}

export async function sendDirectFreeSmsOtp(input: {
  phone: string;
  otpCode: string;
  ttlMinutes: number;
}): Promise<{ ok: true; provider: 'free_sms_webhook' | 'textbelt' } | { ok: false; message: string }> {
  const cfg = getFreeDeliveryConfig();
  const messageText = `Your AgentVault verification code is ${input.otpCode}. Valid for ${input.ttlMinutes} minutes. Do not share this code.`;

  if (cfg.freeSmsWebhookUrl) {
    const validated = validateSmsWebhookUrl(cfg.freeSmsWebhookUrl);
    if (!validated.valid) {
      return { ok: false, message: validated.reason };
    }
    try {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
      };
      if (cfg.freeSmsWebhookToken) {
        // Supports both TextBee (x-api-key) and generic Bearer webhooks
        headers['x-api-key'] = cfg.freeSmsWebhookToken;
        headers.Authorization = `Bearer ${cfg.freeSmsWebhookToken}`;
      }
      const resp = await fetch(validated.url.toString(), {
        method: 'POST',
        headers,
        body: JSON.stringify({
          to: input.phone,
          recipients: [input.phone],
          message: messageText,
        }),
      });
      if (!resp.ok) {
        const errBody = await resp.text().catch(() => '');
        return {
          ok: false,
          message: `Free SMS gateway webhook error (${resp.status}): ${errBody.slice(0, 160)}`,
        };
      }
      return { ok: true, provider: 'free_sms_webhook' };
    } catch (err) {
      return {
        ok: false,
        message: err instanceof Error ? err.message : 'Unable to reach free SMS gateway webhook',
      };
    }
  }

  if (cfg.textbeltConfigured) {
    try {
      const resp = await fetch('https://textbelt.com/text', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          phone: input.phone,
          message: messageText,
          key: cfg.textbeltKey,
        }),
      });
      const json = (await resp.json().catch(() => ({}))) as { success?: boolean; error?: string };
      if (!resp.ok || !json.success) {
        return {
          ok: false,
          message: json.error || `Textbelt SMS delivery failed (${resp.status}).`,
        };
      }
      return { ok: true, provider: 'textbelt' };
    } catch (err) {
      return {
        ok: false,
        message: err instanceof Error ? err.message : 'Unable to reach Textbelt SMS API',
      };
    }
  }

  return { ok: false, message: 'No free SMS gateway webhook or Textbelt API key is configured.' };
}
