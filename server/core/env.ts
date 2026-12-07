const KNOWN_PLACEHOLDER_PATTERNS = [
  /^MY_GEMINI_API_KEY$/i,
  /^MY_APP_URL$/i,
  /^REPLACE_WITH_/i,
  /^YOUR_SUPABASE_/i,
  /^YOUR_GOOGLE_/i,
  /^YOUR_GEMINI_/i,
  /^CHANGEME$/i,
];

const KNOWN_AGENTVAULT_ENV_VARS = new Set(['AGENTVAULT_SECRET', 'AGENTVAULT_SQLITE_PATH']);

export function isPlaceholderEnvValue(raw: string | undefined | null): boolean {
  if (!raw) return false;
  const trimmed = raw.trim().replace(/^["']|["']$/g, '');
  if (!trimmed) return false;
  return KNOWN_PLACEHOLDER_PATTERNS.some((re) => re.test(trimmed));
}

export function getCleanEnv(name: string): string {
  const raw = process.env[name];
  if (!raw) return '';
  const trimmed = raw.trim().replace(/^["']|["']$/g, '');
  if (!trimmed || isPlaceholderEnvValue(trimmed)) {
    return '';
  }
  return trimmed;
}

function isLocalOrigin(urlStr: string): boolean {
  try {
    const host = new URL(urlStr).hostname.toLowerCase();
    return host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '0.0.0.0';
  } catch {
    return false;
  }
}

export function getEffectiveAppUrl(_ignoredRequestOrigin?: string): string {
  const configured = getCleanEnv('APP_URL');
  if (configured && /^https?:\/\//i.test(configured)) {
    try {
      return new URL(configured).origin;
    } catch {
      // Fall through to safe local default
    }
  }
  const rawPort = getCleanEnv('PORT');
  const portNum = rawPort && /^\d+$/.test(rawPort) ? Number(rawPort) : 3000;
  const suffix = portNum === 3000 || portNum === 0 ? ':3000' : `:${portNum}`;
  return `http://localhost${suffix}`;
}

export function getCorsAllowedOrigins(): string[] {
  const raw = getCleanEnv('CORS_ALLOWED_ORIGINS');
  if (!raw) return [];
  const out: string[] = [];
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        out.push(parsed.origin);
      }
    } catch {
      // Ignore malformed origin entries
    }
  }
  return out;
}

export function isAllowedOrigin(candidateOrigin: string): boolean {
  if (!candidateOrigin || typeof candidateOrigin !== 'string') return false;
  let parsed: URL;
  try {
    parsed = new URL(candidateOrigin.trim());
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;

  const canonicalOrigin = getEffectiveAppUrl();
  if (parsed.origin === canonicalOrigin) return true;

  // Allow localhost <-> 127.0.0.1 equivalence on identical scheme & port ONLY when APP_URL is local
  if (isLocalOrigin(canonicalOrigin) && isLocalOrigin(parsed.origin)) {
    const canonUrl = new URL(canonicalOrigin);
    if (canonUrl.protocol === parsed.protocol && canonUrl.port === parsed.port) {
      return true;
    }
  }

  return getCorsAllowedOrigins().includes(parsed.origin);
}

export function getCspFrameAncestors(): string {
  const raw = process.env.CSP_FRAME_ANCESTORS;
  if (!raw || typeof raw !== 'string') return `'self'`;
  const unwrapped = raw.trim().replace(/^"(.*)"$/, '$1').trim();
  if (!unwrapped || isPlaceholderEnvValue(unwrapped)) return `'self'`;

  const tokens: string[] = [];
  for (const part of unwrapped.split(/[\s,]+/)) {
    const token = part.trim();
    if (!token || /[;\r\n]/.test(token) || token === '*') continue;
    const lower = token.toLowerCase();
    if (lower === `'self'` || lower === 'self') {
      if (!tokens.includes(`'self'`)) tokens.push(`'self'`);
      continue;
    }
    if (lower === `'none'` || lower === 'none') {
      if (!tokens.includes(`'none'`)) tokens.push(`'none'`);
      continue;
    }
    if (/^https?:\/\/[a-zA-Z0-9.*-]+(?::\d+)?$/i.test(token)) {
      tokens.push(token);
    }
  }

  return tokens.length > 0 ? tokens.join(' ') : `'self'`;
}

export function getTrustProxySetting(): boolean | number | string {
  const raw = getCleanEnv('TRUST_PROXY');
  if (!raw) return false;
  const lower = raw.toLowerCase();
  if (lower === 'false' || lower === '0' || lower === 'off' || lower === 'no') return false;
  if (lower === 'true' || lower === 'yes') return true;
  if (/^\d+$/.test(raw)) {
    const hops = Number(raw);
    return Number.isFinite(hops) && hops > 0 ? hops : false;
  }
  return raw;
}

export function getGoogleOAuthCredentials(): { clientId: string; clientSecret: string } {
  const clientId = getCleanEnv('GOOGLE_OAUTH_CLIENT_ID');
  const clientSecret = getCleanEnv('GOOGLE_OAUTH_CLIENT_SECRET');
  return { clientId, clientSecret };
}

export interface RuntimeEnvValidation {
  ok: boolean;
  nodeVersion: string;
  isProduction: boolean;
  warnings: string[];
  fatalErrors: string[];
  vaultConfigured: boolean;
}

export function checkMinimumNodeVersion(): { ok: boolean; version: string; message?: string } {
  const version = process.versions.node || '0.0.0';
  const [majorStr, minorStr] = version.split('.');
  const major = Number(majorStr || 0);
  const minor = Number(minorStr || 0);
  if (major < 22 || (major === 22 && minor < 18)) {
    return {
      ok: false,
      version,
      message: `AgentVault requires Node.js >= 22.18.0 (found v${version}) for native TypeScript execution and node:sqlite.`,
    };
  }
  return { ok: true, version };
}

export function validateSecretQuality(secret: string): { valid: boolean; reason?: string } {
  if (typeof secret !== 'string' || secret.trim().length < 32) {
    return { valid: false, reason: 'AGENTVAULT_SECRET must be at least 32 characters long.' };
  }

  const trimmed = secret.trim();
  const lower = trimmed.toLowerCase();
  const placeholders = [
    'replace_with',
    'your_secret',
    'change_me',
    'agentvault_secret',
    'placeholder',
    'default',
    'password',
    '1234567890',
  ];
  for (const ph of placeholders) {
    if (lower.includes(ph)) {
      return { valid: false, reason: `AGENTVAULT_SECRET contains template placeholder "${ph}".` };
    }
  }

  if (/^(.)\1{10,}$/.test(trimmed)) {
    return { valid: false, reason: 'AGENTVAULT_SECRET has insufficient entropy (repeated characters).' };
  }
  if (/^(.{2,4})\1{6,}$/.test(trimmed)) {
    return { valid: false, reason: 'AGENTVAULT_SECRET has insufficient entropy (repeated sequence).' };
  }

  const uniqueChars = new Set(trimmed.split('')).size;
  if (uniqueChars < 8) {
    return { valid: false, reason: 'AGENTVAULT_SECRET has insufficient entropy (too few unique characters).' };
  }

  return { valid: true };
}

export function validateRuntimeEnv(): RuntimeEnvValidation {
  const nodeCheck = checkMinimumNodeVersion();
  const isProduction = process.env.NODE_ENV === 'production';
  const warnings: string[] = [];
  const fatalErrors: string[] = [];

  if (!nodeCheck.ok && nodeCheck.message) {
    fatalErrors.push(nodeCheck.message);
  }

  // Check placeholder values across core vars
  for (const key of [
    'GEMINI_API_KEY',
    'APP_URL',
    'AGENTVAULT_SECRET',
    'CRON_SECRET',
    'SUPABASE_URL',
    'SUPABASE_ANON_KEY',
    'SUPABASE_SERVICE_ROLE_KEY',
  ]) {
    if (isPlaceholderEnvValue(process.env[key])) {
      warnings.push(`${key} contains an unreplaced template placeholder and has been ignored.`);
    }
  }

  // Warn on unknown AGENTVAULT_* variables
  for (const key of Object.keys(process.env)) {
    if (key.startsWith('AGENTVAULT_') && !KNOWN_AGENTVAULT_ENV_VARS.has(key)) {
      warnings.push(
        `Unknown or deprecated variable "${key}". AgentVault uses AGENTVAULT_SECRET as its sole master secret.`
      );
    }
  }

  const agentVaultSecret = getCleanEnv('AGENTVAULT_SECRET');

  if (isProduction) {
    if (!agentVaultSecret) {
      fatalErrors.push(
        'AGENTVAULT_SECRET is missing in production. Set AGENTVAULT_SECRET to at least 32 high-entropy characters (generate with npm run gen-secret).'
      );
    } else {
      const quality = validateSecretQuality(agentVaultSecret);
      if (!quality.valid) {
        fatalErrors.push(`${quality.reason} (fail-closed in production).`);
      }
    }
  } else if (!agentVaultSecret) {
    warnings.push(
      'AGENTVAULT_SECRET is unset in dev; using persistent dev secret from data/.secret (file mode 0600).'
    );
  }

  const vaultConfigured = isProduction ? Boolean(agentVaultSecret && validateSecretQuality(agentVaultSecret).valid) : true;

  return {
    ok: fatalErrors.length === 0,
    nodeVersion: nodeCheck.version,
    isProduction,
    warnings,
    fatalErrors,
    vaultConfigured,
  };
}
