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
    return host === 'localhost' || host === '127.0.0.1' || host === '0.0.0.0';
  } catch {
    return false;
  }
}

export function getEffectiveAppUrl(requestOrigin?: string): string {
  const configured = getCleanEnv('APP_URL');
  const validConfigured = configured && /^https?:\/\//i.test(configured) ? configured.replace(/\/+$/, '') : '';
  const validRequest = requestOrigin && /^https?:\/\//i.test(requestOrigin) ? requestOrigin.replace(/\/+$/, '') : '';

  if (validRequest && (!validConfigured || (isLocalOrigin(validConfigured) && !isLocalOrigin(validRequest)))) {
    return validRequest;
  }
  if (validRequest && validConfigured && isLocalOrigin(validConfigured) && isLocalOrigin(validRequest)) {
    return validRequest;
  }
  if (validConfigured) {
    return validConfigured;
  }
  if (validRequest) {
    return validRequest;
  }
  return 'http://localhost:3000';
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
