import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { getCspFrameAncestors, isAllowedOrigin } from './env.ts';

export function buildContentSecurityPolicy(
  nonce: string,
  options: { isProduction?: boolean; frameAncestors?: string } = {}
): string {
  const isProduction = options.isProduction ?? process.env.NODE_ENV === 'production';
  const frameAncestors = options.frameAncestors ?? getCspFrameAncestors();
  const connectSrc = isProduction ? `'self'` : `'self' ws: wss:`;

  return [
    `default-src 'self'`,
    `script-src 'self' 'nonce-${nonce}'`,
    `style-src 'self' 'unsafe-inline' https://fonts.googleapis.com`,
    `font-src 'self' https://fonts.gstatic.com data:`,
    `img-src 'self' data: https:`,
    `connect-src ${connectSrc}`,
    `object-src 'none'`,
    `base-uri 'self'`,
    `form-action 'self'`,
    `frame-ancestors ${frameAncestors}`,
  ].join('; ');
}

export function createSecurityHeadersMiddleware() {
  return (_req: Request, res: Response, next: NextFunction) => {
    const cspNonce = crypto.randomBytes(16).toString('base64');
    res.locals.cspNonce = cspNonce;

    const isProduction = process.env.NODE_ENV === 'production';
    const frameAncestors = getCspFrameAncestors();

    res.setHeader(
      'Content-Security-Policy',
      buildContentSecurityPolicy(cspNonce, { isProduction, frameAncestors })
    );
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader(
      'Permissions-Policy',
      'camera=(), microphone=(), geolocation=(), payment=(), usb=()'
    );
    // preserve window.opener for OAuth sign-in popups while isolating top-level context
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');

    if (frameAncestors === `'self'`) {
      res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    } else if (frameAncestors === `'none'`) {
      res.setHeader('X-Frame-Options', 'DENY');
    }

    if (isProduction) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }

    next();
  };
}

export function createCorsAllowlistMiddleware() {
  return (req: Request, res: Response, next: NextFunction) => {
    res.vary('Origin');
    const origin = req.get('origin');
    if (!origin) {
      return next();
    }

    if (isAllowedOrigin(origin)) {
      const normalizedOrigin = new URL(origin.trim()).origin;
      res.setHeader('Access-Control-Allow-Origin', normalizedOrigin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
      res.setHeader(
        'Access-Control-Allow-Headers',
        'Content-Type,Authorization,X-Requested-With,X-Cron-Secret'
      );
      res.setHeader('Access-Control-Max-Age', '600');
      if (req.method === 'OPTIONS') {
        return res.status(204).end();
      }
      return next();
    }

    if (req.method === 'OPTIONS') {
      return res.status(403).json({
        error: 'CORS_ORIGIN_DENIED',
        message: 'Origin is not permitted by the AgentVault CORS allowlist.',
      });
    }

    return next();
  };
}
