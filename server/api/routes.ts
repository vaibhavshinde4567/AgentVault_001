import express from 'express';
import type { DatabaseSync } from 'node:sqlite';
import {
  checkRateLimit as checkDbRateLimit,
  startRateLimitCleanupTimer,
} from '../core/rateLimiter.ts';
import {
  createAuthMiddlewares,
  type RouterContext,
} from './routers/common.ts';
import { createAdminRoutes } from './routers/adminRoutes.ts';
import { createShopRoutes } from './routers/shopRoutes.ts';
import { createAuthRoutes } from './routers/authRoutes.ts';
import { createVaultRoutes } from './routers/vaultRoutes.ts';
import { createAgentRoutes } from './routers/agentRoutes.ts';
import { createSentinelRoutes } from './routers/sentinelRoutes.ts';
import { createGatewayRoutes } from './routers/gatewayRoutes.ts';

export function createApiRouter(db: DatabaseSync): express.Router {
  const router = express.Router();
  const rateLimitTimer = startRateLimitCleanupTimer(db);
  (router as express.Router & { stopRateLimiter?: () => void }).stopRateLimiter = () =>
    rateLimitTimer.stop();
  const checkRateLimit = (key: string, maxRequests: number, windowMs: number): boolean =>
    checkDbRateLimit(db, key, maxRequests, windowMs);

  const { requireOwner, requireRoles, requireSensitiveMfa } = createAuthMiddlewares(db, checkRateLimit);

  const ctx: RouterContext = {
    db,
    checkRateLimit,
    requireOwner,
    requireRoles,
    requireSensitiveMfa,
  };

  router.use(createAdminRoutes(ctx));
  router.use(createShopRoutes(ctx));
  router.use(createAuthRoutes(ctx));
  router.use(createVaultRoutes(ctx));
  router.use(createAgentRoutes(ctx));
  router.use(createSentinelRoutes(ctx));
  router.use(createGatewayRoutes(ctx));

  return router;
}
