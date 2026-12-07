import express from 'express';
import type { AuthenticatedOwner } from '../../core/types.ts';
import {
  createVaultItem,
  deleteVaultItem,
  getVaultItemHistory,
  listVaultItems,
  listVaultReminders,
  revealVaultItemSecret,
  seedDemoVaultDataIfEmpty,
  updateVaultItem,
  type VaultCategory,
} from '../../services/vaultService.ts';
import { type AuthedRequest, rejectUnexpectedKeys, type RouterContext } from './common.ts';

export function createVaultRoutes(ctx: RouterContext): express.Router {
  const router = express.Router();
  const { db, checkRateLimit, requireOwner, requireRoles } = ctx;

  router.get('/v1/vault/items', requireOwner, (req: AuthedRequest, res) => {
    if (req.owner?.is_demo && req.workspaceOwnerId === 'usr_alex') {
      seedDemoVaultDataIfEmpty(db, 'usr_alex');
    }
    const category = typeof req.query.category === 'string' ? req.query.category : undefined;
    const q = typeof req.query.q === 'string' ? req.query.q : undefined;
    const items = listVaultItems(db, req.workspaceOwnerId!, { category, q });
    const reminders = listVaultReminders(db, req.workspaceOwnerId!);
    res.json({ items, reminders });
  });

  router.get('/v1/vault/reminders', requireOwner, (req: AuthedRequest, res) => {
    res.json({ reminders: listVaultReminders(db, req.workspaceOwnerId!) });
  });

  router.post('/v1/vault/items', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const keyErr = rejectUnexpectedKeys(req.body, [
      'category',
      'title',
      'subtitle',
      'username_or_ref',
      'secret',
      'notes',
      'attachment_name',
      'attachment_mime',
      'attachment_base64',
      'expires_at',
    ]);
    if (keyErr) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
      return;
    }
    try {
      const created = createVaultItem(db, req.workspaceOwnerId!, {
        category: String(req.body.category ?? 'note') as VaultCategory,
        title: String(req.body.title ?? ''),
        subtitle: typeof req.body.subtitle === 'string' ? req.body.subtitle : undefined,
        username_or_ref:
          req.body.username_or_ref === null || typeof req.body.username_or_ref === 'string'
            ? req.body.username_or_ref
            : undefined,
        secret: req.body.secret === null || typeof req.body.secret === 'string' ? req.body.secret : undefined,
        notes: typeof req.body.notes === 'string' ? req.body.notes : undefined,
        attachment_name: typeof req.body.attachment_name === 'string' ? req.body.attachment_name : undefined,
        attachment_mime: typeof req.body.attachment_mime === 'string' ? req.body.attachment_mime : undefined,
        attachment_base64: typeof req.body.attachment_base64 === 'string' ? req.body.attachment_base64 : undefined,
        expires_at:
          req.body.expires_at === null || typeof req.body.expires_at === 'string' ? req.body.expires_at : undefined,
      });
      res.status(201).json({ item: created });
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : 'Unable to save vault item.';
      if (
        rawMsg.startsWith('MISSING_AGENTVAULT_SECRET') ||
        rawMsg.startsWith('INSECURE_PRODUCTION_SECRET')
      ) {
        res.status(503).json({
          error: 'MISSING_AGENTVAULT_SECRET',
          message: 'Set AGENTVAULT_SECRET (>= 32 characters) in Secrets to store encrypted Personal Vault items in production.',
        });
        return;
      }
      res.status(400).json({
        error: 'VALIDATION_ERROR',
        message: rawMsg,
      });
    }
  });

  router.patch('/v1/vault/items/:itemId', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const keyErr = rejectUnexpectedKeys(req.body, [
      'title',
      'subtitle',
      'username_or_ref',
      'secret',
      'notes',
      'expires_at',
      'rotate_recommended',
    ]);
    if (keyErr) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
      return;
    }
    try {
      const updated = updateVaultItem(db, req.workspaceOwnerId!, String(req.params.itemId), {
        title: typeof req.body.title === 'string' ? req.body.title : undefined,
        subtitle: typeof req.body.subtitle === 'string' ? req.body.subtitle : undefined,
        username_or_ref:
          req.body.username_or_ref === null || typeof req.body.username_or_ref === 'string'
            ? req.body.username_or_ref
            : undefined,
        secret: req.body.secret === null || typeof req.body.secret === 'string' ? req.body.secret : undefined,
        notes: typeof req.body.notes === 'string' ? req.body.notes : undefined,
        expires_at:
          req.body.expires_at === null || typeof req.body.expires_at === 'string' ? req.body.expires_at : undefined,
        rotate_recommended:
          typeof req.body.rotate_recommended === 'boolean' ? req.body.rotate_recommended : undefined,
      });
      if (!updated) {
        res.status(404).json({ error: 'NOT_FOUND', message: 'Vault item not found.' });
        return;
      }
      res.json({ item: updated });
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : 'Unable to update vault item.';
      if (
        rawMsg.startsWith('MISSING_AGENTVAULT_SECRET') ||
        rawMsg.startsWith('INSECURE_PRODUCTION_SECRET')
      ) {
        res.status(503).json({
          error: 'MISSING_AGENTVAULT_SECRET',
          message: 'Set AGENTVAULT_SECRET (>= 32 characters) in Secrets to update encrypted Personal Vault items in production.',
        });
        return;
      }
      res.status(400).json({
        error: 'VALIDATION_ERROR',
        message: rawMsg,
      });
    }
  });

  router.delete('/v1/vault/items/:itemId', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const removed = deleteVaultItem(db, req.workspaceOwnerId!, String(req.params.itemId));
    if (!removed) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Vault item not found.' });
      return;
    }
    res.json({ deleted: true, item_id: String(req.params.itemId) });
  });

  router.post('/v1/vault/items/:itemId/reveal', requireOwner, (req: AuthedRequest, res) => {
    if (!checkRateLimit(`vault-reveal:${req.owner!.auth_user_id}`, 20, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Too many reveal requests.' });
      return;
    }
    const keyErr = rejectUnexpectedKeys(req.body ?? {}, []);
    if (keyErr) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
      return;
    }
    const effectiveOwner: AuthenticatedOwner = {
      ...req.owner!,
      auth_user_id: req.workspaceOwnerId!,
    };
    const result = revealVaultItemSecret(db, effectiveOwner, String(req.params.itemId));
    res.setHeader('Cache-Control', 'no-store');
    if (!result.ok) {
      res.status(result.status).json({ error: result.error, message: result.message });
      return;
    }
    res.json(result);
  });

  router.get('/api/vault/history/:itemId', requireOwner, (req: AuthedRequest, res) => {
    const history = getVaultItemHistory(db, req.workspaceOwnerId!, String(req.params.itemId));
    if (history === null) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Vault item not found.' });
      return;
    }
    res.json({ history });
  });

  return router;
}
