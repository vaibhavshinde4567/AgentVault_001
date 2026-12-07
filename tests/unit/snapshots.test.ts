import test from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApiRouter } from '../../server/api/routes.ts';
import { getDb } from '../../server/db/database.ts';
import * as authService from '../../server/services/authService.ts';
import * as routesModule from '../../server/api/routes.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const snapshotsDir = path.resolve(__dirname, '../snapshots');

function extractRoutesFromRouter(router: any, prefix = ''): Array<{ method: string; path: string; stack: string[] }> {
  const routes: Array<{ method: string; path: string; stack: string[] }> = [];
  if (!router || !router.stack) return routes;

  for (const layer of router.stack) {
    if (layer.route) {
      const pathStr = prefix + layer.route.path;
      const methods = Object.keys(layer.route.methods)
        .filter(m => layer.route.methods[m])
        .map(m => m.toUpperCase());
      const stack = layer.route.stack.map((s: any) => s.name || 'anonymous');
      for (const method of methods) {
        routes.push({ method, path: pathStr.replace(/\/+/g, '/'), stack });
      }
    } else if (layer.name === 'router' && layer.handle && layer.handle.stack) {
      let subPrefix = prefix;
      if (layer.regexp) {
        const source = layer.regexp.source;
        const cleaned = source
          .replace(/\\\//g, '/')
          .replace(/^\/\^\\?\//, '/')
          .replace(/\\\/\?\(\?=\\\/\|\$\)/, '')
          .replace(/\(\?\:\(\?=\\\/\|\$\)\)\?$/, '')
          .replace(/^\//, '/')
          .replace(/\/\(\?\:\(\?=\\\/\|\$\)\)\?$/, '')
          .replace(/\$$/, '')
          .replace(/\\/g, '');
        if (cleaned && cleaned !== '^' && cleaned !== '/' && !cleaned.includes('?')) {
          subPrefix = prefix + (cleaned.startsWith('/') ? cleaned : '/' + cleaned).replace(/\/$/, '');
        }
      }
      routes.push(...extractRoutesFromRouter(layer.handle, subPrefix));
    }
  }
  return routes;
}

test('Route snapshot matches baseline', () => {
  const db = getDb();
  const apiRouter = createApiRouter(db);
  const rawRoutes = extractRoutesFromRouter(apiRouter, '/api');
  const sortedRoutes = rawRoutes.sort((a, b) => {
    if (a.path !== b.path) return a.path.localeCompare(b.path);
    return a.method.localeCompare(b.method);
  });

  const snapshotPath = path.join(snapshotsDir, 'routes.json');
  const baseline = JSON.parse(fs.readFileSync(snapshotPath, 'utf-8'));
  assert.deepStrictEqual(sortedRoutes, baseline);
});

test('Export snapshot matches baseline', () => {
  const authExports = Object.keys(authService).sort();
  const routeExports = Object.keys(routesModule).sort();

  const snapshotPath = path.join(snapshotsDir, 'exports.json');
  const baseline = JSON.parse(fs.readFileSync(snapshotPath, 'utf-8'));

  assert.deepStrictEqual(
    { authService: authExports, routes: routeExports },
    baseline
  );
});
