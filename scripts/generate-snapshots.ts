import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApiRouter } from '../server/api/routes.ts';
import { getDb } from '../server/db/database.ts';
import * as authService from '../server/services/authService.ts';
import * as routesModule from '../server/api/routes.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');
const snapshotsDir = path.join(rootDir, 'tests', 'snapshots');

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

async function main() {
  if (!fs.existsSync(snapshotsDir)) {
    fs.mkdirSync(snapshotsDir, { recursive: true });
  }

  const db = getDb();
  const apiRouter = createApiRouter(db);
  const rawRoutes = extractRoutesFromRouter(apiRouter, '/api');
  const sortedRoutes = rawRoutes.sort((a, b) => {
    if (a.path !== b.path) return a.path.localeCompare(b.path);
    return a.method.localeCompare(b.method);
  });

  const routesJsonPath = path.join(snapshotsDir, 'routes.json');
  fs.writeFileSync(routesJsonPath, JSON.stringify(sortedRoutes, null, 2), 'utf-8');
  console.log(`Saved ${sortedRoutes.length} routes to ${routesJsonPath}`);

  const authExports = Object.keys(authService).sort();
  const routeExports = Object.keys(routesModule).sort();

  const exportsJsonPath = path.join(snapshotsDir, 'exports.json');
  fs.writeFileSync(
    exportsJsonPath,
    JSON.stringify(
      {
        authService: authExports,
        routes: routeExports,
      },
      null,
      2
    ),
    'utf-8'
  );
  console.log(`Saved exports snapshot to ${exportsJsonPath}`);
}

main().catch(err => {
  console.error('Failed to generate snapshots:', err);
  process.exit(1);
});
