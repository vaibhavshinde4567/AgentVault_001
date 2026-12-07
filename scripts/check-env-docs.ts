import fs from 'node:fs';
import path from 'node:path';

const rootDir = process.cwd();
const serverDir = path.resolve(rootDir, 'server');
const serverTs = path.resolve(rootDir, 'server.ts');
const scriptsDir = path.resolve(rootDir, 'scripts');

function scanFile(filePath: string, envSet: Set<string>) {
  if (!fs.existsSync(filePath)) return;
  const content = fs.readFileSync(filePath, 'utf8');
  const matches = content.matchAll(/process\.env\.([A-Z0-9_]+)|process\.env\[['"]([A-Z0-9_]+)['"]\]/g);
  for (const m of matches) {
    const v = m[1] || m[2];
    if (v) envSet.add(v);
  }
}

function walkDir(dir: string, envSet: Set<string>) {
  if (!fs.existsSync(dir)) return;
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkDir(fullPath, envSet);
    } else if (entry.isFile() && /\.(ts|js|mjs)$/.test(entry.name)) {
      scanFile(fullPath, envSet);
    }
  }
}

const usedEnv = new Set<string>();
scanFile(serverTs, usedEnv);
walkDir(serverDir, usedEnv);
walkDir(scriptsDir, usedEnv);

const ignoredBuiltins = new Set(['NODE_ENV', 'PORT', 'PATH', 'CI', 'GITHUB_ENV']);
const missingFromEnvExample: string[] = [];
const envExampleContent = fs.readFileSync(path.resolve(rootDir, '.env.example'), 'utf8');

for (const envVar of usedEnv) {
  if (ignoredBuiltins.has(envVar)) continue;
  if (!envExampleContent.includes(envVar)) {
    missingFromEnvExample.push(envVar);
  }
}

console.log(`[Env Check] Scanned ${usedEnv.size} environment variables used in code.`);
if (missingFromEnvExample.length > 0) {
  console.error(`[Env Check Error] The following env vars used in code are missing from .env.example:`, missingFromEnvExample);
  process.exit(1);
} else {
  console.log('[Env Check] All code env vars are present in .env.example!');
}
