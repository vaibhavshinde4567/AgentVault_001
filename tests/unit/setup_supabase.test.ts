import assert from 'node:assert/strict';
import path from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';

const setupModuleUrl = pathToFileURL(path.resolve(process.cwd(), 'scripts', 'setup-supabase.mjs')).href;
const { discoverMigrations, extractExpectedTables, verifyTablesWithPsql } = (await import(
  setupModuleUrl
)) as {
  discoverMigrations: (dir: string) => string[];
  extractExpectedTables: (dir: string, files: string[]) => string[];
  verifyTablesWithPsql: (
    url: string,
    tables: string[],
    runner?: (cmd: string, args: string[], opts: { encoding: 'utf8' }) => string
  ) => { ok: boolean; presentCount: number; expectedCount: number; missing: string[] };
};

test('Supabase setup discovers sorted migrations 0001 through 0006+ and extracts expected tables', () => {
  const migrationsDir = path.resolve(process.cwd(), 'supabase', 'migrations');
  const files = discoverMigrations(migrationsDir);

  assert.ok(files.length >= 6, `Expected at least 6 migrations, found ${files.length}`);
  assert.deepEqual(
    files,
    [...files].sort((a, b) => a.localeCompare(b, 'en')),
    'Migrations must be sorted lexicographically'
  );
  assert.ok(files.includes('0001_agentvault_schema_and_rls.sql'));
  assert.ok(files.includes('0006_sentinel_real_agent_and_demobank.sql'));

  const tables = extractExpectedTables(migrationsDir, files);
  for (const required of [
    'users',
    'agents',
    'vault_items',
    'audit_events',
    'sentinel_runs',
    'demo_bank_accounts',
    'system_settings',
  ]) {
    assert.ok(tables.includes(required), `Expected table "${required}" from discovered migrations`);
  }

  const okRes = verifyTablesWithPsql('postgresql://stub', tables, () => tables.join('\n') + '\n');
  assert.equal(okRes.ok, true);
  assert.equal(okRes.missing.length, 0);

  const missingRes = verifyTablesWithPsql('postgresql://stub', ['users', 'system_settings'], () => 'users\n');
  assert.equal(missingRes.ok, false);
  assert.deepEqual(missingRes.missing, ['system_settings']);
});
