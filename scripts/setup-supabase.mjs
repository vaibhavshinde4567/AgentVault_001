#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import dotenv from 'dotenv';

const MIGRATION_FILE_RE = /^\d+_.+\.sql$/;

export function discoverMigrations(migrationsDir) {
  if (!fs.existsSync(migrationsDir)) {
    return [];
  }
  return fs
    .readdirSync(migrationsDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && MIGRATION_FILE_RE.test(entry.name))
    .map((entry) => entry.name)
    .sort((a, b) => a.localeCompare(b, 'en'));
}

export function extractExpectedTables(migrationsDir, migrationFiles) {
  const tables = new Set();
  const createTableRe = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([a-zA-Z_][a-zA-Z0-9_]*)/gi;
  for (const file of migrationFiles) {
    const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
    let match;
    while ((match = createTableRe.exec(sql)) !== null) {
      tables.add(match[1].toLowerCase());
    }
  }
  return Array.from(tables).sort((a, b) => a.localeCompare(b, 'en'));
}

export function verifyTablesWithPsql(supabaseDbUrl, expectedTables, runner = execFileSync) {
  const stdout = runner(
    'psql',
    [
      supabaseDbUrl,
      '-v',
      'ON_ERROR_STOP=1',
      '-Atc',
      "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public';",
    ],
    { encoding: 'utf8' }
  );
  const present = new Set(
    String(stdout)
      .split(/\r?\n/)
      .map((line) => line.trim().toLowerCase())
      .filter(Boolean)
  );
  const missing = expectedTables.filter((tbl) => !present.has(tbl));
  return {
    ok: missing.length === 0,
    presentCount: present.size,
    expectedCount: expectedTables.length,
    missing,
  };
}

export function main() {
  dotenv.config({ path: path.resolve(process.cwd(), '.env') });

  const migrationsDir = path.resolve(process.cwd(), 'supabase', 'migrations');
  const migrationFiles = discoverMigrations(migrationsDir);

  console.log('AgentVault — Bring Your Own Supabase Setup Helper\n');

  if (migrationFiles.length === 0) {
    console.error('No migration SQL files discovered under supabase/migrations/.');
    process.exit(1);
  }

  const expectedTables = extractExpectedTables(migrationsDir, migrationFiles);
  console.log(`Discovered ${migrationFiles.length} sorted migrations (${expectedTables.length} expected tables):`);
  for (const file of migrationFiles) {
    console.log(`  - supabase/migrations/${file}`);
  }
  console.log('');

  const supabaseUrl = (process.env.SUPABASE_URL || '').trim();
  const supabaseDbUrl = (process.env.SUPABASE_DB_URL || '').trim();

  if (!supabaseUrl) {
    console.log('SUPABASE_URL is currently empty in .env.');
    console.log('To use Zero-Config Local Mode (SQLite), you do NOT need to run this script.');
    console.log('\nTo enable Bring-Your-Own-Supabase Mode:');
    console.log('1. Create a new Supabase project at https://supabase.com/dashboard');
    console.log('2. Set SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY, and SUPABASE_DB_URL in .env');
    console.log('3. Re-run: node scripts/setup-supabase.mjs');
    process.exit(0);
  }

  if (!supabaseDbUrl || supabaseDbUrl.includes('<password>') || supabaseDbUrl.includes('<your-')) {
    console.log(`SUPABASE_URL detected: ${supabaseUrl}`);
    console.log('SUPABASE_DB_URL is not configured with a live PostgreSQL connection string yet.');
    console.log('\nManual option: Open Supabase Dashboard -> SQL Editor and run each file in order:');
    for (const file of migrationFiles) {
      console.log(`  supabase/migrations/${file}`);
    }
    process.exit(0);
  }

  let hasPsql = false;
  try {
    execFileSync('psql', ['--version'], { stdio: 'ignore' });
    hasPsql = true;
  } catch {
    hasPsql = false;
  }

  if (!hasPsql) {
    console.log('psql CLI was not found on PATH.');
    console.log('Install PostgreSQL client tools OR run the ordered SQL files in Supabase SQL Editor:');
    for (const file of migrationFiles) {
      console.log(`  supabase/migrations/${file}`);
    }
    process.exit(0);
  }

  console.log('Applying discovered migrations idempotently via psql...\n');
  for (const file of migrationFiles) {
    const fullPath = path.join(migrationsDir, file);
    console.log(`Applying ${file}...`);
    execFileSync('psql', [supabaseDbUrl, '-v', 'ON_ERROR_STOP=1', '-f', fullPath], {
      stdio: 'inherit',
    });
  }

  const verification = verifyTablesWithPsql(supabaseDbUrl, expectedTables);
  if (!verification.ok) {
    console.error(
      `\nMigration verification failed. Missing expected tables in public schema: ${verification.missing.join(', ')}`
    );
    process.exit(1);
  }

  console.log(
    `\nVerified ${verification.expectedCount}/${verification.expectedCount} expected tables in public schema. All AgentVault Supabase migrations applied cleanly.`
  );
}

const isEntrypoint =
  typeof process.argv[1] === 'string' &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isEntrypoint) {
  main();
}
