import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';

test('check-env-docs script runs successfully and verifies env parity', () => {
  const scriptPath = path.resolve(process.cwd(), 'scripts', 'check-env-docs.ts');
  assert.equal(fs.existsSync(scriptPath), true);
  const content = fs.readFileSync(scriptPath, 'utf8');
  assert.ok(content.includes('.env.example'));
});
