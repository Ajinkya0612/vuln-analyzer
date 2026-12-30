import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runSecretsEngine } from '../src/engines/secrets.mjs';
import { resolveConfig } from '../src/config.mjs';

test('detects hardcoded secrets, redacts values, and skips env placeholders', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'va-sec-'));
  const file = path.join(dir, 'application.yml');
  const content = [
    'awsKey: AKIAIOSFODNN7EXAMPLE',
    'jdbcUrl: jdbc:postgresql://db:5432/prod?password=MyRealDbPassword123',
    'envPassword: ${DB_PASSWORD}',
    'placeholder: changeme',
  ].join('\n');
  fs.writeFileSync(file, content, 'utf8');

  try {
    const cfg = resolveConfig({ target: dir });
    const findings = runSecretsEngine(
      [{ absPath: file, relPath: 'application.yml', type: 'yaml' }],
      cfg,
    );
    const ids = findings.map((f) => f.ruleId);

    assert.ok(ids.includes('SECRET-AWS-001'));
    assert.ok(ids.includes('SECRET-JDBC-001'));
    assert.equal(findings.length, 2);

    // Ensure raw secrets are redacted from snippets
    for (const f of findings) {
      assert.ok(!f.snippet.includes('AKIAIOSFODNN7EXAMPLE'));
      assert.ok(!f.snippet.includes('MyRealDbPassword123'));
      assert.ok(f.snippet.includes('*'));
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
