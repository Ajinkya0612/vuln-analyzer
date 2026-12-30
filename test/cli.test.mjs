import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cli = path.resolve(__dirname, '..', 'bin', 'vuln-analyzer.mjs');
const exampleDir = path.resolve(__dirname, '..', 'examples', 'vulnerable-java-kotlin-app');

test('CLI detects vulnerabilities in example repo and exits 1 when threshold exceeded', () => {
  const res = spawnSync(process.execPath, [cli, exampleDir, '--format', 'json', '--fail-on', 'high'], {
    encoding: 'utf8',
  });
  assert.equal(res.status, 1);
  const parsed = JSON.parse(res.stdout);
  assert.ok(parsed.summary.total >= 12);
  assert.ok(parsed.summary.bySeverity.critical >= 4);
  assert.ok(parsed.summary.dependenciesScanned >= 8);
});

test('CLI baseline workflow suppresses existing findings and exits 0', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'va-base-'));
  const baselineFile = path.join(tmpDir, 'baseline.json');

  try {
    execFileSync(
      process.execPath,
      [cli, exampleDir, '--write-baseline', baselineFile, '--fail-on', 'none', '--quiet'],
      { stdio: 'ignore' },
    );
    assert.ok(fs.existsSync(baselineFile));

    const res = spawnSync(
      process.execPath,
      [cli, exampleDir, '--baseline', baselineFile, '--format', 'json', '--fail-on', 'high'],
      { encoding: 'utf8' },
    );
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.summary.total, 0);
    assert.ok(parsed.summary.suppressedByBaseline >= 12);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
