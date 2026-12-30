import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cli = path.resolve(__dirname, '..', 'bin', 'vuln-analyzer.mjs');

function makeTempRepo(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'va-prestart-'));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
  }
  return dir;
}

test('pre-start guard runs wrapped app command when scan passes and caches result', () => {
  const dir = makeTempRepo({
    'Safe.java': 'public class Safe { String ok() { return "hello"; } }\n',
  });
  try {
    const first = spawnSync(
      process.execPath,
      [cli, dir, '--pre-start', '--fail-on', 'high', '--', process.execPath, '-e', 'console.log("APP_STARTED")'],
      { encoding: 'utf8' },
    );
    assert.equal(first.status, 0);
    assert.ok(first.stdout.includes('APP_STARTED'));
    assert.ok(!first.stderr.includes('Using cached'));

    const second = spawnSync(
      process.execPath,
      [cli, dir, '--pre-start', '--fail-on', 'high', '--', process.execPath, '-e', 'console.log("APP_STARTED_AGAIN")'],
      { encoding: 'utf8' },
    );
    assert.equal(second.status, 0);
    assert.ok(second.stdout.includes('APP_STARTED_AGAIN'));
    assert.ok(second.stderr.includes('Using cached'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('pre-start guard blocks app startup on high findings and allows with --warn-only', () => {
  const dir = makeTempRepo({
    'Bad.java': 'import javax.crypto.Cipher;\npublic class Bad { void f() throws Exception { Cipher.getInstance("DES"); } }\n',
  });
  try {
    const blocked = spawnSync(
      process.execPath,
      [cli, dir, '--pre-start', '--no-cache', '--fail-on', 'high', '--', process.execPath, '-e', 'console.log("SHOULD_NOT_RUN")'],
      { encoding: 'utf8' },
    );
    assert.equal(blocked.status, 1);
    assert.ok(!blocked.stdout.includes('SHOULD_NOT_RUN'));
    assert.ok(blocked.stderr.includes('Startup BLOCKED'));

    const warned = spawnSync(
      process.execPath,
      [cli, dir, '--pre-start', '--no-cache', '--warn-only', '--fail-on', 'high', '--', process.execPath, '-e', 'console.log("WARN_ALLOWED")'],
      { encoding: 'utf8' },
    );
    assert.equal(warned.status, 0);
    assert.ok(warned.stdout.includes('WARN_ALLOWED'));
    assert.ok(warned.stderr.includes('--warn-only'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
