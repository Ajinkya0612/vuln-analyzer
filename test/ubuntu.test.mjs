import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runScan } from '../src/index.mjs';

function makeTempDir(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'va-ubuntu-'));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
  }
  return dir;
}

test('detects EOL Ubuntu Dockerfile, APT, curl|bash, chmod 777, and root user', async () => {
  const dir = makeTempDir({
    Dockerfile: `FROM ubuntu:20.04
USER root
RUN apt-get update && apt-get install -y --allow-unauthenticated curl
RUN curl -fsSL https://example.com/setup.sh | bash
RUN chmod 777 /opt/app
`,
  });
  try {
    const { result } = await runScan({ target: dir, ubuntu: true, failOn: 'none' });
    const ids = result.findings.map((f) => f.ruleId);
    assert.ok(ids.includes('UBUNTU-EOL-001'));
    assert.ok(ids.includes('UBUNTU-DOCKER-001'));
    assert.ok(ids.includes('UBUNTU-APT-001'));
    assert.ok(ids.includes('UBUNTU-APT-003'));
    assert.ok(ids.includes('UBUNTU-CURL-001'));
    assert.ok(ids.includes('UBUNTU-PERM-001'));

    const eol = result.findings.find((f) => f.ruleId === 'UBUNTU-EOL-001');
    assert.ok(eol.fixExample?.includes('ubuntu:24.04'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('detects insecure Ubuntu SSH, firewall disable, apt-key, and curl -k in scripts', async () => {
  const dir = makeTempDir({
    'setup.sh': `#!/bin/bash
curl -k https://example.com/key.gpg | apt-key add -
ufw disable
`,
    sshd_config: `PermitRootLogin yes
PasswordAuthentication yes
`,
  });
  try {
    const { result } = await runScan({ target: dir, ubuntu: true, failOn: 'none' });
    const ids = result.findings.map((f) => f.ruleId);
    assert.ok(ids.includes('UBUNTU-TLS-001'));
    assert.ok(ids.includes('UBUNTU-APT-002'));
    assert.ok(ids.includes('UBUNTU-FW-001'));
    assert.ok(ids.includes('UBUNTU-SSH-001'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
