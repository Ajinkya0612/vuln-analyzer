#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const analyzerBin = path.resolve(__dirname, '..', '..', 'bin', 'vuln-analyzer.mjs');
const targetRepo = path.resolve(process.argv[2] || process.cwd());
const hookDir = path.join(targetRepo, '.git', 'hooks');

if (!fs.existsSync(hookDir)) {
  console.error(`Error: ${targetRepo} does not appear to be a git repository (.git/hooks missing).`);
  process.exit(1);
}

const hookPath = path.join(hookDir, 'pre-commit');
const script = `#!/bin/sh
# Installed by vuln-analyzer
node "${analyzerBin.replace(/\\/g, '/')}" . --diff --fail-on high
`;

fs.writeFileSync(hookPath, script, { encoding: 'utf8', mode: 0o755 });
console.log(`Installed pre-commit hook at ${hookPath}`);
