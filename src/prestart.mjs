import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { spawn } from 'node:child_process';

function getCachePath(targetDir) {
  const hash = crypto.createHash('sha256').update(path.resolve(targetDir)).digest('hex').slice(0, 12);
  return path.join(os.tmpdir(), `vuln-analyzer-cache-${hash}.json`);
}

export function computeFilesDigest(files, config) {
  const h = crypto.createHash('sha256');
  h.update(
    JSON.stringify({
      scanners: config.scanners,
      failOn: config.failOn,
      online: config.online,
      disabledRules: config.disabledRules,
      customRules: config.customRules,
      includeTests: config.includeTests,
      baseline: config.baseline || '',
    }),
  );

  for (const f of files) {
    try {
      const st = fs.statSync(f.absPath);
      h.update(`|${f.relPath}:${st.size}:${Math.floor(st.mtimeMs)}`);
    } catch {
      h.update(`|${f.relPath}:missing`);
    }
  }
  return h.digest('hex');
}

export function readCache(targetDir) {
  try {
    const p = getCachePath(targetDir);
    if (!fs.existsSync(p)) return null;
    return JSON.parse(fs.readFileSync(p, 'utf8'));
  } catch {
    return null;
  }
}

export function writeCache(targetDir, digest, result) {
  try {
    const p = getCachePath(targetDir);
    fs.writeFileSync(
      p,
      JSON.stringify({
        digest,
        timestamp: Date.now(),
        failedThreshold: result.summary.failedThreshold,
        summary: result.summary,
        findings: result.findings,
        tool: result.tool,
        target: result.target,
        errors: result.errors,
      }),
      'utf8',
    );
  } catch {
    // Non-fatal: cache write failure should never block startup
  }
}

export function promptContinue(question = 'Vulnerabilities found above threshold. Continue starting app anyway? [y/N] ') {
  return new Promise((resolve) => {
    if (!process.stdin.isTTY) {
      resolve(false);
      return;
    }
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stderr,
    });
    rl.question(question, (answer) => {
      rl.close();
      const norm = answer.trim().toLowerCase();
      resolve(norm === 'y' || norm === 'yes');
    });
  });
}

function quoteWinArg(arg) {
  const s = String(arg);
  if (!/[\s"&|<>^]/.test(s)) return s;
  return `"${s.replace(/"/g, '\\"')}"`;
}

export function runAppCommand(commandParts, cwd) {
  return new Promise((resolve, reject) => {
    if (!commandParts || commandParts.length === 0) {
      resolve(0);
      return;
    }

    let child;
    if (commandParts.length === 1) {
      child = spawn(commandParts[0], { cwd, stdio: 'inherit', shell: true });
    } else if (
      process.platform === 'win32' &&
      /\.(cmd|bat)$/i.test(commandParts[0])
    ) {
      const cmdLine = commandParts.map(quoteWinArg).join(' ');
      child = spawn(cmdLine, { cwd, stdio: 'inherit', shell: true });
    } else {
      child = spawn(commandParts[0], commandParts.slice(1), {
        cwd,
        stdio: 'inherit',
        shell: false,
      });
    }

    const forwardSignal = (sig) => {
      if (!child.killed) {
        try {
          child.kill(sig);
        } catch {
          // ignore
        }
      }
    };

    const onSigInt = () => forwardSignal('SIGINT');
    const onSigTerm = () => forwardSignal('SIGTERM');
    process.on('SIGINT', onSigInt);
    process.on('SIGTERM', onSigTerm);

    const cleanup = () => {
      process.off('SIGINT', onSigInt);
      process.off('SIGTERM', onSigTerm);
    };

    child.on('error', (err) => {
      cleanup();
      reject(new Error(`Failed to start application command "${commandParts.join(' ')}": ${err.message}`));
    });

    child.on('exit', (code, signal) => {
      cleanup();
      if (signal) resolve(1);
      else resolve(code ?? 0);
    });
  });
}
