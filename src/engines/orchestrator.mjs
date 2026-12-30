import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { computeFingerprint } from '../baseline.mjs';
import { normalizeSeverity } from '../config.mjs';
import { toPosixPath } from '../scanner.mjs';

function isCommandAvailable(bin) {
  try {
    const checker = process.platform === 'win32' ? 'where' : 'which';
    const res = spawnSync(checker, [bin], { stdio: 'ignore' });
    return res.status === 0;
  } catch {
    return false;
  }
}

function makeRelative(targetDir, filePath) {
  if (!filePath) return 'unknown';
  const rel = path.isAbsolute(filePath) ? path.relative(targetDir, filePath) : filePath;
  return toPosixPath(rel.replace(/^\.\//, ''));
}

function runSemgrep(targetDir) {
  const args = ['scan', '--json', '--quiet', '--config', 'auto', targetDir];
  const res = spawnSync('semgrep', args, {
    encoding: 'utf8',
    maxBuffer: 20 * 1024 * 1024,
  });
  if (!res.stdout) return [];
  const data = JSON.parse(res.stdout);
  return (data.results || []).map((r) => {
    const file = makeRelative(targetDir, r.path);
    const line = r.start?.line || 1;
    const ruleId = `SEMGREP-${r.check_id}`;
    const snippet = (r.extra?.lines || '').trim().slice(0, 220);
    return {
      id: `${ruleId}:${file}:${line}`,
      ruleId,
      title: r.check_id.split('.').slice(-1)[0],
      description: r.extra?.message || r.check_id,
      severity: normalizeSeverity(r.extra?.severity, 'medium'),
      category: 'sast',
      engine: 'semgrep',
      file,
      line,
      column: r.start?.col || 1,
      snippet,
      cwe: Array.isArray(r.extra?.metadata?.cwe)
        ? r.extra.metadata.cwe
        : r.extra?.metadata?.cwe
          ? [r.extra.metadata.cwe]
          : [],
      owasp: Array.isArray(r.extra?.metadata?.owasp) ? r.extra.metadata.owasp : [],
      remediation: r.extra?.fix || 'Review and remediate per Semgrep finding guidance.',
      references: r.extra?.metadata?.references || [],
      fingerprint: computeFingerprint({ ruleId, file, line, snippet }),
    };
  });
}

function runGitleaks(targetDir) {
  const tmpReport = path.join(os.tmpdir(), `vuln-analyzer-gitleaks-${Date.now()}.json`);
  try {
    spawnSync(
      'gitleaks',
      ['detect', '--source', targetDir, '--no-git', '--report-format', 'json', '--report-path', tmpReport, '--exit-code', '0'],
      { encoding: 'utf8', stdio: 'ignore' },
    );
    if (!fs.existsSync(tmpReport)) return [];
    const data = JSON.parse(fs.readFileSync(tmpReport, 'utf8') || '[]');
    return (Array.isArray(data) ? data : []).map((g) => {
      const file = makeRelative(targetDir, g.File);
      const line = g.StartLine || 1;
      const ruleId = `GITLEAKS-${g.RuleID}`;
      const matchRedacted = g.Match ? g.Match.replace(g.Secret || '', '***REDACTED***') : '***REDACTED***';
      return {
        id: `${ruleId}:${file}:${line}`,
        ruleId,
        title: `Secret detected: ${g.Description || g.RuleID}`,
        description: `Gitleaks detected a potential secret (${g.RuleID}).`,
        severity: 'high',
        category: 'secret',
        engine: 'gitleaks',
        file,
        line,
        snippet: matchRedacted.slice(0, 200),
        cwe: ['CWE-798'],
        remediation: 'Revoke and rotate the exposed secret and remove it from the repository.',
        fingerprint: computeFingerprint({ ruleId, file, line, snippet: matchRedacted }),
      };
    });
  } finally {
    if (fs.existsSync(tmpReport)) fs.rmSync(tmpReport, { force: true });
  }
}

function runTrivy(targetDir) {
  const out = execFileSync(
    'trivy',
    ['fs', '--format', 'json', '--quiet', '--scanners', 'vuln,secret,misconfig', targetDir],
    { encoding: 'utf8', maxBuffer: 25 * 1024 * 1024 },
  );
  const data = JSON.parse(out || '{}');
  const findings = [];

  for (const res of data.Results || []) {
    const file = makeRelative(targetDir, res.Target);
    for (const v of res.Vulnerabilities || []) {
      const ruleId = `TRIVY-${v.VulnerabilityID}`;
      findings.push({
        id: `${ruleId}:${file}:${v.PkgName}`,
        ruleId,
        title: `${v.Title || v.VulnerabilityID} (${v.PkgName}@${v.InstalledVersion})`,
        description: (v.Description || '').slice(0, 600),
        severity: normalizeSeverity(v.Severity, 'medium'),
        category: 'sca',
        engine: 'trivy',
        file,
        line: 1,
        snippet: `${v.PkgName}@${v.InstalledVersion}`,
        cve: v.VulnerabilityID?.startsWith('CVE-') ? [v.VulnerabilityID] : [],
        cwe: v.CweIDs || [],
        remediation: v.FixedVersion
          ? `Upgrade ${v.PkgName} to ${v.FixedVersion}.`
          : `Review ${v.PrimaryURL || v.VulnerabilityID}.`,
        references: v.References || (v.PrimaryURL ? [v.PrimaryURL] : []),
        fingerprint: computeFingerprint({ ruleId, file, line: 1, cve: [v.VulnerabilityID] }),
      });
    }
    for (const s of res.Secrets || []) {
      const ruleId = `TRIVY-SECRET-${s.RuleID}`;
      const line = s.StartLine || 1;
      findings.push({
        id: `${ruleId}:${file}:${line}`,
        ruleId,
        title: s.Title || `Secret detected (${s.RuleID})`,
        description: `Trivy detected a hardcoded secret (${s.Category || s.RuleID}).`,
        severity: normalizeSeverity(s.Severity, 'high'),
        category: 'secret',
        engine: 'trivy',
        file,
        line,
        snippet: '***REDACTED***',
        cwe: ['CWE-798'],
        remediation: 'Revoke and rotate the credential and load it from a secrets manager.',
        fingerprint: computeFingerprint({ ruleId, file, line }),
      });
    }
  }
  return findings;
}

function runOsvScanner(targetDir) {
  const res = spawnSync('osv-scanner', ['--format', 'json', '-r', targetDir], {
    encoding: 'utf8',
    maxBuffer: 20 * 1024 * 1024,
  });
  if (!res.stdout) return [];
  const data = JSON.parse(res.stdout || '{}');
  const findings = [];

  for (const r of data.results || []) {
    const file = makeRelative(targetDir, r.source?.path);
    for (const pkgEntry of r.packages || []) {
      const pkg = pkgEntry.package || {};
      for (const v of pkgEntry.vulnerabilities || []) {
        const ruleId = `OSV-${v.id}`;
        findings.push({
          id: `${ruleId}:${file}:${pkg.name}`,
          ruleId,
          title: `${v.summary || v.id} (${pkg.name}@${pkg.version})`,
          description: (v.details || v.summary || '').slice(0, 600),
          severity: normalizeSeverity(v.database_specific?.severity, 'high'),
          category: 'sca',
          engine: 'osv-scanner',
          file,
          line: 1,
          snippet: `${pkg.name}@${pkg.version}`,
          cve: (v.aliases || []).filter((a) => a.startsWith('CVE-')),
          remediation: `Upgrade ${pkg.name} to a patched release. See https://osv.dev/vulnerability/${v.id}.`,
          references: [`https://osv.dev/vulnerability/${v.id}`],
          fingerprint: computeFingerprint({ ruleId, file, line: 1, cve: [v.id] }),
        });
      }
    }
  }
  return findings;
}

const ADAPTERS = {
  semgrep: { bin: 'semgrep', run: runSemgrep },
  gitleaks: { bin: 'gitleaks', run: runGitleaks },
  trivy: { bin: 'trivy', run: runTrivy },
  osv: { bin: 'osv-scanner', run: runOsvScanner },
};

export function runExternalScanners(targetDir, requestedScanners) {
  const expanded = new Set();
  for (const s of requestedScanners) {
    if (s === 'auto' || s === 'all') {
      Object.keys(ADAPTERS).forEach((k) => expanded.add(k));
    } else if (s === 'osv-scanner') {
      expanded.add('osv');
    } else if (ADAPTERS[s]) {
      expanded.add(s);
    }
  }

  const findings = [];
  const enginesRun = [];
  const enginesSkipped = [];
  const errors = [];

  for (const name of expanded) {
    const adapter = ADAPTERS[name];
    if (!isCommandAvailable(adapter.bin)) {
      enginesSkipped.push({ engine: name, reason: `"${adapter.bin}" not found in PATH` });
      continue;
    }
    try {
      const results = adapter.run(targetDir);
      findings.push(...results);
      enginesRun.push(name);
    } catch (err) {
      errors.push({ engine: name, message: err.message });
    }
  }

  return { findings, enginesRun, enginesSkipped, errors };
}
