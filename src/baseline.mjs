import crypto from 'node:crypto';
import fs from 'node:fs';
import { SEVERITY_RANK } from './config.mjs';

export function computeFingerprint({ ruleId, file, line, snippet = '', cve = [] }) {
  const normalizedSnippet = String(snippet).trim().replace(/\s+/g, ' ').slice(0, 160);
  const cveKey = Array.isArray(cve) ? [...cve].sort().join(',') : '';
  const payload = `${ruleId}|${file}|${cveKey || normalizedSnippet || line}`;
  return crypto.createHash('sha256').update(payload).digest('hex').slice(0, 16);
}

export function loadBaseline(baselinePath) {
  if (!baselinePath) return new Set();
  if (!fs.existsSync(baselinePath)) {
    throw new Error(`Baseline file not found: ${baselinePath}`);
  }
  const raw = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
  const entries = Array.isArray(raw) ? raw : raw.fingerprints || [];
  return new Set(entries.map((e) => (typeof e === 'string' ? e : e.fingerprint)).filter(Boolean));
}

export function applyBaseline(findings, baselineSet) {
  if (!baselineSet || baselineSet.size === 0) {
    return { active: findings, suppressed: 0 };
  }
  const active = [];
  let suppressed = 0;
  for (const f of findings) {
    if (baselineSet.has(f.fingerprint)) {
      suppressed++;
    } else {
      active.push(f);
    }
  }
  return { active, suppressed };
}

export function writeBaseline(baselinePath, findings) {
  const payload = {
    version: 1,
    generatedAt: new Date().toISOString(),
    count: findings.length,
    fingerprints: findings.map((f) => ({
      fingerprint: f.fingerprint,
      ruleId: f.ruleId,
      severity: f.severity,
      file: f.file,
      line: f.line,
      title: f.title,
    })),
  };
  fs.writeFileSync(baselinePath, JSON.stringify(payload, null, 2) + '\n', 'utf8');
}

export function dedupeAndSort(findings) {
  const seen = new Map();
  for (const f of findings) {
    const key = `${f.ruleId}|${f.file}|${f.line}|${f.cve?.join(',') || ''}`;
    const existing = seen.get(key);
    if (!existing || (SEVERITY_RANK[f.severity] || 0) > (SEVERITY_RANK[existing.severity] || 0)) {
      seen.set(key, f);
    }
  }

  return Array.from(seen.values()).sort((a, b) => {
    const sevDiff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    return (a.line || 0) - (b.line || 0);
  });
}
