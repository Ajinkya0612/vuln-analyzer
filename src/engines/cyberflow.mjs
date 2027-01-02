import fs from 'node:fs';
import path from 'node:path';
import { CYBERFLOW_RULES } from './cyberflow-rules.mjs';
import { runSastEngine } from './sast.mjs';
import { computeFingerprint } from '../baseline.mjs';
import { normalizeSeverity, SEVERITY_RANK } from '../config.mjs';

export function runCyberflowRulePack(files, config) {
  const extendedConfig = {
    ...config,
    customRules: [
      ...(config.customRules || []),
      ...CYBERFLOW_RULES.map((r) => ({
        ...r,
        pattern: r.pattern.source,
        flags: r.pattern.flags,
      })),
    ],
  };

  // Run only the Cyberflow rule IDs (avoid duplicating core SAST findings)
  const cfIds = new Set(CYBERFLOW_RULES.map((r) => r.id));
  const all = runSastEngine(files, extendedConfig);
  return all
    .filter((f) => cfIds.has(f.ruleId))
    .map((f) => ({ ...f, engine: 'cyberflow-rules', metadata: { ...f.metadata, stage: 'static-api-flow' } }));
}

export function importCyberflowReport(reportPath) {
  const absPath = path.resolve(reportPath);
  if (!fs.existsSync(absPath)) {
    throw new Error(`Cyberflow report not found: ${absPath}`);
  }
  const raw = JSON.parse(fs.readFileSync(absPath, 'utf8'));
  const findings = [];

  // Support SARIF 2.1.0 Cyberflow exports
  if (raw.version === '2.1.0' && Array.isArray(raw.runs)) {
    for (const run of raw.runs) {
      const rulesById = new Map((run.tool?.driver?.rules || []).map((r) => [r.id, r]));
      for (const res of run.results || []) {
        const rule = rulesById.get(res.ruleId) || {};
        const loc = res.locations?.[0]?.physicalLocation || {};
        const file = loc.artifactLocation?.uri || 'unknown';
        const line = loc.region?.startLine || 1;
        const sev =
          res.properties?.severity ||
          (res.level === 'error' ? 'high' : res.level === 'warning' ? 'medium' : 'low');
        const ruleId = `CYBERFLOW-${res.ruleId || 'FINDING'}`;
        findings.push({
          id: `${ruleId}:${file}:${line}`,
          ruleId,
          title: rule.shortDescription?.text || res.message?.text || res.ruleId,
          description: res.message?.text || rule.fullDescription?.text || '',
          severity: normalizeSeverity(sev, 'medium'),
          category: 'sast',
          engine: 'cyberflow-import',
          file,
          line,
          column: loc.region?.startColumn || 1,
          snippet: loc.region?.snippet?.text || '',
          cwe: res.properties?.cwe || [],
          cve: res.properties?.cve || [],
          remediation: rule.help?.text || 'Review and remediate per Cyberflow policy.',
          fingerprint: computeFingerprint({ ruleId, file, line }),
        });
      }
    }
    return findings;
  }

  // Support generic Cyberflow JSON shapes: findings / vulnerabilities / issues / results / alerts
  const items = raw.findings || raw.vulnerabilities || raw.issues || raw.results || raw.alerts || (Array.isArray(raw) ? raw : []);
  for (let i = 0; i < items.length; i++) {
    const it = items[i] || {};
    const ruleId = `CYBERFLOW-${String(it.ruleId || it.rule_id || it.id || it.checkId || `ISSUE-${i + 1}`).toUpperCase()}`;
    const file = it.file || it.path || it.location?.file || it.component || 'unknown';
    const line = Number(it.line || it.startLine || it.location?.line || 1);
    const title = it.title || it.name || it.message || ruleId;
    const pkg = it.package || it.dependency;
    const fixedVersion = it.fixedVersion || it.fix_version || it.recommendedVersion;
    const installedVersion = it.installedVersion || it.version;

    findings.push({
      id: `${ruleId}:${file}:${line}`,
      ruleId,
      title,
      description: it.description || it.details || title,
      severity: normalizeSeverity(it.severity || it.level || it.risk, 'medium'),
      category: pkg ? 'sca' : it.category === 'secret' ? 'secret' : 'sast',
      engine: 'cyberflow-import',
      file,
      line,
      snippet: it.snippet || it.code || '',
      cwe: Array.isArray(it.cwe) ? it.cwe : it.cwe ? [String(it.cwe)] : [],
      cve: Array.isArray(it.cve) ? it.cve : it.cve ? [String(it.cve)] : [],
      remediation:
        it.remediation ||
        it.fix ||
        (pkg && fixedVersion ? `Upgrade ${pkg} to ${fixedVersion}.` : 'Remediate per Cyberflow scan guidance.'),
      fingerprint: computeFingerprint({ ruleId, file, line, snippet: it.snippet || title }),
      metadata: {
        stage: it.stage || 'cyberflow-import',
        ...(pkg ? { package: pkg, installedVersion, fixedVersion } : {}),
      },
    });
  }

  return findings;
}

export function computeCyberflowSummary(findings) {
  const stages = {
    'static-api-flow': { label: 'Static & OWASP API Flows', count: 0, highest: 'none' },
    secrets: { label: 'Secrets & Credential Hygiene', count: 0, highest: 'none' },
    'composition-nexus': { label: 'SCA, Transitive & Nexus Gate', count: 0, highest: 'none' },
    external: { label: 'External / Imported Scanners', count: 0, highest: 'none' },
  };

  let weightedRisk = 0;
  const weights = { critical: 25, high: 12, medium: 5, low: 2, info: 0 };

  for (const f of findings) {
    weightedRisk += weights[f.severity] || 0;
    let stageKey = 'static-api-flow';
    if (f.category === 'secret') stageKey = 'secrets';
    else if (f.category === 'sca') stageKey = 'composition-nexus';
    else if (f.engine === 'cyberflow-import' || f.engine === 'semgrep' || f.engine === 'trivy') {
      stageKey = 'external';
    }

    const st = stages[stageKey];
    st.count++;
    if (st.highest === 'none' || (SEVERITY_RANK[f.severity] || 0) > (SEVERITY_RANK[st.highest] || 0)) {
      st.highest = f.severity;
    }
  }

  const riskScore = Math.min(100, weightedRisk);
  return {
    riskScore,
    grade: riskScore === 0 ? 'A' : riskScore < 20 ? 'B' : riskScore < 45 ? 'C' : riskScore < 75 ? 'D' : 'F',
    stages,
  };
}
