import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveConfig, meetsThreshold, SEVERITY_ORDER } from './config.mjs';
import { discoverFiles } from './scanner.mjs';
import { loadBaseline, applyBaseline, writeBaseline, dedupeAndSort } from './baseline.mjs';
import { runSastEngine } from './engines/sast.mjs';
import { runSecretsEngine } from './engines/secrets.mjs';
import { runScaEngine } from './engines/sca.mjs';
import { applyDependencyFixes } from './engines/sca-fixer.mjs';
import { runCyberflowRulePack, importCyberflowReport, computeCyberflowSummary } from './engines/cyberflow.mjs';
import { runLicenseChecks, runTransitiveSca, importNexusIqReport } from './engines/nexus.mjs';
import { runUbuntuRulePack, runUbuntuHostScan } from './engines/ubuntu.mjs';
import { runExternalScanners } from './engines/orchestrator.mjs';
import { runAiReview } from './engines/ai-review.mjs';
import { formatTerminal } from './reporters/terminal.mjs';
import { formatJson } from './reporters/json.mjs';
import { formatSarif } from './reporters/sarif.mjs';
import { formatMarkdown } from './reporters/markdown.mjs';
import { formatJunit } from './reporters/junit.mjs';
import { formatCycloneDx } from './reporters/cyclonedx.mjs';
import { computeFilesDigest, readCache, writeCache } from './prestart.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));

export const TOOL_NAME = 'vuln-analyzer';
export const TOOL_VERSION = pkg.version || '1.0.0';

export function formatReport(result, format = 'terminal', options = {}) {
  switch (format) {
    case 'json':
      return formatJson(result);
    case 'sarif':
      return formatSarif(result);
    case 'markdown':
      return formatMarkdown(result);
    case 'junit':
      return formatJunit(result);
    case 'cyclonedx':
      return formatCycloneDx(result, options.files || []);
    case 'terminal':
    default:
      return formatTerminal(result, options);
  }
}

export async function runScan(rawOptions = {}) {
  const start = Date.now();
  const config = rawOptions.configPath !== undefined || !rawOptions.maxFileSizeBytes
    ? resolveConfig(rawOptions)
    : rawOptions;

  if (!fs.existsSync(config.target)) {
    throw new Error(`Target path does not exist: ${config.target}`);
  }

  const { rootDir, files } = discoverFiles(config);

  // Fast cache check for local --pre-start restarts when nothing changed
  const canUseCache = Boolean(
    config.useCache &&
      !config.online &&
      !config.aiReview &&
      !config.writeBaseline &&
      !config.fix &&
      !config.dryRun &&
      !config.autoFixVersions &&
      !config.importNexus &&
      !config.importCyberflow,
  );
  let cacheDigest;
  if (canUseCache) {
    cacheDigest = computeFilesDigest(files, config);
    const cached = readCache(rootDir);
    if (cached && cached.digest === cacheDigest) {
      const result = {
        tool: cached.tool || { name: TOOL_NAME, version: TOOL_VERSION },
        target: cached.target || config.target,
        timestamp: new Date(cached.timestamp).toISOString(),
        findings: cached.findings || [],
        summary: {
          ...cached.summary,
          durationMs: Date.now() - start,
          cached: true,
        },
        errors: cached.errors || [],
      };
      if (config.output) {
        const outPath = path.resolve(config.output);
        fs.mkdirSync(path.dirname(outPath), { recursive: true });
        fs.writeFileSync(outPath, formatReport(result, config.format, { noColor: true }), 'utf8');
      }
      return { result, config };
    }
  }

  const allFindings = [];
  const enginesRun = [];
  const enginesSkipped = [];
  const errors = [];
  let dependenciesScanned = 0;

  const wantBuiltin =
    config.scanners.includes('builtin') ||
    config.scanners.includes('all') ||
    config.scanners.includes('auto') ||
    config.cyberflow;

  const wantSast = wantBuiltin || config.scanners.includes('sast');
  const wantSecrets = wantBuiltin || config.scanners.includes('secrets');
  const wantSca = wantBuiltin || config.scanners.includes('sca') || config.scanners.includes('nexus');
  const wantCyberflow =
    config.cyberflow || config.scanners.includes('cyberflow') || config.scanners.includes('all');
  const wantUbuntu =
    config.ubuntu ||
    config.ubuntuHost ||
    config.cyberflow ||
    config.scanners.includes('ubuntu') ||
    config.scanners.includes('all');
  const wantNexus =
    config.checkLicenses ||
    config.cyberflow ||
    config.scanners.includes('nexus') ||
    config.scanners.includes('all');

  if (wantSast) {
    allFindings.push(...runSastEngine(files, config));
    enginesRun.push('builtin-sast');
  }

  if (wantSecrets) {
    allFindings.push(...runSecretsEngine(files, config));
    enginesRun.push('builtin-secrets');
  }

  if (wantSca) {
    const scaRes = await runScaEngine(files, config);
    allFindings.push(...scaRes.findings);
    dependenciesScanned = scaRes.dependenciesScanned;
    enginesRun.push(config.online ? 'builtin-sca+osv-api' : 'builtin-sca');
    errors.push(...scaRes.errors);
  }

  // Cyberflow extended OWASP API / Spring / Container rule pack
  if (wantCyberflow) {
    allFindings.push(...runCyberflowRulePack(files, config));
    enginesRun.push('cyberflow-rules');
  }

  // Ubuntu / Debian Dockerfile, APT, SSH, firewall & shell script checks (+ optional live host scan)
  if (wantUbuntu) {
    allFindings.push(...runUbuntuRulePack(files, config));
    enginesRun.push('ubuntu-rules');
    if (config.ubuntuHost || config.scanners.includes('ubuntu-host')) {
      const hostRes = runUbuntuHostScan();
      if (hostRes.hostInfo.skippedReason) {
        enginesSkipped.push({ engine: 'ubuntu-host', reason: hostRes.hostInfo.skippedReason });
      } else {
        allFindings.push(...hostRes.findings);
        enginesRun.push('ubuntu-host');
      }
    }
  }

  // Nexus policy checks (OSS licenses + transitive dependency trees)
  if (wantNexus) {
    const licFindings = runLicenseChecks(files, config);
    const transRes = runTransitiveSca(files);
    allFindings.push(...licFindings, ...transRes.findings);
    dependenciesScanned += transRes.count;
    enginesRun.push('nexus-policy');
  }

  // Optional imported Nexus IQ JSON report
  if (config.importNexus) {
    try {
      allFindings.push(...importNexusIqReport(config.importNexus));
      enginesRun.push('nexus-iq-import');
    } catch (err) {
      errors.push({ engine: 'nexus-iq-import', message: err.message });
    }
  }

  // Optional imported Cyberflow JSON / SARIF report
  if (config.importCyberflow) {
    try {
      allFindings.push(...importCyberflowReport(config.importCyberflow));
      enginesRun.push('cyberflow-import');
    } catch (err) {
      errors.push({ engine: 'cyberflow-import', message: err.message });
    }
  }

  // Optional external OSS scanners (semgrep, gitleaks, trivy, osv-scanner)
  const extRes = runExternalScanners(rootDir, config.scanners);
  allFindings.push(...extRes.findings);
  enginesRun.push(...extRes.enginesRun);
  enginesSkipped.push(...extRes.enginesSkipped);
  errors.push(...extRes.errors);

  // Deduplicate & sort before AI review / baseline
  let findings = dedupeAndSort(allFindings);

  // Optional LLM-assisted contextual diff review
  if (config.aiReview) {
    try {
      const aiRes = await runAiReview(rootDir, findings, config);
      if (aiRes.skipped) {
        enginesSkipped.push({ engine: 'ai-review', reason: aiRes.reason });
      } else {
        findings = dedupeAndSort([...findings, ...aiRes.findings]);
        enginesRun.push(`ai-review (${aiRes.provider})`);
      }
    } catch (err) {
      errors.push({ engine: 'ai-review', message: err.message });
    }
  }

  // Optional baseline write (snapshot current debt)
  if (config.writeBaseline) {
    const outPath = path.resolve(config.writeBaseline);
    writeBaseline(outPath, findings);
  }

  // Optional dependency auto-fix / dry-run upgrade / silent auto-fix-versions
  let remediationResult = null;
  if (config.fix || config.dryRun || config.autoFixVersions) {
    const dryRun = Boolean(config.dryRun && !config.autoFixVersions);
    remediationResult = applyDependencyFixes(rootDir, findings, { dryRun });

    // In autoFixVersions mode, drop findings that were cleanly resolved by bumping versions
    // so developers aren't nagged for version-only issues.
    if (config.autoFixVersions && !dryRun && remediationResult.applied.length > 0) {
      const resolvedKeys = new Set();
      for (const a of remediationResult.applied) {
        resolvedKeys.add(`${a.file}|${a.pkg}`);
      }
      findings = findings.filter((f) => {
        if (f.category !== 'sca') return true;
        const pkg = f.metadata?.package;
        if (!pkg) return true;
        return !resolvedKeys.has(`${f.file}|${pkg}`);
      });
    }
  }

  // Optional baseline filtering
  let suppressedByBaseline = 0;
  if (config.baseline) {
    const baselinePath = path.resolve(config.baseline);
    const baselineSet = loadBaseline(baselinePath);
    const filtered = applyBaseline(findings, baselineSet);
    findings = filtered.active;
    suppressedByBaseline = filtered.suppressed;
  }

  const bySeverity = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, 0]));
  const byCategory = {};
  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    byCategory[f.category] = (byCategory[f.category] || 0) + 1;
  }

  const failedThreshold = findings.some((f) => meetsThreshold(f.severity, config.failOn));
  const cyberflowSummary =
    wantCyberflow || config.importCyberflow ? computeCyberflowSummary(findings) : undefined;

  const result = {
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    target: config.target,
    timestamp: new Date().toISOString(),
    findings,
    summary: {
      total: findings.length,
      bySeverity,
      byCategory,
      suppressedByBaseline,
      filesScanned: files.length,
      dependenciesScanned,
      enginesRun,
      enginesSkipped,
      durationMs: Date.now() - start,
      failedThreshold,
      failOn: config.failOn,
    },
    ...(cyberflowSummary ? { cyberflow: cyberflowSummary } : {}),
    ...(remediationResult ? { fixes: remediationResult } : {}),
    errors,
  };

  if (canUseCache && cacheDigest) {
    writeCache(rootDir, cacheDigest, result);
  }

  if (config.output) {
    const outPath = path.resolve(config.output);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, formatReport(result, config.format, { noColor: true, files }), 'utf8');
  }

  return { result, config, files };
}
