import fs from 'node:fs';
import path from 'node:path';
import { computeFingerprint } from '../baseline.mjs';
import { normalizeSeverity } from '../config.mjs';
import { matchOfflineAdvisories } from './sca-advisories.mjs';

const DEFAULT_DENIED_LICENSES = ['AGPL', 'SSPL', 'GPL-3', 'GPL-2', 'GPL'];
const DEFAULT_WARNING_LICENSES = ['LGPL', 'MPL', 'CPL', 'EPL'];

function cvssToSeverity(score) {
  const n = Number(score);
  if (Number.isNaN(n)) return 'medium';
  if (n >= 9.0) return 'critical';
  if (n >= 7.0) return 'high';
  if (n >= 4.0) return 'medium';
  if (n > 0) return 'low';
  return 'info';
}

/**
 * Checks declared Maven <licenses> inside pom.xml files against org license policy.
 */
export function runLicenseChecks(files, config = {}) {
  const denied = (config.deniedLicenses || DEFAULT_DENIED_LICENSES).map((l) => l.toUpperCase());
  const warnings = (config.warningLicenses || DEFAULT_WARNING_LICENSES).map((l) => l.toUpperCase());
  const findings = [];

  for (const file of files) {
    if (path.basename(file.relPath).toLowerCase() !== 'pom.xml') continue;
    let content;
    try {
      content = fs.readFileSync(file.absPath, 'utf8');
    } catch {
      continue;
    }
    const licenseBlocks = content.matchAll(/<license>([\s\S]*?)<\/license>/g);
    for (const block of licenseBlocks) {
      const nameMatch = block[1].match(/<name>([^<]+)<\/name>/);
      if (!nameMatch) continue;
      const licName = nameMatch[1].trim();
      const upper = licName.toUpperCase();
      const line = content.slice(0, block.index).split(/\r?\n/).length;

      const matchesToken = (token) => new RegExp(`(?:^|[^A-Z])${token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`).test(upper);
      const isWarn = warnings.some(matchesToken);
      const isDenied = !isWarn && (denied.some(matchesToken) || upper.includes('GENERAL PUBLIC LICENSE'));
      if (!isDenied && !isWarn) continue;

      const ruleId = isDenied ? 'NEXUS-LICENSE-DENY' : 'NEXUS-LICENSE-WARN';
      findings.push({
        id: `${ruleId}:${file.relPath}:${line}`,
        ruleId,
        title: `Restricted open-source license declared: ${licName}`,
        description: `Nexus license policy flagged "${licName}" as ${isDenied ? 'disallowed copyleft/restrictive' : 'requiring legal review'}.`,
        severity: isDenied ? 'high' : 'low',
        category: 'sca',
        engine: 'nexus-policy',
        file: file.relPath,
        line,
        snippet: `<name>${licName}</name>`,
        cwe: [],
        owasp: ['A06:2021-Vulnerable and Outdated Components'],
        remediation: 'Confirm license compatibility with Legal or replace with a permissive alternative (MIT, Apache-2.0, BSD).',
        fingerprint: computeFingerprint({ ruleId, file: file.relPath, line, snippet: licName }),
        metadata: { license: licName, policy: isDenied ? 'deny' : 'warn' },
      });
    }
  }

  return findings;
}

/**
 * Parses transitive Maven/Gradle dependency trees if exported to files in the repo:
 * e.g. `mvn dependency:tree -DoutputFile=maven-dependency-tree.txt`
 * or `./gradlew dependencies > gradle-dependencies.txt`
 */
export function extractTransitiveDependencies(files) {
  const deps = [];
  const treeLineRe = /([a-zA-Z0-9._-]+):([a-zA-Z0-9._-]+):(?:jar|war|pom|bundle|aar)?:?([0-9][a-zA-Z0-9._-]*)/;

  for (const file of files) {
    const base = path.basename(file.relPath).toLowerCase();
    if (!/(dependency-tree|dependencies)\.txt$/.test(base)) continue;

    let content;
    try {
      content = fs.readFileSync(file.absPath, 'utf8');
    } catch {
      continue;
    }

    const lines = content.split(/\r?\n/);
    const seen = new Set();
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!/[+\\|]---|\+-|\\-/.test(line)) continue;
      const m = treeLineRe.exec(line);
      if (!m) continue;
      const raw = `${m[1]}:${m[2]}:${m[3]}`;
      if (seen.has(raw)) continue;
      seen.add(raw);
      deps.push({
        ecosystem: 'Maven',
        groupId: m[1],
        artifactId: m[2],
        version: m[3],
        file: file.relPath,
        line: i + 1,
        raw,
        transitive: true,
      });
    }
  }

  return deps;
}

export function runTransitiveSca(files) {
  const deps = extractTransitiveDependencies(files);
  const findings = [];

  for (const dep of deps) {
    for (const adv of matchOfflineAdvisories(dep)) {
      const ruleId = `NEXUS-TRANSITIVE-${adv.cve[0] || dep.artifactId.toUpperCase()}`;
      findings.push({
        id: `${ruleId}:${dep.file}:${dep.line}`,
        ruleId,
        title: `[Transitive] ${adv.title} (${dep.groupId}:${dep.artifactId}@${dep.version})`,
        description: `Transitive dependency ${dep.raw} is affected by ${adv.cve.join(', ')}.`,
        severity: adv.severity,
        category: 'sca',
        engine: 'nexus-transitive',
        file: dep.file,
        line: dep.line,
        snippet: dep.raw,
        cve: adv.cve || [],
        cwe: adv.cwe || [],
        owasp: ['A06:2021-Vulnerable and Outdated Components'],
        remediation: `Override or exclude ${dep.groupId}:${dep.artifactId} and pin to ${adv.fixedVersion} or newer.`,
        fingerprint: computeFingerprint({ ruleId, file: dep.file, line: dep.line, cve: adv.cve }),
        metadata: {
          package: `${dep.groupId}:${dep.artifactId}`,
          installedVersion: dep.version,
          fixedVersion: adv.fixedVersion,
          transitive: true,
        },
      });
    }
  }

  return { findings, count: deps.length };
}

/**
 * Imports a Sonatype Nexus IQ / Lifecycle policy evaluation JSON report.
 * Maps security vulnerabilities and license threats into vuln-analyzer findings
 * so --auto-fix-versions can automatically upgrade them when Maven coordinates match.
 */
export function importNexusIqReport(reportPath, defaultBuildFile = 'pom.xml') {
  const absPath = path.resolve(reportPath);
  if (!fs.existsSync(absPath)) {
    throw new Error(`Nexus IQ report not found: ${absPath}`);
  }
  const raw = JSON.parse(fs.readFileSync(absPath, 'utf8'));
  const findings = [];

  const components = raw.components || raw.componentDetails || [];
  for (const entry of components) {
    const comp = entry.component || entry;
    const coords = comp.componentIdentifier?.coordinates || {};
    const groupId = coords.groupId || comp.groupId;
    const artifactId = coords.artifactId || comp.artifactId;
    const version = coords.version || comp.version;
    const pkg = groupId && artifactId ? `${groupId}:${artifactId}` : comp.displayName || 'unknown';
    const file = entry.pathnames?.[0] || comp.pathnames?.[0] || defaultBuildFile;

    // 1. Security vulnerabilities from Nexus IQ
    const vulns = entry.securityData?.securityVulnerabilities || comp.securityVulnerabilities || [];
    for (const v of vulns) {
      const ref = v.reference || v.id || 'UNKNOWN';
      const ruleId = `NEXUS-${ref}`;
      const sev = v.severity !== undefined ? cvssToSeverity(v.severity) : normalizeSeverity(v.threatLevel, 'high');
      const fixedVersion = v.remediationVersion || v.fixedVersion || comp.recommendedVersion;
      findings.push({
        id: `${ruleId}:${file}:${pkg}`,
        ruleId,
        title: `${v.description || ref} (${pkg}@${version || '?'})`,
        description: `Nexus IQ reported ${ref} on ${pkg}@${version || 'unknown'}.`,
        severity: sev,
        category: 'sca',
        engine: 'nexus-iq-import',
        file,
        line: 1,
        snippet: version ? `${pkg}:${version}` : pkg,
        cve: ref.startsWith('CVE-') ? [ref] : [],
        cwe: v.cwe ? [String(v.cwe)] : [],
        owasp: ['A06:2021-Vulnerable and Outdated Components'],
        remediation: fixedVersion
          ? `Upgrade ${pkg} to ${fixedVersion} (recommended by Nexus IQ).`
          : `Review ${v.url || ref} in Sonatype Nexus IQ.`,
        fingerprint: computeFingerprint({ ruleId, file, line: 1, cve: [ref] }),
        metadata: {
          package: pkg,
          installedVersion: version,
          fixedVersion,
          nexusSource: v.source || 'Nexus IQ',
        },
      });
    }

    // 2. Policy alerts / license violations
    const alerts = entry.policyAlerts || [];
    for (const alert of alerts) {
      const policyName = alert.policyName || 'Nexus Policy Violation';
      const threat = Number(alert.threatLevel ?? 5);
      const sev = threat >= 9 ? 'critical' : threat >= 7 ? 'high' : threat >= 4 ? 'medium' : 'low';
      const ruleId = `NEXUS-POLICY-${policyName.toUpperCase().replace(/[^A-Z0-9]+/g, '-').slice(0, 32)}`;
      findings.push({
        id: `${ruleId}:${file}:${pkg}`,
        ruleId,
        title: `${policyName} (${pkg}@${version || '?'})`,
        description: alert.policyViolationReason || `Triggered Nexus IQ policy "${policyName}" (threat level ${threat}).`,
        severity: sev,
        category: 'sca',
        engine: 'nexus-iq-import',
        file,
        line: 1,
        snippet: version ? `${pkg}:${version}` : pkg,
        remediation: `Resolve Nexus IQ policy "${policyName}" for ${pkg}.`,
        fingerprint: computeFingerprint({ ruleId, file, line: 1, snippet: pkg }),
        metadata: { package: pkg, installedVersion: version, policyName, threatLevel: threat },
      });
    }
  }

  return findings;
}

/**
 * Checks a private Sonatype Nexus Repository Maven feed for available versions of a package.
 */
export async function lookupNexusMetadataVersions(pkg, nexusConfig = {}) {
  const baseUrl = (nexusConfig.url || process.env.NEXUS_URL || '').replace(/\/$/, '');
  const repo = nexusConfig.repo || process.env.NEXUS_REPO || 'maven-public';
  if (!baseUrl) return null;

  const [groupId, artifactId] = pkg.split(':');
  if (!groupId || !artifactId) return null;
  const metaUrl = `${baseUrl}/repository/${encodeURIComponent(repo)}/${groupId.replace(/\./g, '/')}/${encodeURIComponent(artifactId)}/maven-metadata.xml`;

  const headers = {};
  const user = nexusConfig.user || process.env.NEXUS_USER;
  const token = nexusConfig.token || process.env.NEXUS_TOKEN;
  if (user && token) {
    headers.Authorization = `Basic ${Buffer.from(`${user}:${token}`).toString('base64')}`;
  }

  const res = await fetch(metaUrl, { headers, signal: AbortSignal.timeout(8000) });
  if (!res.ok) return null;
  const xml = await res.text();
  const versions = Array.from(xml.matchAll(/<version>([^<]+)<\/version>/g)).map((m) => m[1].trim());
  return { url: metaUrl, versions };
}
