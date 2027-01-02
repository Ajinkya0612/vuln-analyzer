import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { UBUNTU_RULES, UBUNTU_EOL_VERSIONS } from './ubuntu-rules.mjs';
import { runSastEngine } from './sast.mjs';
import { computeFingerprint } from '../baseline.mjs';

export function runUbuntuRulePack(files, config) {
  const ubuntuIds = new Set(UBUNTU_RULES.map((r) => r.id));
  const extendedConfig = {
    ...config,
    customRules: [
      ...(config.customRules || []),
      ...UBUNTU_RULES.map((r) => ({
        ...r,
        pattern: r.pattern.source,
        flags: r.pattern.flags,
      })),
    ],
  };

  return runSastEngine(files, extendedConfig)
    .filter((f) => ubuntuIds.has(f.ruleId))
    .map((f) => ({ ...f, engine: 'ubuntu-rules', metadata: { ...f.metadata, stage: 'ubuntu' } }));
}

function parseOsRelease(content) {
  const info = {};
  for (const line of content.split(/\r?\n/)) {
    const m = line.match(/^([A-Z_]+)=(.*)$/);
    if (!m) continue;
    info[m[1]] = m[2].replace(/^["']|["']$/g, '').trim();
  }
  return info;
}

/**
 * Performs a live Ubuntu/Debian host scan when executed on an Ubuntu Linux machine:
 * - Checks `/etc/os-release` for EOL Ubuntu version
 * - Lists upgradable security packages via `apt list --upgradable` (if available)
 */
export function runUbuntuHostScan() {
  const findings = [];
  const hostInfo = { platform: process.platform, isUbuntu: false, skippedReason: null };

  if (process.platform !== 'linux') {
    hostInfo.skippedReason = `Live Ubuntu host scan skipped on ${process.platform} (Dockerfile/shell/config rules still ran)`;
    return { findings, hostInfo };
  }

  if (!fs.existsSync('/etc/os-release')) {
    hostInfo.skippedReason = '/etc/os-release not found';
    return { findings, hostInfo };
  }

  const osRelease = parseOsRelease(fs.readFileSync('/etc/os-release', 'utf8'));
  const id = (osRelease.ID || '').toLowerCase();
  const ver = osRelease.VERSION_ID || '';
  const codename = (osRelease.VERSION_CODENAME || '').toLowerCase();

  hostInfo.id = id;
  hostInfo.version = ver;
  hostInfo.codename = codename;
  hostInfo.isUbuntu = id === 'ubuntu';

  if (hostInfo.isUbuntu) {
    const known = UBUNTU_EOL_VERSIONS[ver] || UBUNTU_EOL_VERSIONS[codename];
    if (known && known.status === 'eol') {
      const ruleId = 'UBUNTU-HOST-EOL';
      findings.push({
        id: `${ruleId}:/etc/os-release:1`,
        ruleId,
        title: `Ubuntu host ${ver} (${codename}) has reached End-of-Life`,
        description: `This host is running Ubuntu ${ver} (${codename}), which no longer receives standard security updates.`,
        severity: 'critical',
        category: 'sca',
        engine: 'ubuntu-host',
        file: '/etc/os-release',
        line: 1,
        snippet: `VERSION_ID="${ver}"`,
        cwe: ['CWE-1104'],
        remediation: `Upgrade this host to Ubuntu ${known.replacement} LTS (or enable Ubuntu Pro ESM).`,
        fingerprint: computeFingerprint({ ruleId, file: '/etc/os-release', line: 1, snippet: ver }),
      });
    }
  }

  // Check upgradable Ubuntu security packages via `apt` (read-only, non-destructive)
  const aptRes = spawnSync('apt', ['list', '--upgradable'], {
    encoding: 'utf8',
    timeout: 15000,
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  if (aptRes.status === 0 && aptRes.stdout) {
    for (const line of aptRes.stdout.split(/\r?\n/)) {
      if (!line || line.startsWith('Listing...')) continue;
      const m = line.match(/^([^/\s]+)\/([^\s]+)\s+([^\s]+)\s+[^\s]+\s+\[upgradable from:\s+([^\]]+)\]/);
      if (!m) continue;
      const [, pkg, pocket, newVer, oldVer] = m;
      const isSecurity = /security/i.test(pocket);
      if (!isSecurity) continue;

      const ruleId = `UBUNTU-APT-SEC-${pkg.toUpperCase()}`;
      findings.push({
        id: `${ruleId}:${pkg}`,
        ruleId,
        title: `Pending Ubuntu security update: ${pkg} (${oldVer} -> ${newVer})`,
        description: `Package "${pkg}" has a security patch available in pocket "${pocket}".`,
        severity: 'high',
        category: 'sca',
        engine: 'ubuntu-host',
        file: 'apt/packages',
        line: 1,
        snippet: `${pkg}: ${oldVer} -> ${newVer} (${pocket})`,
        cwe: ['CWE-1104'],
        remediation: `Run \`sudo apt-get update && sudo apt-get install --only-upgrade -y ${pkg}\`.`,
        fingerprint: computeFingerprint({ ruleId, file: 'apt/packages', line: 1, snippet: `${pkg}:${oldVer}` }),
        metadata: { package: pkg, installedVersion: oldVer, fixedVersion: newVer, pocket },
      });
    }
  }

  return { findings, hostInfo };
}
