import { SAST_RULES } from './rules/sast-rules.js';
import { CYBERFLOW_RULES } from './rules/cyberflow-rules.js';
import { UBUNTU_RULES } from './rules/ubuntu-rules.js';
import { compareVersions, matchOfflineAdvisories } from './rules/sca-advisories.js';

const ALL_STATIC_RULES = [...SAST_RULES, ...CYBERFLOW_RULES, ...UBUNTU_RULES];

export const TOOL_NAME = 'vuln-analyzer';
export const TOOL_VERSION = '1.0.0';

export const SEVERITY_RANK = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const SECRET_RULES = [
  {
    id: 'SECRET-AWS-001',
    title: 'Hardcoded AWS Access Key ID',
    severity: 'critical',
    pattern: /\b(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b/,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-AWS-002',
    title: 'Hardcoded AWS Secret Access Key',
    severity: 'critical',
    pattern:
      /(?:aws_secret_access_key|awsSecretAccessKey|AWS_SECRET_ACCESS_KEY)\s*[=:]\s*["']?([A-Za-z0-9/+=]{40})["']?/,
    group: 1,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-GH-001',
    title: 'Hardcoded GitHub Token',
    severity: 'critical',
    pattern: /\b(gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-GL-001',
    title: 'Hardcoded GitLab Personal Access Token',
    severity: 'critical',
    pattern: /\b(glpat-[A-Za-z0-9\-_]{20,})\b/,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-GCP-001',
    title: 'Hardcoded Google API Key',
    severity: 'high',
    pattern: /\b(AIza[0-9A-Za-z\-_]{35})\b/,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-SLACK-001',
    title: 'Hardcoded Slack Token',
    severity: 'high',
    pattern: /\b(xox[baprs]-[0-9]{10,}-[0-9A-Za-z\-]{10,})\b/,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-STRIPE-001',
    title: 'Hardcoded Stripe Live API Key',
    severity: 'critical',
    pattern: /\b((?:sk|rk)_live_[0-9a-zA-Z]{24,})\b/,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-OPENAI-001',
    title: 'Hardcoded OpenAI / Anthropic API Key',
    severity: 'critical',
    pattern: /\b(sk-(?:proj-|ant-)?[A-Za-z0-9\-_]{24,})\b/,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-PRIVKEY-001',
    title: 'Hardcoded Private Cryptographic Key',
    severity: 'critical',
    pattern: /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/,
    cwe: ['CWE-321', 'CWE-798'],
  },
  {
    id: 'SECRET-JDBC-001',
    title: 'JDBC connection string with embedded credentials',
    severity: 'high',
    pattern: /jdbc:[a-z0-9:]+:\/\/[^"'\s]*[?&;](?:password|pwd)=([^"'\s&;${}]{4,})/i,
    group: 1,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-GENERIC-001',
    title: 'Possible hardcoded password, secret, or API token',
    severity: 'high',
    pattern:
      /\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|jwt[_-]?secret|private[_-]?key)\s*[:=]\s*["']?([A-Za-z0-9!@#$%^&*_\-+=/.]{10,})["']?/i,
    group: 1,
    minEntropy: 3.1,
    cwe: ['CWE-798'],
  },
];

const PLACEHOLDER_RE =
  /^(?:(?:changeme|change_me|example|sample|dummy|placeholder|replace[_-]?me|todo|test|password|secret|redacted|masked|none|null|true|false)$|your[_-]|<.*>|\$\{.*\}|\$[A-Z_]+)/i;

function shannonEntropy(str) {
  if (!str) return 0;
  const freq = new Map();
  for (const ch of str) freq.set(ch, (freq.get(ch) || 0) + 1);
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function redactSecret(secret) {
  if (!secret || secret.length <= 6) return '***REDACTED***';
  return `${secret.slice(0, 3)}${'*'.repeat(Math.min(12, secret.length - 5))}${secret.slice(-2)}`;
}

function isLikelyPlaceholder(value) {
  const v = value.trim();
  if (!v) return true;
  if (v.includes('${') || v.includes('{{') || v.includes('#{')) return true;
  if (PLACEHOLDER_RE.test(v)) return true;
  if (/^(.)\1{5,}$/.test(v)) return true;
  if (/^[a-z_.-]+$/.test(v) && v.includes('.')) return true;
  return false;
}

export function classifyFile(filename, content = '') {
  const base = String(filename || '').toLowerCase().split(/[\\/]/).pop();
  if (/^dockerfile(\..+)?$/i.test(base) || base === 'containerfile') return 'dockerfile';
  if (base.endsWith('.sh') || base.endsWith('.bash') || base === 'sshd_config' || base === 'sources.list') return 'shell';
  if (base === 'pom.xml' || (base.endsWith('.xml') && /<dependencies>/.test(content))) return 'pom';
  if (base === 'build.gradle' || base === 'build.gradle.kts' || base.endsWith('.gradle') || base.endsWith('.kts')) {
    return 'gradle';
  }
  if (base === 'gradle.lockfile') return 'lockfile';
  if (base === 'libs.versions.toml' || base.endsWith('.toml')) return 'toml';
  if (base.endsWith('.java')) return 'java';
  if (base.endsWith('.kt')) return 'kotlin';
  if (base.endsWith('.xml')) return 'xml';
  if (base.endsWith('.yml') || base.endsWith('.yaml')) return 'yaml';
  if (base.endsWith('.properties') || base.startsWith('.env')) return 'properties';

  // Content fallback for pasted snippets
  if (/<project[\s>]|<dependencies>/.test(content)) return 'pom';
  if (/\[versions\]|\[libraries\]/.test(content)) return 'toml';
  if (/\bdependencies\s*\{[\s\S]*(?:implementation|api|runtimeOnly)\s*[("']/.test(content)) return 'gradle';
  if (/\bfun\s+[a-zA-Z0-9_]+\s*\(|\boverride\s+fun\b|\bval\s+\w+/.test(content)) return 'kotlin';
  if (/^\s*(?:package|public\s+class|import\s+java\.)/m.test(content)) return 'java';
  if (/^\s*FROM\s+[^\s]+/im.test(content)) return 'dockerfile';
  if (/^#!\/(?:usr\/bin\/env\s+)?(?:ba)?sh|\bapt-get\s+install\b/im.test(content)) return 'shell';
  if (/^\s*[a-zA-Z0-9_.-]+\s*:\s*/m.test(content) && !content.includes(';')) return 'yaml';
  return 'java';
}

function getSastLang(kind) {
  if (kind === 'pom') return 'xml';
  if (kind === 'lockfile') return 'other';
  return kind;
}

function isCommentLine(line, lang) {
  const t = line.trim();
  if (!t) return true;
  if (lang === 'java' || lang === 'kotlin' || lang === 'gradle') {
    return t.startsWith('//') || t.startsWith('/*') || t.startsWith('*') || t.startsWith('*/');
  }
  if (lang === 'yaml' || lang === 'properties' || lang === 'toml' || lang === 'dockerfile' || lang === 'shell') {
    return t.startsWith('#') || t.startsWith('!');
  }
  if (lang === 'xml') return t.startsWith('<!--');
  return false;
}

function isSuppressed(lines, idx, ruleId) {
  const check = (text) => {
    const m = (text || '').match(/vuln-analyzer-ignore(?::\s*([A-Z0-9_,\s-]+))?/i);
    if (!m) return false;
    if (!m[1]) return true;
    const ids = m[1].split(/[,\s]+/).map((s) => s.trim().toUpperCase()).filter(Boolean);
    return ids.includes(ruleId.toUpperCase()) || ids.includes('ALL');
  };
  return check(lines[idx]) || (idx > 0 && check(lines[idx - 1]));
}

function findLineNumber(content, needle) {
  if (!needle) return 1;
  const idx = content.indexOf(needle);
  if (idx === -1) return 1;
  return content.slice(0, idx).split(/\r?\n/).length;
}

function parsePomDeps(content, file) {
  const deps = [];
  const props = {};
  const clean = content.replace(/<!--[\s\S]*?-->/g, '');
  const propsBlock = clean.match(/<properties>([\s\S]*?)<\/properties>/);
  if (propsBlock) {
    const tagRe = /<([a-zA-Z0-9._-]+)>([^<]+)<\/\1>/g;
    let m;
    while ((m = tagRe.exec(propsBlock[1])) !== null) props[m[1].trim()] = m[2].trim();
  }
  const resolve = (v) => v.replace(/\$\{([^}]+)\}/g, (match, k) => (props[k] !== undefined ? props[k] : match));
  const depRe = /<dependency>([\s\S]*?)<\/dependency>/g;
  let m;
  while ((m = depRe.exec(clean)) !== null) {
    const block = m[1];
    const g = block.match(/<groupId>([^<]+)<\/groupId>/);
    const a = block.match(/<artifactId>([^<]+)<\/artifactId>/);
    const v = block.match(/<version>([^<]+)<\/version>/);
    if (!g || !a || !v) continue;
    const groupId = resolve(g[1].trim());
    const artifactId = resolve(a[1].trim());
    const version = resolve(v[1].trim());
    if (!version || version.includes('${')) continue;
    deps.push({
      ecosystem: 'Maven',
      groupId,
      artifactId,
      version,
      file,
      line: findLineNumber(content, `<artifactId>${a[1].trim()}</artifactId>`),
      raw: `${groupId}:${artifactId}:${version}`,
    });
  }
  return deps;
}

function parseGradleDeps(content, file) {
  const deps = [];
  const lines = content.split(/\r?\n/);
  const vars = {};
  for (const line of lines) {
    const vm = line.match(/(?:val|var|def|ext\.)\s*([a-zA-Z0-9_]+)\s*=\s*["']([^"']+)["']/);
    if (vm) vars[vm[1]] = vm[2];
  }
  const interp = (v) =>
    v.replace(/\$\{([a-zA-Z0-9_]+)\}/g, (m, k) => vars[k] ?? m).replace(/\$([a-zA-Z0-9_]+)/g, (m, k) => vars[k] ?? m);
  const coordRe =
    /(?:implementation|api|compileOnly|runtimeOnly|testImplementation|annotationProcessor|kapt|ksp|classpath|enforcedPlatform|platform)\s*(?:\(\s*)?["']([a-zA-Z0-9._-]+):([a-zA-Z0-9._-]+):([^"']+)["']/;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line.startsWith('//') || line.startsWith('*')) continue;
    const m = coordRe.exec(line);
    if (!m) continue;
    const version = interp(m[3].trim());
    if (!version || version.includes('$')) continue;
    deps.push({
      ecosystem: 'Maven',
      groupId: m[1].trim(),
      artifactId: m[2].trim(),
      version,
      file,
      line: i + 1,
      raw: `${m[1].trim()}:${m[2].trim()}:${version}`,
    });
  }
  return deps;
}

function parseTomlDeps(content, file) {
  const deps = [];
  const versions = {};
  const lines = content.split(/\r?\n/);
  let section = '';
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#')) continue;
    const sec = line.match(/^\[([a-zA-Z0-9._-]+)\]$/);
    if (sec) {
      section = sec[1];
      continue;
    }
    if (section === 'versions') {
      const vm = line.match(/^([a-zA-Z0-9._-]+)\s*=\s*["']([^"']+)["']/);
      if (vm) versions[vm[1]] = vm[2];
    } else if (section === 'libraries') {
      const str = line.match(/^[a-zA-Z0-9._-]+\s*=\s*["']([a-zA-Z0-9._-]+):([a-zA-Z0-9._-]+):([^"']+)["']/);
      if (str) {
        deps.push({ ecosystem: 'Maven', groupId: str[1], artifactId: str[2], version: str[3], file, line: i + 1, raw: `${str[1]}:${str[2]}:${str[3]}` });
        continue;
      }
      const mod = line.match(/module\s*=\s*["']([a-zA-Z0-9._-]+):([a-zA-Z0-9._-]+)["']/);
      const grp = line.match(/group\s*=\s*["']([a-zA-Z0-9._-]+)["']/);
      const name = line.match(/name\s*=\s*["']([a-zA-Z0-9._-]+)["']/);
      const ver = line.match(/version\s*=\s*["']([^"']+)["']/);
      const verRef = line.match(/version\.ref\s*=\s*["']([^"']+)["']/);
      const groupId = mod ? mod[1] : grp ? grp[1] : null;
      const artifactId = mod ? mod[2] : name ? name[1] : null;
      const version = ver ? ver[1] : verRef ? versions[verRef[1]] : null;
      if (groupId && artifactId && version) {
        deps.push({ ecosystem: 'Maven', groupId, artifactId, version, file, line: i + 1, raw: `${groupId}:${artifactId}:${version}` });
      }
    }
  }
  return deps;
}

function parseLockfileDeps(content, file) {
  const deps = [];
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#') || line.startsWith('empty=')) continue;
    const coord = line.split('=')[0];
    const parts = coord.split(':');
    if (parts.length !== 3) continue;
    deps.push({ ecosystem: 'Maven', groupId: parts[0], artifactId: parts[1], version: parts[2], file, line: i + 1, raw: coord });
  }
  return deps;
}

function normalizeSeverity(val, fallback = 'high') {
  const s = String(val || '').toLowerCase();
  if (s === 'critical') return 'critical';
  if (s === 'high') return 'high';
  if (s === 'medium' || s === 'moderate') return 'medium';
  if (s === 'low') return 'low';
  return fallback;
}

async function queryOsvBrowser(deps) {
  if (!deps.length) return { findings: [], error: null };
  const map = new Map();
  for (const d of deps) {
    const key = `${d.groupId}:${d.artifactId}@${d.version}`;
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(d);
  }
  const keys = Array.from(map.keys());
  const queries = keys.map((k) => {
    const d = map.get(k)[0];
    return { version: d.version, package: { name: `${d.groupId}:${d.artifactId}`, ecosystem: 'Maven' } };
  });

  try {
    const res = await fetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ queries }),
    });
    if (!res.ok) throw new Error(`OSV API HTTP ${res.status}`);
    const data = await res.json();
    const findings = [];
    for (let i = 0; i < (data.results || []).length; i++) {
      for (const v of data.results[i]?.vulns || []) {
        const cve = [
          ...(v.id?.startsWith('CVE-') ? [v.id] : []),
          ...(v.aliases || []).filter((a) => a.startsWith('CVE-')),
        ];
        let fixedVersion;
        for (const aff of v.affected || []) {
          for (const r of aff.ranges || []) {
            for (const ev of r.events || []) {
              if (ev.fixed) fixedVersion = ev.fixed;
            }
          }
        }
        for (const d of map.get(keys[i])) {
          const pkg = `${d.groupId}:${d.artifactId}`;
          findings.push({
            ruleId: `OSV-${cve[0] || v.id}`,
            title: `${v.summary || v.id} (${pkg}@${d.version})`,
            description: (v.details || v.summary || '').slice(0, 400),
            severity: normalizeSeverity(v.database_specific?.severity, 'high'),
            category: 'sca',
            engine: 'osv-api',
            file: d.file,
            line: d.line,
            snippet: d.raw,
            cve: Array.from(new Set(cve)),
            cwe: [],
            remediation: fixedVersion
              ? `Upgrade ${pkg} to version ${fixedVersion} or newer.`
              : `Review https://osv.dev/vulnerability/${v.id} for patched versions.`,
            metadata: { package: pkg, installedVersion: d.version, fixedVersion },
          });
        }
      }
    }
    return { findings, error: null };
  } catch (err) {
    return { findings: [], error: `Live OSV lookup skipped (${err.message}). Offline advisories still ran.` };
  }
}

export async function scanFilesInBrowser(fileItems, { online = false } = {}) {
  const start = performance.now();
  const findings = [];
  const allDeps = [];
  const warnings = [];

  for (const item of fileItems) {
    const kind = item.kind && item.kind !== 'auto' ? item.kind : classifyFile(item.name, item.content);
    const sastLang = getSastLang(kind);
    const lines = item.content.split(/\r?\n/);

    // 1. SAST + Cyberflow OWASP API / Spring / Container rules
    for (const rule of ALL_STATIC_RULES) {
      if (rule.languages && !rule.languages.includes('all') && !rule.languages.includes(sastLang)) continue;
      if (rule.requireFileMatch && !rule.requireFileMatch.test(item.content)) continue;
      if (rule.excludeFileMatch && rule.excludeFileMatch.test(item.content)) continue;
      for (let i = 0; i < lines.length; i++) {
        if (isCommentLine(lines[i], sastLang)) continue;
        if (!rule.pattern.test(lines[i])) continue;
        if (isSuppressed(lines, i, rule.id)) continue;
        findings.push({
          ruleId: rule.id,
          title: rule.title,
          description: rule.description,
          severity: rule.severity,
          category: 'sast',
          engine: rule.id.startsWith('UBUNTU-')
            ? 'ubuntu-rules'
            : rule.id.startsWith('CF-')
              ? 'cyberflow-rules'
              : 'builtin-sast',
          file: item.name,
          line: i + 1,
          snippet: lines[i].trim().slice(0, 220),
          cwe: rule.cwe || [],
          cve: [],
          remediation: rule.remediation,
          ...(rule.fixExample ? { fixExample: rule.fixExample } : {}),
        });
      }
    }

    // 2. Secrets
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!line || line.length > 2000) continue;
      if (/vuln-analyzer-ignore/i.test(line) || (i > 0 && /vuln-analyzer-ignore/i.test(lines[i - 1]))) continue;
      for (const rule of SECRET_RULES) {
        const m = rule.pattern.exec(line);
        if (!m) continue;
        const secretVal = rule.group ? m[rule.group] : m[0];
        if (rule.group && isLikelyPlaceholder(secretVal)) continue;
        if (rule.minEntropy && shannonEntropy(secretVal) < rule.minEntropy) continue;
        if (
          rule.id === 'SECRET-GENERIC-001' &&
          findings.some((f) => f.file === item.name && f.line === i + 1 && f.category === 'secret')
        ) {
          continue;
        }
        const redacted = redactSecret(secretVal);
        findings.push({
          ruleId: rule.id,
          title: rule.title,
          description: `Potential hardcoded credential detected (${redacted}).`,
          severity: rule.severity,
          category: 'secret',
          engine: 'builtin-secrets',
          file: item.name,
          line: i + 1,
          snippet: line.trim().replace(secretVal, redacted).slice(0, 200),
          cwe: rule.cwe || ['CWE-798'],
          cve: [],
          remediation: 'Revoke/rotate immediately and load from environment variables or a secrets manager.',
        });
      }
    }

    // 3b. Nexus license policy check on pom.xml
    if (kind === 'pom') {
      const denied = ['AGPL', 'SSPL', 'GPL-3', 'GPL-2', 'GPL'];
      const warn = ['LGPL', 'MPL', 'CPL', 'EPL'];
      for (const blk of item.content.matchAll(/<license>([\s\S]*?)<\/license>/g)) {
        const nm = blk[1].match(/<name>([^<]+)<\/name>/);
        if (!nm) continue;
        const lic = nm[1].trim();
        const up = lic.toUpperCase();
        const matchesToken = (tok) => new RegExp(`(?:^|[^A-Z])${tok.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`).test(up);
        const isWarn = warn.some(matchesToken);
        const isDeny = !isWarn && (denied.some(matchesToken) || up.includes('GENERAL PUBLIC LICENSE'));
        if (!isDeny && !isWarn) continue;
        findings.push({
          ruleId: isDeny ? 'NEXUS-LICENSE-DENY' : 'NEXUS-LICENSE-WARN',
          title: `Restricted open-source license declared: ${lic}`,
          description: `Nexus license policy flagged "${lic}".`,
          severity: isDeny ? 'high' : 'low',
          category: 'sca',
          engine: 'nexus-policy',
          file: item.name,
          line: item.content.slice(0, blk.index).split(/\r?\n/).length,
          snippet: `<name>${lic}</name>`,
          cwe: [],
          cve: [],
          remediation: 'Confirm license compatibility with Legal or switch to MIT/Apache-2.0/BSD.',
        });
      }
    }

    // 4. SCA Extraction
    let deps = [];
    if (kind === 'pom') deps = parsePomDeps(item.content, item.name);
    else if (kind === 'gradle') deps = parseGradleDeps(item.content, item.name);
    else if (kind === 'toml') deps = parseTomlDeps(item.content, item.name);
    else if (kind === 'lockfile') deps = parseLockfileDeps(item.content, item.name);
    allDeps.push(...deps);

    for (const d of deps) {
      for (const adv of matchOfflineAdvisories(d)) {
        findings.push({
          ruleId: `SCA-${adv.cve[0] || d.artifactId.toUpperCase()}`,
          title: `${adv.title} (${d.groupId}:${d.artifactId}@${d.version})`,
          description: `Affected by ${adv.cve.join(', ')}.`,
          severity: adv.severity,
          category: 'sca',
          engine: 'builtin-sca',
          file: d.file,
          line: d.line,
          snippet: d.raw,
          cve: adv.cve || [],
          cwe: adv.cwe || [],
          remediation: `Upgrade ${d.groupId}:${d.artifactId} to version ${adv.fixedVersion} or newer.`,
          metadata: {
            package: `${d.groupId}:${d.artifactId}`,
            installedVersion: d.version,
            fixedVersion: adv.fixedVersion,
          },
        });
      }
    }
  }

  if (online && allDeps.length > 0) {
    const osv = await queryOsvBrowser(allDeps);
    findings.push(...osv.findings);
    if (osv.error) warnings.push(osv.error);
  }

  // Deduplicate & sort
  const dedup = new Map();
  for (const f of findings) {
    const key = `${f.ruleId}|${f.file}|${f.line}|${(f.cve || []).join(',')}`;
    if (!dedup.has(key)) dedup.set(key, f);
  }
  const sorted = Array.from(dedup.values()).sort(
    (a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0) || a.file.localeCompare(b.file) || a.line - b.line,
  );

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const weights = { critical: 25, high: 12, medium: 5, low: 2, info: 0 };
  let weighted = 0;
  for (const f of sorted) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    weighted += weights[f.severity] || 0;
  }
  const riskScore = Math.min(100, weighted);

  return {
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    findings: sorted,
    dependencies: allDeps,
    cyberflow: {
      riskScore,
      grade: riskScore === 0 ? 'A' : riskScore < 20 ? 'B' : riskScore < 45 ? 'C' : riskScore < 75 ? 'D' : 'F',
    },
    summary: {
      total: sorted.length,
      bySeverity,
      filesScanned: fileItems.length,
      dependenciesScanned: allDeps.length,
      durationMs: Math.round(performance.now() - start),
    },
    warnings,
    fixes: computeBrowserFixes(fileItems, sorted),
  };
}

function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function computeBrowserFixes(fileItems, findings) {
  const upgradesByFile = new Map();
  for (const f of findings) {
    if (f.category !== 'sca') continue;
    const pkg = f.metadata?.package;
    const from = f.metadata?.installedVersion;
    const to = f.metadata?.fixedVersion;
    if (!pkg || !from || !to || compareVersions(to, from) <= 0) continue;
    if (!upgradesByFile.has(f.file)) upgradesByFile.set(f.file, new Map());
    const m = upgradesByFile.get(f.file);
    const ex = m.get(pkg);
    if (!ex) m.set(pkg, { pkg, from, to, cves: [...(f.cve || [])] });
    else if (compareVersions(to, ex.to) > 0) ex.to = to;
  }

  const fixedFiles = [];
  for (const item of fileItems) {
    const pkgMap = upgradesByFile.get(item.name);
    if (!pkgMap || pkgMap.size === 0) continue;
    const kind = item.kind && item.kind !== 'auto' ? item.kind : classifyFile(item.name, item.content);
    let updated = item.content;
    const applied = [];

    for (const up of pkgMap.values()) {
      const [g, a] = up.pkg.split(':');
      let changed = false;
      if (kind === 'pom') {
        const props = new Set();
        const depRe = new RegExp(
          `(<dependency>[\\s\\S]*?<groupId>\\s*${escapeRegExp(g)}\\s*</groupId>[\\s\\S]*?<artifactId>\\s*${escapeRegExp(a)}\\s*</artifactId>[\\s\\S]*?<version>)([^<]+)(</version>[\\s\\S]*?</dependency>)`,
          'g',
        );
        updated = updated.replace(depRe, (full, p1, v, p3) => {
          const t = v.trim();
          const pm = t.match(/^\$\{([^}]+)\}$/);
          if (pm) { props.add(pm[1].trim()); return full; }
          if (compareVersions(up.to, t) > 0) { changed = true; return `${p1}${up.to}${p3}`; }
          return full;
        });
        for (const prop of props) {
          const pr = new RegExp(`(<${escapeRegExp(prop)}>\\s*)([^<]+?)(\\s*</${escapeRegExp(prop)}>)`);
          updated = updated.replace(pr, (m, p1, v, p3) => {
            if (compareVersions(up.to, v.trim()) > 0) { changed = true; return `${p1}${up.to}${p3}`; }
            return m;
          });
        }
      } else if (kind === 'gradle') {
        const vars = new Set();
        const cr = new RegExp(`(["']${escapeRegExp(g)}:${escapeRegExp(a)}:)([^"']+)(["'])`, 'g');
        updated = updated.replace(cr, (full, p1, v, q) => {
          const t = v.trim();
          const vm = t.match(/^\$\{?([a-zA-Z0-9_]+)\}?$/);
          if (vm) { vars.add(vm[1]); return full; }
          if (/^\d/.test(t) && compareVersions(up.to, t) > 0) { changed = true; return `${p1}${up.to}${q}`; }
          return full;
        });
        for (const vn of vars) {
          const vr = new RegExp(`((?:val|var|def|ext\\.)\\s*${escapeRegExp(vn)}\\s*=\\s*["'])([^"']+)(["'])`);
          updated = updated.replace(vr, (m, p1, v, p3) => {
            if (/^\d/.test(v.trim()) && compareVersions(up.to, v.trim()) > 0) { changed = true; return `${p1}${up.to}${p3}`; }
            return m;
          });
        }
      } else if (kind === 'toml') {
        const refs = new Set();
        const dr = new RegExp(`(["']${escapeRegExp(g)}:${escapeRegExp(a)}:)([^"']+)(["'])`, 'g');
        updated = updated.replace(dr, (m, p1, v, p3) => {
          if (compareVersions(up.to, v.trim()) > 0) { changed = true; return `${p1}${up.to}${p3}`; }
          return m;
        });
        const lines = updated.split(/\r?\n/);
        for (let i = 0; i < lines.length; i++) {
          const hasMod = new RegExp(`module\\s*=\\s*["']${escapeRegExp(up.pkg)}["']`).test(lines[i]);
          const hasGN = new RegExp(`group\\s*=\\s*["']${escapeRegExp(g)}["']`).test(lines[i]) && new RegExp(`name\\s*=\\s*["']${escapeRegExp(a)}["']`).test(lines[i]);
          if (!hasMod && !hasGN) continue;
          const rm = lines[i].match(/version\.ref\s*=\s*["']([^"']+)["']/);
          if (rm) { refs.add(rm[1]); continue; }
          const im = lines[i].match(/(version\s*=\s*["'])([^"']+)(["'])/);
          if (im && compareVersions(up.to, im[2].trim()) > 0) {
            lines[i] = lines[i].replace(im[0], `${im[1]}${up.to}${im[3]}`);
            changed = true;
          }
        }
        updated = lines.join('\n');
        if (refs.size) {
          const vl = updated.split(/\r?\n/);
          let inV = false;
          for (let i = 0; i < vl.length; i++) {
            const tr = vl[i].trim();
            const sec = tr.match(/^\[([a-zA-Z0-9._-]+)\]$/);
            if (sec) { inV = sec[1] === 'versions'; continue; }
            if (!inV) continue;
            for (const r of refs) {
              const rr = new RegExp(`^(${escapeRegExp(r)}\\s*=\\s*["'])([^"']+)(["'])`);
              const m = tr.match(rr);
              if (m && compareVersions(up.to, m[2].trim()) > 0) {
                vl[i] = vl[i].replace(rr, `$1${up.to}$3`);
                changed = true;
              }
            }
          }
          updated = vl.join('\n');
        }
      }
      if (changed) applied.push(up);
    }

    if (applied.length > 0 && updated !== item.content) {
      fixedFiles.push({
        name: item.name,
        original: item.content,
        updated,
        applied,
      });
    }
  }
  return fixedFiles;
}

export function exportSarif(result) {
  const rules = new Map();
  for (const f of result.findings) {
    if (!rules.has(f.ruleId)) {
      rules.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: f.title },
        help: { text: f.remediation || f.description || f.title },
        defaultConfiguration: {
          level: f.severity === 'critical' || f.severity === 'high' ? 'error' : f.severity === 'medium' ? 'warning' : 'note',
        },
      });
    }
  }
  return JSON.stringify(
    {
      $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: TOOL_NAME, version: TOOL_VERSION, rules: Array.from(rules.values()) } },
          results: result.findings.map((f) => ({
            ruleId: f.ruleId,
            level: f.severity === 'critical' || f.severity === 'high' ? 'error' : f.severity === 'medium' ? 'warning' : 'note',
            message: { text: `${f.title}${f.remediation ? ` — Fix: ${f.remediation}` : ''}` },
            locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line || 1 } } }],
          })),
        },
      ],
    },
    null,
    2,
  );
}

export function exportCycloneDx(result) {
  const seen = new Set();
  const components = [];
  for (const d of result.dependencies || []) {
    const purl = `pkg:maven/${d.groupId}/${d.artifactId}@${d.version}`;
    if (seen.has(purl)) continue;
    seen.add(purl);
    components.push({
      type: 'library',
      group: d.groupId,
      name: d.artifactId,
      version: d.version,
      purl,
      'bom-ref': purl,
    });
  }
  return JSON.stringify(
    {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      version: 1,
      metadata: {
        timestamp: new Date().toISOString(),
        tools: [{ vendor: 'vuln-analyzer', name: TOOL_NAME, version: TOOL_VERSION }],
      },
      components,
      vulnerabilities: (result.findings || [])
        .filter((f) => f.category === 'sca')
        .map((f) => ({
          id: f.cve?.[0] || f.ruleId,
          ratings: [{ severity: f.severity }],
          description: f.title,
          recommendation: f.remediation,
        })),
    },
    null,
    2,
  );
}

export function exportMarkdown(result) {
  const { summary, findings } = result;
  const lines = [
    `## Security Scan Report`,
    '',
    `| Critical | High | Medium | Low | Total |`,
    `| :---: | :---: | :---: | :---: | :---: |`,
    `| **${summary.bySeverity.critical}** | **${summary.bySeverity.high}** | ${summary.bySeverity.medium} | ${summary.bySeverity.low} | **${summary.total}** |`,
    '',
  ];
  if (!findings.length) return lines.concat('No vulnerabilities detected.').join('\n');
  lines.push('| Severity | Rule | Location | Finding | Remediation |', '| :--- | :--- | :--- | :--- | :--- |');
  for (const f of findings) {
    const esc = (s) => String(s || '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
    lines.push(`| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | \`${esc(f.file)}:${f.line}\` | ${esc(f.title)} | ${esc(f.remediation)} |`);
  }
  return lines.join('\n');
}
