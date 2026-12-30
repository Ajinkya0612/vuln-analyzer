import fs from 'node:fs';
import path from 'node:path';
import { matchOfflineAdvisories } from './sca-advisories.mjs';
import { queryOsvBatch } from './osv-client.mjs';
import { computeFingerprint } from '../baseline.mjs';

function findLineNumber(content, needle) {
  if (!needle) return 1;
  const idx = content.indexOf(needle);
  if (idx === -1) return 1;
  return content.slice(0, idx).split(/\r?\n/).length;
}

function resolveMavenProperties(value, props) {
  if (!value) return value;
  return value.replace(/\$\{([^}]+)\}/g, (match, name) => {
    return props[name] !== undefined ? props[name] : match;
  });
}

function parsePomXml(content, relPath) {
  const deps = [];
  const props = {};

  // Strip XML comments
  const clean = content.replace(/<!--[\s\S]*?-->/g, '');

  // Extract <properties>
  const propsBlock = clean.match(/<properties>([\s\S]*?)<\/properties>/);
  if (propsBlock) {
    const tagRe = /<([a-zA-Z0-9._-]+)>([^<]+)<\/\1>/g;
    let m;
    while ((m = tagRe.exec(propsBlock[1])) !== null) {
      props[m[1].trim()] = m[2].trim();
    }
  }

  // Extract project version as fallback for ${project.version}
  const topVersion = clean.replace(/<parent>[\s\S]*?<\/parent>/, '').match(/<version>([^<]+)<\/version>/);
  if (topVersion) props['project.version'] = topVersion[1].trim();

  // Extract all <dependency> blocks
  const depRe = /<dependency>([\s\S]*?)<\/dependency>/g;
  let m;
  while ((m = depRe.exec(clean)) !== null) {
    const block = m[1];
    const g = block.match(/<groupId>([^<]+)<\/groupId>/);
    const a = block.match(/<artifactId>([^<]+)<\/artifactId>/);
    const v = block.match(/<version>([^<]+)<\/version>/);
    const scope = block.match(/<scope>([^<]+)<\/scope>/);
    if (!g || !a || !v) continue;

    const groupId = resolveMavenProperties(g[1].trim(), props);
    const artifactId = resolveMavenProperties(a[1].trim(), props);
    const version = resolveMavenProperties(v[1].trim(), props);
    if (!version || version.includes('${')) continue;

    const line = findLineNumber(content, m[0].split('\n')[1]?.trim() || `<artifactId>${a[1].trim()}</artifactId>`);
    deps.push({
      ecosystem: 'Maven',
      groupId,
      artifactId,
      version,
      scope: scope ? scope[1].trim() : 'compile',
      file: relPath,
      line,
      raw: `${groupId}:${artifactId}:${version}`,
    });
  }

  return deps;
}

function parseGradleFile(content, relPath) {
  const deps = [];
  const lines = content.split(/\r?\n/);

  // Extract simple version variables (val fooVersion = "1.2.3" / def fooVersion = '1.2.3' / ext.fooVersion = '1.2.3')
  const vars = {};
  for (const line of lines) {
    const vm = line.match(
      /(?:val|var|def|ext\.)\s*([a-zA-Z0-9_]+)\s*=\s*["']([^"']+)["']/,
    );
    if (vm) vars[vm[1]] = vm[2];
    const mapVm = line.match(/^\s*([a-zA-Z0-9_]+)\s*:\s*["']([^"']+)["']\s*,?\s*$/);
    if (mapVm && /version/i.test(mapVm[1])) vars[mapVm[1]] = mapVm[2];
  }

  const interpolate = (ver) =>
    ver
      .replace(/\$\{([a-zA-Z0-9_]+)\}/g, (m, k) => vars[k] ?? m)
      .replace(/\$([a-zA-Z0-9_]+)/g, (m, k) => vars[k] ?? m);

  // Match string notation: implementation("g:a:v") or implementation 'g:a:v'
  const coordRe =
    /(?:implementation|api|compileOnly|runtimeOnly|testImplementation|annotationProcessor|kapt|ksp|classpath|enforcedPlatform|platform)\s*(?:\(\s*)?["']([a-zA-Z0-9._-]+):([a-zA-Z0-9._-]+):([^"']+)["']/;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line.startsWith('//') || line.startsWith('*')) continue;

    const m = coordRe.exec(line);
    if (!m) continue;
    const version = interpolate(m[3].trim());
    if (!version || version.includes('$')) continue;

    deps.push({
      ecosystem: 'Maven',
      groupId: m[1].trim(),
      artifactId: m[2].trim(),
      version,
      file: relPath,
      line: i + 1,
      raw: `${m[1].trim()}:${m[2].trim()}:${version}`,
    });
  }

  return deps;
}

function parseGradleLockfile(content, relPath) {
  const deps = [];
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#') || line.startsWith('empty=')) continue;
    const coord = line.split('=')[0];
    const parts = coord.split(':');
    if (parts.length !== 3) continue;
    deps.push({
      ecosystem: 'Maven',
      groupId: parts[0],
      artifactId: parts[1],
      version: parts[2],
      file: relPath,
      line: i + 1,
      raw: coord,
    });
  }
  return deps;
}

function parseVersionsToml(content, relPath) {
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
      // e.g. log4j = "org.apache.logging.log4j:log4j-core:2.14.1"
      const str = line.match(/^[a-zA-Z0-9._-]+\s*=\s*["']([a-zA-Z0-9._-]+):([a-zA-Z0-9._-]+):([^"']+)["']/);
      if (str) {
        deps.push({
          ecosystem: 'Maven',
          groupId: str[1],
          artifactId: str[2],
          version: str[3],
          file: relPath,
          line: i + 1,
          raw: `${str[1]}:${str[2]}:${str[3]}`,
        });
        continue;
      }

      // e.g. log4j = { group = "...", name = "...", version.ref = "log4j" }
      const mod = line.match(/module\s*=\s*["']([a-zA-Z0-9._-]+):([a-zA-Z0-9._-]+)["']/);
      const grp = line.match(/group\s*=\s*["']([a-zA-Z0-9._-]+)["']/);
      const name = line.match(/name\s*=\s*["']([a-zA-Z0-9._-]+)["']/);
      const ver = line.match(/version\s*=\s*["']([^"']+)["']/);
      const verRef = line.match(/version\.ref\s*=\s*["']([^"']+)["']/);

      const groupId = mod ? mod[1] : grp ? grp[1] : null;
      const artifactId = mod ? mod[2] : name ? name[1] : null;
      const version = ver ? ver[1] : verRef ? versions[verRef[1]] : null;

      if (groupId && artifactId && version) {
        deps.push({
          ecosystem: 'Maven',
          groupId,
          artifactId,
          version,
          file: relPath,
          line: i + 1,
          raw: `${groupId}:${artifactId}:${version}`,
        });
      }
    }
  }

  return deps;
}

export function extractDependencies(files) {
  const deps = [];
  for (const file of files) {
    const base = path.basename(file.relPath).toLowerCase();
    let content;
    try {
      content = fs.readFileSync(file.absPath, 'utf8');
    } catch {
      continue;
    }

    if (base === 'pom.xml') {
      deps.push(...parsePomXml(content, file.relPath));
    } else if (base === 'build.gradle' || base === 'build.gradle.kts') {
      deps.push(...parseGradleFile(content, file.relPath));
    } else if (base === 'gradle.lockfile') {
      deps.push(...parseGradleLockfile(content, file.relPath));
    } else if (base === 'libs.versions.toml') {
      deps.push(...parseVersionsToml(content, file.relPath));
    }
  }
  return deps;
}

export async function runScaEngine(files, config) {
  const deps = extractDependencies(files);
  const findings = [];
  const errors = [];

  // 1. Offline curated Java/Kotlin advisory DB
  for (const dep of deps) {
    const matches = matchOfflineAdvisories(dep);
    for (const adv of matches) {
      const ruleId = `SCA-${adv.cve[0] || dep.artifactId.toUpperCase()}`;
      findings.push({
        id: `${ruleId}:${dep.file}:${dep.line}`,
        ruleId,
        title: `${adv.title} (${dep.groupId}:${dep.artifactId}@${dep.version})`,
        description: `Dependency ${dep.groupId}:${dep.artifactId} version ${dep.version} is affected by ${adv.cve.join(', ')}.`,
        severity: adv.severity,
        category: 'sca',
        engine: 'builtin-sca',
        file: dep.file,
        line: dep.line,
        snippet: dep.raw,
        cwe: adv.cwe || [],
        cve: adv.cve || [],
        owasp: ['A06:2021-Vulnerable and Outdated Components'],
        remediation: `Upgrade ${dep.groupId}:${dep.artifactId} to version ${adv.fixedVersion} or newer.`,
        references: adv.references || [],
        confidence: 'high',
        fingerprint: computeFingerprint({
          ruleId,
          file: dep.file,
          line: dep.line,
          cve: adv.cve,
        }),
        metadata: {
          package: `${dep.groupId}:${dep.artifactId}`,
          installedVersion: dep.version,
          fixedVersion: adv.fixedVersion,
          ecosystem: dep.ecosystem,
        },
      });
    }
  }

  // 2. Optional live OSV.dev batch lookup
  if (config.online && deps.length > 0) {
    try {
      const osvFindings = await queryOsvBatch(deps);
      findings.push(...osvFindings);
    } catch (err) {
      errors.push({ engine: 'osv-api', message: err.message });
    }
  }

  return { findings, dependenciesScanned: deps.length, errors };
}
