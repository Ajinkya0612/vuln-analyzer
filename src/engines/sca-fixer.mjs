import fs from 'node:fs';
import path from 'node:path';
import { compareVersions } from './sca-advisories.mjs';

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function collectUpgradeTargets(findings) {
  // Map file -> Map("groupId:artifactId" -> { pkg, currentVersion, fixedVersion, ruleIds })
  const byFile = new Map();

  for (const f of findings) {
    if (f.category !== 'sca') continue;
    const pkg = f.metadata?.package;
    const installedVersion = f.metadata?.installedVersion;
    const fixedVersion = f.metadata?.fixedVersion;
    if (!pkg || !installedVersion || !fixedVersion) continue;

    // Never downgrade or apply identical version
    if (compareVersions(fixedVersion, installedVersion) <= 0) continue;

    if (!byFile.has(f.file)) byFile.set(f.file, new Map());
    const pkgMap = byFile.get(f.file);
    const existing = pkgMap.get(pkg);

    if (!existing) {
      pkgMap.set(pkg, {
        pkg,
        from: installedVersion,
        to: fixedVersion,
        ruleIds: [f.ruleId],
        cves: [...(f.cve || [])],
      });
    } else {
      if (compareVersions(fixedVersion, existing.to) > 0) {
        existing.to = fixedVersion;
      }
      if (!existing.ruleIds.includes(f.ruleId)) existing.ruleIds.push(f.ruleId);
      for (const c of f.cve || []) {
        if (!existing.cves.includes(c)) existing.cves.push(c);
      }
    }
  }

  return byFile;
}

function fixPomXml(content, upgrades) {
  let updated = content;
  const applied = [];
  const skipped = [];

  for (const up of upgrades) {
    const [groupId, artifactId] = up.pkg.split(':');
    const depRe = new RegExp(
      `(<dependency>[\\s\\S]*?<groupId>\\s*${escapeRegExp(groupId)}\\s*</groupId>[\\s\\S]*?<artifactId>\\s*${escapeRegExp(artifactId)}\\s*</artifactId>[\\s\\S]*?<version>)([^<]+)(</version>[\\s\\S]*?</dependency>)`,
      'g',
    );

    let changed = false;
    const propNames = new Set();

    updated = updated.replace(depRe, (full, prefix, verRaw, suffix) => {
      const trimmed = verRaw.trim();
      const propMatch = trimmed.match(/^\$\{([^}]+)\}$/);
      if (propMatch) {
        propNames.add(propMatch[1].trim());
        return full;
      }
      if (compareVersions(up.to, trimmed) > 0) {
        changed = true;
        return `${prefix}${up.to}${suffix}`;
      }
      return full;
    });

    // Update referenced <properties> entries (e.g. <log4j.version>2.14.1</log4j.version>)
    for (const propName of propNames) {
      const propsBlockRe = /(<properties>[\s\S]*?<\/properties>)/;
      const propsMatch = updated.match(propsBlockRe);
      if (!propsMatch) continue;

      const propTagRe = new RegExp(
        `(<${escapeRegExp(propName)}>\\s*)([^<]+?)(\\s*</${escapeRegExp(propName)}>)`,
      );
      const nextProps = propsMatch[1].replace(propTagRe, (m, p1, val, p3) => {
        if (compareVersions(up.to, val.trim()) > 0) {
          changed = true;
          return `${p1}${up.to}${p3}`;
        }
        return m;
      });
      if (nextProps !== propsMatch[1]) {
        updated = updated.replace(propsMatch[1], nextProps);
      }
    }

    if (changed) {
      applied.push(up);
    } else {
      skipped.push({ ...up, reason: 'No matching inline version or property found in pom.xml' });
    }
  }

  return { updated, applied, skipped };
}

function fixGradleFile(content, upgrades) {
  let updated = content;
  const applied = [];
  const skipped = [];

  for (const up of upgrades) {
    const [groupId, artifactId] = up.pkg.split(':');
    let changed = false;
    const varNames = new Set();

    // Match quoted coordinate: "group:artifact:versionOrVar" or 'group:artifact:versionOrVar'
    const coordRe = new RegExp(
      `(["']${escapeRegExp(groupId)}:${escapeRegExp(artifactId)}:)([^"']+)(["'])`,
      'g',
    );

    updated = updated.replace(coordRe, (full, prefix, verExpr, quote) => {
      const trimmed = verExpr.trim();
      const varMatch = trimmed.match(/^\$\{?([a-zA-Z0-9_]+)\}?$/);
      if (varMatch) {
        varNames.add(varMatch[1]);
        return full;
      }
      if (/^\d/.test(trimmed) && compareVersions(up.to, trimmed) > 0) {
        changed = true;
        return `${prefix}${up.to}${quote}`;
      }
      return full;
    });

    // Update referenced Kotlin/Groovy version variables
    for (const varName of varNames) {
      const varDefRe = new RegExp(
        `((?:val|var|def|ext\\.)\\s*${escapeRegExp(varName)}\\s*=\\s*["'])([^"']+)(["'])`,
      );
      updated = updated.replace(varDefRe, (m, p1, val, p3) => {
        if (/^\d/.test(val.trim()) && compareVersions(up.to, val.trim()) > 0) {
          changed = true;
          return `${p1}${up.to}${p3}`;
        }
        return m;
      });
    }

    if (changed) {
      applied.push(up);
    } else {
      skipped.push({ ...up, reason: 'No matching coordinate or version variable found in Gradle file' });
    }
  }

  return { updated, applied, skipped };
}

function fixVersionsToml(content, upgrades) {
  let updated = content;
  const applied = [];
  const skipped = [];

  for (const up of upgrades) {
    const [groupId, artifactId] = up.pkg.split(':');
    let changed = false;
    const versionRefs = new Set();

    // Case 1: direct string "group:artifact:version"
    const directRe = new RegExp(
      `(["']${escapeRegExp(groupId)}:${escapeRegExp(artifactId)}:)([^"']+)(["'])`,
      'g',
    );
    updated = updated.replace(directRe, (m, p1, ver, p3) => {
      if (compareVersions(up.to, ver.trim()) > 0) {
        changed = true;
        return `${p1}${up.to}${p3}`;
      }
      return m;
    });

    // Case 2: library table line with module or group+name
    const lines = updated.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const hasModule = new RegExp(`module\\s*=\\s*["']${escapeRegExp(up.pkg)}["']`).test(line);
      const hasGroupName =
        new RegExp(`group\\s*=\\s*["']${escapeRegExp(groupId)}["']`).test(line) &&
        new RegExp(`name\\s*=\\s*["']${escapeRegExp(artifactId)}["']`).test(line);
      if (!hasModule && !hasGroupName) continue;

      const refMatch = line.match(/version\.ref\s*=\s*["']([^"']+)["']/);
      if (refMatch) {
        versionRefs.add(refMatch[1]);
        continue;
      }

      const inlineMatch = line.match(/(version\s*=\s*["'])([^"']+)(["'])/);
      if (inlineMatch && compareVersions(up.to, inlineMatch[2].trim()) > 0) {
        lines[i] = line.replace(inlineMatch[0], `${inlineMatch[1]}${up.to}${inlineMatch[3]}`);
        changed = true;
      }
    }
    updated = lines.join('\n');

    // Case 3: update [versions] entries referenced by version.ref
    if (versionRefs.size > 0) {
      const vLines = updated.split(/\r?\n/);
      let inVersions = false;
      for (let i = 0; i < vLines.length; i++) {
        const trimmed = vLines[i].trim();
        const sec = trimmed.match(/^\[([a-zA-Z0-9._-]+)\]$/);
        if (sec) {
          inVersions = sec[1] === 'versions';
          continue;
        }
        if (!inVersions) continue;

        for (const ref of versionRefs) {
          const re = new RegExp(`^(${escapeRegExp(ref)}\\s*=\\s*["'])([^"']+)(["'])`);
          const m = trimmed.match(re);
          if (m && compareVersions(up.to, m[2].trim()) > 0) {
            vLines[i] = vLines[i].replace(re, `$1${up.to}$3`);
            changed = true;
          }
        }
      }
      updated = vLines.join('\n');
    }

    if (changed) {
      applied.push(up);
    } else {
      skipped.push({ ...up, reason: 'No matching entry found in libs.versions.toml' });
    }
  }

  return { updated, applied, skipped };
}

export function applyDependencyFixes(rootDir, findings, { dryRun = false } = {}) {
  const byFile = collectUpgradeTargets(findings);
  const applied = [];
  const skipped = [];
  const filesModified = [];

  for (const [relFile, pkgMap] of byFile.entries()) {
    const absPath = path.resolve(rootDir, relFile);
    const base = path.basename(relFile).toLowerCase();
    const upgrades = Array.from(pkgMap.values());

    if (base === 'gradle.lockfile') {
      for (const up of upgrades) {
        skipped.push({
          file: relFile,
          ...up,
          reason: 'Lockfile should be regenerated via `./gradlew dependencies --write-locks` after upgrading build files',
        });
      }
      continue;
    }

    if (!fs.existsSync(absPath)) {
      for (const up of upgrades) {
        skipped.push({ file: relFile, ...up, reason: 'File not found on disk' });
      }
      continue;
    }

    const original = fs.readFileSync(absPath, 'utf8');
    let res;
    if (base === 'pom.xml') {
      res = fixPomXml(original, upgrades);
    } else if (base === 'build.gradle' || base === 'build.gradle.kts') {
      res = fixGradleFile(original, upgrades);
    } else if (base === 'libs.versions.toml') {
      res = fixVersionsToml(original, upgrades);
    } else {
      for (const up of upgrades) {
        skipped.push({ file: relFile, ...up, reason: `Auto-fix not supported for ${base}` });
      }
      continue;
    }

    if (res.updated !== original) {
      if (!dryRun) {
        fs.writeFileSync(absPath, res.updated, 'utf8');
      }
      filesModified.push(relFile);
    }

    for (const a of res.applied) applied.push({ file: relFile, ...a });
    for (const s of res.skipped) skipped.push({ file: relFile, ...s });
  }

  return {
    dryRun,
    applied,
    skipped,
    filesModified,
  };
}
