import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const BINARY_EXTENSIONS = new Set([
  '.jar', '.war', '.ear', '.class', '.zip', '.tar', '.gz', '.7z',
  '.png', '.jpg', '.jpeg', '.gif', '.ico', '.webp', '.svg',
  '.pdf', '.ttf', '.woff', '.woff2', '.eot', '.mp3', '.mp4',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.lock',
  '.jks', '.p12', '.pfx', '.keystore',
]);

const TEXT_FILENAMES = new Set([
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'settings.gradle',
  'settings.gradle.kts',
  'gradle.lockfile',
  'gradle.properties',
  'libs.versions.toml',
  '.env',
  'Dockerfile',
  'sshd_config',
  'sources.list',
]);

const SCANNABLE_EXTENSIONS = new Set([
  '.java', '.kt', '.kts', '.groovy', '.xml', '.yml', '.yaml',
  '.properties', '.json', '.gradle', '.toml', '.env', '.cfg',
  '.conf', '.ini', '.sh', '.bash', '.ps1', '.sql', '.tf',
  '.jsp', '.jspx', '.ftl', '.html', '.htm',
]);

export function toPosixPath(p) {
  return p.split(path.sep).join('/');
}

export function isTestFile(relPath) {
  const norm = toPosixPath(relPath).toLowerCase();
  return (
    norm.includes('/src/test/') ||
    norm.startsWith('src/test/') ||
    norm.includes('/src/androidtest/') ||
    norm.includes('/__tests__/') ||
    /test\.(java|kt)$/.test(norm) ||
    /spec\.(java|kt)$/.test(norm)
  );
}

export function shouldIgnore(relPath, ignorePatterns) {
  const norm = toPosixPath(relPath);
  const parts = norm.split('/');

  for (const pattern of ignorePatterns) {
    if (!pattern) continue;
    const p = toPosixPath(pattern).replace(/^\.\//, '').replace(/\/$/, '');
    if (parts.includes(p)) return true;
    if (norm === p || norm.startsWith(`${p}/`)) return true;
    if (p.includes('*')) {
      const regexStr =
        '^' +
        p
          .replace(/[.+^${}()|[\]\\]/g, '\\$&')
          .replace(/\*\*/g, '___GLOBSTAR___')
          .replace(/\*/g, '[^/]*')
          .replace(/___GLOBSTAR___/g, '.*') +
        '$';
      if (new RegExp(regexStr).test(norm)) return true;
    }
  }
  return false;
}

export function isScannableFile(filePath) {
  const base = path.basename(filePath);
  if (TEXT_FILENAMES.has(base)) return true;
  if (base.startsWith('.env.')) return true;
  if (/^dockerfile(\..+)?$/i.test(base)) return true;
  if (/(dependency-tree|dependencies)\.txt$/i.test(base)) return true;
  const ext = path.extname(base).toLowerCase();
  if (BINARY_EXTENSIONS.has(ext)) return false;
  return SCANNABLE_EXTENSIONS.has(ext);
}

export function classifyFile(relPath) {
  const base = path.basename(relPath).toLowerCase();
  const ext = path.extname(base);
  if (/^dockerfile(\..+)?$/i.test(base) || base === 'containerfile') return 'dockerfile';
  if (ext === '.sh' || ext === '.bash' || base === 'sshd_config' || base === 'sources.list') return 'shell';
  if (ext === '.java') return 'java';
  if (ext === '.kt') return 'kotlin';
  if (ext === '.kts' || base.endsWith('.gradle')) return 'gradle';
  if (ext === '.xml') return 'xml';
  if (ext === '.yml' || ext === '.yaml') return 'yaml';
  if (ext === '.properties' || base.startsWith('.env')) return 'properties';
  if (ext === '.toml') return 'toml';
  return 'other';
}

export function getGitChangedFiles(targetDir, diffRef) {
  const args = ['diff', '--name-only', '--diff-filter=ACMR'];
  if (typeof diffRef === 'string' && diffRef.trim()) {
    args.push(diffRef.trim());
  } else {
    // Compare working tree + staged against HEAD; if clean, fall back to HEAD~1..HEAD
    args.push('HEAD');
  }

  try {
    const out = execFileSync('git', args, {
      cwd: targetDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const files = out
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);

    // Include untracked files when running bare --diff
    if (diffRef === true) {
      const untracked = execFileSync(
        'git',
        ['ls-files', '--others', '--exclude-standard'],
        { cwd: targetDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
      )
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      return Array.from(new Set([...files, ...untracked]));
    }
    return files;
  } catch (err) {
    throw new Error(`Failed to compute git diff (${args.join(' ')}): ${err.message}`);
  }
}

export function getGitDiffText(targetDir, diffRef) {
  const args = ['diff', '--unified=3'];
  if (typeof diffRef === 'string' && diffRef.trim()) {
    args.push(diffRef.trim());
  } else {
    args.push('HEAD');
  }
  try {
    return execFileSync('git', args, {
      cwd: targetDir,
      encoding: 'utf8',
      maxBuffer: 5 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    return '';
  }
}

export function discoverFiles(config) {
  const target = config.target;
  const stat = fs.statSync(target);
  if (stat.isFile()) {
    const dir = path.dirname(target);
    const rel = toPosixPath(path.relative(dir, target));
    return {
      rootDir: dir,
      files: [{ absPath: target, relPath: rel, type: classifyFile(rel) }],
    };
  }

  const results = [];

  if (config.diff) {
    const changed = getGitChangedFiles(target, config.diff);
    for (const rel of changed) {
      const relPosix = toPosixPath(rel);
      if (shouldIgnore(relPosix, config.ignore)) continue;
      const absPath = path.resolve(target, rel);
      if (!fs.existsSync(absPath) || !fs.statSync(absPath).isFile()) continue;
      if (!isScannableFile(absPath)) continue;
      if (fs.statSync(absPath).size > config.maxFileSizeBytes) continue;
      results.push({ absPath, relPath: relPosix, type: classifyFile(relPosix) });
    }
    return { rootDir: target, files: results };
  }

  const walk = (dir) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const absPath = path.join(dir, entry.name);
      const relPath = toPosixPath(path.relative(target, absPath));
      if (shouldIgnore(relPath, config.ignore)) continue;

      if (entry.isDirectory()) {
        walk(absPath);
      } else if (entry.isFile()) {
        if (!isScannableFile(absPath)) continue;
        let fileStat;
        try {
          fileStat = fs.statSync(absPath);
        } catch {
          continue;
        }
        if (fileStat.size > config.maxFileSizeBytes) continue;
        results.push({ absPath, relPath, type: classifyFile(relPath) });
      }
    }
  };

  walk(target);
  results.sort((a, b) => a.relPath.localeCompare(b.relPath));
  return { rootDir: target, files: results };
}
