const WATCHLIST_KEY = 'vuln-analyzer-repos-v1';

const IGNORE_SEGMENTS = [
  'node_modules/',
  '.git/',
  'target/',
  'build/',
  '.gradle/',
  '.idea/',
  '.vscode/',
  'dist/',
  'dist-pages/',
  'out/',
  'coverage/',
];

const PRIORITY_FILES = new Set([
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'gradle.lockfile',
  'libs.versions.toml',
  'application.yml',
  'application.yaml',
  'application.properties',
  'androidmanifest.xml',
  'dockerfile',
  'sshd_config',
  'sources.list',
  '.env',
]);

const SCANNABLE_EXTS = ['.java', '.kt', '.kts', '.gradle', '.xml', '.yml', '.yaml', '.properties', '.toml', '.sh', '.bash'];

/**
 * Parses:
 * - "owner/repo"
 * - "https://github.com/owner/repo"
 * - "https://github.com/owner/repo.git"
 * - "https://github.com/owner/repo/tree/branch/optional/subpath"
 */
export function parseGitHubRepoUrl(input, branchOverride = '') {
  const raw = String(input || '').trim().replace(/\.git$/i, '').replace(/\/+$/, '');
  if (!raw) throw new Error('Enter a GitHub repository URL or owner/repo.');

  let owner = '';
  let repo = '';
  let branch = branchOverride.trim() || '';
  let subpath = '';

  const shortMatch = raw.match(/^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/);
  if (shortMatch) {
    owner = shortMatch[1];
    repo = shortMatch[2];
  } else {
    let url;
    try {
      url = new URL(raw.startsWith('http') ? raw : `https://${raw}`);
    } catch {
      throw new Error('Invalid URL. Use https://github.com/owner/repo or owner/repo.');
    }
    if (!/(^|\.)github\.com$/i.test(url.hostname)) {
      throw new Error('Only github.com repositories are supported here.');
    }
    const parts = url.pathname.split('/').filter(Boolean);
    if (parts.length < 2) {
      throw new Error('URL must include both owner and repository name.');
    }
    owner = parts[0];
    repo = parts[1];
    if (parts[2] === 'tree' && parts[3]) {
      branch = branch || decodeURIComponent(parts[3]);
      if (parts.length > 4) subpath = parts.slice(4).join('/');
    }
  }

  return {
    owner,
    repo,
    branch,
    subpath,
    fullName: `${owner}/${repo}`,
    url: `https://github.com/${owner}/${repo}`,
  };
}

export function isTestPath(p) {
  const lower = p.toLowerCase();
  return (
    lower.includes('/src/test/') ||
    lower.startsWith('src/test/') ||
    lower.includes('/src/androidtest/') ||
    lower.startsWith('test/') ||
    lower.includes('/test/') ||
    /test\.(java|kt)$/.test(lower) ||
    /spec\.(java|kt)$/.test(lower)
  );
}

/**
 * Selects and prioritizes scannable files from a GitHub git tree response.
 */
export function filterScannableTree(treeEntries, { subpath = '', includeTests = false, maxFiles = 80 } = {}) {
  const prefix = subpath ? `${subpath.replace(/\/+$/, '')}/` : '';
  const priority = [];
  const regular = [];

  for (const entry of treeEntries || []) {
    if (entry.type !== 'blob' || !entry.path) continue;
    if (entry.size && entry.size > 300_000) continue; // skip huge blobs

    const p = entry.path;
    if (prefix && !p.startsWith(prefix)) continue;

    const lower = p.toLowerCase();
    if (IGNORE_SEGMENTS.some((seg) => lower.includes(`/${seg}`) || lower.startsWith(seg))) continue;
    if (!includeTests && isTestPath(lower)) continue;

    const base = lower.split('/').pop();
    const isPriority = PRIORITY_FILES.has(base) || base.startsWith('.env.') || /^dockerfile(\..+)?$/.test(base);
    const isScannable = isPriority || SCANNABLE_EXTS.some((ext) => lower.endsWith(ext));
    if (!isScannable) continue;

    if (isPriority) priority.push(p);
    else regular.push(p);
  }

  // Prefer build/config/manifest files first, then Java/Kotlin source files
  regular.sort((a, b) => {
    const aCode = /\.(java|kt)$/.test(a.toLowerCase()) ? 0 : 1;
    const bCode = /\.(java|kt)$/.test(b.toLowerCase()) ? 0 : 1;
    if (aCode !== bCode) return aCode - bCode;
    return a.localeCompare(b);
  });

  const combined = [...priority, ...regular];
  return {
    selected: combined.slice(0, maxFiles),
    totalMatched: combined.length,
    truncated: combined.length > maxFiles,
  };
}

function buildHeaders(token) {
  const headers = { Accept: 'application/vnd.github+json' };
  if (token && token.trim()) {
    headers.Authorization = `Bearer ${token.trim()}`;
  }
  return headers;
}

function formatGitHubError(status, message, hasToken) {
  if (status === 404) {
    return hasToken
      ? 'Repository or branch not found (check spelling and token permissions).'
      : 'Repository not found or it is private. Add a GitHub token to scan private repos.';
  }
  if (status === 403 || status === 429) {
    return hasToken
      ? `GitHub API rate limit or permission error (HTTP ${status}): ${message || 'check token scopes'}.`
      : 'GitHub unauthenticated rate limit reached (60 req/hr). Add a free GitHub token in options to raise it to 5,000 req/hr.';
  }
  if (status === 401) {
    return 'Invalid GitHub token (HTTP 401).';
  }
  return `GitHub API error (HTTP ${status}): ${message || 'request failed'}`;
}

export async function fetchGitHubRepoFiles(repoInfo, options = {}) {
  const {
    token = '',
    includeTests = false,
    maxFiles = 80,
    onProgress = () => {},
    signal,
  } = options;

  const headers = buildHeaders(token);
  const { owner, repo, subpath } = repoInfo;
  let branch = repoInfo.branch;

  onProgress({ phase: 'meta', message: `Connecting to ${owner}/${repo}...`, current: 0, total: 1 });

  // 1. Fetch repo metadata to resolve default branch if omitted
  const metaRes = await fetch(`https://api.github.com/repos/${owner}/${repo}`, { headers, signal });
  if (!metaRes.ok) {
    let msg = '';
    try { msg = (await metaRes.json()).message; } catch {}
    throw new Error(formatGitHubError(metaRes.status, msg, Boolean(token)));
  }
  const meta = await metaRes.json();
  if (!branch) branch = meta.default_branch || 'main';

  // 2. Fetch recursive git tree
  onProgress({ phase: 'tree', message: `Listing files on branch "${branch}"...`, current: 0, total: 1 });
  const treeRes = await fetch(
    `https://api.github.com/repos/${owner}/${repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
    { headers, signal },
  );
  if (!treeRes.ok) {
    let msg = '';
    try { msg = (await treeRes.json()).message; } catch {}
    throw new Error(formatGitHubError(treeRes.status, msg, Boolean(token)));
  }
  const treeData = await treeRes.json();

  const { selected, totalMatched, truncated } = filterScannableTree(treeData.tree, {
    subpath,
    includeTests,
    maxFiles,
  });

  if (selected.length === 0) {
    return {
      files: [],
      branch,
      totalMatched: 0,
      truncated: false,
      warnings: [`No scannable Java, Kotlin, Maven, Gradle, or config files found in ${owner}/${repo} (${branch}).`],
    };
  }

  // 3. Download file contents with bounded concurrency
  const files = [];
  const warnings = [];
  if (truncated) {
    warnings.push(`Scanned ${selected.length} of ${totalMatched} matching files (increase Max Files in options to scan more).`);
  }
  if (treeData.truncated) {
    warnings.push('GitHub truncated the repository tree because the repo is very large.');
  }

  let completed = 0;
  const CONCURRENCY = 6;
  let cursor = 0;

  async function worker() {
    while (cursor < selected.length) {
      if (signal?.aborted) throw new DOMException('Scan cancelled', 'AbortError');
      const filePath = selected[cursor++];
      try {
        // Use contents API when token is set (required for private repos); raw URL is faster for public repos
        let text = null;
        if (token && token.trim()) {
          const encPath = filePath.split('/').map(encodeURIComponent).join('/');
          const r = await fetch(
            `https://api.github.com/repos/${owner}/${repo}/contents/${encPath}?ref=${encodeURIComponent(branch)}`,
            { headers: { ...headers, Accept: 'application/vnd.github.raw+json' }, signal },
          );
          if (r.ok) text = await r.text();
        } else {
          const encPath = filePath.split('/').map(encodeURIComponent).join('/');
          const r = await fetch(
            `https://raw.githubusercontent.com/${owner}/${repo}/${encodeURIComponent(branch)}/${encPath}`,
            { signal },
          );
          if (r.ok) text = await r.text();
        }

        if (text !== null) {
          files.push({
            name: `${repo}/${filePath}`,
            relPath: filePath,
            kind: 'auto',
            content: text,
          });
        }
      } catch (err) {
        if (err.name === 'AbortError') throw err;
        // Skip individual file fetch failures cleanly
      }
      completed++;
      onProgress({
        phase: 'fetch',
        message: `Fetching files (${completed}/${selected.length})...`,
        current: completed,
        total: selected.length,
      });
    }
  }

  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, selected.length) }, () => worker()));

  return { files, branch, totalMatched, truncated, warnings };
}

export function loadWatchlist() {
  try {
    const raw = localStorage.getItem(WATCHLIST_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveWatchlist(list) {
  try {
    localStorage.setItem(WATCHLIST_KEY, JSON.stringify(list));
  } catch {
    // ignore storage quota errors
  }
}

function toBase64Utf8(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

/**
 * Creates a branch, commits all auto-fixed dependency files, and opens a GitHub Pull Request.
 */
export async function createAutoFixPullRequest(repoInfo, fixedFiles, token) {
  if (!token || !token.trim()) {
    throw new Error('Add a GitHub token (with Contents & Pull Requests write permission) under Options to apply fixes directly to GitHub.');
  }
  if (!fixedFiles || fixedFiles.length === 0) {
    throw new Error('No version-only dependency fixes available to commit.');
  }

  const headers = {
    ...buildHeaders(token),
    'Content-Type': 'application/json',
  };
  const { owner, repo } = repoInfo;
  const baseBranch = repoInfo.branch || 'main';

  // 1. Get base branch SHA
  const refRes = await fetch(
    `https://api.github.com/repos/${owner}/${repo}/git/ref/heads/${encodeURIComponent(baseBranch)}`,
    { headers },
  );
  if (!refRes.ok) {
    let msg = '';
    try { msg = (await refRes.json()).message; } catch {}
    throw new Error(formatGitHubError(refRes.status, msg, true));
  }
  const baseSha = (await refRes.json()).object.sha;

  // 2. Create new branch
  const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 12);
  const newBranch = `vuln-analyzer/auto-fix-${stamp}`;
  const createRefRes = await fetch(`https://api.github.com/repos/${owner}/${repo}/git/refs`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ ref: `refs/heads/${newBranch}`, sha: baseSha }),
  });
  if (!createRefRes.ok) {
    let msg = '';
    try { msg = (await createRefRes.json()).message; } catch {}
    throw new Error(formatGitHubError(createRefRes.status, msg, true));
  }

  // 3. Commit each updated file on the new branch
  const summaryLines = [];
  for (const fx of fixedFiles) {
    const filePath = fx.relPath || fx.name.replace(new RegExp(`^${repo}/`), '');
    const encPath = filePath.split('/').map(encodeURIComponent).join('/');
    const metaRes = await fetch(
      `https://api.github.com/repos/${owner}/${repo}/contents/${encPath}?ref=${encodeURIComponent(newBranch)}`,
      { headers },
    );
    if (!metaRes.ok) continue;
    const currentSha = (await metaRes.json()).sha;

    const putRes = await fetch(
      `https://api.github.com/repos/${owner}/${repo}/contents/${encPath}`,
      {
        method: 'PUT',
        headers,
        body: JSON.stringify({
          message: `chore(security): bump vulnerable versions in ${filePath}`,
          content: toBase64Utf8(fx.updated),
          sha: currentSha,
          branch: newBranch,
        }),
      },
    );
    if (!putRes.ok) {
      let msg = '';
      try { msg = (await putRes.json()).message; } catch {}
      throw new Error(`Failed updating ${filePath}: ${formatGitHubError(putRes.status, msg, true)}`);
    }
    for (const u of fx.applied) {
      summaryLines.push(`- \`${filePath}\`: \`${u.pkg}\` ${u.from} -> **${u.to}**`);
    }
  }

  // 4. Open Pull Request
  const prRes = await fetch(`https://api.github.com/repos/${owner}/${repo}/pulls`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      title: 'chore(security): auto-bump vulnerable dependency versions',
      head: newBranch,
      base: baseBranch,
      body: `Automatically generated by **vuln-analyzer** to patch version-only vulnerabilities without manual version changes.\n\n### Upgrades Applied\n${summaryLines.join('\n')}`,
    }),
  });
  if (!prRes.ok) {
    let msg = '';
    try { msg = (await prRes.json()).message; } catch {}
    throw new Error(`Branch ${newBranch} created, but PR creation failed: ${formatGitHubError(prRes.status, msg, true)}`);
  }

  const pr = await prRes.json();
  return { branch: newBranch, prUrl: pr.html_url, prNumber: pr.number };
}
