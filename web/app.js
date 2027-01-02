import { scanFilesInBrowser, exportSarif, exportMarkdown, exportCycloneDx } from './browser-scanner.js';
import {
  parseGitHubRepoUrl,
  fetchGitHubRepoFiles,
  createAutoFixPullRequest,
  loadWatchlist,
  saveWatchlist,
} from './github-scanner.js';

const SAMPLES = {
  java: {
    name: 'UserController.java',
    kind: 'java',
    content: `package com.example;

import javax.naming.InitialContext;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.sql.Connection;
import java.sql.Statement;

public class UserController {
    public void findUser(Connection conn, String username) throws Exception {
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM users WHERE username = '" + username + "'");
    }

    public Object lookupBean(String jndiName) throws Exception {
        InitialContext ctx = new InitialContext();
        return ctx.lookup(jndiName);
    }

    public void parseXml() throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    }

    public Cipher weakCipher() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
    }

    public SecretKeySpec hardcodedKey() {
        return new SecretKeySpec("SuperSecretKey16".getBytes(), "AES");
    }
}
`,
  },
  kotlin: {
    name: 'PaymentService.kt',
    kind: 'kotlin',
    content: `package com.example

import java.security.MessageDigest
import javax.net.ssl.X509TrustManager
import java.security.cert.X509Certificate

class PaymentService {
    fun hashToken(token: String): ByteArray {
        val md = MessageDigest.getInstance("MD5")
        return md.digest(token.toByteArray())
    }

    fun queryPayment(conn: java.sql.Connection, orderId: String) {
        conn.createStatement().executeQuery("SELECT * FROM payments WHERE id = '$orderId'")
    }

    val trustAll = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }
}
`,
  },
  pom: {
    name: 'pom.xml',
    kind: 'pom',
    content: `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo-service</artifactId>
  <version>1.0.0</version>

  <properties>
    <log4j.version>2.14.1</log4j.version>
    <jackson.version>2.12.5</jackson.version>
  </properties>

  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>\${log4j.version}</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>\${jackson.version}</version>
    </dependency>
    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>1.33</version>
    </dependency>
  </dependencies>
</project>
`,
  },
  gradle: {
    name: 'build.gradle.kts',
    kind: 'gradle',
    content: `val textVersion = "1.9"

dependencies {
    implementation("org.apache.commons:commons-text:$textVersion")
    implementation("org.postgresql:postgresql:42.6.0")
    implementation("org.jsoup:jsoup:1.17.2")
}
`,
  },
  toml: {
    name: 'libs.versions.toml',
    kind: 'toml',
    content: `[versions]
okhttp = "4.9.3"

[libraries]
okhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }
`,
  },
  yaml: {
    name: 'application.yml',
    kind: 'yaml',
    content: `spring:
  datasource:
    url: jdbc:postgresql://db.internal:5432/app?user=admin&password=SampleDbPassword987!
  jpa:
    show-sql: true

management:
  endpoints:
    web:
      exposure:
        include: "*"

# Official AWS documentation placeholder key
app:
  aws-key: AKIAIOSFODNN7EXAMPLE
  safe-secret: \${APP_API_SECRET}
`,
  },
  ubuntu: {
    name: 'Dockerfile',
    kind: 'dockerfile',
    content: `FROM ubuntu:20.04
USER root
RUN apt-get update && apt-get install -y --allow-unauthenticated curl
RUN curl -fsSL https://example.com/setup.sh | bash
RUN chmod 777 /opt/app
`,
  },
};

const els = {
  // Editor pane
  fileName: document.getElementById('fileName'),
  fileKind: document.getElementById('fileKind'),
  onlineOsv: document.getElementById('onlineOsv'),
  codeInput: document.getElementById('codeInput'),
  dropZone: document.getElementById('dropZone'),
  fileUpload: document.getElementById('fileUpload'),
  uploadedList: document.getElementById('uploadedList'),
  clearBtn: document.getElementById('clearBtn'),
  scanBtn: document.getElementById('scanBtn'),

  // GitHub repos pane
  addRepoForm: document.getElementById('addRepoForm'),
  repoUrl: document.getElementById('repoUrl'),
  repoBranch: document.getElementById('repoBranch'),
  ghToken: document.getElementById('ghToken'),
  maxFiles: document.getElementById('maxFiles'),
  includeTests: document.getElementById('includeTests'),
  onlineOsvGithub: document.getElementById('onlineOsvGithub'),
  autoFixHide: document.getElementById('autoFixHide'),
  repoProgressWrap: document.getElementById('repoProgressWrap'),
  repoProgressText: document.getElementById('repoProgressText'),
  repoProgressBar: document.getElementById('repoProgressBar'),
  cancelRepoBtn: document.getElementById('cancelRepoBtn'),
  scanAllReposBtn: document.getElementById('scanAllReposBtn'),
  trySelfRepoBtn: document.getElementById('trySelfRepoBtn'),
  watchlistContainer: document.getElementById('watchlistContainer'),

  // Results pane
  metaLine: document.getElementById('metaLine'),
  warningBanner: document.getElementById('warningBanner'),
  findingsList: document.getElementById('findingsList'),
  fixesList: document.getElementById('fixesList'),
  fixBadge: document.getElementById('fixBadge'),
  searchInput: document.getElementById('searchInput'),
  severityFilter: document.getElementById('severityFilter'),
  categoryFilter: document.getElementById('categoryFilter'),
  exportJson: document.getElementById('exportJson'),
  exportSarif: document.getElementById('exportSarif'),
  exportMd: document.getElementById('exportMd'),
  exportSbom: document.getElementById('exportSbom'),
  countCritical: document.getElementById('countCritical'),
  countHigh: document.getElementById('countHigh'),
  countMedium: document.getElementById('countMedium'),
  countLow: document.getElementById('countLow'),
  countTotal: document.getElementById('countTotal'),
};

let uploadedFiles = [];
let lastResult = null;
let watchlist = loadWatchlist();
let activeRepoKey = null;
let currentAbort = null;
const repoResultsCache = new Map();

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function repoKey(repo) {
  return `${repo.fullName}@${repo.branch || 'default'}${repo.subpath ? `/${repo.subpath}` : ''}`.toLowerCase();
}

function downloadFile(filename, content, mime = 'text/plain') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function displayResult(result, label) {
  lastResult = result;
  const s = result.summary;
  els.countCritical.textContent = s.bySeverity.critical;
  els.countHigh.textContent = s.bySeverity.high;
  els.countMedium.textContent = s.bySeverity.medium;
  els.countLow.textContent = s.bySeverity.low;
  els.countTotal.textContent = s.total;
  els.metaLine.textContent = `${label ? `${label} · ` : ''}Scanned ${s.filesScanned} file(s) and ${s.dependenciesScanned} dependency declaration(s) in ${s.durationMs}ms.${result.cyberflow ? ` · Cyberflow Risk: ${result.cyberflow.riskScore}/100 (${result.cyberflow.grade})` : ''}${result.autoFixedCount ? ` · ${result.autoFixedCount} version-only finding(s) queued in Auto-Fix tab` : ''}`;

  if (result.warnings?.length > 0) {
    els.warningBanner.textContent = result.warnings.join(' ');
    els.warningBanner.classList.remove('hidden');
  } else {
    els.warningBanner.classList.add('hidden');
  }

  els.exportJson.disabled = false;
  els.exportSarif.disabled = false;
  els.exportMd.disabled = false;
  if (els.exportSbom) els.exportSbom.disabled = false;

  renderFindings();
  renderFixes();
}

function showError(message) {
  els.warningBanner.textContent = message;
  els.warningBanner.classList.remove('hidden');
}

function renderWatchlist() {
  els.scanAllReposBtn.classList.toggle('hidden', watchlist.length < 2);

  if (watchlist.length === 0) {
    els.watchlistContainer.innerHTML = `<div class="empty-state">No repositories added yet.<br/>Paste any GitHub repo URL above (e.g. <code>owner/repo</code>) or click <strong>Try example repo</strong>.</div>`;
    return;
  }

  els.watchlistContainer.innerHTML = watchlist
    .map((repo, idx) => {
      const key = repoKey(repo);
      const isActive = key === activeRepoKey;
      const last = repo.lastSummary;
      let statusHtml = '<span>Not scanned yet</span>';
      if (repo.lastError) {
        statusHtml = `<span style="color: var(--critical)">${esc(repo.lastError)}</span>`;
      } else if (last) {
        statusHtml = last.total === 0
          ? `<span class="rc-ok">Clean (0 findings)</span>`
          : `<span class="repo-counts">
              <span class="rc-c">${last.bySeverity.critical}C</span>
              <span class="rc-h">${last.bySeverity.high}H</span>
              <span class="rc-m">${last.bySeverity.medium}M</span>
              <span class="rc-l">${last.bySeverity.low}L</span>
            </span>`;
        if (repo.scannedAt) statusHtml += ` <span>· ${new Date(repo.scannedAt).toLocaleTimeString()}</span>`;
      }

      return `
        <div class="repo-card ${isActive ? 'active-repo' : ''}" data-key="${esc(key)}">
          <div class="repo-info">
            <a class="repo-name" href="${esc(repo.url)}" target="_blank" rel="noopener">${esc(repo.fullName)}</a>
            <div class="repo-meta">
              <span>${esc(repo.branch || 'default')}${repo.subpath ? `/${esc(repo.subpath)}` : ''}</span>
              ${statusHtml}
            </div>
          </div>
          <div class="repo-btns">
            ${repoResultsCache.has(key) ? `<button type="button" class="btn btn-small" data-view-repo="${idx}">View</button>` : ''}
            <button type="button" class="btn btn-small" data-scan-repo="${idx}">Scan</button>
            <button type="button" class="btn btn-small" data-remove-repo="${idx}" title="Remove">&times;</button>
          </div>
        </div>`;
    })
    .join('');

  els.watchlistContainer.querySelectorAll('button[data-scan-repo]').forEach((btn) => {
    btn.addEventListener('click', () => scanWatchlistRepo(Number(btn.dataset.scanRepo)));
  });
  els.watchlistContainer.querySelectorAll('button[data-view-repo]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const repo = watchlist[Number(btn.dataset.viewRepo)];
      const key = repoKey(repo);
      const cached = repoResultsCache.get(key);
      if (cached) {
        activeRepoKey = key;
        displayResult(cached, repo.fullName);
        renderWatchlist();
      }
    });
  });
  els.watchlistContainer.querySelectorAll('button[data-remove-repo]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.dataset.removeRepo);
      const key = repoKey(watchlist[idx]);
      repoResultsCache.delete(key);
      watchlist.splice(idx, 1);
      if (activeRepoKey === key) activeRepoKey = null;
      saveWatchlist(watchlist);
      renderWatchlist();
    });
  });
}

async function scanWatchlistRepo(index) {
  const repo = watchlist[index];
  if (!repo) return null;

  if (currentAbort) currentAbort.abort();
  currentAbort = new AbortController();

  els.repoProgressWrap.classList.remove('hidden');
  els.repoProgressText.textContent = `Connecting to ${repo.fullName}...`;
  els.repoProgressBar.style.width = '5%';

  try {
    const fetched = await fetchGitHubRepoFiles(repo, {
      token: els.ghToken.value,
      includeTests: els.includeTests.checked,
      maxFiles: Number(els.maxFiles.value) || 80,
      signal: currentAbort.signal,
      onProgress: ({ message, current, total }) => {
        els.repoProgressText.textContent = `${repo.fullName}: ${message}`;
        const pct = total > 0 ? Math.max(8, Math.round((current / total) * 90)) : 10;
        els.repoProgressBar.style.width = `${pct}%`;
      },
    });

    if (fetched.branch && !repo.branch) {
      repo.branch = fetched.branch;
    }

    els.repoProgressText.textContent = `${repo.fullName}: Analyzing ${fetched.files.length} file(s)...`;
    els.repoProgressBar.style.width = '95%';

    const result = await scanFilesInBrowser(fetched.files, {
      online: els.onlineOsvGithub.checked,
    });
    result.warnings = [...fetched.warnings, ...(result.warnings || [])];
    // Preserve repo-relative paths for direct GitHub PR commits
    const relMap = new Map(fetched.files.map((f) => [f.name, f.relPath]));
    result.fixes = (result.fixes || []).map((fx) => ({ ...fx, relPath: relMap.get(fx.name) || fx.name }));
    result.repoInfo = { ...repo, branch: fetched.branch };

    // If auto-handle version-only fixes is checked, omit auto-fixable SCA items from manual Findings
    if (els.autoFixHide?.checked && result.fixes.length > 0) {
      const resolved = new Set();
      for (const fx of result.fixes) {
        for (const u of fx.applied) resolved.add(`${fx.name}|${u.pkg}`);
      }
      const manualFindings = result.findings.filter((f) => {
        if (f.category !== 'sca') return true;
        return !resolved.has(`${f.file}|${f.metadata?.package}`);
      });
      const autoFixedCount = result.findings.length - manualFindings.length;
      if (autoFixedCount > 0) {
        result.autoFixedCount = autoFixedCount;
        result.findings = manualFindings;
        const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
        for (const f of manualFindings) bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
        result.summary = { ...result.summary, total: manualFindings.length, bySeverity };
      }
    }

    const key = repoKey(repo);
    repo.lastError = null;
    repo.lastSummary = result.summary;
    repo.scannedAt = Date.now();
    repoResultsCache.set(key, result);
    activeRepoKey = key;
    saveWatchlist(watchlist);

    displayResult(result, `${repo.fullName} (${fetched.branch})`);
    renderWatchlist();
    return result;
  } catch (err) {
    if (err.name === 'AbortError') {
      els.metaLine.textContent = `Scan cancelled for ${repo.fullName}.`;
    } else {
      repo.lastError = err.message;
      saveWatchlist(watchlist);
      renderWatchlist();
      showError(`${repo.fullName}: ${err.message}`);
    }
    return null;
  } finally {
    els.repoProgressWrap.classList.add('hidden');
    els.repoProgressBar.style.width = '0%';
    currentAbort = null;
  }
}

async function addAndScanRepo(urlInput, branchOverride = '') {
  let parsed;
  try {
    parsed = parseGitHubRepoUrl(urlInput, branchOverride);
  } catch (err) {
    showError(err.message);
    return;
  }

  const key = repoKey(parsed);
  let idx = watchlist.findIndex((r) => repoKey(r) === key);
  if (idx === -1) {
    watchlist.unshift(parsed);
    idx = 0;
    saveWatchlist(watchlist);
    renderWatchlist();
  }
  await scanWatchlistRepo(idx);
}

async function scanAllRepos() {
  if (watchlist.length === 0) return;
  const combinedFindings = [];
  const combinedFixes = [];
  const warnings = [];
  let filesScanned = 0;
  let dependenciesScanned = 0;
  let totalDuration = 0;

  for (let i = 0; i < watchlist.length; i++) {
    const res = await scanWatchlistRepo(i);
    if (!res) continue;
    combinedFindings.push(...res.findings);
    combinedFixes.push(...(res.fixes || []));
    warnings.push(...(res.warnings || []).map((w) => `[${watchlist[i].fullName}] ${w}`));
    filesScanned += res.summary.filesScanned;
    dependenciesScanned += res.summary.dependenciesScanned;
    totalDuration += res.summary.durationMs;
  }

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of combinedFindings) bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;

  activeRepoKey = null;
  renderWatchlist();
  displayResult(
    {
      tool: { name: 'vuln-analyzer', version: '1.0.0' },
      findings: combinedFindings,
      summary: { total: combinedFindings.length, bySeverity, filesScanned, dependenciesScanned, durationMs: totalDuration },
      warnings,
      fixes: combinedFixes,
    },
    `All ${watchlist.length} repos`,
  );
}

function renderUploadedFiles() {
  if (uploadedFiles.length === 0) {
    els.uploadedList.classList.add('hidden');
    els.uploadedList.innerHTML = '';
    return;
  }
  els.uploadedList.classList.remove('hidden');
  els.uploadedList.innerHTML = uploadedFiles
    .map((f, idx) => `<span class="file-pill">${esc(f.name)} <button data-remove="${idx}" title="Remove">&times;</button></span>`)
    .join('');
  els.uploadedList.querySelectorAll('button[data-remove]').forEach((btn) => {
    btn.addEventListener('click', () => {
      uploadedFiles.splice(Number(btn.dataset.remove), 1);
      renderUploadedFiles();
    });
  });
}

function renderFindings() {
  if (!lastResult) return;
  const q = els.searchInput.value.trim().toLowerCase();
  const sev = els.severityFilter.value;
  const cat = els.categoryFilter.value;

  const filtered = lastResult.findings.filter((f) => {
    if (sev !== 'all' && f.severity !== sev) return false;
    if (cat !== 'all' && f.category !== cat) return false;
    if (q) {
      const hay = `${f.ruleId} ${f.title} ${f.file} ${f.snippet || ''} ${(f.cwe || []).join(' ')} ${(f.cve || []).join(' ')}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    els.findingsList.innerHTML = `<div class="empty-state">${
      lastResult.findings.length === 0 ? 'No vulnerabilities detected.' : 'No findings match your current filters.'
    }</div>`;
    return;
  }

  els.findingsList.innerHTML = filtered
    .map(
      (f) => `
      <article class="card sev-${esc(f.severity)}">
        <div class="card-top">
          <span class="sev-pill ${esc(f.severity)}">${esc(f.severity)}</span>
          <span class="rule-id">${esc(f.ruleId)}</span>
          <span class="loc">${esc(f.file)}:${esc(f.line)}</span>
        </div>
        <div class="card-title">${esc(f.title)}</div>
        ${f.snippet ? `<pre class="snippet">${esc(f.snippet)}</pre>` : ''}
        <div class="tags">
          <span class="tag">${esc(f.category)}</span>
          ${(f.cve || []).map((c) => `<span class="tag">${esc(c)}</span>`).join('')}
          ${(f.cwe || []).map((c) => `<span class="tag">${esc(c)}</span>`).join('')}
        </div>
        ${f.remediation ? `<div class="fix-text"><strong>Fix:</strong> ${esc(f.remediation)}</div>` : ''}
        ${f.fixExample ? `<details class="fix-example" open><summary>Example fix</summary><pre>${esc(f.fixExample)}</pre></details>` : ''}
      </article>`,
    )
    .join('');
}

function highlightInlineChange(oldLine, newLine) {
  let start = 0;
  const minLen = Math.min(oldLine.length, newLine.length);
  while (start < minLen && oldLine[start] === newLine[start]) start++;

  let oldEnd = oldLine.length;
  let newEnd = newLine.length;
  while (oldEnd > start && newEnd > start && oldLine[oldEnd - 1] === newLine[newEnd - 1]) {
    oldEnd--;
    newEnd--;
  }

  const oldHtml =
    esc(oldLine.slice(0, start)) +
    (oldEnd > start ? `<mark>${esc(oldLine.slice(start, oldEnd))}</mark>` : '') +
    esc(oldLine.slice(oldEnd));

  const newHtml =
    esc(newLine.slice(0, start)) +
    (newEnd > start ? `<mark>${esc(newLine.slice(start, newEnd))}</mark>` : '') +
    esc(newLine.slice(newEnd));

  return { oldHtml, newHtml };
}

function renderDiffView(original, updated, { onlyChanged = false, context = 2 } = {}) {
  const oldLines = String(original || '').split(/\r?\n/);
  const newLines = String(updated || '').split(/\r?\n/);
  const maxLen = Math.max(oldLines.length, newLines.length);

  const changedIdx = new Set();
  for (let i = 0; i < maxLen; i++) {
    if ((oldLines[i] ?? '') !== (newLines[i] ?? '')) changedIdx.add(i);
  }

  const shouldShow = (i) => {
    if (!onlyChanged) return true;
    for (let d = -context; d <= context; d++) {
      if (changedIdx.has(i + d)) return true;
    }
    return false;
  };

  const html = [];
  let skipping = false;

  for (let i = 0; i < maxLen; i++) {
    if (!shouldShow(i)) {
      if (!skipping) {
        html.push('<div class="diff-gap">...</div>');
        skipping = true;
      }
      continue;
    }
    skipping = false;

    const oldL = oldLines[i] ?? '';
    const newL = newLines[i] ?? '';
    const ln = i + 1;

    if (oldL === newL) {
      html.push(
        `<div class="diff-line"><span class="diff-ln">${ln}</span><span class="diff-sig"> </span><span>${esc(newL)}</span></div>`,
      );
    } else {
      const { oldHtml, newHtml } = highlightInlineChange(oldL, newL);
      html.push(
        `<div class="diff-line diff-del"><span class="diff-ln">${ln}</span><span class="diff-sig">-</span><span>${oldHtml}</span></div>`,
      );
      html.push(
        `<div class="diff-line diff-add"><span class="diff-ln">${ln}</span><span class="diff-sig">+</span><span>${newHtml}</span></div>`,
      );
    }
  }

  return `<div class="diff-view">${html.join('')}</div>`;
}

function renderFixes() {
  const fixes = lastResult?.fixes || [];
  if (fixes.length === 0) {
    els.fixBadge.classList.add('hidden');
    els.fixesList.innerHTML = `<div class="empty-state">No auto-fixable dependency upgrades found in this scan.</div>`;
    return;
  }

  const totalUpgrades = fixes.reduce((sum, f) => sum + f.applied.length, 0);
  els.fixBadge.textContent = String(totalUpgrades);
  els.fixBadge.classList.remove('hidden');

  const prHeader = lastResult?.repoInfo
    ? `<div class="card fix-card" style="flex-direction:row;align-items:center;justify-content:space-between;flex-wrap:wrap;">
        <span class="muted"><strong>${totalUpgrades}</strong> version-only upgrade(s) ready for <code>${esc(lastResult.repoInfo.fullName)}</code></span>
        <button id="createPrBtn" class="btn btn-primary btn-small">Auto-Fix &amp; Open PR on GitHub</button>
      </div>`
    : '';

  els.fixesList.innerHTML =
    prHeader +
    fixes
      .map(
        (fix, idx) => `
      <article class="card fix-card">
        <div class="card-top">
          <span class="rule-id">${esc(fix.name)}</span>
          <span class="loc">${fix.applied.length} upgrade(s)</span>
        </div>
        ${fix.applied.map((u) => `<div class="upgrade-item">+ ${esc(u.pkg)}: ${esc(u.from)} &rarr; <strong>${esc(u.to)}</strong></div>`).join('')}
        <div id="fixDiff-${idx}">${renderDiffView(fix.original, fix.updated, { onlyChanged: true })}</div>
        <div class="fix-actions">
          <button class="btn btn-small" data-toggle-diff="${idx}" data-mode="changed">Show full file</button>
          <button class="btn btn-small" data-copy-fix="${idx}">Copy fixed file</button>
          <button class="btn btn-small" data-dl-fix="${idx}">Download ${esc(fix.name.split('/').pop())}</button>
        </div>
      </article>`,
      )
      .join('');

  els.fixesList.querySelectorAll('button[data-toggle-diff]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.dataset.toggleDiff);
      const fix = fixes[idx];
      const showFull = btn.dataset.mode === 'changed';
      btn.dataset.mode = showFull ? 'full' : 'changed';
      btn.textContent = showFull ? 'Show changes only' : 'Show full file';
      document.getElementById(`fixDiff-${idx}`).innerHTML = renderDiffView(fix.original, fix.updated, {
        onlyChanged: !showFull,
      });
    });
  });

  const createPrBtn = document.getElementById('createPrBtn');
  if (createPrBtn) {
    createPrBtn.addEventListener('click', async () => {
      createPrBtn.disabled = true;
      createPrBtn.textContent = 'Opening PR...';
      try {
        const pr = await createAutoFixPullRequest(lastResult.repoInfo, fixes, els.ghToken.value);
        els.warningBanner.innerHTML = `Auto-fix Pull Request created: <a href="${esc(pr.prUrl)}" target="_blank" rel="noopener" style="color:#86efac;font-weight:600;">PR #${pr.prNumber} (${esc(pr.branch)})</a>`;
        els.warningBanner.classList.remove('hidden');
        createPrBtn.textContent = `Opened PR #${pr.prNumber}`;
      } catch (err) {
        showError(err.message);
        createPrBtn.disabled = false;
        createPrBtn.textContent = 'Auto-Fix & Open PR on GitHub';
      }
    });
  }

  els.fixesList.querySelectorAll('button[data-copy-fix]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const fix = fixes[Number(btn.dataset.copyFix)];
      await navigator.clipboard.writeText(fix.updated);
      const prev = btn.textContent;
      btn.textContent = 'Copied!';
      setTimeout(() => (btn.textContent = prev), 1200);
    });
  });

  els.fixesList.querySelectorAll('button[data-dl-fix]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const fix = fixes[Number(btn.dataset.dlFix)];
      downloadFile(fix.name.split('/').pop(), fix.updated, 'text/plain');
    });
  });
}

async function runEditorScan() {
  const items = [];
  if (uploadedFiles.length > 0) items.push(...uploadedFiles);
  if (els.codeInput.value.trim()) {
    items.push({
      name: els.fileName.value.trim() || 'snippet.java',
      kind: els.fileKind.value,
      content: els.codeInput.value,
    });
  }
  if (items.length === 0) {
    els.metaLine.textContent = 'Please paste code or upload at least one file first.';
    return;
  }

  els.scanBtn.disabled = true;
  els.scanBtn.textContent = 'Scanning...';
  try {
    const res = await scanFilesInBrowser(items, { online: els.onlineOsv.checked });
    activeRepoKey = null;
    displayResult(res, 'Local input');
  } finally {
    els.scanBtn.disabled = false;
    els.scanBtn.textContent = 'Scan for vulnerabilities';
  }
}

async function addDroppedFiles(fileList) {
  for (const file of fileList) {
    uploadedFiles.push({ name: file.name, kind: 'auto', content: await file.text() });
  }
  renderUploadedFiles();
  runEditorScan();
}

// Source tab switching
document.querySelectorAll('.source-tab').forEach((tab) => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.source-tab').forEach((t) => t.classList.remove('active'));
    tab.classList.add('active');
    const isGh = tab.dataset.source === 'github';
    document.getElementById('paneGithub').classList.toggle('hidden', !isGh);
    document.getElementById('paneEditor').classList.toggle('hidden', isGh);
  });
});

// Results tab switching
document.querySelectorAll('.tab[data-tab]').forEach((tab) => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
    tab.classList.add('active');
    const isFindings = tab.dataset.tab === 'findings';
    document.getElementById('tabFindings').classList.toggle('hidden', !isFindings);
    document.getElementById('tabFixes').classList.toggle('hidden', isFindings);
  });
});

// GitHub repo events
els.addRepoForm.addEventListener('submit', (e) => {
  e.preventDefault();
  addAndScanRepo(els.repoUrl.value, els.repoBranch.value);
  els.repoUrl.value = '';
  els.repoBranch.value = '';
});
els.trySelfRepoBtn.addEventListener('click', () => addAndScanRepo('Ajinkya0612/vuln-analyzer'));
els.scanAllReposBtn.addEventListener('click', scanAllRepos);
els.cancelRepoBtn.addEventListener('click', () => currentAbort?.abort());

// Editor events
document.querySelectorAll('.chip[data-sample]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const s = SAMPLES[btn.dataset.sample];
    uploadedFiles = [];
    renderUploadedFiles();
    els.fileName.value = s.name;
    els.fileKind.value = s.kind;
    els.codeInput.value = s.content;
    runEditorScan();
  });
});
els.scanBtn.addEventListener('click', runEditorScan);
els.clearBtn.addEventListener('click', () => {
  els.codeInput.value = '';
  uploadedFiles = [];
  renderUploadedFiles();
});
els.fileUpload.addEventListener('change', (e) => addDroppedFiles(e.target.files));
['dragenter', 'dragover'].forEach((ev) =>
  els.dropZone.addEventListener(ev, (e) => {
    e.preventDefault();
    els.dropZone.classList.add('dragging');
  }),
);
['dragleave', 'drop'].forEach((ev) =>
  els.dropZone.addEventListener(ev, (e) => {
    e.preventDefault();
    els.dropZone.classList.remove('dragging');
  }),
);
els.dropZone.addEventListener('drop', (e) => {
  if (e.dataTransfer?.files?.length) addDroppedFiles(e.dataTransfer.files);
});

els.searchInput.addEventListener('input', renderFindings);
els.severityFilter.addEventListener('change', renderFindings);
els.categoryFilter.addEventListener('change', renderFindings);

els.exportJson.addEventListener('click', () => lastResult && downloadFile('vuln-report.json', JSON.stringify(lastResult, null, 2), 'application/json'));
els.exportSarif.addEventListener('click', () => lastResult && downloadFile('vuln-report.sarif', exportSarif(lastResult), 'application/json'));
els.exportMd.addEventListener('click', () => lastResult && downloadFile('vuln-report.md', exportMarkdown(lastResult), 'text/markdown'));
els.exportSbom?.addEventListener('click', () => lastResult && downloadFile('bom.cyclonedx.json', exportCycloneDx(lastResult), 'application/json'));

// Initial render
els.codeInput.value = SAMPLES.java.content;
renderWatchlist();
