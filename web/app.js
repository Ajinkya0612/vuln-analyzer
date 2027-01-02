import { scanFilesInBrowser, exportSarif, exportMarkdown } from './browser-scanner.js';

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
};

const els = {
  fileName: document.getElementById('fileName'),
  fileKind: document.getElementById('fileKind'),
  onlineOsv: document.getElementById('onlineOsv'),
  codeInput: document.getElementById('codeInput'),
  dropZone: document.getElementById('dropZone'),
  fileUpload: document.getElementById('fileUpload'),
  uploadedList: document.getElementById('uploadedList'),
  clearBtn: document.getElementById('clearBtn'),
  scanBtn: document.getElementById('scanBtn'),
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
  countCritical: document.getElementById('countCritical'),
  countHigh: document.getElementById('countHigh'),
  countMedium: document.getElementById('countMedium'),
  countLow: document.getElementById('countLow'),
  countTotal: document.getElementById('countTotal'),
};

let uploadedFiles = [];
let lastResult = null;

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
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

function renderUploadedFiles() {
  if (uploadedFiles.length === 0) {
    els.uploadedList.classList.add('hidden');
    els.uploadedList.innerHTML = '';
    return;
  }
  els.uploadedList.classList.remove('hidden');
  els.uploadedList.innerHTML = uploadedFiles
    .map(
      (f, idx) =>
        `<span class="file-pill">${esc(f.name)} <button data-remove="${idx}" title="Remove">&times;</button></span>`,
    )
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
      lastResult.findings.length === 0
        ? 'No vulnerabilities detected.'
        : 'No findings match your current filters.'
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
      </article>`,
    )
    .join('');
}

function renderFixes() {
  const fixes = lastResult?.fixes || [];
  if (fixes.length === 0) {
    els.fixBadge.classList.add('hidden');
    els.fixesList.innerHTML = `<div class="empty-state">No auto-fixable dependency upgrades found in this scan. Try scanning a vulnerable <code>pom.xml</code>, <code>build.gradle.kts</code>, or <code>libs.versions.toml</code>.</div>`;
    return;
  }

  const totalUpgrades = fixes.reduce((sum, f) => sum + f.applied.length, 0);
  els.fixBadge.textContent = String(totalUpgrades);
  els.fixBadge.classList.remove('hidden');

  els.fixesList.innerHTML = fixes
    .map(
      (fix, idx) => `
      <article class="card fix-card">
        <div class="card-top">
          <span class="rule-id">${esc(fix.name)}</span>
          <span class="loc">${fix.applied.length} upgrade(s)</span>
        </div>
        ${fix.applied.map((u) => `<div class="upgrade-item">+ ${esc(u.pkg)}: ${esc(u.from)} &rarr; <strong>${esc(u.to)}</strong></div>`).join('')}
        <pre class="snippet">${esc(fix.updated)}</pre>
        <div class="fix-actions">
          <button class="btn btn-small" data-copy-fix="${idx}">Copy fixed file</button>
          <button class="btn btn-small" data-dl-fix="${idx}">Download ${esc(fix.name)}</button>
        </div>
      </article>`,
    )
    .join('');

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
      downloadFile(fix.name, fix.updated, 'text/plain');
    });
  });
}

async function runScan() {
  const items = [];
  if (uploadedFiles.length > 0) {
    items.push(...uploadedFiles);
  }
  const pasted = els.codeInput.value;
  if (pasted.trim()) {
    items.push({
      name: els.fileName.value.trim() || 'snippet.java',
      kind: els.fileKind.value,
      content: pasted,
    });
  }
  if (items.length === 0) {
    els.metaLine.textContent = 'Please paste code or upload at least one file first.';
    return;
  }

  els.scanBtn.disabled = true;
  els.scanBtn.textContent = 'Scanning...';
  try {
    lastResult = await scanFilesInBrowser(items, { online: els.onlineOsv.checked });
    const s = lastResult.summary;
    els.countCritical.textContent = s.bySeverity.critical;
    els.countHigh.textContent = s.bySeverity.high;
    els.countMedium.textContent = s.bySeverity.medium;
    els.countLow.textContent = s.bySeverity.low;
    els.countTotal.textContent = s.total;
    els.metaLine.textContent = `Scanned ${s.filesScanned} file(s) and ${s.dependenciesScanned} dependency declaration(s) in ${s.durationMs}ms.`;

    if (lastResult.warnings.length > 0) {
      els.warningBanner.textContent = lastResult.warnings.join(' ');
      els.warningBanner.classList.remove('hidden');
    } else {
      els.warningBanner.classList.add('hidden');
    }

    els.exportJson.disabled = false;
    els.exportSarif.disabled = false;
    els.exportMd.disabled = false;

    renderFindings();
    renderFixes();
  } finally {
    els.scanBtn.disabled = false;
    els.scanBtn.textContent = 'Scan for vulnerabilities';
  }
}

async function addDroppedFiles(fileList) {
  for (const file of fileList) {
    const content = await file.text();
    uploadedFiles.push({ name: file.name, kind: 'auto', content });
  }
  renderUploadedFiles();
  runScan();
}

// Event wiring
document.querySelectorAll('.chip[data-sample]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const s = SAMPLES[btn.dataset.sample];
    uploadedFiles = [];
    renderUploadedFiles();
    els.fileName.value = s.name;
    els.fileKind.value = s.kind;
    els.codeInput.value = s.content;
    runScan();
  });
});

document.querySelectorAll('.tab[data-tab]').forEach((tab) => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
    tab.classList.add('active');
    const isFindings = tab.dataset.tab === 'findings';
    document.getElementById('tabFindings').classList.toggle('hidden', !isFindings);
    document.getElementById('tabFixes').classList.toggle('hidden', isFindings);
  });
});

els.scanBtn.addEventListener('click', runScan);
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

// Auto-load Java sample on first open for an instant demo
els.codeInput.value = SAMPLES.java.content;
runScan();
