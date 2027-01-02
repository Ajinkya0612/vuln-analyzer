import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { pathToFileURL, fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

test('GitHub Pages bundle builds and browser scanner detects vulns + auto-fixes', async () => {
  execFileSync(process.execPath, [path.join(rootDir, 'scripts', 'build-pages.mjs')], { stdio: 'ignore' });

  const distDir = path.join(rootDir, 'dist-pages');
  assert.ok(fs.existsSync(path.join(distDir, 'index.html')));
  assert.ok(fs.existsSync(path.join(distDir, 'rules', 'sast-rules.js')));
  assert.ok(fs.existsSync(path.join(distDir, 'rules', 'sca-advisories.js')));
  assert.ok(fs.existsSync(path.join(distDir, '.nojekyll')));

  const modUrl = pathToFileURL(path.join(distDir, 'browser-scanner.js')).href;
  const { scanFilesInBrowser, exportSarif, exportMarkdown } = await import(modUrl);

  const res = await scanFilesInBrowser([
    {
      name: 'UserController.java',
      kind: 'java',
      content: 'stmt.executeQuery("SELECT * FROM users WHERE u = \'" + u + "\'");',
    },
    {
      name: 'pom.xml',
      kind: 'pom',
      content: `<project><properties><log4j.version>2.14.1</log4j.version></properties><dependencies>
        <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>\${log4j.version}</version></dependency>
      </dependencies></project>`,
    },
    {
      name: 'application.yml',
      kind: 'yaml',
      content: 'aws-key: AKIAIOSFODNN7EXAMPLE\n',
    },
  ]);

  const ruleIds = res.findings.map((f) => f.ruleId);
  assert.ok(ruleIds.includes('JAVA-SQLI-001'));
  assert.ok(ruleIds.includes('SCA-CVE-2021-44228'));
  assert.ok(ruleIds.includes('SECRET-AWS-001'));

  assert.equal(res.fixes.length, 1);
  assert.ok(res.fixes[0].updated.includes('<log4j.version>2.17.1</log4j.version>'));

  const sarif = JSON.parse(exportSarif(res));
  assert.equal(sarif.version, '2.1.0');
  assert.ok(exportMarkdown(res).includes('JAVA-SQLI-001'));
});
