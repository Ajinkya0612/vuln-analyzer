import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { compareVersions, isVersionInRange } from '../src/engines/sca-advisories.mjs';
import { extractDependencies, runScaEngine } from '../src/engines/sca.mjs';
import { resolveConfig } from '../src/config.mjs';

test('compares Maven/SemVer versions accurately', () => {
  assert.equal(compareVersions('2.14.1', '2.17.1'), -1);
  assert.equal(compareVersions('2.17.1', '2.17.1'), 0);
  assert.equal(compareVersions('2.18.0', '2.17.1'), 1);
  assert.equal(compareVersions('32.0.0-jre', '32.0.1-jre'), -1);
  assert.equal(compareVersions('42.6.0', '42.7.2'), -1);
  assert.equal(isVersionInRange('2.14.1', { min: '2.0-beta9', maxExclusive: '2.17.1' }), true);
  assert.equal(isVersionInRange('2.17.1', { min: '2.0-beta9', maxExclusive: '2.17.1' }), false);
});

test('parses pom.xml properties, build.gradle.kts vars, and libs.versions.toml', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'va-sca-'));
  const pom = path.join(dir, 'pom.xml');
  const gradle = path.join(dir, 'build.gradle.kts');
  const toml = path.join(dir, 'libs.versions.toml');

  fs.writeFileSync(
    pom,
    `<project><properties><log4j.v>2.14.1</log4j.v></properties><dependencies>
      <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>\${log4j.v}</version></dependency>
      <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId><version>32.1.3-jre</version></dependency>
    </dependencies></project>`,
  );
  fs.writeFileSync(
    gradle,
    `val textVer = "1.9"\ndependencies {\n  implementation("org.apache.commons:commons-text:$textVer")\n}\n`,
  );
  fs.writeFileSync(
    toml,
    `[versions]\nokhttp = "4.9.3"\n[libraries]\nokhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }\n`,
  );

  try {
    const files = [
      { absPath: pom, relPath: 'pom.xml', type: 'xml' },
      { absPath: gradle, relPath: 'build.gradle.kts', type: 'gradle' },
      { absPath: toml, relPath: 'libs.versions.toml', type: 'toml' },
    ];
    const deps = extractDependencies(files);
    assert.equal(deps.length, 4);

    const cfg = resolveConfig({ target: dir });
    const { findings, dependenciesScanned } = await runScaEngine(files, cfg);
    assert.equal(dependenciesScanned, 4);
    const cves = findings.flatMap((f) => f.cve || []);
    assert.ok(cves.includes('CVE-2021-44228'));
    assert.ok(cves.includes('CVE-2022-42889'));
    assert.ok(cves.includes('CVE-2023-3635'));
    // Patched guava should not trigger
    assert.ok(!findings.some((f) => f.metadata?.package === 'com.google.guava:guava'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
