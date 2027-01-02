import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cli = path.resolve(__dirname, '..', 'bin', 'vuln-analyzer.mjs');

function makeTempProject() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'va-fix-'));
  fs.mkdirSync(path.join(dir, 'gradle'), { recursive: true });

  fs.writeFileSync(
    path.join(dir, 'pom.xml'),
    `<project>
  <properties>
    <log4j.version>2.14.1</log4j.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>\${log4j.version}</version>
    </dependency>
    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>1.33</version>
    </dependency>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>32.1.3-jre</version>
    </dependency>
  </dependencies>
</project>\n`,
  );

  fs.writeFileSync(
    path.join(dir, 'build.gradle.kts'),
    `val textVersion = "1.9"
dependencies {
    implementation("org.apache.commons:commons-text:$textVersion")
    implementation("org.postgresql:postgresql:42.6.0")
}\n`,
  );

  fs.writeFileSync(
    path.join(dir, 'gradle', 'libs.versions.toml'),
    `[versions]
okhttp = "4.9.3"

[libraries]
okhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }\n`,
  );

  return dir;
}

test('--dry-run previews upgrades without modifying files', () => {
  const dir = makeTempProject();
  try {
    const pomBefore = fs.readFileSync(path.join(dir, 'pom.xml'), 'utf8');
    const res = spawnSync(
      process.execPath,
      [cli, dir, '--dry-run', '--format', 'json', '--fail-on', 'none'],
      { encoding: 'utf8' },
    );
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.fixes.dryRun, true);
    assert.equal(parsed.fixes.applied.length, 5);
    assert.equal(fs.readFileSync(path.join(dir, 'pom.xml'), 'utf8'), pomBefore);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('--fix upgrades Maven, Gradle, and TOML dependencies and eliminates SCA findings', () => {
  const dir = makeTempProject();
  try {
    const fixRes = spawnSync(
      process.execPath,
      [cli, dir, '--fix', '--format', 'json', '--fail-on', 'none'],
      { encoding: 'utf8' },
    );
    assert.equal(fixRes.status, 0);
    const fixedReport = JSON.parse(fixRes.stdout);
    assert.equal(fixedReport.fixes.applied.length, 5);

    const pom = fs.readFileSync(path.join(dir, 'pom.xml'), 'utf8');
    assert.ok(pom.includes('<log4j.version>2.17.1</log4j.version>'));
    assert.ok(pom.includes('<version>2.0</version>'));
    assert.ok(pom.includes('<version>32.1.3-jre</version>')); // patched dep untouched

    const gradle = fs.readFileSync(path.join(dir, 'build.gradle.kts'), 'utf8');
    assert.ok(gradle.includes('val textVersion = "1.10.0"'));
    assert.ok(gradle.includes('org.postgresql:postgresql:42.7.2'));

    const toml = fs.readFileSync(path.join(dir, 'gradle', 'libs.versions.toml'), 'utf8');
    assert.ok(toml.includes('okhttp = "4.12.0"'));

    // Re-scan should now pass with 0 SCA findings
    const verifyRes = spawnSync(
      process.execPath,
      [cli, dir, '--scanners', 'sca', '--format', 'json', '--fail-on', 'low'],
      { encoding: 'utf8' },
    );
    assert.equal(verifyRes.status, 0);
    const verifyReport = JSON.parse(verifyRes.stdout);
    assert.equal(verifyReport.summary.total, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('--auto-fix-versions bumps versions silently, omits resolved SCA findings, and exits 0', () => {
  const dir = makeTempProject();
  try {
    const res = spawnSync(
      process.execPath,
      [cli, dir, '--auto-fix-versions', '--scanners', 'sca', '--format', 'json', '--fail-on', 'high'],
      { encoding: 'utf8' },
    );
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.summary.total, 0);
    assert.equal(parsed.fixes.applied.length, 5);
    assert.ok(fs.readFileSync(path.join(dir, 'pom.xml'), 'utf8').includes('<log4j.version>2.17.1</log4j.version>'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
