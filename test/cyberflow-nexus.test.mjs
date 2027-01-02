import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runScan, formatReport } from '../src/index.mjs';

function makeTempDir(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'va-cf-nx-'));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
  }
  return dir;
}

test('Cyberflow flow detects API/Spring rules and computes risk score + grade', async () => {
  const dir = makeTempDir({
    'OrderController.java': `
public class OrderController {
    @DeleteMapping("/orders/{id}")
    public void delete(@PathVariable String id) {}
    public void update(@RequestBody OrderEntity body) {}
}
`,
    'application.yml': `
server:
  error:
    include-stacktrace: always
spring:
  h2:
    console:
      enabled: true
`,
  });

  try {
    const { result } = await runScan({ target: dir, cyberflow: true, failOn: 'none' });
    const ids = result.findings.map((f) => f.ruleId);
    assert.ok(ids.includes('CF-API-001'));
    assert.ok(ids.includes('CF-API-002'));
    assert.ok(ids.includes('CF-SPRING-001'));
    assert.ok(ids.includes('CF-SPRING-002'));
    assert.ok(result.cyberflow);
    assert.ok(result.cyberflow.riskScore > 0);
    assert.ok(['A', 'B', 'C', 'D', 'F'].includes(result.cyberflow.grade));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Nexus checks licenses, transitive dependency tree, and exports CycloneDX 1.5 SBOM', async () => {
  const dir = makeTempDir({
    'pom.xml': `<project>
  <licenses>
    <license><name>GNU General Public License v3.0</name></license>
    <license><name>LGPL-2.1</name></license>
  </licenses>
  <dependencies>
    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>1.33</version>
    </dependency>
  </dependencies>
</project>`,
    'maven-dependency-tree.txt': `com.example:demo:jar:1.0.0
\\- org.apache.logging.log4j:log4j-core:jar:2.14.1:compile
`,
  });

  try {
    const { result, files } = await runScan({
      target: dir,
      scanners: 'nexus',
      format: 'cyclonedx',
      failOn: 'none',
    });
    const ids = result.findings.map((f) => f.ruleId);
    assert.ok(ids.includes('NEXUS-LICENSE-DENY'));
    assert.ok(ids.includes('NEXUS-LICENSE-WARN'));
    assert.ok(ids.includes('NEXUS-TRANSITIVE-CVE-2021-44228'));

    const sbom = JSON.parse(formatReport(result, 'cyclonedx', { files }));
    assert.equal(sbom.bomFormat, 'CycloneDX');
    assert.equal(sbom.specVersion, '1.5');
    assert.equal(sbom.components.length, 1);
    assert.equal(sbom.components[0].purl, 'pkg:maven/org.yaml/snakeyaml@1.33');
    assert.ok(sbom.vulnerabilities.length >= 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('imports Nexus IQ JSON and Cyberflow JSON reports seamlessly', async () => {
  const dir = makeTempDir({
    'pom.xml': `<project><dependencies>
      <dependency><groupId>mysql</groupId><artifactId>mysql-connector-java</artifactId><version>8.0.27</version></dependency>
    </dependencies></project>`,
    'nexus-iq.json': JSON.stringify({
      components: [
        {
          pathnames: ['pom.xml'],
          componentIdentifier: {
            coordinates: { groupId: 'mysql', artifactId: 'mysql-connector-java', version: '8.0.27' },
          },
          securityData: {
            securityVulnerabilities: [
              { reference: 'CVE-2022-21363', severity: 7.5, remediationVersion: '8.0.33', description: 'MySQL connector vuln' },
            ],
          },
        },
      ],
    }),
    'cyberflow.json': JSON.stringify({
      findings: [
        { id: 'SEC-99', title: 'Custom Cyberflow rule hit', severity: 'high', file: 'App.java', line: 12, cwe: 'CWE-287' },
      ],
    }),
  });

  try {
    const { result } = await runScan({
      target: dir,
      importNexus: path.join(dir, 'nexus-iq.json'),
      importCyberflow: path.join(dir, 'cyberflow.json'),
      failOn: 'none',
    });
    const ids = result.findings.map((f) => f.ruleId);
    assert.ok(ids.includes('NEXUS-CVE-2022-21363'));
    assert.ok(ids.includes('CYBERFLOW-SEC-99'));
    assert.ok(result.cyberflow);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
