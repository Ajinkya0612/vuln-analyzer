import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runSastEngine } from '../src/engines/sast.mjs';
import { resolveConfig } from '../src/config.mjs';

function makeTempFile(name, content) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'va-sast-'));
  const file = path.join(dir, name);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content, 'utf8');
  return { dir, file };
}

test('detects Java SQLi, XXE, weak cipher, and respects inline ignore', () => {
  const code = `
package demo;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.crypto.Cipher;
import java.sql.Statement;

public class Demo {
    void a(Statement s, String u) throws Exception {
        s.executeQuery("SELECT * FROM t WHERE u = '" + u + "'");
        // vuln-analyzer-ignore: JAVA-SQLI-001
        s.executeQuery("SELECT * FROM t WHERE u = '" + u + "'");
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");
    }
}
`;
  const { dir, file } = makeTempFile('Demo.java', code);
  try {
    const cfg = resolveConfig({ target: dir });
    const findings = runSastEngine([{ absPath: file, relPath: 'Demo.java', type: 'java' }], cfg);
    const ruleIds = findings.map((f) => f.ruleId);

    assert.equal(ruleIds.filter((r) => r === 'JAVA-SQLI-001').length, 1);
    assert.ok(ruleIds.includes('JAVA-XXE-001'));
    assert.ok(ruleIds.includes('JAVA-CRYPTO-001'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('detects Kotlin string template SQLi and empty TrustManager', () => {
  const code = `
package demo
class Net {
    fun q(stmt: java.sql.Statement, id: String) {
        stmt.executeQuery("SELECT * FROM orders WHERE id = '$id'")
    }
    override fun checkServerTrusted(c: Array<Any>, t: String) {}
}
`;
  const { dir, file } = makeTempFile('Net.kt', code);
  try {
    const cfg = resolveConfig({ target: dir });
    const findings = runSastEngine([{ absPath: file, relPath: 'Net.kt', type: 'kotlin' }], cfg);
    const ruleIds = findings.map((f) => f.ruleId);

    assert.ok(ruleIds.includes('JAVA-SQLI-001'));
    assert.ok(ruleIds.includes('JAVA-TLS-002'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('supports custom rules and disabledRules', () => {
  const { dir, file } = makeTempFile('Ctrl.java', 'public class Ctrl { @PermitAll void open() {} }');
  try {
    const cfg = resolveConfig({ target: dir });
    cfg.customRules = [
      {
        id: 'CORP-001',
        title: 'No PermitAll',
        severity: 'high',
        pattern: '@PermitAll',
        languages: ['java'],
      },
    ];
    const f1 = runSastEngine([{ absPath: file, relPath: 'Ctrl.java', type: 'java' }], cfg);
    assert.ok(f1.some((f) => f.ruleId === 'CORP-001'));

    cfg.disabledRules = ['CORP-001'];
    const f2 = runSastEngine([{ absPath: file, relPath: 'Ctrl.java', type: 'java' }], cfg);
    assert.ok(!f2.some((f) => f.ruleId === 'CORP-001'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
