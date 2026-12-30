import test from 'node:test';
import assert from 'node:assert/strict';
import { formatReport } from '../src/index.mjs';

const sampleResult = {
  tool: { name: 'vuln-analyzer', version: '1.0.0' },
  target: '/repo',
  timestamp: '2026-01-01T00:00:00.000Z',
  findings: [
    {
      id: 'JAVA-SQLI-001:App.java:10',
      ruleId: 'JAVA-SQLI-001',
      title: 'SQL Injection',
      description: 'Concatenated query',
      severity: 'critical',
      category: 'sast',
      engine: 'builtin-sast',
      file: 'App.java',
      line: 10,
      column: 5,
      snippet: 'stmt.executeQuery("SELECT " + x);',
      cwe: ['CWE-89'],
      remediation: 'Use PreparedStatement.',
      fingerprint: 'abc123def4567890',
    },
  ],
  summary: {
    total: 1,
    bySeverity: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
    byCategory: { sast: 1 },
    suppressedByBaseline: 0,
    filesScanned: 1,
    dependenciesScanned: 0,
    enginesRun: ['builtin-sast'],
    enginesSkipped: [],
    durationMs: 12,
    failedThreshold: true,
    failOn: 'high',
  },
  errors: [],
};

test('formats SARIF 2.1.0, Markdown, JUnit, JSON, and terminal outputs', () => {
  const sarif = JSON.parse(formatReport(sampleResult, 'sarif'));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].results[0].level, 'error');

  const json = JSON.parse(formatReport(sampleResult, 'json'));
  assert.equal(json.summary.total, 1);

  const md = formatReport(sampleResult, 'markdown');
  assert.ok(md.includes('JAVA-SQLI-001'));
  assert.ok(md.includes('FAILED'));

  const junit = formatReport(sampleResult, 'junit');
  assert.ok(junit.includes('<testsuite'));
  assert.ok(junit.includes('failures="1"'));

  const term = formatReport(sampleResult, 'terminal', { noColor: true });
  assert.ok(term.includes('[CRITICAL]'));
  assert.ok(term.includes('App.java:10'));
});
