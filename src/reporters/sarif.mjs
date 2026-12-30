function severityToSarifLevel(severity) {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function severityToSecurityScore(severity) {
  switch (severity) {
    case 'critical':
      return '9.5';
    case 'high':
      return '7.8';
    case 'medium':
      return '5.5';
    case 'low':
      return '3.0';
    default:
      return '1.0';
  }
}

export function formatSarif(result) {
  const rulesMap = new Map();

  for (const f of result.findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId.replace(/[^a-zA-Z0-9]/g, ''),
        shortDescription: { text: f.title },
        fullDescription: { text: f.description || f.title },
        help: {
          text: f.remediation || f.description || f.title,
          markdown: f.remediation
            ? `**Remediation:** ${f.remediation}`
            : f.description || f.title,
        },
        defaultConfiguration: {
          level: severityToSarifLevel(f.severity),
        },
        properties: {
          tags: [
            'security',
            f.category,
            ...(f.cwe || []).map((c) => `external/cwe/${c.toLowerCase()}`),
            ...(f.cve || []),
          ],
          'security-severity': severityToSecurityScore(f.severity),
        },
      });
    }
  }

  const sarif = {
    $schema:
      'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: result.tool.name,
            version: result.tool.version,
            informationUri: 'https://github.com/your-org/vuln-analyzer',
            rules: Array.from(rulesMap.values()),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: severityToSarifLevel(f.severity),
          message: {
            text: `${f.title}${f.remediation ? ` — Fix: ${f.remediation}` : ''}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: {
                  startLine: Math.max(1, f.line || 1),
                  startColumn: Math.max(1, f.column || 1),
                  snippet: f.snippet ? { text: f.snippet } : undefined,
                },
              },
            },
          ],
          partialFingerprints: {
            primaryLocationLineHash: f.fingerprint,
          },
          properties: {
            severity: f.severity,
            category: f.category,
            engine: f.engine,
            cwe: f.cwe || [],
            cve: f.cve || [],
          },
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2) + '\n';
}
