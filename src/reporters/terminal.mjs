const COLORS = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  critical: '\x1b[1;31m',
  high: '\x1b[31m',
  medium: '\x1b[33m',
  low: '\x1b[36m',
  info: '\x1b[90m',
  green: '\x1b[32m',
};

export function formatTerminal(result, { noColor = false } = {}) {
  const c = (code, text) => (noColor ? text : `${code}${text}${COLORS.reset}`);
  const lines = [];
  const { summary, findings, errors } = result;

  lines.push('');
  lines.push(c(COLORS.bold, `vuln-analyzer v${result.tool.version} — Security Report`));
  lines.push(c(COLORS.dim, `Target: ${result.target}`));
  lines.push(
    c(
      COLORS.dim,
      `Scanned ${summary.filesScanned} file(s), ${summary.dependenciesScanned} dependency declaration(s) in ${summary.durationMs}ms | Engines: ${summary.enginesRun.join(', ')}`,
    ),
  );
  if (summary.enginesSkipped.length > 0) {
    lines.push(
      c(
        COLORS.dim,
        `Skipped: ${summary.enginesSkipped.map((s) => `${s.engine} (${s.reason})`).join('; ')}`,
      ),
    );
  }
  lines.push('');

  if (findings.length === 0) {
    lines.push(c(COLORS.green, 'No active vulnerabilities detected.'));
  } else {
    for (const f of findings) {
      const sevTag = c(COLORS[f.severity] || '', `[${f.severity.toUpperCase()}]`);
      lines.push(`${sevTag} ${c(COLORS.bold, f.ruleId)} — ${f.title}`);
      lines.push(`  Location : ${f.file}:${f.line}${f.column ? `:${f.column}` : ''}`);
      if (f.snippet) {
        lines.push(`  Code     : ${c(COLORS.dim, f.snippet)}`);
      }
      if (f.cwe?.length || f.cve?.length) {
        const refs = [...(f.cve || []), ...(f.cwe || [])].join(', ');
        lines.push(`  IDs      : ${refs}`);
      }
      if (f.remediation) {
        lines.push(`  Fix      : ${f.remediation}`);
      }
      if (f.fixExample) {
        lines.push(`  Example  :`);
        for (const exLine of String(f.fixExample).split(/\r?\n/)) {
          lines.push(`    ${c(COLORS.green, exLine)}`);
        }
      }
      lines.push('');
    }
  }

  if (errors.length > 0) {
    lines.push(c(COLORS.medium, 'Engine warnings/errors:'));
    for (const e of errors) {
      lines.push(`  - ${e.engine}: ${e.message}`);
    }
    lines.push('');
  }

  if (result.cyberflow) {
    lines.push(c(COLORS.bold, `Cyberflow Risk Score: ${result.cyberflow.riskScore}/100 (Grade ${result.cyberflow.grade})`));
    for (const st of Object.values(result.cyberflow.stages)) {
      lines.push(`  - ${st.label}: ${st.count} finding(s)${st.highest !== 'none' ? ` [max: ${st.highest.toUpperCase()}]` : ''}`);
    }
    lines.push('');
  }

  lines.push(c(COLORS.bold, 'Summary'));
  lines.push(
    `  Total: ${summary.total}  |  ` +
      `${c(COLORS.critical, `Critical: ${summary.bySeverity.critical}`)}  ` +
      `${c(COLORS.high, `High: ${summary.bySeverity.high}`)}  ` +
      `${c(COLORS.medium, `Medium: ${summary.bySeverity.medium}`)}  ` +
      `${c(COLORS.low, `Low: ${summary.bySeverity.low}`)}  ` +
      `${c(COLORS.info, `Info: ${summary.bySeverity.info}`)}`,
  );
  if (summary.suppressedByBaseline > 0) {
    lines.push(`  Suppressed by baseline: ${summary.suppressedByBaseline}`);
  }
  if (summary.failOn !== 'none') {
    const status = summary.failedThreshold
      ? c(COLORS.critical, `FAILED (threshold: ${summary.failOn})`)
      : c(COLORS.green, `PASSED (threshold: ${summary.failOn})`);
    lines.push(`  Gate: ${status}`);
  }
  lines.push('');

  return lines.join('\n');
}
