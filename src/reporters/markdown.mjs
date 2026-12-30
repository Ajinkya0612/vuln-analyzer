function escapeMd(text) {
  return String(text || '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function formatMarkdown(result) {
  const { summary, findings } = result;
  const badge = summary.failedThreshold ? 'FAILED' : 'PASSED';
  const lines = [];

  lines.push(`## Security Scan Report (${badge})`);
  lines.push('');
  lines.push(
    `| Critical | High | Medium | Low | Info | Total | Suppressed |`,
  );
  lines.push(`| :---: | :---: | :---: | :---: | :---: | :---: | :---: |`);
  lines.push(
    `| **${summary.bySeverity.critical}** | **${summary.bySeverity.high}** | ${summary.bySeverity.medium} | ${summary.bySeverity.low} | ${summary.bySeverity.info} | **${summary.total}** | ${summary.suppressedByBaseline} |`,
  );
  lines.push('');
  lines.push(
    `> Scanned **${summary.filesScanned}** files and **${summary.dependenciesScanned}** dependencies in **${summary.durationMs}ms** · Engines: \`${summary.enginesRun.join('`, `')}\` · Gate threshold: \`${summary.failOn}\``,
  );
  lines.push('');

  if (findings.length === 0) {
    lines.push('No active vulnerabilities found.');
    return lines.join('\n') + '\n';
  }

  lines.push('### Findings');
  lines.push('');
  lines.push('| Severity | Rule | Location | Finding | Remediation |');
  lines.push('| :--- | :--- | :--- | :--- | :--- |');
  for (const f of findings) {
    lines.push(
      `| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | \`${escapeMd(f.file)}:${f.line}\` | ${escapeMd(f.title)} | ${escapeMd(f.remediation || '')} |`,
    );
  }
  lines.push('');
  return lines.join('\n');
}
