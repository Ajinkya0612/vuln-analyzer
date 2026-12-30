function escapeXml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function formatJunit(result) {
  const { summary, findings } = result;
  const timeSec = (summary.durationMs / 1000).toFixed(3);
  const cases = findings.map((f) => {
    const name = escapeXml(`[${f.severity.toUpperCase()}] ${f.ruleId} at ${f.file}:${f.line}`);
    const body = escapeXml(
      `${f.title}\nLocation: ${f.file}:${f.line}\nSnippet: ${f.snippet || ''}\nFix: ${f.remediation || ''}`,
    );
    return `    <testcase classname="${escapeXml(f.category)}.${escapeXml(f.engine)}" name="${name}" time="0">
      <failure message="${escapeXml(f.title)}" type="${escapeXml(f.severity)}">${body}</failure>
    </testcase>`;
  });

  if (cases.length === 0) {
    cases.push(
      `    <testcase classname="security.vuln-analyzer" name="No vulnerabilities detected" time="${timeSec}" />`,
    );
  }

  return (
    `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<testsuite name="vuln-analyzer" tests="${Math.max(1, findings.length)}" failures="${findings.length}" time="${timeSec}">\n` +
    cases.join('\n') +
    `\n</testsuite>\n`
  );
}
