import fs from 'node:fs';
import { SAST_RULES } from './sast-rules.mjs';
import { computeFingerprint } from '../baseline.mjs';
import { isTestFile } from '../scanner.mjs';
import { normalizeSeverity } from '../config.mjs';

function compileCustomRules(customRules = []) {
  const compiled = [];
  for (const r of customRules) {
    if (!r || !r.id || !r.pattern) continue;
    compiled.push({
      id: r.id,
      title: r.title || r.id,
      description: r.description || r.title || 'Custom rule match',
      severity: normalizeSeverity(r.severity, 'medium'),
      languages: Array.isArray(r.languages) && r.languages.length ? r.languages : ['all'],
      pattern: new RegExp(r.pattern, r.flags || ''),
      excludePattern: r.excludePattern ? new RegExp(r.excludePattern, r.flags || '') : null,
      cwe: r.cwe || [],
      owasp: r.owasp || [],
      remediation: r.remediation || 'Review and remediate per internal security policy.',
      fixExample: r.fixExample,
      confidence: r.confidence || 'medium',
    });
  }
  return compiled;
}

function isCommentLine(line, fileType) {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (fileType === 'java' || fileType === 'kotlin' || fileType === 'gradle') {
    return (
      trimmed.startsWith('//') ||
      trimmed.startsWith('/*') ||
      trimmed.startsWith('*') ||
      trimmed.startsWith('*/')
    );
  }
  if (fileType === 'yaml' || fileType === 'properties' || fileType === 'toml') {
    return trimmed.startsWith('#') || trimmed.startsWith('!');
  }
  if (fileType === 'xml') {
    return trimmed.startsWith('<!--');
  }
  return false;
}

function isSuppressed(lines, lineIdx, ruleId) {
  const current = lines[lineIdx] || '';
  const prev = lineIdx > 0 ? lines[lineIdx - 1] : '';
  const check = (text) => {
    const m = text.match(/vuln-analyzer-ignore(?::\s*([A-Z0-9_,\s-]+))?/i);
    if (!m) return false;
    if (!m[1]) return true;
    const ids = m[1].split(/[,\s]+/).map((s) => s.trim().toUpperCase()).filter(Boolean);
    return ids.includes(ruleId.toUpperCase()) || ids.includes('ALL');
  };
  return check(current) || check(prev);
}

function matchesLanguage(rule, fileType) {
  if (!rule.languages || rule.languages.includes('all')) return true;
  return rule.languages.includes(fileType);
}

export function runSastEngine(files, config) {
  const disabled = new Set((config.disabledRules || []).map((r) => r.toUpperCase()));
  const allRules = [...SAST_RULES, ...compileCustomRules(config.customRules)].filter(
    (r) => !disabled.has(r.id.toUpperCase()),
  );

  const findings = [];

  for (const file of files) {
    if (!config.includeTests && isTestFile(file.relPath)) continue;

    const applicable = allRules.filter((r) => matchesLanguage(r, file.type));
    if (applicable.length === 0) continue;

    let content;
    try {
      content = fs.readFileSync(file.absPath, 'utf8');
    } catch {
      continue;
    }

    const lines = content.split(/\r?\n/);

    for (const rule of applicable) {
      if (rule.requireFileMatch && !rule.requireFileMatch.test(content)) continue;
      if (rule.excludeFileMatch && rule.excludeFileMatch.test(content)) continue;

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (isCommentLine(line, file.type)) continue;
        if (!rule.pattern.test(line)) continue;
        if (rule.excludePattern && rule.excludePattern.test(line)) continue;
        if (isSuppressed(lines, i, rule.id)) continue;

        const match = rule.pattern.exec(line);
        const col = match ? match.index + 1 : 1;
        const snippet = line.trim().slice(0, 220);

        findings.push({
          id: `${rule.id}:${file.relPath}:${i + 1}`,
          ruleId: rule.id,
          title: rule.title,
          description: rule.description,
          severity: rule.severity,
          category: 'sast',
          engine: 'builtin-sast',
          file: file.relPath,
          line: i + 1,
          column: col,
          snippet,
          cwe: rule.cwe || [],
          owasp: rule.owasp || [],
          remediation: rule.remediation,
          ...(rule.fixExample ? { fixExample: rule.fixExample } : {}),
          confidence: rule.confidence || 'medium',
          fingerprint: computeFingerprint({
            ruleId: rule.id,
            file: file.relPath,
            line: i + 1,
            snippet,
          }),
        });
      }
    }
  }

  return findings;
}
