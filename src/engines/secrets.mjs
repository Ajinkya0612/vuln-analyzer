import fs from 'node:fs';
import { computeFingerprint } from '../baseline.mjs';
import { isTestFile } from '../scanner.mjs';

const SECRET_RULES = [
  {
    id: 'SECRET-AWS-001',
    title: 'Hardcoded AWS Access Key ID',
    severity: 'critical',
    pattern: /\b(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b/,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-AWS-002',
    title: 'Hardcoded AWS Secret Access Key',
    severity: 'critical',
    pattern:
      /(?:aws_secret_access_key|awsSecretAccessKey|AWS_SECRET_ACCESS_KEY)\s*[=:]\s*["']?([A-Za-z0-9/+=]{40})["']?/,
    group: 1,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-GH-001',
    title: 'Hardcoded GitHub Token',
    severity: 'critical',
    pattern: /\b(gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-GL-001',
    title: 'Hardcoded GitLab Personal Access Token',
    severity: 'critical',
    pattern: /\b(glpat-[A-Za-z0-9\-_]{20,})\b/,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-GCP-001',
    title: 'Hardcoded Google API Key',
    severity: 'high',
    pattern: /\b(AIza[0-9A-Za-z\-_]{35})\b/,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-SLACK-001',
    title: 'Hardcoded Slack Token',
    severity: 'high',
    pattern: /\b(xox[baprs]-[0-9]{10,}-[0-9A-Za-z\-]{10,})\b/,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-STRIPE-001',
    title: 'Hardcoded Stripe Live API Key',
    severity: 'critical',
    pattern: /\b((?:sk|rk)_live_[0-9a-zA-Z]{24,})\b/,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-OPENAI-001',
    title: 'Hardcoded OpenAI / Anthropic API Key',
    severity: 'critical',
    pattern: /\b(sk-(?:proj-|ant-)?[A-Za-z0-9\-_]{24,})\b/,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-SENDGRID-001',
    title: 'Hardcoded SendGrid API Key',
    severity: 'high',
    pattern: /\b(SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43})\b/,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-PRIVKEY-001',
    title: 'Hardcoded Private Cryptographic Key',
    severity: 'critical',
    pattern: /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/,
    cwe: ['CWE-321', 'CWE-798'],
  },
  {
    id: 'SECRET-JDBC-001',
    title: 'JDBC connection string with embedded credentials',
    severity: 'high',
    pattern: /jdbc:[a-z0-9:]+:\/\/[^"'\s]*[?&;](?:password|pwd)=([^"'\s&;${}]{4,})/i,
    group: 1,
    cwe: ['CWE-798'],
  },
  {
    id: 'SECRET-GENERIC-001',
    title: 'Possible hardcoded password, secret, or API token',
    severity: 'high',
    pattern:
      /\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|jwt[_-]?secret|private[_-]?key)\s*[:=]\s*["']?([A-Za-z0-9!@#$%^&*_\-+=/.]{10,})["']?/i,
    group: 1,
    minEntropy: 3.1,
    cwe: ['CWE-798'],
  },
];

const PLACEHOLDER_RE =
  /^(?:(?:changeme|change_me|example|sample|dummy|placeholder|replace[_-]?me|todo|test|password|secret|redacted|masked|none|null|true|false)$|your[_-]|<.*>|\$\{.*\}|\$[A-Z_]+)/i;

function shannonEntropy(str) {
  if (!str) return 0;
  const freq = new Map();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function redactSecret(secret) {
  if (!secret || secret.length <= 6) return '***REDACTED***';
  return `${secret.slice(0, 3)}${'*'.repeat(Math.min(12, secret.length - 5))}${secret.slice(-2)}`;
}

function isLikelyPlaceholder(value) {
  const v = value.trim();
  if (!v) return true;
  if (v.includes('${') || v.includes('{{') || v.includes('#{')) return true;
  if (PLACEHOLDER_RE.test(v)) return true;
  if (/^(.)\1{5,}$/.test(v)) return true; // repeated char e.g. "xxxxxx"
  if (/^[a-z_.-]+$/.test(v) && v.includes('.')) return true; // dotted config key/class name
  return false;
}

export function runSecretsEngine(files, config) {
  const disabled = new Set((config.disabledRules || []).map((r) => r.toUpperCase()));
  const rules = SECRET_RULES.filter((r) => !disabled.has(r.id.toUpperCase()));
  const findings = [];

  for (const file of files) {
    if (!config.includeTests && isTestFile(file.relPath)) continue;

    let content;
    try {
      content = fs.readFileSync(file.absPath, 'utf8');
    } catch {
      continue;
    }

    const lines = content.split(/\r?\n/);

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!line || line.length > 2000) continue;

      const prev = i > 0 ? lines[i - 1] : '';
      if (/vuln-analyzer-ignore(?::\s*(?:ALL|SECRET[\w-]*))?/i.test(line) || /vuln-analyzer-ignore(?::\s*(?:ALL|SECRET[\w-]*))?/i.test(prev)) {
        continue;
      }

      for (const rule of rules) {
        const match = rule.pattern.exec(line);
        if (!match) continue;

        const secretVal = rule.group ? match[rule.group] : match[0];
        if (rule.group && isLikelyPlaceholder(secretVal)) continue;
        if (rule.minEntropy && shannonEntropy(secretVal) < rule.minEntropy) continue;

        // Avoid emitting generic rule if a more specific secret rule already matched this line
        if (
          rule.id === 'SECRET-GENERIC-001' &&
          findings.some((f) => f.file === file.relPath && f.line === i + 1 && f.category === 'secret')
        ) {
          continue;
        }

        const redacted = redactSecret(secretVal);
        const sanitizedSnippet = line.trim().replace(secretVal, redacted).slice(0, 200);

        findings.push({
          id: `${rule.id}:${file.relPath}:${i + 1}`,
          ruleId: rule.id,
          title: rule.title,
          description: `Detected a potential hardcoded credential or secret (${redacted}). Committing secrets exposes systems to unauthorized access even after deletion from HEAD.`,
          severity: rule.severity,
          category: 'secret',
          engine: 'builtin-secrets',
          file: file.relPath,
          line: i + 1,
          column: match.index + 1,
          snippet: sanitizedSnippet,
          cwe: rule.cwe || ['CWE-798'],
          owasp: ['A07:2021-Identification and Authentication Failures'],
          remediation:
            'Revoke and rotate the exposed credential immediately. Move it to a secrets manager (AWS Secrets Manager, Vault, GitHub Secrets) or runtime environment variables.',
          confidence: rule.id === 'SECRET-GENERIC-001' ? 'medium' : 'high',
          fingerprint: computeFingerprint({
            ruleId: rule.id,
            file: file.relPath,
            line: i + 1,
            snippet: sanitizedSnippet,
          }),
        });
      }
    }
  }

  return findings;
}
