import { computeFingerprint } from '../baseline.mjs';
import { normalizeSeverity } from '../config.mjs';
import { getGitDiffText } from '../scanner.mjs';

function detectProvider(preferred = 'auto') {
  if (preferred !== 'auto') {
    if (preferred === 'openai' && process.env.OPENAI_API_KEY) return 'openai';
    if (preferred === 'anthropic' && process.env.ANTHROPIC_API_KEY) return 'anthropic';
    if (preferred === 'gemini' && (process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY)) {
      return 'gemini';
    }
    return null;
  }
  if (process.env.OPENAI_API_KEY) return 'openai';
  if (process.env.ANTHROPIC_API_KEY) return 'anthropic';
  if (process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY) return 'gemini';
  return null;
}

function buildPrompt(diffText, findings) {
  const findingsDigest = findings.slice(0, 20).map((f) => ({
    ruleId: f.ruleId,
    severity: f.severity,
    file: f.file,
    line: f.line,
    title: f.title,
    snippet: f.snippet,
  }));

  return `You are a senior application security engineer specializing in Java and Kotlin (Spring Boot, Android, Gradle, Maven).
Review the provided context and identify concrete, exploitable security vulnerabilities NOT already caught, or flag high-risk logic/authz bugs (IDOR, broken access control, missing auth checks, race conditions, unsafe business logic).

Return ONLY valid JSON with shape:
{
  "findings": [
    {
      "title": "short title",
      "description": "why it is exploitable and impact",
      "severity": "critical|high|medium|low",
      "file": "path/to/file.java",
      "line": 1,
      "cwe": "CWE-862",
      "remediation": "concrete fix"
    }
  ]
}

If no additional vulnerabilities are found, return {"findings": []}.

Existing static findings (avoid duplicating these):
${JSON.stringify(findingsDigest, null, 2)}

Git diff to review:
${(diffText || '(no diff available — review existing findings for triage notes only)').slice(0, 14000)}`;
}

async function callOpenAI(prompt, model) {
  const baseUrl = (process.env.OPENAI_BASE_URL || 'https://api.openai.com/v1').replace(/\/$/, '');
  const res = await fetch(`${baseUrl}/chat/completions`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${process.env.OPENAI_API_KEY}`,
    },
    body: JSON.stringify({
      model: model || process.env.OPENAI_MODEL || 'gpt-4o-mini',
      response_format: { type: 'json_object' },
      messages: [{ role: 'user', content: prompt }],
      temperature: 0.1,
    }),
    signal: AbortSignal.timeout(30000),
  });
  if (!res.ok) throw new Error(`OpenAI API HTTP ${res.status}`);
  const data = await res.json();
  return data.choices?.[0]?.message?.content || '{}';
}

async function callAnthropic(prompt, model) {
  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-api-key': process.env.ANTHROPIC_API_KEY,
      'anthropic-version': '2023-06-01',
    },
    body: JSON.stringify({
      model: model || process.env.ANTHROPIC_MODEL || 'claude-3-5-sonnet-latest',
      max_tokens: 1500,
      messages: [{ role: 'user', content: prompt }],
    }),
    signal: AbortSignal.timeout(30000),
  });
  if (!res.ok) throw new Error(`Anthropic API HTTP ${res.status}`);
  const data = await res.json();
  return data.content?.[0]?.text || '{}';
}

async function callGemini(prompt, model) {
  const apiKey = process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY;
  const targetModel = model || process.env.GEMINI_MODEL || 'gemini-2.0-flash';
  const res = await fetch(
    `https://generativelanguage.googleapis.com/v1beta/models/${targetModel}:generateContent?key=${apiKey}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: { responseMimeType: 'application/json', temperature: 0.1 },
      }),
      signal: AbortSignal.timeout(30000),
    },
  );
  if (!res.ok) throw new Error(`Gemini API HTTP ${res.status}`);
  const data = await res.json();
  return data.candidates?.[0]?.content?.parts?.[0]?.text || '{}';
}

function parseJsonResponse(text) {
  const cleaned = text.trim().replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/, '');
  return JSON.parse(cleaned);
}

export async function runAiReview(rootDir, existingFindings, config) {
  const provider = detectProvider(config.aiProvider);
  if (!provider) {
    return {
      findings: [],
      skipped: true,
      reason: 'No AI API key found (set OPENAI_API_KEY, ANTHROPIC_API_KEY, or GEMINI_API_KEY)',
    };
  }

  const diffText = getGitDiffText(rootDir, config.diff || 'HEAD~1');
  if (!diffText && existingFindings.length === 0) {
    return {
      findings: [],
      skipped: true,
      reason: 'No git diff or findings available for AI review',
    };
  }

  const prompt = buildPrompt(diffText, existingFindings);
  let raw;
  if (provider === 'openai') raw = await callOpenAI(prompt, config.aiModel);
  else if (provider === 'anthropic') raw = await callAnthropic(prompt, config.aiModel);
  else raw = await callGemini(prompt, config.aiModel);

  const parsed = parseJsonResponse(raw);
  const items = Array.isArray(parsed.findings) ? parsed.findings : [];

  const findings = items.map((item, idx) => {
    const file = item.file || 'unknown';
    const line = Number(item.line) || 1;
    const ruleId = `AI-REVIEW-${String(idx + 1).padStart(3, '0')}`;
    return {
      id: `${ruleId}:${file}:${line}`,
      ruleId,
      title: item.title || 'AI-identified security concern',
      description: item.description || '',
      severity: normalizeSeverity(item.severity, 'medium'),
      category: 'ai-review',
      engine: `ai-review (${provider})`,
      file,
      line,
      cwe: item.cwe ? [item.cwe] : [],
      remediation: item.remediation || 'Review code manually and apply recommended fix.',
      confidence: 'medium',
      fingerprint: computeFingerprint({ ruleId: item.cwe || ruleId, file, line, snippet: item.title }),
    };
  });

  return { findings, skipped: false, provider };
}
