import { computeFingerprint } from '../baseline.mjs';
import { normalizeSeverity } from '../config.mjs';

const OSV_BATCH_URL = 'https://api.osv.dev/v1/querybatch';

function inferSeverityFromVuln(vuln) {
  const dbSev = vuln.database_specific?.severity;
  if (dbSev) return normalizeSeverity(dbSev, 'high');

  const sevEntry = (vuln.severity || []).find((s) => s.type === 'CVSS_V3');
  if (sevEntry?.score) {
    const num = parseFloat(sevEntry.score);
    if (!Number.isNaN(num)) {
      if (num >= 9.0) return 'critical';
      if (num >= 7.0) return 'high';
      if (num >= 4.0) return 'medium';
      return 'low';
    }
  }
  return 'high';
}

function extractFixedVersion(vuln, pkgName) {
  for (const aff of vuln.affected || []) {
    if (aff.package?.name && aff.package.name !== pkgName) continue;
    for (const r of aff.ranges || []) {
      for (const ev of r.events || []) {
        if (ev.fixed) return ev.fixed;
      }
    }
  }
  return undefined;
}

export async function queryOsvBatch(deps) {
  const uniqueMap = new Map();
  for (const d of deps) {
    const key = `${d.groupId}:${d.artifactId}@${d.version}`;
    if (!uniqueMap.has(key)) uniqueMap.set(key, []);
    uniqueMap.get(key).push(d);
  }

  const keys = Array.from(uniqueMap.keys());
  const queries = keys.map((k) => {
    const dep = uniqueMap.get(k)[0];
    return {
      version: dep.version,
      package: {
        name: `${dep.groupId}:${dep.artifactId}`,
        ecosystem: 'Maven',
      },
    };
  });

  const findings = [];
  const CHUNK = 500;

  for (let start = 0; start < queries.length; start += CHUNK) {
    const chunk = queries.slice(start, start + CHUNK);
    const chunkKeys = keys.slice(start, start + CHUNK);

    const res = await fetch(OSV_BATCH_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ queries: chunk }),
      signal: AbortSignal.timeout(15000),
    });

    if (!res.ok) {
      throw new Error(`OSV API returned HTTP ${res.status}`);
    }

    const data = await res.json();
    const results = data.results || [];

    for (let i = 0; i < results.length; i++) {
      const vulns = results[i]?.vulns || [];
      if (vulns.length === 0) continue;

      const occurrences = uniqueMap.get(chunkKeys[i]) || [];
      for (const v of vulns) {
        const vulnId = v.id;
        const aliases = v.aliases || [];
        const cveList = [
          ...(vulnId.startsWith('CVE-') ? [vulnId] : []),
          ...aliases.filter((a) => a.startsWith('CVE-')),
        ];
        const primaryId = cveList[0] || vulnId;
        const ruleId = `OSV-${primaryId}`;

        for (const dep of occurrences) {
          const pkgName = `${dep.groupId}:${dep.artifactId}`;
          const fixed = extractFixedVersion(v, pkgName);
          findings.push({
            id: `${ruleId}:${dep.file}:${dep.line}`,
            ruleId,
            title: `${v.summary || vulnId} (${pkgName}@${dep.version})`,
            description: (v.details || v.summary || `OSV advisory ${vulnId} affects ${pkgName}@${dep.version}.`).slice(0, 600),
            severity: inferSeverityFromVuln(v),
            category: 'sca',
            engine: 'osv-api',
            file: dep.file,
            line: dep.line,
            snippet: dep.raw,
            cve: Array.from(new Set(cveList)),
            owasp: ['A06:2021-Vulnerable and Outdated Components'],
            remediation: fixed
              ? `Upgrade ${pkgName} to version ${fixed} or newer.`
              : `Review https://osv.dev/vulnerability/${vulnId} and upgrade ${pkgName} to a patched release.`,
            references: [`https://osv.dev/vulnerability/${vulnId}`],
            confidence: 'high',
            fingerprint: computeFingerprint({
              ruleId,
              file: dep.file,
              line: dep.line,
              cve: cveList.length ? cveList : [vulnId],
            }),
            metadata: { package: pkgName, installedVersion: dep.version, fixedVersion: fixed, osvId: vulnId },
          });
        }
      }
    }
  }

  return findings;
}
