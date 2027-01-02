import crypto from 'node:crypto';
import { extractDependencies } from '../engines/sca.mjs';

/**
 * Generates a CycloneDX 1.5 JSON SBOM compatible with Sonatype Nexus IQ,
 * Dependency-Track, and corporate SCA ingestion pipelines.
 */
export function formatCycloneDx(result, files = []) {
  const deps = files.length > 0 ? extractDependencies(files) : [];
  const seen = new Set();
  const components = [];

  for (const d of deps) {
    const purl = `pkg:maven/${d.groupId}/${d.artifactId}@${d.version}`;
    if (seen.has(purl)) continue;
    seen.add(purl);
    components.push({
      type: 'library',
      group: d.groupId,
      name: d.artifactId,
      version: d.version,
      purl,
      'bom-ref': purl,
      scope: d.scope === 'test' ? 'excluded' : 'required',
    });
  }

  const vulnerabilities = (result.findings || [])
    .filter((f) => f.category === 'sca')
    .map((f) => {
      const pkg = f.metadata?.package;
      const ver = f.metadata?.installedVersion;
      const id = f.cve?.[0] || f.ruleId;
      return {
        id,
        source: { name: f.engine },
        ratings: [{ severity: f.severity === 'info' ? 'none' : f.severity }],
        description: f.description || f.title,
        recommendation: f.remediation,
        affects:
          pkg && ver
            ? [{ ref: `pkg:maven/${pkg.replace(':', '/')}@${ver}` }]
            : [],
      };
    });

  const sbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: result.timestamp || new Date().toISOString(),
      tools: [
        {
          vendor: 'vuln-analyzer',
          name: result.tool?.name || 'vuln-analyzer',
          version: result.tool?.version || '1.0.0',
        },
      ],
    },
    components,
    vulnerabilities,
  };

  return JSON.stringify(sbom, null, 2) + '\n';
}
