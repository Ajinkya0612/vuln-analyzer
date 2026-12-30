/**
 * Curated offline advisory database for common high-impact Java / Kotlin Maven packages.
 * Pair with `--online` to query the live OSV.dev API for full up-to-date CVE coverage.
 */
export const JAVA_ADVISORIES = [
  {
    coord: 'org.apache.logging.log4j:log4j-core',
    cve: ['CVE-2021-44228', 'CVE-2021-45046'],
    severity: 'critical',
    title: 'Log4Shell: Remote Code Execution in Apache Log4j2',
    affectedRanges: [{ min: '2.0-beta9', maxExclusive: '2.17.1' }],
    fixedVersion: '2.17.1',
    cwe: ['CWE-917', 'CWE-502'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-44228'],
  },
  {
    coord: 'com.fasterxml.jackson.core:jackson-databind',
    cve: ['CVE-2022-42003', 'CVE-2022-42004'],
    severity: 'high',
    title: 'Jackson-databind resource exhaustion / unsafe deserialization',
    affectedRanges: [{ min: '2.0.0', maxExclusive: '2.13.4.2' }],
    fixedVersion: '2.13.4.2',
    cwe: ['CWE-502'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-42003'],
  },
  {
    coord: 'org.springframework:spring-core',
    cve: ['CVE-2022-22965'],
    severity: 'critical',
    title: 'Spring4Shell: RCE via Data Binding on JDK 9+',
    affectedRanges: [
      { min: '5.3.0', maxExclusive: '5.3.18' },
      { min: '5.2.0', maxExclusive: '5.2.20' },
    ],
    fixedVersion: '5.3.18',
    cwe: ['CWE-94'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-22965'],
  },
  {
    coord: 'org.springframework:spring-webmvc',
    cve: ['CVE-2022-22965', 'CVE-2024-38819'],
    severity: 'critical',
    title: 'Spring WebMVC RCE / Path Traversal vulnerabilities',
    affectedRanges: [
      { min: '5.3.0', maxExclusive: '5.3.18' },
      { min: '6.0.0', maxExclusive: '6.0.23' },
      { min: '6.1.0', maxExclusive: '6.1.14' },
    ],
    fixedVersion: '6.1.14',
    cwe: ['CWE-94', 'CWE-22'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-22965'],
  },
  {
    coord: 'org.springframework.security:spring-security-core',
    cve: ['CVE-2022-22978', 'CVE-2024-22257'],
    severity: 'high',
    title: 'Spring Security authorization bypass vulnerabilities',
    affectedRanges: [
      { min: '5.5.0', maxExclusive: '5.5.7' },
      { min: '5.6.0', maxExclusive: '5.6.4' },
    ],
    fixedVersion: '5.6.4',
    cwe: ['CWE-863'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-22978'],
  },
  {
    coord: 'org.yaml:snakeyaml',
    cve: ['CVE-2022-1471'],
    severity: 'critical',
    title: 'SnakeYAML arbitrary code execution via Constructor deserialization',
    affectedRanges: [{ min: '0', maxExclusive: '2.0' }],
    fixedVersion: '2.0',
    cwe: ['CWE-502'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-1471'],
  },
  {
    coord: 'org.apache.commons:commons-text',
    cve: ['CVE-2022-42889'],
    severity: 'critical',
    title: 'Text4Shell: RCE via StringSubstitutor interpolation',
    affectedRanges: [{ min: '1.5', maxExclusive: '1.10.0' }],
    fixedVersion: '1.10.0',
    cwe: ['CWE-94'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-42889'],
  },
  {
    coord: 'commons-collections:commons-collections',
    cve: ['CVE-2015-7501'],
    severity: 'critical',
    title: 'Apache Commons Collections unsafe deserialization gadget chain',
    affectedRanges: [{ min: '3.0', maxExclusive: '3.2.2' }],
    fixedVersion: '3.2.2',
    cwe: ['CWE-502'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2015-7501'],
  },
  {
    coord: 'com.h2database:h2',
    cve: ['CVE-2022-23221', 'CVE-2021-42392'],
    severity: 'critical',
    title: 'H2 Database console remote code execution via JDBC URL',
    affectedRanges: [{ min: '1.0', maxExclusive: '2.1.210' }],
    fixedVersion: '2.1.210',
    cwe: ['CWE-94', 'CWE-502'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-23221'],
  },
  {
    coord: 'com.thoughtworks.xstream:xstream',
    cve: ['CVE-2022-41966', 'CVE-2021-39144'],
    severity: 'high',
    title: 'XStream remote code execution / DoS vulnerability',
    affectedRanges: [{ min: '0', maxExclusive: '1.4.20' }],
    fixedVersion: '1.4.20',
    cwe: ['CWE-502'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-41966'],
  },
  {
    coord: 'com.google.guava:guava',
    cve: ['CVE-2023-2976', 'CVE-2020-8908'],
    severity: 'medium',
    title: 'Guava insecure temporary directory creation',
    affectedRanges: [{ min: '1.0', maxExclusive: '32.0.0-jre' }],
    fixedVersion: '32.0.1-jre',
    cwe: ['CWE-377'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-2976'],
  },
  {
    coord: 'org.apache.tomcat.embed:tomcat-embed-core',
    cve: ['CVE-2024-50379', 'CVE-2023-46589'],
    severity: 'high',
    title: 'Apache Tomcat request smuggling / RCE vulnerability',
    affectedRanges: [
      { min: '9.0.0', maxExclusive: '9.0.98' },
      { min: '10.1.0', maxExclusive: '10.1.34' },
    ],
    fixedVersion: '10.1.34',
    cwe: ['CWE-444', 'CWE-367'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-50379'],
  },
  {
    coord: 'io.netty:netty-handler',
    cve: ['CVE-2023-34462', 'CVE-2022-41881'],
    severity: 'high',
    title: 'Netty SniHandler / HAProxy decoder Denial of Service',
    affectedRanges: [{ min: '4.1.0', maxExclusive: '4.1.94.Final' }],
    fixedVersion: '4.1.94.Final',
    cwe: ['CWE-400'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-34462'],
  },
  {
    coord: 'org.apache.commons:commons-compress',
    cve: ['CVE-2024-25710', 'CVE-2024-26308'],
    severity: 'high',
    title: 'Apache Commons Compress infinite loop / OOM DoS',
    affectedRanges: [{ min: '1.3', maxExclusive: '1.26.0' }],
    fixedVersion: '1.26.0',
    cwe: ['CWE-835', 'CWE-770'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-25710'],
  },
  {
    coord: 'org.jsoup:jsoup',
    cve: ['CVE-2022-36033'],
    severity: 'medium',
    title: 'jsoup XSS bypass in SafeList cleaner',
    affectedRanges: [{ min: '1.0', maxExclusive: '1.15.3' }],
    fixedVersion: '1.15.3',
    cwe: ['CWE-79'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-36033'],
  },
  {
    coord: 'com.squareup.okhttp3:okhttp',
    cve: ['CVE-2023-3635'],
    severity: 'high',
    title: 'OkHttp GzipSource unhandled exception DoS',
    affectedRanges: [{ min: '4.0.0', maxExclusive: '4.10.0' }],
    fixedVersion: '4.12.0',
    cwe: ['CWE-755'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-3635'],
  },
  {
    coord: 'io.ktor:ktor-server-core',
    cve: ['CVE-2023-45612'],
    severity: 'medium',
    title: 'Ktor server request smuggling / header handling issue',
    affectedRanges: [{ min: '2.0.0', maxExclusive: '2.3.5' }],
    fixedVersion: '2.3.6',
    cwe: ['CWE-444'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-45612'],
  },
  {
    coord: 'org.postgresql:postgresql',
    cve: ['CVE-2024-1597'],
    severity: 'critical',
    title: 'PostgreSQL JDBC driver SQL injection (PreferQueryMode=SIMPLE)',
    affectedRanges: [{ min: '42.2.0', maxExclusive: '42.7.2' }],
    fixedVersion: '42.7.2',
    cwe: ['CWE-89'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-1597'],
  },
  {
    coord: 'mysql:mysql-connector-java',
    cve: ['CVE-2022-21363'],
    severity: 'high',
    title: 'MySQL Connector/J unauthorized data manipulation / deserialization',
    affectedRanges: [{ min: '8.0.0', maxExclusive: '8.0.28' }],
    fixedVersion: '8.0.33',
    cwe: ['CWE-502'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-21363'],
  },
  {
    coord: 'org.jetbrains.kotlin:kotlin-stdlib',
    cve: ['CVE-2022-24329'],
    severity: 'medium',
    title: 'Kotlin compiler / stdlib legacy issue (< 1.6.20)',
    affectedRanges: [{ min: '1.0.0', maxExclusive: '1.6.20' }],
    fixedVersion: '1.9.22',
    cwe: ['CWE-20'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-24329'],
  },
];

function tokenizeVersion(v) {
  const cleaned = String(v || '')
    .trim()
    .replace(/\.?(RELEASE|Final|GA|jre|android)$/i, '')
    .replace(/-/g, '.');
  return cleaned.split('.').map((part) => {
    const num = parseInt(part, 10);
    if (!Number.isNaN(num) && String(num) === part) return { t: 'n', v: num };
    const m = part.match(/^([a-zA-Z]+)(\d*)$/);
    if (m) return { t: 's', v: m[1].toLowerCase(), n: m[2] ? parseInt(m[2], 10) : 0 };
    return { t: 's', v: part.toLowerCase(), n: 0 };
  });
}

const PRE_RELEASE_ORDER = {
  alpha: -3,
  a: -3,
  beta: -2,
  b: -2,
  rc: -1,
  milestone: -2,
  m: -2,
  snapshot: -1,
};

export function compareVersions(a, b) {
  const ta = tokenizeVersion(a);
  const tb = tokenizeVersion(b);
  const len = Math.max(ta.length, tb.length);

  for (let i = 0; i < len; i++) {
    const pa = ta[i];
    const pb = tb[i];
    if (!pa && !pb) return 0;
    if (!pa) return pb.t === 's' && pb.v in PRE_RELEASE_ORDER ? 1 : -1;
    if (!pb) return pa.t === 's' && pa.v in PRE_RELEASE_ORDER ? -1 : 1;

    if (pa.t === 'n' && pb.t === 'n') {
      if (pa.v !== pb.v) return pa.v < pb.v ? -1 : 1;
    } else if (pa.t === 'n' && pb.t === 's') {
      return pb.v in PRE_RELEASE_ORDER ? 1 : -1;
    } else if (pa.t === 's' && pb.t === 'n') {
      return pa.v in PRE_RELEASE_ORDER ? -1 : 1;
    } else {
      const ra = PRE_RELEASE_ORDER[pa.v] ?? 0;
      const rb = PRE_RELEASE_ORDER[pb.v] ?? 0;
      if (ra !== rb) return ra < rb ? -1 : 1;
      if (pa.v !== pb.v) return pa.v < pb.v ? -1 : 1;
      if (pa.n !== pb.n) return pa.n < pb.n ? -1 : 1;
    }
  }
  return 0;
}

export function isVersionInRange(version, range) {
  if (!version || !/^\d/.test(version.trim())) return false;
  if (range.min !== undefined && compareVersions(version, range.min) < 0) return false;
  if (range.maxExclusive !== undefined && compareVersions(version, range.maxExclusive) >= 0) {
    return false;
  }
  if (range.maxInclusive !== undefined && compareVersions(version, range.maxInclusive) > 0) {
    return false;
  }
  return true;
}

export function matchOfflineAdvisories(dep) {
  const coord = `${dep.groupId}:${dep.artifactId}`;
  const matches = [];
  for (const adv of JAVA_ADVISORIES) {
    if (adv.coord !== coord) continue;
    if (adv.affectedRanges.some((r) => isVersionInRange(dep.version, r))) {
      matches.push(adv);
    }
  }
  return matches;
}
