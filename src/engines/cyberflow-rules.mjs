/**
 * Cyberflow extended Java / Kotlin / Spring / API / Container security rules.
 * Pure ESM with zero Node imports so it works in both CLI and GitHub Pages Web UI.
 */
export const CYBERFLOW_RULES = [
  {
    id: 'CF-API-001',
    title: 'Potential BOLA / Missing Authorization on state-changing endpoint',
    description:
      'State-changing REST endpoint (@DeleteMapping, @PutMapping, @PatchMapping) uses a path variable ID without a visible authorization guard (@PreAuthorize / @Secured / @RolesAllowed).',
    severity: 'medium',
    languages: ['java', 'kotlin'],
    pattern: /@(?:DeleteMapping|PutMapping|PatchMapping)\s*\([^)]*\{[^}]+\}/,
    excludeFileMatch: /@PreAuthorize|@Secured|@RolesAllowed|SecurityContextHolder|hasRole|hasAuthority/,
    cwe: ['CWE-639', 'CWE-862'],
    owasp: ['API1:2023-Broken Object Level Authorization'],
    remediation:
      'Verify object ownership and authorization server-side using @PreAuthorize or explicit principal-to-resource checks.',
    fixExample: `@PreAuthorize("hasRole('ADMIN') or #userId == authentication.principal.id")
@DeleteMapping("/users/{userId}")
public void deleteUser(@PathVariable Long userId) { ... }`,
  },
  {
    id: 'CF-API-002',
    title: 'Potential Mass Assignment via raw entity binding',
    description:
      'Binding @RequestBody directly to a JPA @Entity class lets attackers overwrite privileged fields (e.g., role, isAdmin, balance).',
    severity: 'medium',
    languages: ['java', 'kotlin'],
    pattern: /@RequestBody\s+[A-Z][a-zA-Z0-9_]*Entity\b/,
    cwe: ['CWE-915'],
    owasp: ['API3:2023-Broken Object Property Level Authorization'],
    remediation:
      'Bind request payloads to a dedicated DTO class containing only user-editable fields and map explicitly to the entity.',
  },
  {
    id: 'CF-API-003',
    title: 'Overly permissive Spring Security requestMatcher (permitAll on wildcard)',
    description:
      'Calling permitAll() on broad wildcards like "/**" or "/api/**" disables authentication across wide route trees.',
    severity: 'high',
    languages: ['java', 'kotlin'],
    pattern: /(?:requestMatchers|antMatchers)\s*\([^)]*["']\/(?:api\/)?\*\*["'][^)]*\)\s*\.permitAll\s*\(/,
    cwe: ['CWE-862'],
    owasp: ['API2:2023-Broken Authentication'],
    remediation:
      'Default to `.anyRequest().authenticated()` and only call `permitAll()` on explicit public paths (e.g., `/health`, `/login`).',
    fixExample: `.authorizeHttpRequests(auth -> auth
    .requestMatchers("/api/auth/**", "/actuator/health").permitAll()
    .anyRequest().authenticated()
)`,
  },
  {
    id: 'CF-API-004',
    title: 'Insecure HTTP cookie missing Secure or HttpOnly flag',
    description:
      'Setting cookies without HttpOnly or Secure exposes session tokens to XSS theft and plaintext network interception.',
    severity: 'medium',
    languages: ['java', 'kotlin'],
    pattern: /set(?:HttpOnly|Secure)\s*\(\s*false\s*\)|\.httpOnly\s*\(\s*false\s*\)|\.secure\s*\(\s*false\s*\)/,
    cwe: ['CWE-614', 'CWE-1004'],
    owasp: ['A05:2021-Security Misconfiguration'],
    remediation: 'Always set `httpOnly(true)`, `secure(true)`, and an appropriate `SameSite` attribute on session cookies.',
  },
  {
    id: 'CF-API-005',
    title: 'Unvalidated GraphQL / raw query string execution',
    description:
      'Building GraphQL queries with string concatenation or Kotlin templates exposes APIs to query injection and resource exhaustion.',
    severity: 'high',
    languages: ['java', 'kotlin'],
    pattern: /(?:graphQl|executeGraphQl|graphql)\s*\([^)]*(?:["'][^"']*\+|"\s*\{[^"]*\$\{)/i,
    cwe: ['CWE-89', 'CWE-943'],
    owasp: ['API8:2023-Security Misconfiguration'],
    remediation: 'Use parameterized GraphQL variables, query depth limits, and persisted queries.',
  },
  {
    id: 'CF-API-006',
    title: 'Plaintext HTTP URL used for internal/API call',
    description:
      'Outbound API/service URLs configured with `http://` (non-localhost) transmit tokens and payloads without TLS encryption.',
    severity: 'medium',
    languages: ['yaml', 'properties', 'java', 'kotlin'],
    pattern: /["'=:\s]http:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0|schema\.|www\.w3\.org|apache\.org|maven\.apache\.org|spring\.io|xml\.org|xmlns)[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/i,
    cwe: ['CWE-319'],
    owasp: ['A02:2021-Cryptographic Failures'],
    remediation: 'Enforce `https://` for all external and cross-service API endpoints.',
  },
  {
    id: 'CF-SPRING-001',
    title: 'Spring Boot error details or stacktrace exposed in responses',
    description:
      'Exposing `include-stacktrace: always` or `include-message: always` leaks internal class names, SQL snippets, and framework details to attackers.',
    severity: 'medium',
    languages: ['yaml', 'properties'],
    pattern: /(?:include-stacktrace|include_stacktrace)\s*[=:]\s*always/i,
    cwe: ['CWE-209'],
    owasp: ['A05:2021-Security Misconfiguration'],
    remediation: 'Set `server.error.include-stacktrace: never` in production profiles.',
  },
  {
    id: 'CF-SPRING-002',
    title: 'H2 database web console enabled',
    description:
      'Enabling the H2 console (`spring.h2.console.enabled=true`) can expose an unauthenticated admin SQL interface and JDBC RCE vector.',
    severity: 'high',
    languages: ['yaml', 'properties'],
    pattern: /(?:h2\.console\.enabled\s*[=:]\s*true|^\s*enabled:\s*true\s*$)/i,
    requireFileMatch: /h2[\s\S]*console/i,
    cwe: ['CWE-489'],
    owasp: ['A05:2021-Security Misconfiguration'],
    remediation: 'Disable the H2 console outside local development profiles.',
  },
  {
    id: 'CF-CONTAINER-001',
    title: 'Container runs as root user or uses unpinned :latest image',
    description:
      'Dockerfiles without a non-root USER or pulling `:latest` tags increase supply-chain drift and container breakout blast radius.',
    severity: 'medium',
    languages: ['other'],
    pattern: /^FROM\s+[^\s]+:latest\b/i,
    requireFileMatch: /^FROM\s+/im,
    cwe: ['CWE-250', 'CWE-829'],
    owasp: ['A05:2021-Security Misconfiguration'],
    remediation: 'Pin base images to an explicit version tag or SHA256 digest and switch to a non-root `USER`.',
  },
  {
    id: 'CF-KOTLIN-001',
    title: 'Unsafe Kotlin reflection or ScriptEngine dynamic eval',
    description:
      'Passing dynamic input to javax.script.ScriptEngine.eval() allows arbitrary code execution on the JVM.',
    severity: 'critical',
    languages: ['java', 'kotlin'],
    pattern: /\bScriptEngine\b[\s\S]*\.eval\s*\(|\.eval\s*\(\s*(?!["'][^"']+["']\s*\))/,
    requireFileMatch: /javax\.script|ScriptEngine/,
    cwe: ['CWE-94'],
    owasp: ['A03:2021-Injection'],
    remediation: 'Avoid evaluating dynamic scripts on the JVM. Use safe expression evaluators or strict allowlists.',
  },
];
