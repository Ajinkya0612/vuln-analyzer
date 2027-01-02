export const SAST_RULES = [
  // === Injection ===
  {
    id: 'JAVA-SQLI-001',
    title: 'Potential SQL Injection via string concatenation',
    description:
      'Constructing SQL queries by concatenating variables or using Kotlin string templates can allow attackers to manipulate query logic and exfiltrate or modify data.',
    severity: 'critical',
    languages: ['java', 'kotlin'],
    pattern:
      /(executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery|queryForObject|queryForList|queryForMap|jdbcTemplate\.query|entityManager\.createNativeQuery)\s*\(\s*(?:(?:"(?:\\.|[^"])*\b(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\b(?:\\.|[^"])*"\s*\+)|(?:"(?:\\.|[^"])*\b(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\b(?:\\.|[^"])*\$[{a-zA-Z_]))/i,
    cwe: ['CWE-89'],
    owasp: ['A03:2021-Injection'],
    confidence: 'high',
    remediation:
      'Use parameterized queries (PreparedStatement with `?` placeholders, Spring JdbcTemplate bind args, or JPA named parameters `:param`).',
    fixExample: `// Java (PreparedStatement)
PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE username = ?");
ps.setString(1, username);
ResultSet rs = ps.executeQuery();`,
  },
  {
    id: 'JAVA-SQLI-002',
    title: 'SQL query built with String.format()',
    description:
      'Formatting SQL statements with String.format() or .format() interpolates untrusted values directly into query text.',
    severity: 'high',
    languages: ['java', 'kotlin'],
    pattern:
      /(?:String\.format\s*\(\s*"(?:\\.|[^"])*\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE)\b|"(?:\\.|[^"])*\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE)\b(?:\\.|[^"])*"\.format\s*\()/i,
    cwe: ['CWE-89'],
    owasp: ['A03:2021-Injection'],
    confidence: 'medium',
    remediation: 'Replace formatted SQL strings with parameterized queries or ORM bind parameters.',
  },
  {
    id: 'JAVA-CMDI-001',
    title: 'Potential OS Command Injection',
    description:
      'Passing dynamically constructed strings or shell commands (`sh -c`, `cmd /c`) to Runtime.exec or ProcessBuilder can allow arbitrary command execution.',
    severity: 'critical',
    languages: ['java', 'kotlin'],
    pattern:
      /(?:Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(|new\s+ProcessBuilder\s*\([^)]*(?:\/bin\/sh|sh\s*["']\s*,\s*["']-c|bash["']\s*,\s*["']-c|cmd\.exe|cmd["']\s*,\s*["']\/c))/i,
    cwe: ['CWE-78'],
    owasp: ['A03:2021-Injection'],
    confidence: 'high',
    remediation:
      'Avoid invoking shells (`sh -c`). Pass executable and arguments as separate validated list elements to ProcessBuilder, and allowlist permitted inputs.',
    fixExample: `// Avoid sh -c; pass discrete arguments directly
List<String> cmd = List.of("/usr/bin/echo", validatedArg);
Process process = new ProcessBuilder(cmd).start();`,
  },
  {
    id: 'JAVA-JNDI-001',
    title: 'Unsafe JNDI lookup (potential Log4Shell / RCE)',
    description:
      'Calling InitialContext.lookup() or JndiTemplate.lookup() with a non-constant argument can trigger remote class loading or deserialization attacks.',
    severity: 'critical',
    languages: ['java', 'kotlin'],
    pattern:
      /\b(?:lookup|doLookup)\s*\(\s*(?!["']java:comp\/env\/[a-zA-Z0-9_./-]+["']\s*\))[^)]+\)/,
    requireFileMatch: /(InitialContext|DirContext|JndiTemplate|JndiLocator|javax\.naming)/,
    cwe: ['CWE-917', 'CWE-502'],
    owasp: ['A03:2021-Injection'],
    confidence: 'high',
    remediation:
      'Never pass user-controlled input to JNDI lookup(). Restrict lookup names to a strict static allowlist.',
  },
  {
    id: 'JAVA-SPEL-001',
    title: 'Spring Expression Language (SpEL) injection risk',
    description:
      'Parsing untrusted expressions with SpelExpressionParser and evaluating with StandardEvaluationContext allows arbitrary Java code execution.',
    severity: 'critical',
    languages: ['java', 'kotlin'],
    pattern: /\b(?:SpelExpressionParser|parseExpression)\s*\(/,
    cwe: ['CWE-917'],
    owasp: ['A03:2021-Injection'],
    confidence: 'medium',
    remediation:
      'Use SimpleEvaluationContext.forReadOnlyDataBinding() instead of StandardEvaluationContext, or avoid parsing user-supplied expressions.',
  },
  {
    id: 'JAVA-LDAP-001',
    title: 'Potential LDAP Injection',
    description:
      'Concatenating dynamic values into LDAP search filters enables authentication bypass or unauthorized directory enumeration.',
    severity: 'high',
    languages: ['java', 'kotlin'],
    pattern:
      /\.search\s*\([^)]*(?:["'][^"']*\([^"']*=\s*["']\s*\+|["'][^"']*\([^"']*=\$\{?)/,
    requireFileMatch: /(ldap|DirContext|LdapTemplate|javax\.naming)/i,
    cwe: ['CWE-90'],
    owasp: ['A03:2021-Injection'],
    confidence: 'medium',
    remediation: 'Use parameterized LDAP filters (e.g., LdapQueryBuilder) and escape special filter characters per RFC 4515.',
  },
  {
    id: 'JAVA-XPATH-001',
    title: 'Potential XPath Injection',
    description:
      'Building XPath expressions via string concatenation allows attackers to bypass filters or extract restricted XML nodes.',
    severity: 'high',
    languages: ['java', 'kotlin'],
    pattern:
      /xpath\.(?:evaluate|compile)\s*\(\s*(?:["'][^"']*["']\s*\+|"[^"]*\$[{a-zA-Z_])/i,
    cwe: ['CWE-643'],
    owasp: ['A03:2021-Injection'],
    confidence: 'medium',
    remediation: 'Use XPathVariableResolver or parameterized queries instead of string concatenation.',
  },

  // === Deserialization & XML ===
  {
    id: 'JAVA-DESER-001',
    title: 'Insecure Java deserialization (ObjectInputStream)',
    description:
      'Deserializing untrusted streams with ObjectInputStream.readObject() can lead to remote code execution via gadget chains.',
    severity: 'critical',
    languages: ['java', 'kotlin'],
    pattern: /\bnew\s+ObjectInputStream\s*\(|\bObjectInputStream\s*\(/,
    cwe: ['CWE-502'],
    owasp: ['A08:2021-Software and Data Integrity Failures'],
    confidence: 'medium',
    remediation:
      'Avoid native Java serialization. Prefer JSON/Protobuf with strict schemas, or configure an ObjectInputFilter allowlist.',
  },
  {
    id: 'JAVA-DESER-002',
    title: 'Unsafe Jackson default typing enabled',
    description:
      'enableDefaultTyping() or activateDefaultTyping() with LaissezFaireSubTypeValidator allows polymorphic deserialization attacks (RCE).',
    severity: 'critical',
    languages: ['java', 'kotlin'],
    pattern: /\b(?:enableDefaultTyping|LaissezFaireSubTypeValidator)\b/,
    cwe: ['CWE-502'],
    owasp: ['A08:2021-Software and Data Integrity Failures'],
    confidence: 'high',
    remediation:
      'Remove enableDefaultTyping(). Use explicit @JsonSubTypes or a strict BasicPolymorphicTypeValidator allowlist.',
    fixExample: `PolymorphicTypeValidator ptv = BasicPolymorphicTypeValidator.builder()
    .allowIfSubType("com.example.dto.")
    .build();
mapper.activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL);`,
  },
  {
    id: 'JAVA-DESER-003',
    title: 'Unsafe SnakeYAML constructor',
    description:
      'new Yaml() without SafeConstructor allows arbitrary Java class instantiation when loading untrusted YAML.',
    severity: 'high',
    languages: ['java', 'kotlin'],
    pattern: /\bnew\s+Yaml\s*\(\s*\)|\bYaml\s*\(\s*\)/,
    requireFileMatch: /snakeyaml|org\.yaml\.snakeyaml/,
    cwe: ['CWE-502'],
    owasp: ['A08:2021-Software and Data Integrity Failures'],
    confidence: 'high',
    remediation: 'Use `new Yaml(new SafeConstructor(new LoaderOptions()))` and upgrade SnakeYAML to >= 2.0.',
    fixExample: `import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.constructor.SafeConstructor;

Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));`,
  },
  {
    id: 'JAVA-DESER-004',
    title: 'Unsafe XStream deserialization',
    description:
      'XStream without explicit type allowlist permissions is vulnerable to remote code execution on untrusted XML.',
    severity: 'high',
    languages: ['java', 'kotlin'],
    pattern: /\bnew\s+XStream\s*\(|\bXStream\s*\(\s*\)/,
    excludeFileMatch: /allowTypes\s*\(|allowTypesByWildcard\s*\(/,
    cwe: ['CWE-502'],
    owasp: ['A08:2021-Software and Data Integrity Failures'],
    confidence: 'medium',
    remediation: 'Upgrade XStream to >= 1.4.20 and explicitly call `xstream.allowTypes(...)` with minimal allowed classes.',
  },
  {
    id: 'JAVA-XXE-001',
    title: 'XML parser vulnerable to XXE (External Entity injection)',
    description:
      'DocumentBuilderFactory, SAXParserFactory, or XMLInputFactory created without disabling DOCTYPE declarations and external entities may expose local files or enable SSRF.',
    severity: 'high',
    languages: ['java', 'kotlin'],
    pattern:
      /\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SchemaFactory|TransformerFactory)\.newInstance\s*\(/,
    excludeFileMatch:
      /disallow-doctype-decl|IS_SUPPORTING_EXTERNAL_ENTITIES|ACCESS_EXTERNAL_DTD/,
    cwe: ['CWE-611'],
    owasp: ['A05:2021-Security Misconfiguration'],
    confidence: 'medium',
    remediation:
      'Set `http://apache.org/xml/features/disallow-doctype-decl` to `true`, disable external general/parameter entities, and set ACCESS_EXTERNAL_DTD/SCHEMA to `""`.',
    fixExample: `DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
dbf.setExpandEntityReferences(false);`,
  },

  // === Filesystem & SSRF ===
  {
    id: 'JAVA-PATH-001',
    title: 'Potential Zip Slip / Archive extraction traversal',
    description:
      'Using ZipEntry.getName() directly to construct output file paths without canonical path validation enables arbitrary file overwrite.',
    severity: 'high',
    languages: ['java', 'kotlin'],
    pattern: /\bnew\s+File\s*\([^)]*\.getName\s*\(\s*\)|\bFile\s*\([^)]*entry\.name\b/,
    requireFileMatch: /(ZipEntry|ZipInputStream|TarArchiveEntry|JarEntry)/,
    excludeFileMatch: /getCanonicalPath|normalize\s*\(\s*\).*startsWith/,
    cwe: ['CWE-22'],
    owasp: ['A01:2021-Broken Access Control'],
    confidence: 'high',
    remediation:
      'Resolve the entry path with `toPath().normalize()` (or `getCanonicalPath()`) and verify it starts with the target destination directory before writing.',
  },
  {
    id: 'JAVA-PATH-002',
    title: 'Potential Path Traversal via dynamic file path',
    description:
      'Reading or writing files constructed directly from request parameters or dynamic strings without canonicalization may allow `../` traversal.',
    severity: 'medium',
    languages: ['java', 'kotlin'],
    pattern:
      /\b(?:new\s+File|File|Paths\.get|Path\.of|Files\.readAllBytes|Files\.newInputStream|FileInputStream|FileOutputStream)\s*\([^)]*(?:getParameter|@RequestParam|@PathVariable|request\.get)/,
    cwe: ['CWE-22'],
    owasp: ['A01:2021-Broken Access Control'],
    confidence: 'high',
    remediation:
      'Normalize and validate that the resolved path stays inside the allowed base directory; reject path separators or `..` segments.',
  },
  {
    id: 'JAVA-SSRF-001',
    title: 'Potential SSRF with dynamic URL',
    description:
      'Making outbound HTTP requests using URLs derived from request parameters or unvalidated variables can allow attackers to reach internal services or cloud metadata endpoints.',
    severity: 'high',
    languages: ['java', 'kotlin'],
    pattern:
      /\b(?:new\s+URL|URL|URI\.create|RestTemplate\(\)\.(?:getFor|postFor|exchange)|webClient\.get\(\)\.uri)\s*\([^)]*(?:@RequestParam|@PathVariable|getParameter|request\.get|\+\s*[a-zA-Z_])/,
    cwe: ['CWE-918'],
    owasp: ['A10:2021-Server-Side Request Forgery'],
    confidence: 'medium',
    remediation:
      'Validate target scheme (https), hostname against an allowlist, and block private/loopback/link-local IP ranges (e.g., 169.254.169.254, 127.0.0.0/8, 10.0.0.0/8).',
  },

  // === Cryptography & TLS ===
  {
    id: 'JAVA-CRYPTO-001',
    title: 'Weak cryptographic cipher (DES / RC4 / Blowfish / ECB)',
    description:
      'DES, 3DES, RC4, Blowfish, and ECB mode are cryptographically weak and expose plaintext patterns or enable practical key recovery.',
    severity: 'high',
    languages: ['java', 'kotlin'],
    pattern:
      /Cipher\.getInstance\s*\(\s*["'](?:DES|DESede|TripleDES|RC2|RC4|ARCFOUR|Blowfish|AES\/ECB|AES["'])/i,
    cwe: ['CWE-327'],
    owasp: ['A02:2021-Cryptographic Failures'],
    confidence: 'high',
    remediation: 'Use authenticated encryption such as `AES/GCM/NoPadding` with a unique random 96-bit IV per message.',
    fixExample: `byte[] iv = new byte[12];
new SecureRandom().nextBytes(iv);
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
cipher.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(128, iv));`,
  },
  {
    id: 'JAVA-CRYPTO-002',
    title: 'Weak hash algorithm (MD5 / SHA-1)',
    description:
      'MD5 and SHA-1 are collision-vulnerable and unsuitable for security-sensitive hashing, signatures, or password storage.',
    severity: 'medium',
    languages: ['java', 'kotlin'],
    pattern:
      /(?:MessageDigest\.getInstance\s*\(\s*["'](?:MD5|MD4|SHA-1|SHA1)["']|DigestUtils\.(?:md5|sha1))/i,
    cwe: ['CWE-328'],
    owasp: ['A02:2021-Cryptographic Failures'],
    confidence: 'high',
    remediation:
      'Use SHA-256 or SHA-512 for digests. For passwords, use Argon2, bcrypt, or scrypt (e.g., Spring BCryptPasswordEncoder).',
    fixExample: `// For digests:
MessageDigest md = MessageDigest.getInstance("SHA-256");

// For passwords (Spring Security):
PasswordEncoder encoder = new BCryptPasswordEncoder();
String hash = encoder.encode(rawPassword);`,
  },
  {
    id: 'JAVA-CRYPTO-003',
    title: 'Insecure randomness (java.util.Random / Math.random)',
    description:
      'java.util.Random and Math.random() are predictable PRNGs and must not be used for tokens, session IDs, nonces, OTPs, or cryptographic keys.',
    severity: 'medium',
    languages: ['java', 'kotlin'],
    pattern: /\b(?:new\s+Random\s*\(|java\.util\.Random\s*\(|Math\.random\s*\()/,
    requireFileMatch: /(token|secret|password|otp|nonce|salt|key|session|csrf|auth|crypto)/i,
    cwe: ['CWE-338'],
    owasp: ['A02:2021-Cryptographic Failures'],
    confidence: 'medium',
    remediation: 'Use `java.security.SecureRandom` for all security-sensitive random values.',
  },
  {
    id: 'JAVA-CRYPTO-004',
    title: 'Hardcoded cryptographic key or IV',
    description:
      'Constructing SecretKeySpec or IvParameterSpec from hardcoded string literals or static byte arrays compromises confidentiality across all deployments.',
    severity: 'high',
    languages: ['java', 'kotlin'],
    pattern:
      /\b(?:SecretKeySpec|IvParameterSpec)\s*\(\s*["'][^"']+["']\.getBytes|\b(?:SecretKeySpec|IvParameterSpec)\s*\(\s*["'][^"']+["']\.toByteArray/,
    cwe: ['CWE-321'],
    owasp: ['A02:2021-Cryptographic Failures'],
    confidence: 'high',
    remediation:
      'Load encryption keys from a KMS/vault/environment variable and generate random IVs per encryption operation with SecureRandom.',
    fixExample: `byte[] keyBytes = Base64.getDecoder().decode(System.getenv("APP_AES_KEY_B64"));
SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");`,
  },
  {
    id: 'JAVA-TLS-001',
    title: 'TLS certificate validation disabled (TrustAll)',
    description:
      'Trusting all X509 certificates or returning true from HostnameVerifier disables TLS verification and enables man-in-the-middle attacks.',
    severity: 'critical',
    languages: ['java', 'kotlin'],
    pattern:
      /(?:TrustAllStrategy|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\s*\([^)]*->\s*true)/,
    cwe: ['CWE-295'],
    owasp: ['A07:2021-Identification and Authentication Failures'],
    confidence: 'high',
    remediation: 'Remove trust-all TrustManagers and hostname verifiers; configure proper CA truststores instead.',
  },
  {
    id: 'JAVA-TLS-002',
    title: 'Empty X509TrustManager checkServerTrusted implementation',
    description:
      'An empty checkServerTrusted method silently accepts invalid, expired, or forged TLS certificates.',
    severity: 'critical',
    languages: ['java', 'kotlin'],
    pattern: /void\s+checkServerTrusted\s*\([^)]*\)\s*\{\s*\}|override\s+fun\s+checkServerTrusted\s*\([^)]*\)\s*\{\s*\}/,
    cwe: ['CWE-295'],
    owasp: ['A07:2021-Identification and Authentication Failures'],
    confidence: 'high',
    remediation: 'Use the platform default TrustManager or perform strict certificate validation.',
  },

  // === Spring / Web Security ===
  {
    id: 'SPRING-CSRF-001',
    title: 'CSRF protection explicitly disabled',
    description:
      'Disabling Spring Security CSRF protection exposes state-changing browser-authenticated endpoints to cross-site request forgery.',
    severity: 'medium',
    languages: ['java', 'kotlin'],
    pattern: /\.csrf\s*\(\s*(?:AbstractHttpConfigurer::disable|it\s*->\s*it\.disable\(\)|\{\s*it\.disable\(\)\s*\}|\s*\)\s*\.disable\s*\()/,
    cwe: ['CWE-352'],
    owasp: ['A01:2021-Broken Access Control'],
    confidence: 'medium',
    remediation:
      'Keep CSRF enabled for cookie-authenticated apps. Only disable CSRF for purely stateless token-based APIs (e.g., Authorization Bearer header without session cookies).',
    fixExample: `// Option 1: Cookie / SPA / browser-session app (recommended — keep CSRF ON)
http.csrf(csrf -> csrf
    .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
);

// Option 2: Stateless JWT / Bearer-token REST API (no session cookies)
http
    .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
    // vuln-analyzer-ignore: SPRING-CSRF-001
    .csrf(AbstractHttpConfigurer::disable)
    .authorizeHttpRequests(auth -> auth
        .requestMatchers("/api/auth/**").permitAll()
        .anyRequest().authenticated()
    );`,
  },
  {
    id: 'SPRING-CORS-001',
    title: 'Overly permissive CORS configuration',
    description:
      'Allowing wildcard origins (`*`) — especially alongside credentials — exposes APIs to unauthorized cross-origin requests.',
    severity: 'medium',
    languages: ['java', 'kotlin'],
    pattern:
      /(?:@CrossOrigin\s*\(\s*(?:origins\s*=\s*)?["']\*["']|allowedOrigins\s*\(\s*["']\*["']\s*\)|addAllowedOrigin\s*\(\s*["']\*["']\s*\))/,
    cwe: ['CWE-942'],
    owasp: ['A05:2021-Security Misconfiguration'],
    confidence: 'high',
    remediation: 'Explicitly allowlist trusted origin domains instead of using `*`.',
    fixExample: `@CrossOrigin(origins = {"https://app.example.com", "https://admin.example.com"})`,
  },
  {
    id: 'SPRING-ACTUATOR-001',
    title: 'All Spring Boot Actuator endpoints exposed',
    description:
      'Exposing `*` management endpoints can leak environment variables, heap dumps, thread dumps, and sensitive bean configurations.',
    severity: 'high',
    languages: ['yaml', 'properties'],
    pattern: /(?:management\.endpoints\.web\.exposure\.include\s*[=:]\s*["']?\*|include:\s*["']?\*["']?)/,
    requireFileMatch: /actuator|management|endpoints/i,
    cwe: ['CWE-200'],
    owasp: ['A05:2021-Security Misconfiguration'],
    confidence: 'high',
    remediation: 'Expose only required endpoints (e.g., `health,info`) and protect sensitive endpoints with authentication.',
    fixExample: `management:
  endpoints:
    web:
      exposure:
        include: "health,info"`,
  },
  {
    id: 'JAVA-REDIRECT-001',
    title: 'Potential Open Redirect',
    description:
      'Redirecting directly to an unvalidated request parameter enables phishing attacks.',
    severity: 'medium',
    languages: ['java', 'kotlin'],
    pattern:
      /(?:sendRedirect\s*\([^)]*(?:getParameter|@RequestParam|url|next|redirect)|["']redirect:["']\s*\+\s*(?:url|next|redirect|returnUrl))/i,
    cwe: ['CWE-601'],
    owasp: ['A01:2021-Broken Access Control'],
    confidence: 'medium',
    remediation: 'Validate redirect targets against an allowlist of relative paths or trusted hosts.',
  },
  {
    id: 'JAVA-XSS-001',
    title: 'Potential XSS via unescaped response output',
    description:
      'Writing request parameters directly to HttpServletResponse output streams risks reflected cross-site scripting.',
    severity: 'high',
    languages: ['java', 'kotlin'],
    pattern:
      /getWriter\s*\(\s*\)\s*\.(?:write|print|println)\s*\([^)]*(?:getParameter|@RequestParam|@PathVariable|request\.get)/,
    cwe: ['CWE-79'],
    owasp: ['A03:2021-Injection'],
    confidence: 'high',
    remediation: 'HTML-encode untrusted output (e.g., OWASP Java Encoder) or return structured JSON with `application/json` content type.',
  },

  // === Android / Kotlin Specific ===
  {
    id: 'ANDROID-WEBVIEW-001',
    title: 'Android WebView JavaScript enabled with file access',
    description:
      'Enabling JavaScript execution in WebView alongside file/universal access risks XSS and local file theft.',
    severity: 'high',
    languages: ['java', 'kotlin'],
    pattern:
      /\b(?:setJavaScriptEnabled\s*\(\s*true\s*\)|javaScriptEnabled\s*=\s*true|setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)|allowUniversalAccessFromFileURLs\s*=\s*true)/,
    cwe: ['CWE-749'],
    owasp: ['M8:2024-Security Misconfiguration'],
    confidence: 'medium',
    remediation: 'Disable JavaScript unless strictly required and always set `allowFileAccess = false` and `allowUniversalAccessFromFileURLs = false`.',
  },
  {
    id: 'ANDROID-DEBUG-001',
    title: 'Android debuggable flag enabled',
    description:
      'Setting android:debuggable="true" allows attackers to attach debuggers and inspect app memory and data in production builds.',
    severity: 'high',
    languages: ['xml'],
    pattern: /android:debuggable\s*=\s*["']true["']/,
    cwe: ['CWE-489'],
    owasp: ['A05:2021-Security Misconfiguration'],
    confidence: 'high',
    remediation: 'Remove `android:debuggable="true"` from AndroidManifest.xml; Gradle sets it automatically for debug build types.',
  },
  {
    id: 'JAVA-JWT-001',
    title: 'JWT verification disabled or insecure algorithm accepted',
    description:
      'Using JWT.decode() without signature verification or allowing Algorithm.none() lets attackers forge arbitrary tokens.',
    severity: 'critical',
    languages: ['java', 'kotlin'],
    pattern: /\b(?:Algorithm\.none\s*\(\s*\)|parseClaimsJwt\s*\()/,
    cwe: ['CWE-347'],
    owasp: ['A07:2021-Identification and Authentication Failures'],
    confidence: 'high',
    remediation: 'Always verify JWT signatures using a strong asymmetric key (RS256/ES256) or HMAC secret with `require()` / `parseClaimsJws()`.',
  },
  {
    id: 'JAVA-LOG-001',
    title: 'Potential sensitive data or stack trace exposure in logs/stdout',
    description:
      'Calling printStackTrace() or logging passwords/tokens can leak internal implementation details or credentials into log aggregators.',
    severity: 'low',
    languages: ['java', 'kotlin'],
    pattern:
      /(?:\.printStackTrace\s*\(\s*\)|(?:log|logger|LOG)\.(?:info|debug|warn|error|trace)\s*\([^)]*(?:password|secret|accessToken|apiKey|authorization)\s*[,+=$])/i,
    cwe: ['CWE-532', 'CWE-209'],
    owasp: ['A09:2021-Security Logging and Monitoring Failures'],
    confidence: 'medium',
    remediation: 'Use a structured logger (SLF4J) and redact/omit credentials, tokens, and raw stack traces from user-facing outputs.',
  },
  {
    id: 'SPRING-SQL-SHOW-001',
    title: 'Spring JPA show-sql enabled (potential PII/data leak in logs)',
    description:
      'Enabling `spring.jpa.show-sql=true` logs SQL queries and sensitive operational metadata in production.',
    severity: 'low',
    languages: ['yaml', 'properties'],
    pattern: /(?:spring\.jpa\.show-sql\s*[=:]\s*true|show-sql:\s*true)/i,
    cwe: ['CWE-532'],
    owasp: ['A05:2021-Security Misconfiguration'],
    confidence: 'low',
    remediation: 'Disable `show-sql` in production profiles and keep SQL debugging strictly in local/dev profiles.',
  },
];
