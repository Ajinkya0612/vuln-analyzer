# vuln-analyzer

Zero-dependency **Java / Kotlin** vulnerability analyzer built for easy integration across work repositories, CI/CD pipelines, and a free browser-based Web UI on GitHub Pages.

## Live Web UI (GitHub Pages — Free, Zero Backend)

This repo includes a static browser UI in [`web/`](./web) that reuses the same SAST, secrets, Maven/Gradle/TOML SCA, and auto-fix rules **100% locally in your browser** (optional Live OSV.dev toggle queries `api.osv.dev` directly).

- **Live URL:** `https://ajinkya0612.github.io/vuln-analyzer/`
- **Scan Multiple GitHub Repos:** Add any public GitHub repo (`owner/repo` or full URL, including `/tree/<branch>/<subpath>`) to your saved browser watchlist, click **Scan** or **Scan All**, or paste an optional GitHub PAT (kept in memory only) to scan **private work repos**.
- **Paste / Upload Mode:** Still available in the second tab for local drag-and-drop or snippet scans.
- **Build locally:** `npm run build:pages` (outputs to `dist-pages/`).

## What It Checks

| Engine | Coverage | Requires External Binary? |
| :--- | :--- | :--- |
| **Built-in SAST** | 30+ Java, Kotlin, Spring Boot, Android, XML & YAML rules (SQLi, Command Injection, JNDI/Log4Shell, SpEL, LDAP, XPath, Deserialization, Jackson/SnakeYAML/XStream, XXE, Zip Slip, Path Traversal, SSRF, Weak Crypto/Hash/PRNG, TrustAll TLS, CSRF/CORS/Actuator, JWT, XSS, Open Redirect, WebView) + custom JSON rules | No |
| **Built-in Secrets** | Cloud/API keys (AWS, GitHub, GitLab, GCP, Slack, Stripe, OpenAI/Anthropic, SendGrid), private keys, JDBC URLs with embedded passwords, high-entropy generic secrets — with automatic redaction | No |
| **Built-in SCA** | Parses Maven (`pom.xml` with `<properties>` resolution), Gradle (`build.gradle`, `build.gradle.kts`, `gradle.lockfile`), and Version Catalogs (`libs.versions.toml`). Offline curated Java/Kotlin CVE database included | No |
| **Live OSV.dev API** | `--online` batches all Maven/Gradle dependencies against `api.osv.dev` for up-to-date CVE coverage | No (uses HTTPS) |
| **OSS Orchestrator** | Auto-detects and merges findings from `semgrep`, `gitleaks`, `trivy`, and `osv-scanner` when installed (`--scanners auto`) | Optional |
| **AI Diff Review** | `--ai-review` sends git diff + finding digest to OpenAI, Anthropic, or Gemini (via env var) to catch business-logic/authz issues | Optional (API key) |

## Quick Start

Requires **Node.js 20+** (no `npm install` needed).

```bash
# Scan the current repo
node ./bin/vuln-analyzer.mjs .

# Scan the bundled vulnerable Java/Kotlin example
npm run scan:example

# Generate SARIF for GitHub Code Scanning / Azure DevOps
node ./bin/vuln-analyzer.mjs . --format sarif --output vuln-report.sarif --online

# Generate Markdown summary for PR comments
node ./bin/vuln-analyzer.mjs . --format markdown --output vuln-summary.md

# Scan only changed files (fast PR / pre-commit mode)
node ./bin/vuln-analyzer.mjs . --diff origin/main --fail-on high

# Create a starter .vuln-analyzer.json config in a repo
node ./bin/vuln-analyzer.mjs /path/to/repo --init
```

## Baseline Workflow (Adopt on Legacy Repos Without Breaking CI)

```bash
# 1. Snapshot existing debt
node ./bin/vuln-analyzer.mjs . --write-baseline .vuln-analyzer-baseline.json --fail-on none

# 2. Gate CI on NEW vulnerabilities only
node ./bin/vuln-analyzer.mjs . --baseline .vuln-analyzer-baseline.json --fail-on high
```

## Inline Suppression

```java
// vuln-analyzer-ignore: JAVA-SQLI-001
stmt.executeQuery("SELECT * FROM users WHERE id = '" + safeConstant + "'");
```

## Custom Rules (`.vuln-analyzer.json`)

See [`.vuln-analyzer.example.json`](./.vuln-analyzer.example.json) for configuring `ignore`, `disabledRules`, `failOn`, `scanners`, and org-specific `customRules`.

## Ubuntu / Container / Host Scans

Scan Ubuntu/Debian `Dockerfile`s (EOL base images like `ubuntu:18.04`/`20.04`), APT configs, `apt-key`, `curl | sh`, `curl -k`, `chmod 777`, `USER root`, `sshd_config`, and firewall scripts — plus optional live Ubuntu host scanning (`/etc/os-release` EOL + pending `apt` security updates):

```bash
# Scan repo Dockerfiles, shell scripts, and Ubuntu configs
node ./bin/vuln-analyzer.mjs . --ubuntu

# On an Ubuntu server/CI runner, also check host OS EOL and pending apt security patches
node ./bin/vuln-analyzer.mjs . --ubuntu-host
```

Ready-to-use GitHub Actions workflow: [`integrations/github/ubuntu-scan.yml`](./integrations/github/ubuntu-scan.yml).

## Cyberflow Scan & Sonatype Nexus Support

Both **Cyberflow Scan** flows and **Sonatype Nexus** (IQ/Lifecycle/Repository) integrations are built in:

```bash
# Run the full Cyberflow staged flow (API/Spring/Container rules + secrets + SCA/Nexus + 0-100 risk grade)
node ./bin/vuln-analyzer.mjs . --cyberflow

# Check OSS license policies (flags GPL/AGPL/SSPL) + transitive maven-dependency-tree.txt / gradle-dependencies.txt
node ./bin/vuln-analyzer.mjs . --check-licenses

# Export a CycloneDX 1.5 JSON SBOM for Sonatype Nexus IQ / Dependency-Track
node ./bin/vuln-analyzer.mjs . --format cyclonedx --output bom.cyclonedx.json

# Import existing Nexus IQ or Cyberflow JSON/SARIF reports (and optionally auto-fix bumped versions!)
node ./bin/vuln-analyzer.mjs . --import-nexus nexus-iq.json --import-cyberflow cyberflow.json --auto-fix-versions

# Optional private Nexus Maven repository env vars
# NEXUS_URL=https://nexus.company.com  NEXUS_REPO=maven-public  NEXUS_USER=...  NEXUS_TOKEN=...
```

The live Web UI also runs **Cyberflow rules**, **Nexus license checks**, displays the **Cyberflow Risk Score**, and offers a one-click **CycloneDX** SBOM download button.

## Auto-Upgrade Vulnerable Dependencies (`--fix` / `--dry-run`)

Automatically bump vulnerable Java/Kotlin dependencies in `pom.xml` (inline versions & `<properties>`), `build.gradle` / `build.gradle.kts` (inline coordinates & version variables), and `gradle/libs.versions.toml` (direct strings, inline versions, & `version.ref` entries):

```bash
# Preview upgrades without modifying files
node ./bin/vuln-analyzer.mjs . --dry-run

# Apply upgrades to patched versions (never downgrades)
node ./bin/vuln-analyzer.mjs . --fix

# Silently bump version-only vulns and omit them from failing findings (only code/secret issues still fail CI)
node ./bin/vuln-analyzer.mjs . --auto-fix-versions --fail-on high

# Combine with live OSV.dev advisories for latest fixed versions
node ./bin/vuln-analyzer.mjs . --online --auto-fix-versions
```

For automated weekly PRs that bump vulnerable versions with zero manual work, copy [`integrations/github/auto-bump-deps.yml`](./integrations/github/auto-bump-deps.yml) into your repo's `.github/workflows/`.

> Note: `gradle.lockfile` is intentionally skipped — regenerate lockfiles with `./gradlew dependencies --write-locks` after upgrading.

## Run Before Local Application Startup (Pre-Start Guard)

Wrap any local startup command so `vuln-analyzer` runs first (with automatic mtime/size caching for fast restarts):

```bash
# Block local startup on High/Critical findings
node ./bin/vuln-analyzer.mjs . --pre-start --fail-on high -- ./gradlew bootRun
node ./bin/vuln-analyzer.mjs . --pre-start --exec "mvn spring-boot:run"

# Warn without blocking startup during debugging
node ./bin/vuln-analyzer.mjs . --pre-start --warn-only -- ./gradlew bootRun

# Prompt [y/N] interactively when findings exceed threshold
node ./bin/vuln-analyzer.mjs . --pre-start --interactive -- ./gradlew bootRun

# Force a fresh scan (skip cache)
node ./bin/vuln-analyzer.mjs . --pre-start --no-cache -- ./gradlew bootRun
```

Ready-to-drop-in local startup integrations:
- **Gradle (Kotlin DSL)**: [`integrations/local-startup/gradle-prestart.gradle.kts`](./integrations/local-startup/gradle-prestart.gradle.kts)
- **Gradle (Groovy DSL)**: [`integrations/local-startup/gradle-prestart.gradle`](./integrations/local-startup/gradle-prestart.gradle)
- **Maven (`pom.xml`)**: [`integrations/local-startup/maven-prestart.xml`](./integrations/local-startup/maven-prestart.xml)
- **IntelliJ IDEA / Android Studio**: [`integrations/local-startup/intellij-guide.md`](./integrations/local-startup/intellij-guide.md)

## CI/CD Integrations

Ready-to-use templates are included for every platform:

- **GitHub Actions**: [`integrations/github/vuln-analyzer.yml`](./integrations/github/vuln-analyzer.yml) + reusable [`action.yml`](./action.yml)
- **GitLab CI**: [`integrations/gitlab/.gitlab-ci.yml`](./integrations/gitlab/.gitlab-ci.yml)
- **Azure DevOps**: [`integrations/azure-devops/azure-pipelines.yml`](./integrations/azure-devops/azure-pipelines.yml)
- **Bitbucket Pipelines**: [`integrations/bitbucket/bitbucket-pipelines.yml`](./integrations/bitbucket/bitbucket-pipelines.yml)
- **Pre-commit Hook**: [`integrations/pre-commit/.pre-commit-hooks.yaml`](./integrations/pre-commit/.pre-commit-hooks.yaml) or run:
  ```bash
  node ./integrations/pre-commit/install-hook.mjs /path/to/your/work-repo
  ```

## Optional AI Review Environment Variables

Pass `--ai-review` with any one of:
- `OPENAI_API_KEY` (optional: `OPENAI_BASE_URL`, `OPENAI_MODEL`)
- `ANTHROPIC_API_KEY` (optional: `ANTHROPIC_MODEL`)
- `GEMINI_API_KEY` or `GOOGLE_API_KEY` (optional: `GEMINI_MODEL`)

## Running Tests

```bash
npm test
```
