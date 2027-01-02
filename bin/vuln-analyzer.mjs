#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from '../src/config.mjs';
import { runScan, formatReport, TOOL_VERSION } from '../src/index.mjs';
import { promptContinue, runAppCommand } from '../src/prestart.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const HELP = `vuln-analyzer v${TOOL_VERSION} — Java/Kotlin Security & Vulnerability Analyzer

Usage:
  vuln-analyzer [target] [options]

Options:
  -f, --format <fmt>       Output format: terminal | json | sarif | markdown | junit | cyclonedx (default: terminal)
  -o, --output <path>      Write formatted report to file
      --fail-on <sev>      Fail (exit 1) at or above: critical | high | medium | low | info | none (default: high)
      --scanners <list>    Comma-separated: builtin, sast, secrets, sca, cyberflow, ubuntu, nexus, semgrep, gitleaks, trivy, osv, auto, all
      --cyberflow          Run full Cyberflow staged flow (API rules + secrets + SCA/Nexus + risk grade)
      --ubuntu             Scan Ubuntu/Debian Dockerfiles, APT, SSH, firewall & shell scripts
      --ubuntu-host        Also run live Ubuntu host check (/etc/os-release EOL + apt security updates)
      --check-licenses     Check Maven pom.xml <licenses> against Nexus policy (deny GPL/AGPL/SSPL)
      --import-nexus <f>   Import Sonatype Nexus IQ policy evaluation JSON report
      --import-cyberflow <f> Import Cyberflow JSON or SARIF 2.1.0 scan report
      --nexus-url <url>    Private Sonatype Nexus Repository base URL (or NEXUS_URL env)
      --nexus-repo <name>  Nexus Maven repository name (default: maven-public)
      --online             Query live OSV.dev API for Maven/Gradle dependency CVEs
      --ai-review          Run optional LLM contextual review on git diff (uses OPENAI/ANTHROPIC/GEMINI env key)
      --ai-provider <p>    AI provider: auto | openai | anthropic | gemini (default: auto)
      --ai-model <name>    Override default AI model name
      --diff [ref]         Scan only files changed vs git ref (default: HEAD + untracked)
      --baseline <file>    Suppress previously recorded finding fingerprints
      --write-baseline <f> Save current findings as a baseline JSON file
      --include-tests      Include src/test and *Test.java/*Test.kt files
      --ignore <pattern>   Additional ignore path/glob (repeatable)
  -c, --config <path>      Path to .vuln-analyzer.json config file
      --init               Write starter .vuln-analyzer.json into target directory
      --pre-start          Local startup guard mode (enables fast file-mtime cache)
      --exec <cmd>         Run app command after passing pre-start scan (or use -- <cmd...>)
      --warn-only          Log findings in pre-start mode without blocking startup
      --interactive        Prompt [y/N] to override pre-start block in interactive terminals
      --cache / --no-cache Toggle mtime/size scan cache (auto-enabled by --pre-start)
      --fix                Auto-upgrade vulnerable Maven/Gradle/TOML dependencies to patched versions
      --auto-fix-versions  Automatically bump version-only vulns and omit them from failing findings
      --dry-run            Preview dependency version upgrades without modifying files
      --no-color           Disable ANSI colors in terminal output
  -q, --quiet              Suppress stdout report when --output is set
  -v, --version            Show version
  -h, --help               Show this help message

Exit codes:
  0  Passed (no findings at or above --fail-on threshold)
  1  Failed (findings met or exceeded --fail-on threshold)
  2  Runtime / configuration error
`;

async function main() {
  const args = parseArgs(process.argv.slice(2));

  if (args.help) {
    process.stdout.write(HELP);
    return;
  }

  if (args.version) {
    process.stdout.write(`${TOOL_VERSION}\n`);
    return;
  }

  if (args.init) {
    const destDir = path.resolve(args.target || '.');
    const dest = path.join(destDir, '.vuln-analyzer.json');
    if (fs.existsSync(dest)) {
      process.stderr.write(`Config already exists: ${dest}\n`);
      process.exitCode = 2;
      return;
    }
    const example = fs.readFileSync(
      path.join(__dirname, '..', '.vuln-analyzer.example.json'),
      'utf8',
    );
    fs.writeFileSync(dest, example, 'utf8');
    process.stdout.write(`Created ${dest}\n`);
    return;
  }

  const { result, config, files } = await runScan(args);

  if (!(config.quiet && config.output)) {
    const rendered = formatReport(result, config.format, { noColor: config.noColor, files });
    process.stdout.write(rendered);
  }

  if (result.fixes) {
    const label = result.fixes.dryRun
      ? 'Planned upgrades (--dry-run)'
      : config.autoFixVersions
        ? 'Auto-fixed version-only vulnerabilities (--auto-fix-versions)'
        : 'Applied dependency upgrades (--fix)';
    const lines = [`\n${label}:`];
    if (result.fixes.applied.length === 0) {
      lines.push('  (no auto-fixable dependency upgrades found)');
    } else {
      for (const a of result.fixes.applied) {
        lines.push(`  - ${a.file}: ${a.pkg} ${a.from} -> ${a.to} (${a.cves.join(', ') || a.ruleIds.join(', ')})`);
      }
    }
    for (const s of result.fixes.skipped) {
      lines.push(`  ! skipped ${s.file}: ${s.pkg} (${s.reason})`);
    }
    process.stderr.write(lines.join('\n') + '\n');
  }

  if (config.preStart && result.summary.cached) {
    process.stderr.write(`[vuln-analyzer] Using cached pre-start scan result (no files changed).\n`);
  }

  const hasExec = Array.isArray(config.exec) && config.exec.length > 0;
  let shouldStart = true;

  if (result.summary.failedThreshold) {
    if (config.warnOnly) {
      if (config.preStart || hasExec) {
        process.stderr.write(
          `[vuln-analyzer] WARNING: Vulnerabilities met "${config.failOn}" threshold (--warn-only set; continuing startup).\n`,
        );
      }
    } else if (config.interactive && (config.preStart || hasExec)) {
      shouldStart = await promptContinue();
      if (!shouldStart) {
        process.stderr.write(`[vuln-analyzer] Startup aborted.\n`);
        process.exitCode = 1;
        return;
      }
    } else {
      shouldStart = false;
      if (config.preStart || hasExec) {
        process.stderr.write(
          `[vuln-analyzer] Startup BLOCKED due to vulnerabilities at or above "${config.failOn}". Fix issues, use --warn-only, or update baseline.\n`,
        );
      }
      process.exitCode = 1;
      return;
    }
  }

  if (hasExec && shouldStart) {
    const cwd =
      fs.existsSync(config.target) && fs.statSync(config.target).isDirectory()
        ? config.target
        : path.dirname(config.target);
    process.exitCode = await runAppCommand(config.exec, cwd);
  }
}

main().catch((err) => {
  process.stderr.write(`vuln-analyzer error: ${err.message}\n`);
  process.exitCode = 2;
});
