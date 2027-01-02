import fs from 'node:fs';
import path from 'node:path';

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

export const SEVERITY_RANK = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export const DEFAULT_IGNORE = [
  '.git',
  'node_modules',
  'target',
  'build',
  '.gradle',
  '.idea',
  '.vscode',
  '.mvn',
  'dist',
  'out',
  'bin',
  'coverage',
  '.vuln-analyzer-baseline.json',
];

export const DEFAULT_CONFIG = {
  target: '.',
  format: 'terminal',
  output: undefined,
  failOn: 'high',
  scanners: ['builtin'],
  online: false,
  aiReview: false,
  aiProvider: 'auto',
  aiModel: undefined,
  diff: false,
  baseline: undefined,
  writeBaseline: undefined,
  ignore: DEFAULT_IGNORE,
  includeTests: false,
  customRules: [],
  disabledRules: [],
  maxFileSizeBytes: 2 * 1024 * 1024,
  quiet: false,
  noColor: false,
  configPath: undefined,
  preStart: false,
  warnOnly: false,
  interactive: false,
  useCache: false,
  exec: undefined,
  fix: false,
  dryRun: false,
  autoFixVersions: false,
  cyberflow: false,
  ubuntu: false,
  ubuntuHost: false,
  checkLicenses: false,
  importNexus: undefined,
  importCyberflow: undefined,
  nexusUrl: undefined,
  nexusRepo: undefined,
  deniedLicenses: undefined,
  warningLicenses: undefined,
};

export function normalizeSeverity(value, fallback = 'medium') {
  const s = String(value || '').toLowerCase().trim();
  if (s === 'critical' || s === 'error' && fallback === 'critical') return 'critical';
  if (s === 'high' || s === 'error' || s === 'severe') return 'high';
  if (s === 'medium' || s === 'moderate' || s === 'warning' || s === 'warn') return 'medium';
  if (s === 'low' || s === 'minor') return 'low';
  if (s === 'info' || s === 'informational' || s === 'note') return 'info';
  return fallback;
}

export function meetsThreshold(severity, threshold) {
  if (!threshold || threshold === 'none') return false;
  return (SEVERITY_RANK[severity] || 0) >= (SEVERITY_RANK[threshold] || 99);
}

export function parseArgs(argv) {
  const args = {};
  const positionals = [];

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === '--') {
      args.exec = argv.slice(i + 1);
      break;
    } else if (token === '--help' || token === '-h') {
      args.help = true;
    } else if (token === '--version' || token === '-v') {
      args.version = true;
    } else if (token === '--format' || token === '-f') {
      args.format = argv[++i];
    } else if (token.startsWith('--format=')) {
      args.format = token.slice('--format='.length);
    } else if (token === '--output' || token === '-o') {
      args.output = argv[++i];
    } else if (token.startsWith('--output=')) {
      args.output = token.slice('--output='.length);
    } else if (token === '--fail-on') {
      args.failOn = argv[++i];
    } else if (token.startsWith('--fail-on=')) {
      args.failOn = token.slice('--fail-on='.length);
    } else if (token === '--scanners') {
      args.scanners = argv[++i];
    } else if (token.startsWith('--scanners=')) {
      args.scanners = token.slice('--scanners='.length);
    } else if (token === '--config' || token === '-c') {
      args.configPath = argv[++i];
    } else if (token.startsWith('--config=')) {
      args.configPath = token.slice('--config='.length);
    } else if (token === '--baseline') {
      args.baseline = argv[++i];
    } else if (token.startsWith('--baseline=')) {
      args.baseline = token.slice('--baseline='.length);
    } else if (token === '--write-baseline') {
      args.writeBaseline = argv[++i];
    } else if (token.startsWith('--write-baseline=')) {
      args.writeBaseline = token.slice('--write-baseline='.length);
    } else if (token === '--diff') {
      const next = argv[i + 1];
      if (next && !next.startsWith('-') && next !== '.') {
        args.diff = next;
        i++;
      } else {
        args.diff = true;
      }
    } else if (token.startsWith('--diff=')) {
      args.diff = token.slice('--diff='.length);
    } else if (token === '--online') {
      args.online = true;
    } else if (token === '--ai-review') {
      args.aiReview = true;
    } else if (token === '--ai-provider') {
      args.aiProvider = argv[++i];
    } else if (token.startsWith('--ai-provider=')) {
      args.aiProvider = token.slice('--ai-provider='.length);
    } else if (token === '--ai-model') {
      args.aiModel = argv[++i];
    } else if (token.startsWith('--ai-model=')) {
      args.aiModel = token.slice('--ai-model='.length);
    } else if (token === '--include-tests') {
      args.includeTests = true;
    } else if (token === '--quiet' || token === '-q') {
      args.quiet = true;
    } else if (token === '--no-color') {
      args.noColor = true;
    } else if (token === '--ignore') {
      args.extraIgnore = args.extraIgnore || [];
      args.extraIgnore.push(argv[++i]);
    } else if (token.startsWith('--ignore=')) {
      args.extraIgnore = args.extraIgnore || [];
      args.extraIgnore.push(token.slice('--ignore='.length));
    } else if (token === '--init') {
      args.init = true;
    } else if (token === '--pre-start') {
      args.preStart = true;
    } else if (token === '--warn-only') {
      args.warnOnly = true;
    } else if (token === '--interactive') {
      args.interactive = true;
    } else if (token === '--cache') {
      args.useCache = true;
    } else if (token === '--no-cache') {
      args.useCache = false;
    } else if (token === '--fix') {
      args.fix = true;
    } else if (token === '--dry-run') {
      args.dryRun = true;
    } else if (token === '--auto-fix-versions') {
      args.autoFixVersions = true;
    } else if (token === '--cyberflow') {
      args.cyberflow = true;
    } else if (token === '--ubuntu') {
      args.ubuntu = true;
    } else if (token === '--ubuntu-host') {
      args.ubuntu = true;
      args.ubuntuHost = true;
    } else if (token === '--check-licenses') {
      args.checkLicenses = true;
    } else if (token === '--import-nexus') {
      args.importNexus = argv[++i];
    } else if (token.startsWith('--import-nexus=')) {
      args.importNexus = token.slice('--import-nexus='.length);
    } else if (token === '--import-cyberflow') {
      args.importCyberflow = argv[++i];
    } else if (token.startsWith('--import-cyberflow=')) {
      args.importCyberflow = token.slice('--import-cyberflow='.length);
    } else if (token === '--nexus-url') {
      args.nexusUrl = argv[++i];
    } else if (token.startsWith('--nexus-url=')) {
      args.nexusUrl = token.slice('--nexus-url='.length);
    } else if (token === '--nexus-repo') {
      args.nexusRepo = argv[++i];
    } else if (token.startsWith('--nexus-repo=')) {
      args.nexusRepo = token.slice('--nexus-repo='.length);
    } else if (token === '--exec') {
      args.exec = [argv[++i]];
    } else if (token.startsWith('--exec=')) {
      args.exec = [token.slice('--exec='.length)];
    } else if (!token.startsWith('-')) {
      positionals.push(token);
    } else {
      throw new Error(`Unknown option: ${token}`);
    }
  }

  if (positionals.length > 0) {
    args.target = positionals[0];
  }

  return args;
}

export function loadConfigFile(targetDir, explicitPath) {
  const candidates = explicitPath
    ? [path.resolve(explicitPath)]
    : [
        path.join(targetDir, '.vuln-analyzer.json'),
        path.join(targetDir, 'vuln-analyzer.config.json'),
      ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      const raw = fs.readFileSync(candidate, 'utf8');
      return { data: JSON.parse(raw), path: candidate };
    }
    if (explicitPath) {
      throw new Error(`Config file not found: ${candidate}`);
    }
  }
  return { data: {}, path: undefined };
}

export function resolveConfig(cliArgs = {}) {
  const target = path.resolve(cliArgs.target || DEFAULT_CONFIG.target);
  const targetDir =
    fs.existsSync(target) && fs.statSync(target).isFile()
      ? path.dirname(target)
      : target;

  const { data: fileCfg, path: loadedPath } = loadConfigFile(
    targetDir,
    cliArgs.configPath,
  );

  const scannersRaw = cliArgs.scanners ?? fileCfg.scanners ?? DEFAULT_CONFIG.scanners;
  const scanners = Array.isArray(scannersRaw)
    ? scannersRaw.map((s) => String(s).trim().toLowerCase()).filter(Boolean)
    : String(scannersRaw)
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);

  const format = String(cliArgs.format ?? fileCfg.format ?? DEFAULT_CONFIG.format).toLowerCase();
  const validFormats = ['terminal', 'json', 'sarif', 'markdown', 'junit', 'cyclonedx'];
  if (!validFormats.includes(format)) {
    throw new Error(`Invalid format "${format}". Expected one of: ${validFormats.join(', ')}`);
  }

  const failOnRaw = String(cliArgs.failOn ?? fileCfg.failOn ?? DEFAULT_CONFIG.failOn).toLowerCase();
  const validFailOn = [...SEVERITY_ORDER, 'none'];
  if (!validFailOn.includes(failOnRaw)) {
    throw new Error(`Invalid --fail-on "${failOnRaw}". Expected one of: ${validFailOn.join(', ')}`);
  }

  const ignore = Array.from(
    new Set([
      ...DEFAULT_IGNORE,
      ...(Array.isArray(fileCfg.ignore) ? fileCfg.ignore : []),
      ...(Array.isArray(cliArgs.extraIgnore) ? cliArgs.extraIgnore : []),
    ]),
  );

  return {
    target,
    format,
    output: cliArgs.output ?? fileCfg.output,
    failOn: failOnRaw,
    scanners: scanners.length > 0 ? scanners : ['builtin'],
    online: Boolean(cliArgs.online ?? fileCfg.online ?? false),
    aiReview: Boolean(cliArgs.aiReview ?? fileCfg.aiReview ?? false),
    aiProvider: cliArgs.aiProvider ?? fileCfg.aiProvider ?? 'auto',
    aiModel: cliArgs.aiModel ?? fileCfg.aiModel,
    diff: cliArgs.diff ?? fileCfg.diff ?? false,
    baseline: cliArgs.baseline ?? fileCfg.baseline,
    writeBaseline: cliArgs.writeBaseline ?? fileCfg.writeBaseline,
    ignore,
    includeTests: Boolean(cliArgs.includeTests ?? fileCfg.includeTests ?? false),
    customRules: Array.isArray(fileCfg.customRules) ? fileCfg.customRules : [],
    disabledRules: Array.isArray(fileCfg.disabledRules)
      ? fileCfg.disabledRules.map((r) => String(r).trim())
      : [],
    maxFileSizeBytes: Number(fileCfg.maxFileSizeBytes ?? DEFAULT_CONFIG.maxFileSizeBytes),
    quiet: Boolean(cliArgs.quiet ?? fileCfg.quiet ?? false),
    noColor: Boolean(cliArgs.noColor ?? fileCfg.noColor ?? Boolean(process.env.NO_COLOR)),
    configPath: loadedPath,
    preStart: Boolean(cliArgs.preStart ?? fileCfg.preStart ?? false),
    warnOnly: Boolean(cliArgs.warnOnly ?? fileCfg.warnOnly ?? false),
    interactive: Boolean(cliArgs.interactive ?? fileCfg.interactive ?? false),
    useCache: Boolean(cliArgs.useCache ?? fileCfg.useCache ?? Boolean(cliArgs.preStart && cliArgs.useCache !== false)),
    exec: cliArgs.exec ?? fileCfg.exec,
    fix: Boolean(cliArgs.fix ?? fileCfg.fix ?? false),
    dryRun: Boolean(cliArgs.dryRun ?? false),
    autoFixVersions: Boolean(cliArgs.autoFixVersions ?? fileCfg.autoFixVersions ?? false),
    cyberflow: Boolean(cliArgs.cyberflow ?? fileCfg.cyberflow ?? false),
    ubuntu: Boolean(cliArgs.ubuntu ?? fileCfg.ubuntu ?? false),
    ubuntuHost: Boolean(cliArgs.ubuntuHost ?? fileCfg.ubuntuHost ?? false),
    checkLicenses: Boolean(cliArgs.checkLicenses ?? fileCfg.checkLicenses ?? false),
    importNexus: cliArgs.importNexus ?? fileCfg.importNexus,
    importCyberflow: cliArgs.importCyberflow ?? fileCfg.importCyberflow,
    nexusUrl: cliArgs.nexusUrl ?? fileCfg.nexusUrl ?? process.env.NEXUS_URL,
    nexusRepo: cliArgs.nexusRepo ?? fileCfg.nexusRepo ?? process.env.NEXUS_REPO,
    deniedLicenses: Array.isArray(fileCfg.deniedLicenses) ? fileCfg.deniedLicenses : undefined,
    warningLicenses: Array.isArray(fileCfg.warningLicenses) ? fileCfg.warningLicenses : undefined,
  };
}
