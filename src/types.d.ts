export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Category = 'sast' | 'sca' | 'secret' | 'ai-review' | 'external';

export interface Finding {
  id: string;
  ruleId: string;
  title: string;
  description: string;
  severity: Severity;
  category: Category;
  engine: string;
  file: string;
  line: number;
  column?: number;
  snippet?: string;
  cwe?: string[];
  cve?: string[];
  owasp?: string[];
  remediation?: string;
  references?: string[];
  confidence?: 'high' | 'medium' | 'low';
  fingerprint: string;
  metadata?: Record<string, unknown>;
}

export interface CustomRule {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  pattern: string;
  flags?: string;
  languages?: ('java' | 'kotlin' | 'xml' | 'yaml' | 'properties' | 'gradle' | 'all')[];
  cwe?: string[];
  owasp?: string[];
  remediation?: string;
  excludePattern?: string;
}

export interface AnalyzerConfig {
  target: string;
  format: 'terminal' | 'json' | 'sarif' | 'markdown' | 'junit';
  output?: string;
  failOn: Severity | 'none';
  scanners: string[];
  online: boolean;
  aiReview: boolean;
  aiProvider: 'auto' | 'openai' | 'anthropic' | 'gemini';
  aiModel?: string;
  diff?: string | boolean;
  baseline?: string;
  writeBaseline?: string;
  ignore: string[];
  includeTests: boolean;
  customRules: CustomRule[];
  disabledRules: string[];
  maxFileSizeBytes: number;
  quiet: boolean;
  noColor: boolean;
  configPath?: string;
}

export interface ScanSummary {
  total: number;
  bySeverity: Record<Severity, number>;
  byCategory: Record<string, number>;
  suppressedByBaseline: number;
  filesScanned: number;
  dependenciesScanned: number;
  enginesRun: string[];
  enginesSkipped: { engine: string; reason: string }[];
  durationMs: number;
  failedThreshold: boolean;
  failOn: Severity | 'none';
}

export interface ScanResult {
  tool: {
    name: string;
    version: string;
  };
  target: string;
  timestamp: string;
  findings: Finding[];
  summary: ScanSummary;
  errors: { engine: string; message: string }[];
}
