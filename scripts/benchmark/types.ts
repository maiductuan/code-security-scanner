/**
 * Type definitions for the reproducible Benchmark v2 suite.
 */

export type AnalysisMode = 'tree-sitter-ast' | 'pattern-heuristic';

export type ToolStatus =
  | 'ok'
  | 'skipped'
  | 'build_required'
  | 'commercial_edition_only'
  | 'unsupported_language'
  | 'error';

export type ToolName =
  | 'scanner'
  | 'semgrep'
  | 'codeql'
  | 'trivy'
  | 'gitleaks'
  | 'sonarqube';

export type SonarSupport =
  | 'supported'
  | 'build_required'
  | 'commercial_edition_only'
  | 'unsupported_language';

export interface LocalScannerToolConfig {
  kind: 'local';
  packageJsonPath: string;
  scanners: string[];
  deep: boolean;
}

export interface DockerToolConfig {
  kind: 'docker';
  image: string;
  version: string;
  config?: string;
  scanners?: string;
  edition?: string;
  format?: string;
}

export interface CliToolConfig {
  kind: 'cli';
  binary: string;
  minVersion: string;
  querySuite: string;
  format: string;
}

export interface ToolsPinConfig {
  scanner: LocalScannerToolConfig;
  semgrep: DockerToolConfig;
  codeql: CliToolConfig;
  trivy: DockerToolConfig;
  gitleaks: DockerToolConfig;
  sonarqube: DockerToolConfig;
}

export interface GroundTruthSuitePin {
  id: string;
  name: string;
  language: string;
  url: string;
  commit: string | null;
  pinnedAt: string | null;
  expectedResultsFile: string;
  codeqlLanguage: string | null;
  codeqlBuildMode: 'none' | 'autobuild' | null;
  analysisMode: AnalysisMode;
}

export interface RepoPin {
  id: string;
  language: string;
  repo: string;
  url: string;
  tier: 'Vulnerable Benchmark' | 'Real-World App' | 'Production Framework/Lib';
  commit: string | null;
  pinnedAt: string | null;
  analysisMode: AnalysisMode;
  codeqlLanguage: string | null;
  codeqlBuildMode: 'none' | 'autobuild' | null;
  sonarSupport: SonarSupport;
}

export interface BenchmarkManifest {
  schemaVersion: string;
  tools: ToolsPinConfig;
  groundTruthSuites: GroundTruthSuitePin[];
  repositories: RepoPin[];
}

export interface HostEnvironment {
  os: string;
  arch: string;
  cpuModel: string;
  cpuCores: number;
  totalMemoryGb: number;
  nodeVersion: string;
  scannerName: string;
  scannerVersion: string;
  scannerCommit: string;
}

export interface FindingBreakdown {
  total: number;
  sast: number;
  secrets: number;
  cve: number;
  ops: number;
  quality: number;
}

export interface ToolRunMetrics {
  tool: ToolName;
  version: string;
  status: ToolStatus;
  statusReason?: string;
  command: string;
  durationMs: number;
  dbCreateMs?: number;
  analyzeMs?: number;
  findings: FindingBreakdown;
  rawArtifactPath?: string;
}

export interface RepoBenchmarkResult {
  id: string;
  language: string;
  repo: string;
  tier: RepoPin['tier'];
  analysisMode: AnalysisMode;
  pinnedCommit: string | null;
  resolvedCommit: string;
  filesScanned: number;
  tools: Partial<Record<ToolName, ToolRunMetrics>>;
}

export interface OwaspTestCase {
  testName: string;
  category: string;
  isRealVulnerability: boolean;
  cwe: number;
}

export interface CategoryScore {
  category: string;
  cwe: number;
  tp: number;
  fn: number;
  fp: number;
  tn: number;
  tpr: number;
  fpr: number;
  precision: number;
  recall: number;
  f1: number;
  youdenIndex: number;
}

export interface OwaspScorecard {
  suiteId: string;
  suiteName: string;
  commit: string;
  tool: string;
  toolVersion: string;
  totalCases: number;
  tp: number;
  fn: number;
  fp: number;
  tn: number;
  tpr: number;
  fpr: number;
  precision: number;
  recall: number;
  f1: number;
  youdenIndex: number;
  byCategory: CategoryScore[];
}

export interface BenchmarkRunArtifact {
  schemaVersion: string;
  runId: string;
  timestamp: string;
  environment: HostEnvironment;
  manifestPath: string;
  repos: RepoBenchmarkResult[];
  owaspScorecards: OwaspScorecard[];
}
