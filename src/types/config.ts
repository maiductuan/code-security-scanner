import type { Severity } from './finding.js';

// ─── Configuration Types ───────────────────────────────────────────────────

/** Scanner-specific configuration */
export interface SecurityScannerConfig {
  enabled: boolean;
  severity: Severity[];
}

export interface QualityThresholds {
  maxComplexity: number;
  maxCognitiveComplexity: number;
  maxFileLength: number;
  maxFunctionLength: number;
  maxNestingDepth: number;
  minCommentRatio: number;
}

export interface QualityScannerConfig {
  enabled: boolean;
  thresholds: QualityThresholds;
}

export interface CVEScannerConfig {
  enabled: boolean;
  sources: string[];
  failOnSeverity?: Severity;
}

export interface OpsScannerConfig {
  enabled: boolean;
  severity: Severity[];
}

/** AI validation configuration */
export interface AIConfig {
  enabled: boolean;
  provider: 'openai' | 'anthropic' | 'ollama' | 'google';
  model?: string;
  apiKey?: string;
  baseUrl?: string;
  maxFindings?: number;
  temperature?: number;
}

/** Project context configuration */
export interface ContextConfig {
  projectType: 'web' | 'api' | 'library' | 'mobile' | 'cli' | 'auto';
  frameworks: string[];
  sensitivePatterns: string[];
}

/** Output configuration */
export interface OutputConfig {
  format: OutputFormat;
  file?: string;
  verbose: boolean;
  colors: boolean;
}

/** Supported output formats */
export type OutputFormat = 'json' | 'csv' | 'html' | 'sarif' | 'console';

/** Rules configuration */
export interface RulesConfig {
  include: string[];
  exclude: string[];
  custom: string[];
}

/** Paths configuration */
export interface PathsConfig {
  include: string[];
  exclude: string[];
}

/** Complete SastOps configuration */
export interface SastOpsConfig {
  version: string;
  scanners: {
    security: SecurityScannerConfig;
    quality: QualityScannerConfig;
    cve: CVEScannerConfig;
    ops: OpsScannerConfig;
  };
  rules: RulesConfig;
  languages: string[];
  paths: PathsConfig;
  output: OutputConfig;
  ai: AIConfig;
  context: ContextConfig;
  parallel: number;
  incremental: boolean;
  deep: boolean;
  cache?: boolean;
  cacheLocation?: string;
  failOn?: Severity[];
  watch?: boolean;
}

/** @deprecated Use SastOpsConfig */
export type DeepScanConfig = SastOpsConfig;

