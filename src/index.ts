// SastOps - Open-source SAST, secrets, lockfile CVE & OOM/operations scanner
// https://github.com/maiductuan/code-security-scanner

export { ScanPipeline, generateFingerprint } from './core/pipeline.js';
export { loadBaseline, saveBaseline, applyBaseline } from './core/baseline.js';
export type { BaselineFile } from './core/baseline.js';
export { SASTOPS_VERSION, DEEPSCAN_VERSION } from './version.js';
export { loadConfig } from './config/loader.js';
export { RuleEngine } from './rules/rule-engine.js';
export { getReporter } from './reporters/index.js';
export { SecurityScanner } from './scanners/security/index.js';
export { OperationsScanner } from './scanners/ops/index.js';
export { QualityScanner } from './scanners/quality/index.js';
export { CVEScanner } from './scanners/cve/index.js';

// Types
export type {
  Finding,
  ScanResult,
  ScanSummary,
  Severity,
  Confidence,
  ScannerType,
  SourceLocation,
  CodeContext,
  TaintFlowStep,
  AIValidationResult,
} from './types/finding.js';

export type {
  Rule,
  RulePattern,
  RuleCondition,
} from './types/rule.js';

export type {
  SastOpsConfig,
  DeepScanConfig,
  OutputFormat,
} from './types/config.js';

export type {
  IScanner,
  IReporter,
  LanguageConfig,
} from './types/scanner.js';
