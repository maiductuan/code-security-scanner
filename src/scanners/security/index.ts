// ─── Security Scanner ──────────────────────────────────────────────────────
// Bộ quét bảo mật – điều phối tất cả các analyzer bảo mật
// Orchestrator that runs all security analyzers and implements IScanner

import type { Finding, Severity } from '../../types/finding.js';
import type { IScanner, ScanFileContext } from '../../types/scanner.js';
import type { DeepScanConfig } from '../../types/config.js';
import { BaseScanner, createFinding } from '../base-scanner.js';
import { evaluateFileTaintContext } from '../../core/taint-tracker.js';

// Import all security analyzers
import { analyzeInjection } from './analyzers/injection.js';
import { analyzeXSS } from './analyzers/xss.js';
import { analyzeSecrets } from './analyzers/secrets.js';
import { analyzeAuth } from './analyzers/auth.js';
import { analyzeCrypto } from './analyzers/crypto.js';
import { analyzeFileOps } from './analyzers/file-ops.js';
import { analyzeAPISec } from './analyzers/api-sec.js';
import { analyzeIaC } from './analyzers/iac.js';
import { analyzeAstStructural } from './analyzers/ast-structural.js';

// ─── Analyzer Registry ────────────────────────────────────────────────────

interface SecurityAnalyzer {
  name: string;
  analyze: (context: ScanFileContext) => Finding[];
}

/** All registered security analyzers */
const ANALYZERS: SecurityAnalyzer[] = [
  { name: 'injection', analyze: analyzeInjection },
  { name: 'xss', analyze: analyzeXSS },
  { name: 'secrets', analyze: analyzeSecrets },
  { name: 'auth', analyze: analyzeAuth },
  { name: 'crypto', analyze: analyzeCrypto },
  { name: 'file-ops', analyze: analyzeFileOps },
  { name: 'api-sec', analyze: analyzeAPISec },
  { name: 'iac', analyze: analyzeIaC },
  { name: 'ast-structural', analyze: analyzeAstStructural },
];

const NON_PROD_TAINT_PATH_RE =
  /(?:^|[\\/])(?:tests?|__tests__|spec|__spec__|fixtures?|mocks?|__mocks__|e2e|integration|cypress|playwright|scratch|samples?|playgrounds?|docs_src|scripts?|tools?)[\\/]/i;

const TAINT_METADATA: Record<
  string,
  { ruleId: string; category: string; severity: Severity; cwe: string[]; title: string }
> = {
  code_injection: {
    ruleId: 'SEC-TAINT-CMDI',
    category: 'injection',
    severity: 'critical',
    cwe: ['CWE-94'],
    title: 'Code Injection via Taint Flow',
  },
  command_injection: {
    ruleId: 'SEC-TAINT-CMDI',
    category: 'injection',
    severity: 'critical',
    cwe: ['CWE-78'],
    title: 'Command Injection via Taint Flow',
  },
  sql_injection: {
    ruleId: 'SEC-TAINT-SQLI',
    category: 'injection',
    severity: 'critical',
    cwe: ['CWE-89'],
    title: 'SQL Injection via Taint Flow',
  },
  nosql_injection: {
    ruleId: 'SEC-TAINT-NOSQL',
    category: 'injection',
    severity: 'high',
    cwe: ['CWE-943'],
    title: 'NoSQL Operator Injection via Taint Flow',
  },
  xss: {
    ruleId: 'SEC-TAINT-XSS',
    category: 'xss',
    severity: 'high',
    cwe: ['CWE-79'],
    title: 'Cross-Site Scripting (XSS) via Taint Flow',
  },
  ssrf: {
    ruleId: 'SEC-TAINT-SSRF',
    category: 'api-security',
    severity: 'critical',
    cwe: ['CWE-918'],
    title: 'Server-Side Request Forgery (SSRF) via Taint Flow',
  },
  open_redirect: {
    ruleId: 'SEC-TAINT-REDIRECT',
    category: 'api-security',
    severity: 'medium',
    cwe: ['CWE-601'],
    title: 'Open Redirect via Taint Flow',
  },
  path_traversal: {
    ruleId: 'SEC-TAINT-PATH',
    category: 'file-ops',
    severity: 'high',
    cwe: ['CWE-22'],
    title: 'Path Traversal via Taint Flow',
  },
  file_inclusion: {
    ruleId: 'SEC-TAINT-PATH',
    category: 'file-ops',
    severity: 'critical',
    cwe: ['CWE-98'],
    title: 'File Inclusion via Taint Flow',
  },
  deserialization: {
    ruleId: 'SEC-TAINT-DESER',
    category: 'injection',
    severity: 'critical',
    cwe: ['CWE-502'],
    title: 'Insecure Deserialization via Taint Flow',
  },
  buffer_overflow: {
    ruleId: 'SEC-TAINT-CMDI',
    category: 'injection',
    severity: 'high',
    cwe: ['CWE-120'],
    title: 'Buffer Overflow via Taint Flow',
  },
  format_string: {
    ruleId: 'SEC-TAINT-CMDI',
    category: 'injection',
    severity: 'high',
    cwe: ['CWE-134'],
    title: 'Format String Vulnerability via Taint Flow',
  },
  ldap_injection: {
    ruleId: 'SEC-TAINT-LDAPI',
    category: 'injection',
    severity: 'high',
    cwe: ['CWE-90'],
    title: 'LDAP Injection via Taint Flow',
  },
  xpath_injection: {
    ruleId: 'SEC-TAINT-XPATHI',
    category: 'injection',
    severity: 'high',
    cwe: ['CWE-643'],
    title: 'XPath Injection via Taint Flow',
  },
  trust_boundary: {
    ruleId: 'SEC-TAINT-TRUST',
    category: 'auth',
    severity: 'medium',
    cwe: ['CWE-501'],
    title: 'Trust Boundary Violation via Taint Flow',
  },
  xxe: {
    ruleId: 'SEC-TAINT-XXE',
    category: 'api-security',
    severity: 'critical',
    cwe: ['CWE-611'],
    title: 'XML External Entity (XXE) via Taint Flow',
  },
};

// ─── Security Scanner Class ───────────────────────────────────────────────

/**
 * Security scanner engine that orchestrates all security analyzers.
 * Bộ quét bảo mật điều phối tất cả analyzer: injection, XSS, secrets, auth, crypto, file-ops, api-security
 */
export class SecurityScanner extends BaseScanner implements IScanner {
  name = 'SecurityScanner';
  type = 'security' as const;

  private enabledSeverities: Set<string> = new Set();

  async initialize(config: DeepScanConfig): Promise<void> {
    await super.initialize(config);

    // Store enabled severity levels for filtering
    if (config.scanners.security.severity?.length) {
      this.enabledSeverities = new Set(config.scanners.security.severity);
    } else {
      // Default: all severity levels
      this.enabledSeverities = new Set(['critical', 'high', 'medium', 'low']);
    }
  }

  /**
   * Scan a file through all security analyzers.
   * Quét tệp qua tất cả analyzer bảo mật
   */
  async scanFile(context: ScanFileContext): Promise<Finding[]> {
    // Skip if security scanning is disabled
    if (this.config && !this.config.scanners.security.enabled) {
      return [];
    }

    const allFindings: Finding[] = [];

    // Compute flow-sensitive taint & constant/dead-branch summary first so static analyzers can consult proven-clean state
    const pathForFilter = context.relativePath ?? context.filePath;
    const taintFindings: Finding[] = [];
    if (!NON_PROD_TAINT_PATH_RE.test(pathForFilter)) {
      try {
        const taintSummary = evaluateFileTaintContext(
          context.content,
          context.filePath,
          context.language,
          context.tree,
          {
            codeModel: context.codeModel,
            projectGraph: context.projectGraph,
            includeEnvSources: Boolean(context.config?.deep),
          },
        );
        context.taintSummary = taintSummary;

        for (const res of taintSummary.results) {
          if (!res.hasTaintedSink || res.flow.length === 0) continue;
          const sinkStep = res.flow[res.flow.length - 1];
          const loc = sinkStep.location;
          const meta = TAINT_METADATA[res.sinkType] || {
            ruleId: `SEC-TAINT-${res.sinkType.toUpperCase()}`,
            category: 'injection',
            severity: 'high' as Severity,
            cwe: [],
            title: `Taint Flow: ${res.sinkType.replace(/_/g, ' ').toUpperCase()}`,
          };

          const finding = createFinding({
            ruleId: meta.ruleId,
            scanner: 'security',
            severity: meta.severity,
            confidence: 'high',
            category: meta.category,
            subcategory: res.sinkType,
            title: meta.title,
            message: `Tainted data from source "${res.sourceType}" reaches sink "${res.sinkType}" (${sinkStep.label}).`,
            filePath: context.filePath,
            lineNumber: loc.file === context.filePath ? loc.startLine : res.flow[Math.max(0, res.flow.length - 2)].location.startLine,
            column: loc.startColumn,
            snippet: loc.snippet,
            cwe: meta.cwe,
            owasp: ['A03:2021'],
            fix: {
              description: `Sanitize or validate the tainted value before passing it to ${res.sinkType}.`,
              references: [],
            },
            tags: ['taint-flow', 'security'],
          });
          finding.taintFlow = res.flow;
          taintFindings.push(finding);
        }
      } catch (error) {
        console.error('[SecurityScanner] Error in taint flow analysis:', error);
      }
    }

    // Run each analyzer and collect findings (pushed before taint findings to preserve natural line order)
    for (const analyzer of ANALYZERS) {
      try {
        const findings = analyzer.analyze(context);
        for (const f of findings) allFindings.push(f);
      } catch (error) {
        // Log error but don't stop scanning
        // Ghi lỗi nhưng không dừng quét
        console.error(`[SecurityScanner] Error in ${analyzer.name} analyzer:`, error);
      }
    }
    for (const tf of taintFindings) allFindings.push(tf);

    // Run custom user rules targeting security categories (skip built-in security/* YAML rules already covered by context-aware TS analyzers)
    if (context.rules.length > 0) {
      const securityRules = context.rules.filter(
        (r) =>
          !r.id.startsWith('security/') &&
          r.category &&
          ['injection', 'xss', 'secrets', 'auth', 'crypto', 'file-ops', 'api-security'].includes(r.category),
      );
      if (securityRules.length > 0) {
        try {
          const ruleFindings = this.matchRulePatterns(context, securityRules);
          for (const f of ruleFindings) allFindings.push(f);
        } catch (error) {
          console.error('[SecurityScanner] Error in rule matching:', error);
        }
      }
    }

    // Filter by enabled severity levels
    const filteredFindings = allFindings.filter((f) => this.enabledSeverities.has(f.severity));

    // Deduplicate findings by fingerprint
    // Loại bỏ trùng lặp bằng fingerprint
    const seen = new Set<string>();
    const deduplicated: Finding[] = [];
    for (const finding of filteredFindings) {
      if (!seen.has(finding.metadata.fingerprint)) {
        seen.add(finding.metadata.fingerprint);
        deduplicated.push(finding);
      }
    }

    return deduplicated;
  }

  async destroy(): Promise<void> {
    await super.destroy();
    this.enabledSeverities.clear();
  }
}
