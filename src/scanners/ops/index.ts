// ─── Operations & Reliability Scanner ───────────────────────────────────────
// Orchestrates operational & OOM-kill analyzers and implements IScanner

import type { Finding } from '../../types/finding.js';
import type { IScanner, ScanFileContext } from '../../types/scanner.js';
import type { DeepScanConfig } from '../../types/config.js';
import { BaseScanner } from '../base-scanner.js';
import { matchRulePattern } from '../../rules/rule-engine.js';

import { analyzeOomMemory } from './analyzers/oom-memory.js';
import { analyzeTimeoutResilience } from './analyzers/timeout-resilience.js';
import { analyzeResourceLeaks } from './analyzers/resource-leaks.js';
import { analyzeOpsPerformance } from './analyzers/performance-ops.js';
import { analyzeDbOps } from './analyzers/db-ops.js';

interface OpsAnalyzer {
  name: string;
  analyze: (context: ScanFileContext) => Finding[];
}

const OPS_ANALYZERS: OpsAnalyzer[] = [
  { name: 'oom-memory', analyze: analyzeOomMemory },
  { name: 'timeout-resilience', analyze: analyzeTimeoutResilience },
  { name: 'resource-leaks', analyze: analyzeResourceLeaks },
  { name: 'ops-performance', analyze: analyzeOpsPerformance },
  { name: 'db-operations', analyze: analyzeDbOps },
];

const OPS_CATEGORIES = new Set([
  'oom-memory',
  'timeout-resilience',
  'resource-leaks',
  'ops-performance',
  'db-operations',
]);

/**
 * Operations & Reliability Scanner - detects OOM-kill risks, missing timeouts,
 * resource/connection leaks, N+1 queries, blocking sync I/O, and ReDoS.
 */
export class OperationsScanner extends BaseScanner implements IScanner {
  name = 'OperationsScanner';
  type = 'ops' as const;

  private enabledSeverities: Set<string> = new Set(['critical', 'high', 'medium', 'low']);

  async initialize(config: DeepScanConfig): Promise<void> {
    await super.initialize(config);

    if (config.scanners.ops?.severity?.length) {
      this.enabledSeverities = new Set(config.scanners.ops.severity);
    } else {
      this.enabledSeverities = new Set(['critical', 'high', 'medium', 'low']);
    }
  }

  async scanFile(context: ScanFileContext): Promise<Finding[]> {
    if (this.config && !this.config.scanners.ops?.enabled) {
      return [];
    }

    const allFindings: Finding[] = [];

    for (const analyzer of OPS_ANALYZERS) {
      try {
        const findings = analyzer.analyze(context);
        for (const f of findings) allFindings.push(f);
      } catch (error) {
        console.error(`[OperationsScanner] Error in ${analyzer.name} analyzer:`, error);
      }
    }

    // Run custom user rules targeting operational categories (skip built-in ops/* rules already handled by context-aware analyzers)
    if (context.rules.length > 0) {
      const customOpsRules = context.rules.filter(
        r => !r.id.startsWith('ops/') && r.category && OPS_CATEGORIES.has(r.category),
      );
      if (customOpsRules.length > 0) {
        try {
          const ruleFindings = this.matchRulePatterns(context, customOpsRules);
          for (const f of ruleFindings) allFindings.push(f);
        } catch (error) {
          console.error('[OperationsScanner] Error in custom ops rule matching:', error);
        }
      }
    }

    const includePatterns = this.config?.rules?.include ?? ['*'];
    const excludePatterns = this.config?.rules?.exclude ?? [];

    const filtered = allFindings.filter(f => {
      if (!this.enabledSeverities.has(f.severity)) return false;

      const candidateIds = [f.ruleId];
      if (f.subcategory) {
        candidateIds.push(`ops/${f.subcategory}`);
      }

      if (includePatterns.length > 0 && !includePatterns.includes('*')) {
        const included = candidateIds.some(id =>
          includePatterns.some(pat => matchRulePattern(id, pat)),
        );
        if (!included) return false;
      }

      if (excludePatterns.length > 0) {
        const excluded = candidateIds.some(id =>
          excludePatterns.some(pat => matchRulePattern(id, pat)),
        );
        if (excluded) return false;
      }

      return true;
    });

    const seen = new Set<string>();
    const deduplicated: Finding[] = [];
    for (const finding of filtered) {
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
