import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type { Finding, ScanResult, ScanSummary, Severity } from '../types/finding.js';
import { DEEPSCAN_VERSION } from '../version.js';

export interface BaselineFile {
  version: string;
  generatedAt: string;
  count: number;
  fingerprints: string[];
}

/**
 * Load finding fingerprints from either a DeepScan baseline JSON file
 * or a prior full DeepScan JSON scan report.
 */
export function loadBaseline(filePath: string): Set<string> {
  if (!existsSync(filePath)) {
    throw new Error(`Baseline file not found: ${filePath}`);
  }

  const raw = JSON.parse(readFileSync(filePath, 'utf-8')) as Partial<BaselineFile> & {
    findings?: Array<{ metadata?: { fingerprint?: string } }>;
  };

  if (Array.isArray(raw.fingerprints)) {
    return new Set(raw.fingerprints.filter((fp): fp is string => typeof fp === 'string' && fp.length > 0));
  }

  if (Array.isArray(raw.findings)) {
    const fps = raw.findings
      .map(f => f?.metadata?.fingerprint)
      .filter((fp): fp is string => typeof fp === 'string' && fp.length > 0);
    return new Set(fps);
  }

  return new Set();
}

/**
 * Save unique sorted finding fingerprints to a baseline JSON file.
 */
export function saveBaseline(filePath: string, findings: Finding[]): void {
  const fingerprints = Array.from(
    new Set(
      findings
        .map(f => f.metadata?.fingerprint)
        .filter((fp): fp is string => typeof fp === 'string' && fp.length > 0),
    ),
  ).sort();

  const payload: BaselineFile = {
    version: DEEPSCAN_VERSION,
    generatedAt: new Date().toISOString(),
    count: fingerprints.length,
    fingerprints,
  };

  const dir = dirname(filePath);
  if (dir && !existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }
  writeFileSync(filePath, JSON.stringify(payload, null, 2), 'utf-8');
}

/**
 * Filter out findings whose fingerprints exist in the baseline and recalculate ScanSummary counts.
 */
export function applyBaseline(
  result: ScanResult,
  baselineFingerprints: Set<string>,
): { result: ScanResult; suppressedCount: number } {
  const filteredFindings = result.findings.filter(f => !baselineFingerprints.has(f.metadata.fingerprint));
  const suppressedCount = result.findings.length - filteredFindings.length;

  const byCategory: Record<string, number> = {};
  const filesWithFindingsSet = new Set<string>();
  const severities: Severity[] = ['critical', 'high', 'medium', 'low'];
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  const byScanner = { security: 0, quality: 0, cve: 0, ops: 0 };

  for (const f of filteredFindings) {
    if (severities.includes(f.severity)) {
      bySeverity[f.severity]++;
    }
    if (f.scanner in byScanner) {
      byScanner[f.scanner]++;
    }
    byCategory[f.category] = (byCategory[f.category] || 0) + 1;
    filesWithFindingsSet.add(f.location.file);
  }

  const summary: ScanSummary = {
    ...result.summary,
    totalFindings: filteredFindings.length,
    bySeverity,
    byScanner,
    byCategory,
    filesWithFindings: filesWithFindingsSet.size,
  };

  return {
    result: {
      ...result,
      findings: filteredFindings,
      summary,
    },
    suppressedCount,
  };
}
