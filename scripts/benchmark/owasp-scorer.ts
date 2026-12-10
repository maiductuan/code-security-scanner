import { basename, extname } from 'node:path';
import type { CategoryScore, OwaspScorecard, OwaspTestCase } from './types.js';

/**
 * Standard OWASP Benchmark category -> primary CWE number mapping.
 */
export const OWASP_CATEGORY_TO_CWE: Record<string, number> = {
  sqli: 89,
  xss: 79,
  cmdi: 78,
  pathtraver: 22,
  crypto: 327,
  hash: 328,
  weakrand: 330,
  trustbound: 501,
  securecookie: 614,
  ldapi: 90,
  xpathi: 643,
  xxe: 611,
  deserialization: 502,
  ssrf: 918,
  redirect: 601,
};

const CWE_EQUIVALENTS: Record<number, number[]> = {
  // Some scanners emit CWE-327 for weak hashing (MD5/SHA1) or CWE-328 for weak crypto,
  // or CWE-798 / CWE-326 / CWE-329 for crypto variants; map close standard aliases if needed.
  327: [327, 326, 328],
  328: [328, 327, 916],
  330: [330, 338],
  79: [79, 80],
  89: [89, 564, 943],
  78: [78, 77],
  22: [22, 23, 36, 73],
};

interface RawSarifRule {
  id?: string;
  name?: string;
  relationships?: Array<{
    target?: { id?: string };
  }>;
  properties?: {
    cwe?: string | string[];
    tags?: string[];
  };
}

interface RawSarifResult {
  ruleId?: string;
  ruleIndex?: number;
  message?: { text?: string };
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string };
    };
  }>;
  properties?: {
    cwe?: string | string[];
    tags?: string[];
  };
}

interface RawSarifDocument {
  runs?: Array<{
    tool?: {
      driver?: {
        rules?: RawSarifRule[];
      };
    };
    results?: RawSarifResult[];
  }>;
}

/**
 * Parse an OWASP Benchmark expectedresults CSV (Java v1.2 or Python v0.1).
 * Format: `# test name, category, real vulnerability, cwe`
 */
export function parseOwaspExpectedCsv(csvContent: string): OwaspTestCase[] {
  const cases: OwaspTestCase[] = [];
  const lines = csvContent.split(/\r?\n/);

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    const parts = line.split(',').map((p) => p.trim());
    if (parts.length < 4) continue;

    const [testName, categoryRaw, realVulnRaw, cweRaw] = parts;
    // Skip un-commented CSV header rows if encountered
    if (testName.toLowerCase() === 'test name' || testName.toLowerCase() === 'testname') {
      continue;
    }

    const category = categoryRaw.toLowerCase();
    const isRealVulnerability = realVulnRaw.toLowerCase() === 'true';
    const parsedCwe = Number.parseInt(cweRaw.replace(/[^0-9]/g, ''), 10);
    const cwe = Number.isFinite(parsedCwe)
      ? parsedCwe
      : (OWASP_CATEGORY_TO_CWE[category] ?? 0);

    if (testName && cwe > 0) {
      cases.push({
        testName,
        category,
        isRealVulnerability,
        cwe,
      });
    }
  }

  return cases;
}

/**
 * Extract normalized test name without extension from a SARIF artifact URI.
 * Example: `src/main/java/org/owasp/benchmark/testcode/BenchmarkTest00001.java` -> `BenchmarkTest00001`
 */
export function extractTestNameFromUri(uri: string): string | null {
  if (!uri) return null;
  const normalized = uri.replace(/\\/g, '/').replace(/^file:\/\//i, '');
  const fileName = basename(normalized);
  if (!fileName) return null;
  const ext = extname(fileName);
  const stem = ext ? fileName.slice(0, -ext.length) : fileName;
  return stem || null;
}

function parseCweNumbersFromValue(value: unknown, out: Set<number>): void {
  if (!value) return;
  if (Array.isArray(value)) {
    for (const item of value) {
      parseCweNumbersFromValue(item, out);
    }
    return;
  }
  if (typeof value === 'string') {
    // Match "CWE-89", "cwe-089", "external/cwe/cwe-089", or bare "89"
    const tagRegex = /(?:cwe[-_/:\s]*|^)(\d{1,4})\b/gi;
    let match: RegExpExecArray | null;
    while ((match = tagRegex.exec(value)) !== null) {
      const num = Number.parseInt(match[1], 10);
      if (Number.isFinite(num) && num > 0) {
        out.add(num);
      }
    }
  }
}

/**
 * Extract all CWE numbers associated with a SARIF result and its rule descriptor.
 */
export function extractCwesFromSarifResult(
  result: RawSarifResult,
  rule?: RawSarifRule,
): number[] {
  const cwes = new Set<number>();

  if (rule?.relationships) {
    for (const rel of rule.relationships) {
      const targetId = rel.target?.id;
      if (targetId) {
        parseCweNumbersFromValue(targetId, cwes);
      }
    }
  }

  if (rule?.properties?.cwe) {
    parseCweNumbersFromValue(rule.properties.cwe, cwes);
  }
  if (rule?.properties?.tags) {
    for (const tag of rule.properties.tags) {
      if (/cwe/i.test(tag)) {
        parseCweNumbersFromValue(tag, cwes);
      }
    }
  }
  if (result.properties?.cwe) {
    parseCweNumbersFromValue(result.properties.cwe, cwes);
  }
  if (result.properties?.tags) {
    for (const tag of result.properties.tags) {
      if (/cwe/i.test(tag)) {
        parseCweNumbersFromValue(tag, cwes);
      }
    }
  }

  const fallbackText = `${result.ruleId ?? ''} ${rule?.name ?? ''} ${result.message?.text ?? ''}`;
  const explicitCweMatches = fallbackText.matchAll(/\bCWE-(\d{1,4})\b/gi);
  for (const m of explicitCweMatches) {
    const num = Number.parseInt(m[1], 10);
    if (Number.isFinite(num) && num > 0) cwes.add(num);
  }

  // Fallback category keyword inference only if no explicit CWE tag was emitted
  if (cwes.size === 0) {
    const lower = fallbackText.toLowerCase();
    if (lower.includes('sql-injection') || lower.includes('sqli') || lower.includes('sql injection')) {
      cwes.add(89);
    } else if (lower.includes('xss') || lower.includes('cross-site scripting')) {
      cwes.add(79);
    } else if (lower.includes('command-injection') || lower.includes('cmdi') || lower.includes('os command')) {
      cwes.add(78);
    } else if (lower.includes('path-traversal') || lower.includes('pathtraver') || lower.includes('directory traversal')) {
      cwes.add(22);
    } else if (lower.includes('weak-hash') || lower.includes('md5') || lower.includes('sha1')) {
      cwes.add(328);
    } else if (lower.includes('weak-crypto') || lower.includes('cipher') || lower.includes('ecb')) {
      cwes.add(327);
    } else if (lower.includes('weak-random') || lower.includes('math.random') || lower.includes('insecure random')) {
      cwes.add(330);
    } else if (lower.includes('xxe') || lower.includes('external entity')) {
      cwes.add(611);
    } else if (lower.includes('cookie') && lower.includes('secure')) {
      cwes.add(614);
    } else if (lower.includes('ldap')) {
      cwes.add(90);
    } else if (lower.includes('xpath')) {
      cwes.add(643);
    } else if (lower.includes('deserializ')) {
      cwes.add(502);
    }
  }

  return Array.from(cwes);
}

function roundPct(value: number): number {
  return Math.round(value * 100) / 100;
}

function computeRates(tp: number, fn: number, fp: number, tn: number) {
  const positives = tp + fn;
  const negatives = fp + tn;
  const tpr = positives > 0 ? (tp / positives) * 100 : 0;
  const fpr = negatives > 0 ? (fp / negatives) * 100 : 0;
  const precision = tp + fp > 0 ? (tp / (tp + fp)) * 100 : 0;
  const recall = tpr;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const youdenIndex = tpr - fpr;

  return {
    tpr: roundPct(tpr),
    fpr: roundPct(fpr),
    precision: roundPct(precision),
    recall: roundPct(recall),
    f1: roundPct(f1),
    youdenIndex: roundPct(youdenIndex),
  };
}

function cweMatchesExpected(reportedCwes: Set<number>, expectedCwe: number): boolean {
  if (reportedCwes.has(expectedCwe)) return true;
  const equivalents = CWE_EQUIVALENTS[expectedCwe];
  if (!equivalents) return false;
  return equivalents.some((alias) => reportedCwes.has(alias));
}

/**
 * Score a SARIF v2.1.0 output against an OWASP Benchmark expectedresults CSV.
 */
export function scoreSarifAgainstOwasp(options: {
  suiteId: string;
  suiteName: string;
  commit: string;
  tool: string;
  toolVersion: string;
  expectedCases: OwaspTestCase[];
  sarifJson: string;
}): OwaspScorecard {
  const { suiteId, suiteName, commit, tool, toolVersion, expectedCases, sarifJson } = options;
  const parsed = JSON.parse(sarifJson) as RawSarifDocument;

  // Map testName -> set of CWEs reported in that file across all SARIF runs
  const reportedByTest = new Map<string, Set<number>>();

  for (const run of parsed.runs ?? []) {
    const rules = run.tool?.driver?.rules ?? [];
    const ruleById = new Map<string, RawSarifRule>();
    for (const r of rules) {
      if (r.id) ruleById.set(r.id, r);
    }

    for (const result of run.results ?? []) {
      const rule =
        (typeof result.ruleIndex === 'number' ? rules[result.ruleIndex] : undefined) ??
        (result.ruleId ? ruleById.get(result.ruleId) : undefined);
      const cwes = extractCwesFromSarifResult(result, rule);
      if (cwes.length === 0) continue;

      for (const loc of result.locations ?? []) {
        const uri = loc.physicalLocation?.artifactLocation?.uri;
        if (!uri) continue;
        const testName = extractTestNameFromUri(uri);
        if (!testName) continue;

        let bucket = reportedByTest.get(testName);
        if (!bucket) {
          bucket = new Set<number>();
          reportedByTest.set(testName, bucket);
        }
        for (const cwe of cwes) {
          bucket.add(cwe);
        }
      }
    }
  }

  let tp = 0;
  let fn = 0;
  let fp = 0;
  let tn = 0;

  const categoryBuckets = new Map<
    string,
    { category: string; cwe: number; tp: number; fn: number; fp: number; tn: number }
  >();

  for (const tc of expectedCases) {
    const reported = reportedByTest.get(tc.testName);
    const flagged = reported ? cweMatchesExpected(reported, tc.cwe) : false;

    let bucket = categoryBuckets.get(tc.category);
    if (!bucket) {
      bucket = { category: tc.category, cwe: tc.cwe, tp: 0, fn: 0, fp: 0, tn: 0 };
      categoryBuckets.set(tc.category, bucket);
    }

    if (tc.isRealVulnerability) {
      if (flagged) {
        tp++;
        bucket.tp++;
      } else {
        fn++;
        bucket.fn++;
      }
    } else {
      if (flagged) {
        fp++;
        bucket.fp++;
      } else {
        tn++;
        bucket.tn++;
      }
    }
  }

  const byCategory: CategoryScore[] = Array.from(categoryBuckets.values())
    .sort((a, b) => a.category.localeCompare(b.category))
    .map((b) => ({
      category: b.category,
      cwe: b.cwe,
      tp: b.tp,
      fn: b.fn,
      fp: b.fp,
      tn: b.tn,
      ...computeRates(b.tp, b.fn, b.fp, b.tn),
    }));

  const overallRates = computeRates(tp, fn, fp, tn);

  return {
    suiteId,
    suiteName,
    commit,
    tool,
    toolVersion,
    totalCases: expectedCases.length,
    tp,
    fn,
    fp,
    tn,
    ...overallRates,
    byCategory,
  };
}

/**
 * Format OWASP Scorecards as Markdown tables suitable for PRs, CI summaries, and public articles.
 */
export function formatOwaspScorecardMarkdown(scorecards: OwaspScorecard[]): string {
  if (scorecards.length === 0) return '_No OWASP ground-truth scorecards generated._\n';

  const lines: string[] = [];
  lines.push('## OWASP Benchmark Ground-Truth Scorecards');
  lines.push('');
  lines.push(
    '| Suite | Tool | Version | Cases | TP | FN | FP | TN | TPR (Recall) | FPR | Precision | F1 | Youden Index |',
  );
  lines.push('|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|');

  for (const sc of scorecards) {
    lines.push(
      `| ${sc.suiteName} | **${sc.tool}** | \`${sc.toolVersion}\` | ${sc.totalCases} | ${sc.tp} | ${sc.fn} | ${sc.fp} | ${sc.tn} | **${sc.tpr.toFixed(1)}%** | ${sc.fpr.toFixed(1)}% | ${sc.precision.toFixed(1)}% | **${sc.f1.toFixed(1)}%** | **${sc.youdenIndex.toFixed(1)}** |`,
    );
  }

  for (const sc of scorecards) {
    if (sc.byCategory.length === 0) continue;
    lines.push('');
    lines.push(`### ${sc.suiteName} — Per-CWE Breakdown (\`${sc.tool}@${sc.toolVersion}\`)`);
    lines.push('');
    lines.push('| Category | CWE | TP | FN | FP | TN | TPR | FPR | Precision | F1 | Youden |');
    lines.push('|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|');
    for (const c of sc.byCategory) {
      lines.push(
        `| ${c.category} | CWE-${c.cwe} | ${c.tp} | ${c.fn} | ${c.fp} | ${c.tn} | ${c.tpr.toFixed(1)}% | ${c.fpr.toFixed(1)}% | ${c.precision.toFixed(1)}% | ${c.f1.toFixed(1)}% | ${c.youdenIndex.toFixed(1)} |`,
      );
    }
  }

  lines.push('');
  return lines.join('\n');
}
