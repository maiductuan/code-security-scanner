import type { Finding } from '../../../types/finding.js';
import type { ScanFileContext } from '../../../types/scanner.js';
import { createFinding, extractSnippet, findRegexLiteralRanges, matchPattern } from '../../base-scanner.js';
import {
  getEnclosingScopeInfo,
  getForwardWindow,
  getParenCallWindow,
  isCommentLine,
  isTestOrScriptPath,
  shouldSkipMatch,
} from './shared.js';

const LOOP_START_RE =
  /^\s*(?:for\s*\(|for\s+(?:const|let|var|await)?\b.*\bof\b|for\s+[a-zA-Z_][\w,\s]*\bin\b|foreach\s*\(|while\s*\(|while\s+.*:|[\w$.]+\.forEach\s*\(\s*(?:async\b|\())/;

const BATCH_LOOP_RE =
  /\b(?:chunk|batch|page|offset|cursor|attempt|retries|retry|maxRetries|maxAttempts)\b|\+\=\s*(?:batch|chunk|size|limit|MAX|[2-9]\d)/i;

const N_PLUS_ONE_CALL_RE =
  /(?:await\s+[\w$.]*\.(?:findUnique|findFirst|findOne|findById|findAll|findMany|find|query|execute)\s*\(|\bDB::select\s*\(|\b[A-Z][a-zA-Z0-9_]*::find\s*\(|\.objects\.(?:get|filter)\s*\(|session\.query\s*\(|\w+Repository\.findBy\w*\s*\(|await\s+(?:fetch|axios\.(?:get|post|put|delete))\s*\(|\brequests\.(?:get|post)\s*\()/;

const CONCURRENCY_LIMITER_RE =
  /\b(?:pLimit|p-limit|pMap|p-map|bottleneck|semaphore|chunk|batch)\b|\.slice\s*\(\s*0\s*,/i;

const PROMISE_ALL_IO_RE =
  /\b(?:fetch|axios|query|find|create|update|delete|save|insert|send|readFile|writeFile|http|request|upload|download)\b/i;

const DELIMITER_PREFIX_RE =
  /^(?:\[[^\]]*(?:[_.,:/\\]|(?<![a-zA-Z0-9])-(?![a-zA-Z0-9]))[^\]]*\]|\\[.,:/\\-]|[_.,:/\\-])(?![?*])/;

function hasCatastrophicNestedQuantifier(regexBody: string): boolean {
  if (regexBody.includes('</')) return false;
  const nestedRe = /\((?:\?:)?([^()\\]*[+*][^()\\]*)\)[+*]/g;
  let match: RegExpExecArray | null;
  while ((match = nestedRe.exec(regexBody)) !== null) {
    const inner = match[1];
    // Mandatory non-word delimiter separating each repetition is linear (e.g., (?:[_.-][a-z]+)+)
    if (DELIMITER_PREFIX_RE.test(inner)) continue;
    return true;
  }
  return false;
}

/**
 * Analyze code for operational performance bottlenecks:
 * - OPS-PERF-001: N+1 database query or HTTP call inside loop
 * - OPS-PERF-002: Synchronous blocking I/O or crypto inside async/route handler
 * - OPS-PERF-003: Unbounded concurrent Promise.all(items.map(...)) fan-out
 * - OPS-PERF-004: Catastrophic backtracking regex (ReDoS)
 */
export function analyzeOpsPerformance(context: ScanFileContext): Finding[] {
  const findings: Finding[] = [];
  const { content, filePath, language } = context;

  if (content.length < 10 || isTestOrScriptPath(filePath)) {
    return findings;
  }

  const lines = content.split('\n');

  const pushFinding = (opts: {
    ruleId: string;
    line: number;
    column: number;
    severity: 'critical' | 'high' | 'medium' | 'low';
    title: string;
    message: string;
    subcategory: string;
    cwe: string[];
    fixDescription: string;
    confidence?: 'high' | 'medium' | 'low';
  }) => {
    findings.push(
      createFinding({
        ruleId: opts.ruleId,
        scanner: 'ops',
        severity: opts.severity,
        confidence: opts.confidence ?? 'high',
        category: 'ops-performance',
        subcategory: opts.subcategory,
        title: opts.title,
        message: opts.message,
        filePath,
        lineNumber: opts.line,
        column: opts.column,
        snippet: extractSnippet(content, opts.line),
        cwe: opts.cwe,
        owasp: ['API4:2023'],
        fix: {
          description: opts.fixDescription,
          references: ['https://cwe.mitre.org/data/definitions/1050.html'],
        },
        tags: ['ops', 'performance', opts.subcategory],
      }),
    );
  };

  // ── OPS-PERF-001: N+1 Query or HTTP Call Inside Loop ─────────────────────
  if (language !== 'c' && language !== 'cpp' && language !== 'rust') {
    const flaggedNPlusOneLines = new Set<number>();
    for (let i = 0; i < lines.length; i++) {
      const lineContent = lines[i];
      const lineNum = i + 1;
      if (!LOOP_START_RE.test(lineContent)) continue;
      if (shouldSkipMatch(context, lineNum, 1, lineContent)) continue;
      if (BATCH_LOOP_RE.test(lineContent)) continue;
      if (i > 0 && /\b(?:retries|retry|maxRetries|maxAttempts|backoff)\b/i.test(lines[i - 1])) continue;

      // Collect loop body lines
      const bodyLines: Array<{ lineNum: number; text: string }> = [];
      if (language === 'python') {
        const baseIndent = lineContent.length - lineContent.trimStart().length;
        for (let j = i + 1; j < Math.min(lines.length, i + 30); j++) {
          const nextLine = lines[j];
          if (nextLine.trim().length === 0) continue;
          const nextIndent = nextLine.length - nextLine.trimStart().length;
          if (nextIndent <= baseIndent) break;
          bodyLines.push({ lineNum: j + 1, text: nextLine });
        }
      } else {
        let depth = 0;
        let opened = false;
        for (let j = i; j < Math.min(lines.length, i + 30); j++) {
          const cur = lines[j];
          for (let c = 0; c < cur.length; c++) {
            if (cur[c] === '{') {
              depth++;
              opened = true;
            } else if (cur[c] === '}') {
              depth--;
            }
          }
          if (j > i) bodyLines.push({ lineNum: j + 1, text: cur });
          if (opened && depth <= 0) break;
          if (!opened && j > i + 1) break;
        }
      }

      const bodyJoined = bodyLines.map(b => b.text).join('\n');
      if (BATCH_LOOP_RE.test(bodyJoined)) continue;

      for (const entry of bodyLines) {
        if (flaggedNPlusOneLines.has(entry.lineNum)) continue;
        if (shouldSkipMatch(context, entry.lineNum, 1, entry.text)) continue;
        if (N_PLUS_ONE_CALL_RE.test(entry.text)) {
          flaggedNPlusOneLines.add(entry.lineNum);
          pushFinding({
            ruleId: 'OPS-PERF-001',
            line: entry.lineNum,
            column: Math.max(1, entry.text.search(/\S/) + 1),
            severity: 'high',
            subcategory: 'n-plus-one-query',
            title: 'N+1 Query or HTTP Call Inside Loop',
            message:
              'Database query or HTTP request executed inside a loop causes O(N) round trips, latency spikes, and connection pool saturation.',
            cwe: ['CWE-1050'],
            fixDescription:
              'Batch lookups outside the loop using WHERE id IN (...), JOINs, eager loading, or bulk API endpoints.',
          });
        }
      }
    }
  }

  // ── OPS-PERF-002: Synchronous Blocking I/O or Crypto in Async/Route Handler ─
  if (language === 'javascript' || language === 'typescript') {
    const isConfigFile = /\.config\.[cm]?[jt]sx?$/i.test(filePath);
    if (!isConfigFile) {
      const syncBlockingMatches = matchPattern(
        content,
        /\b(?:fs\.(?:readFileSync|writeFileSync|readdirSync|statSync|copyFileSync|appendFileSync)|child_process\.(?:execSync|spawnSync)|crypto\.(?:pbkdf2Sync|scryptSync)|bcrypt\.(?:hashSync|compareSync)|zlib\.(?:gzipSync|deflateSync|gunzipSync))\s*\(/g,
      );
      for (const m of syncBlockingMatches) {
        if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
        const { insideRoute, insideAsync } = getEnclosingScopeInfo(lines, m.line, 35);
        if (!insideRoute && !insideAsync) continue;
        pushFinding({
          ruleId: 'OPS-PERF-002',
          line: m.line,
          column: m.column,
          severity: 'high',
          subcategory: 'blocking-sync-io',
          title: 'Blocking Synchronous I/O or Crypto in Async Handler',
          message:
            'Calling synchronous I/O or CPU-blocking crypto/compression inside an async or HTTP route handler stalls the Node.js event loop for all concurrent requests.',
          cwe: ['CWE-400', 'CWE-1050'],
          fixDescription:
            'Use async alternatives (fs.promises.*, streams, async bcrypt/crypto) instead of *Sync methods inside request handlers.',
        });
      }
    }

    // ── OPS-PERF-003: Unbounded Concurrent Promise.all Fan-Out ─────────────
    if (!CONCURRENCY_LIMITER_RE.test(content)) {
      const promiseAllMatches = matchPattern(
        content,
        /\bPromise\.all\s*\(\s*[\w$.]+\.map\s*\(\s*async\b/g,
      );
      for (const m of promiseAllMatches) {
        if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
        const body = getForwardWindow(lines, m.line, 10);
        if (!PROMISE_ALL_IO_RE.test(body)) continue;
        pushFinding({
          ruleId: 'OPS-PERF-003',
          line: m.line,
          column: m.column,
          severity: 'medium',
          subcategory: 'unbounded-promise-all',
          title: 'Unbounded Concurrent Promise.all Fan-Out',
          message:
            'Promise.all(items.map(async ...)) launches unbounded concurrent I/O operations, risking socket exhaustion, DB pool saturation, or OOM.',
          cwe: ['CWE-400', 'CWE-770'],
          confidence: 'medium',
          fixDescription:
            'Use a concurrency limiter (e.g., p-limit, p-map) or process items in fixed-size batches.',
        });
      }
    }
  }

  // ── OPS-PERF-004: Catastrophic Backtracking Regex (ReDoS) ────────────────
  const hasRegexLiterals =
    language === 'javascript' || language === 'typescript' || language === 'ruby';
  const regexCtorRe =
    /(?:new\s+RegExp|re\.compile|Pattern\.compile|regexp\.MustCompile)\s*\(\s*r?(['"`])((?:\\.|(?!\1)[^\\\n])+)\1/g;

  for (let i = 0; i < lines.length; i++) {
    const lineContent = lines[i];
    const lineNum = i + 1;
    if (isCommentLine(lineContent)) continue;
    if (/^\s*(?:regex|pattern|message|description)\s*[:=]\s/.test(lineContent)) continue;

    let hitCol: number | null = null;

    if (hasRegexLiterals) {
      const ranges = findRegexLiteralRanges(lineContent);
      for (const [start, end] of ranges) {
        const body = lineContent.slice(start + 1, end);
        if (hasCatastrophicNestedQuantifier(body)) {
          hitCol = start + 1;
          break;
        }
      }
    }

    if (hitCol === null) {
      regexCtorRe.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = regexCtorRe.exec(lineContent)) !== null) {
        if (hasCatastrophicNestedQuantifier(m[2])) {
          hitCol = m.index + 1;
          break;
        }
      }
    }

    if (hitCol !== null) {
      pushFinding({
        ruleId: 'OPS-PERF-004',
        line: lineNum,
        column: hitCol,
        severity: 'high',
        subcategory: 'redos',
        title: 'Catastrophic Backtracking Regex (ReDoS)',
        message:
          'Regular expression contains nested quantifiers (e.g., (a+)+) that can cause exponential backtracking and freeze worker threads on crafted input.',
        cwe: ['CWE-1333'],
        fixDescription:
          'Eliminate nested quantifiers, rewrite using non-overlapping character classes, or use a linear-time regex engine like RE2.',
      });
    }
  }

  // ── OPS-PERF-005: Multiple Correlated SQL Subqueries (SQL N+1) ──────────
  if (language !== 'c' && language !== 'cpp' && language !== 'rust') {
    const rawSqlCalls = matchPattern(
      content,
      /(?:\b(?:query|execute|select|Query|createQuery|createNativeQuery)|DB\s*::\s*select)\s*(?:<[^>\n]+>\s*)?\(/gi,
    );
    for (const m of rawSqlCalls) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const stmtWin = getParenCallWindow(lines, m.line, 50);
      const correlatedMatches = stmtWin.match(
        /\(\s*SELECT\s+(?:COUNT|SUM|AVG|MIN|MAX)\s*\([^)]*\)[\s\S]{0,260}?\bFROM\b[\s\S]{0,260}?\bWHERE\b/gi,
      );
      if (correlatedMatches && correlatedMatches.length >= 2) {
        pushFinding({
          ruleId: 'OPS-PERF-005',
          line: m.line,
          column: m.column,
          severity: 'medium',
          confidence: 'medium',
          subcategory: 'correlated-subquery',
          title: 'Multiple Correlated SQL Subqueries (SQL N+1)',
          message: `SQL query executes ${correlatedMatches.length} inline correlated aggregate subqueries per row, causing O(N) repeated table/index scans as tables grow.`,
          cwe: ['CWE-1050'],
          fixDescription:
            'Replace inline correlated subqueries with pre-aggregated CTEs (WITH ... GROUP BY) joined via LEFT JOIN, or compute counts in a single grouped query.',
        });
      }
    }
  }

  return findings;
}
