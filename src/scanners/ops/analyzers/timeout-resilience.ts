import type { Finding } from '../../../types/finding.js';
import type { ScanFileContext } from '../../../types/scanner.js';
import { createFinding, extractSnippet, matchPattern } from '../../base-scanner.js';
import {
  getBraceBlockWindow,
  getForwardWindow,
  getParenCallWindow,
  getPrecedingWindow,
  isFrontendPath,
  isTestOrScriptPath,
  shouldSkipMatch,
} from './shared.js';

const RETRY_IO_CALL_RE =
  /\b(?:fetch|axios|requests\.|httpx\.|http\.|client\.Do|\.query\(|\.execute\(|connect\(|send\(|retry)\b/i;
const RETRY_BOUND_RE =
  /\b(?:maxRetries|max_retries|MAX_RETR\w*|attempts|retries|attempt\s*[<>]=?|retries\s*[<>]=?|ctx\.Done\s*\()\b/i;

/**
 * Analyze code for timeout and resilience hazards:
 * - OPS-RES-001: Outbound HTTP client without explicit timeout
 * - OPS-RES-002: Unbounded retry loop without max attempts
 * - OPS-RES-003: Unsafe database / connection pool configuration
 */
export function analyzeTimeoutResilience(context: ScanFileContext): Finding[] {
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
  }) => {
    findings.push(
      createFinding({
        ruleId: opts.ruleId,
        scanner: 'ops',
        severity: opts.severity,
        confidence: 'high',
        category: 'timeout-resilience',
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
          references: ['https://cwe.mitre.org/data/definitions/1088.html'],
        },
        tags: ['ops', 'resilience', opts.subcategory],
      }),
    );
  };

  // ── OPS-RES-001: Outbound HTTP Client Without Timeout ────────────────────
  if (language === 'go') {
    const goClientMatches = matchPattern(content, /&?http\.Client\s*\{/g);
    for (const m of goClientMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const win = getBraceBlockWindow(lines, m.line, 8);
      if (/\bTimeout\s*:/.test(win)) continue;
      pushFinding({
        ruleId: 'OPS-RES-001',
        line: m.line,
        column: m.column,
        severity: 'medium',
        subcategory: 'missing-timeout',
        title: 'Go http.Client Configured Without Timeout',
        message:
          'http.Client initialized without a Timeout field can hang indefinitely when upstream servers stall.',
        cwe: ['CWE-400', 'CWE-1088'],
        fixDescription:
          'Set an explicit Timeout on http.Client (e.g., &http.Client{Timeout: 10 * time.Second}).',
      });
    }

    const goDefaultHttpMatches = matchPattern(
      content,
      /\bhttp\.(?:Get|Post|PostForm|Head)\s*\(/g,
    );
    for (const m of goDefaultHttpMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      pushFinding({
        ruleId: 'OPS-RES-001',
        line: m.line,
        column: m.column,
        severity: 'medium',
        subcategory: 'missing-timeout',
        title: 'Go http.DefaultClient Call Without Timeout',
        message:
          'Package-level http.Get/Post uses http.DefaultClient, which has no timeout and can leak goroutines on stalled connections.',
        cwe: ['CWE-400', 'CWE-1088'],
        fixDescription:
          'Use a custom http.Client with Timeout configured and http.NewRequestWithContext.',
      });
    }
  }

  if (language === 'python') {
    const pyHttpMatches = matchPattern(
      content,
      /\b(?:requests|httpx)\.(?:get|post|put|patch|delete|head|request)\s*\(/g,
    );
    for (const m of pyHttpMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const win = getParenCallWindow(lines, m.line, 6);
      if (/\btimeout\s*=/.test(win)) continue;
      pushFinding({
        ruleId: 'OPS-RES-001',
        line: m.line,
        column: m.column,
        severity: 'medium',
        subcategory: 'missing-timeout',
        title: 'Python HTTP Request Without Timeout',
        message:
          'requests/httpx call without timeout= waits indefinitely for upstream responses, exhausting worker threads/processes.',
        cwe: ['CWE-400', 'CWE-1088'],
        fixDescription: 'Pass an explicit timeout (e.g., timeout=5 or timeout=(3.05, 10)).',
      });
    }
  }

  if (language === 'javascript' || language === 'typescript') {
    const axiosCreateMatches = matchPattern(content, /\baxios\.create\s*\(\s*\{/g);
    for (const m of axiosCreateMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const win = getBraceBlockWindow(lines, m.line, 10);
      if (/\btimeout\s*:/.test(win)) continue;
      pushFinding({
        ruleId: 'OPS-RES-001',
        line: m.line,
        column: m.column,
        severity: 'medium',
        subcategory: 'missing-timeout',
        title: 'Axios Client Instance Without Timeout',
        message:
          'axios.create() configured without a timeout property allows outbound calls to hang indefinitely.',
        cwe: ['CWE-400', 'CWE-1088'],
        fixDescription: 'Add timeout: 5000 (milliseconds) to the axios.create({...}) configuration.',
      });
    }

    if (!isFrontendPath(filePath)) {
      const fetchMatches = matchPattern(content, /\bfetch\s*\(\s*['"`]https?:\/\//g);
      for (const m of fetchMatches) {
        if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
        const win =
          getPrecedingWindow(lines, m.line, 6) + '\n' + getForwardWindow(lines, m.line, 6);
        if (/\b(?:signal|AbortController|AbortSignal\.timeout)\b/.test(win)) continue;
        pushFinding({
          ruleId: 'OPS-RES-001',
          line: m.line,
          column: m.column,
          severity: 'medium',
          subcategory: 'missing-timeout',
          title: 'Server-Side fetch() Without AbortSignal Timeout',
          message:
            'Outbound server-side fetch() without signal / AbortSignal.timeout can stall connections indefinitely.',
          cwe: ['CWE-400', 'CWE-1088'],
          fixDescription: 'Pass { signal: AbortSignal.timeout(5000) } or an AbortController signal.',
        });
      }
    }
  }

  if (language === 'java' || language === 'kotlin') {
    if (!/\b(?:setConnectTimeout|setReadTimeout)\b/.test(content)) {
      const restMatches = matchPattern(content, /\bnew\s+RestTemplate\s*\(\s*\)/g);
      for (const m of restMatches) {
        if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
        pushFinding({
          ruleId: 'OPS-RES-001',
          line: m.line,
          column: m.column,
          severity: 'medium',
          subcategory: 'missing-timeout',
          title: 'Java RestTemplate Instantiated Without Timeouts',
          message:
            'Default RestTemplate has no connect or read timeout, risking thread pool exhaustion on slow upstream calls.',
          cwe: ['CWE-400', 'CWE-1088'],
          fixDescription:
            'Configure HttpComponentsClientHttpRequestFactory / SimpleClientHttpRequestFactory with connect and read timeouts.',
        });
      }
    }

    const httpClientMatches = matchPattern(content, /\bHttpClient\.newHttpClient\s*\(\s*\)/g);
    for (const m of httpClientMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      pushFinding({
        ruleId: 'OPS-RES-001',
        line: m.line,
        column: m.column,
        severity: 'medium',
        subcategory: 'missing-timeout',
        title: 'Java HttpClient.newHttpClient() Without Connect Timeout',
        message:
          'HttpClient.newHttpClient() defaults to an infinite connect timeout; use HttpClient.newBuilder().connectTimeout(...) instead.',
        cwe: ['CWE-400', 'CWE-1088'],
        fixDescription:
          'Use HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build().',
      });
    }
  }

  if (language === 'php') {
    const laravelHttpMatches = matchPattern(
      content,
      /\bHttp::(?:get|post|put|delete)\s*\(/g,
    );
    for (const m of laravelHttpMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const win =
        getPrecedingWindow(lines, m.line, 3) + '\n' + getForwardWindow(lines, m.line, 3);
      if (/->timeout\s*\(/.test(win)) continue;
      pushFinding({
        ruleId: 'OPS-RES-001',
        line: m.line,
        column: m.column,
        severity: 'medium',
        subcategory: 'missing-timeout',
        title: 'Laravel Http Client Call Without Timeout',
        message:
          'Http::get/post without ->timeout() may block PHP-FPM workers until upstream disconnects.',
        cwe: ['CWE-400', 'CWE-1088'],
        fixDescription: 'Chain Http::timeout(5)->get(...) before sending the request.',
      });
    }

    if (!/\bCURLOPT_TIMEOUT(?:_MS)?\b/.test(content)) {
      const curlMatches = matchPattern(content, /\bcurl_exec\s*\(/g);
      for (const m of curlMatches) {
        if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
        pushFinding({
          ruleId: 'OPS-RES-001',
          line: m.line,
          column: m.column,
          severity: 'medium',
          subcategory: 'missing-timeout',
          title: 'PHP curl_exec() Without CURLOPT_TIMEOUT',
          message:
            'curl_exec() called without setting CURLOPT_TIMEOUT / CURLOPT_TIMEOUT_MS, risking hung worker processes.',
          cwe: ['CWE-400', 'CWE-1088'],
          fixDescription: 'Configure CURLOPT_CONNECTTIMEOUT and CURLOPT_TIMEOUT with curl_setopt.',
        });
      }
    }
  }

  // ── OPS-RES-002: Unbounded Retry Loop Without Max Attempts ───────────────
  const infiniteLoopMatches = matchPattern(
    content,
    /(?:\bwhile\s*\(\s*true\s*\)|\bwhile\s+True\s*:|\bfor\s*\{\s*$)/g,
  );
  for (const m of infiniteLoopMatches) {
    if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
    const loopBody = getForwardWindow(lines, m.line, 15);
    if (!RETRY_IO_CALL_RE.test(loopBody)) continue;
    if (RETRY_BOUND_RE.test(loopBody)) continue;
    pushFinding({
      ruleId: 'OPS-RES-002',
      line: m.line,
      column: m.column,
      severity: 'high',
      subcategory: 'unbounded-retry',
      title: 'Unbounded Retry Loop Around I/O Operation',
      message:
        'Infinite loop performs network or database I/O without a maximum retry attempt cap or context cancellation check, risking retry storms and resource exhaustion.',
      cwe: ['CWE-835', 'CWE-400'],
      fixDescription:
        'Enforce a finite maxRetries bound, exponential backoff with jitter, and cancellation checks.',
    });
  }

  // ── OPS-RES-003: Unsafe Database / Connection Pool Configuration ─────────
  const unsafePoolMatches = matchPattern(
    content,
    /(?:connectionLimit\s*:\s*0\b|\bmax\s*:\s*(?:0|Infinity)\b|max_overflow\s*=\s*-1\b|SetMaxOpenConns\s*\(\s*0\s*\)|maximumPoolSize\s*=\s*0\b|acquireTimeoutMillis\s*:\s*0\b)/g,
  );
  for (const m of unsafePoolMatches) {
    if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
    pushFinding({
      ruleId: 'OPS-RES-003',
      line: m.line,
      column: m.column,
      severity: 'medium',
      subcategory: 'unsafe-pool-config',
      title: 'Unsafe Database Connection Pool Limit',
      message:
        'Connection pool configured with unlimited connections or zero acquire timeout can exhaust database connections or hang callers under load.',
      cwe: ['CWE-770'],
      fixDescription:
        'Set explicit finite pool limits (e.g., max: 20, SetMaxOpenConns(25), acquireTimeoutMillis: 10000).',
    });
  }

  return findings;
}
