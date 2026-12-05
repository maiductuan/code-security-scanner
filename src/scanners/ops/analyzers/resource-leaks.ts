import type { Finding } from '../../../types/finding.js';
import type { ScanFileContext } from '../../../types/scanner.js';
import { createFinding, extractSnippet, matchPattern } from '../../base-scanner.js';
import {
  getEnclosingScopeInfo,
  getForwardWindow,
  isTestOrScriptPath,
  shouldSkipMatch,
} from './shared.js';

/**
 * Analyze code for resource and connection leaks:
 * - OPS-LEAK-001: Unclosed HTTP response, DB connection, or file handle
 * - OPS-LEAK-002: Uncleaned timer or event listener inside request/effect scope
 * - OPS-LEAK-003: New DB/cache client instantiated per request
 */
export function analyzeResourceLeaks(context: ScanFileContext): Finding[] {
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
        category: 'resource-leaks',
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
          references: ['https://cwe.mitre.org/data/definitions/404.html'],
        },
        tags: ['ops', 'resource-leak', opts.subcategory],
      }),
    );
  };

  // ── OPS-LEAK-001: Unclosed Resources ─────────────────────────────────────
  if (language === 'go') {
    const goHandleMatches = matchPattern(
      content,
      /\b([a-zA-Z_]\w*)\s*,\s*[a-zA-Z_]\w*\s*:=\s*(?:http\.(?:Get|Post|Do)|[\w.]+\.Do|[\w.]+\.Query(?:Context)?|os\.Open)\s*\(/g,
    );
    for (const m of goHandleMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const varMatch = m.match.match(/^([a-zA-Z_]\w*)\s*,/);
      if (!varMatch) continue;
      const varName = varMatch[1];
      const forward = getForwardWindow(lines, m.line, 20)
        .split('\n')
        .filter(l => !l.trimStart().startsWith('//'))
        .join('\n');
      const closeRe = new RegExp(`\\b${varName}(?:\\.Body)?\\.Close\\s*\\(\\s*\\)`);
      if (closeRe.test(forward)) continue;
      pushFinding({
        ruleId: 'OPS-LEAK-001',
        line: m.line,
        column: m.column,
        severity: 'high',
        subcategory: 'unclosed-resource',
        title: 'Unclosed HTTP Response / DB Rows / File Handle in Go',
        message: `Handle '${varName}' is opened without a corresponding 'defer ${varName}${/\.Do|http\./.test(m.match) ? '.Body' : ''}.Close()', leaking file descriptors and sockets.`,
        cwe: ['CWE-404', 'CWE-772'],
        fixDescription: `Immediately add 'defer ${varName}.Body.Close()' (or 'defer ${varName}.Close()') after checking err != nil.`,
      });
    }
  }

  if (language === 'javascript' || language === 'typescript') {
    const poolConnMatches = matchPattern(
      content,
      /\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*await\s+[\w$.]*(?:pool|db)\.(?:connect|getConnection)\s*\(/g,
    );
    for (const m of poolConnMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const varMatch = m.match.match(/(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=/);
      if (!varMatch) continue;
      const varName = varMatch[1].replace(/\$/g, '\\$');
      const forward = getForwardWindow(lines, m.line, 30);
      const releaseRe = new RegExp(`\\b${varName}\\.(?:release|end|close)\\s*\\(`);
      if (releaseRe.test(forward) && /\bfinally\b/.test(forward)) continue;
      if (releaseRe.test(forward)) continue;
      pushFinding({
        ruleId: 'OPS-LEAK-001',
        line: m.line,
        column: m.column,
        severity: 'high',
        subcategory: 'unclosed-resource',
        title: 'Database Pool Connection Not Released',
        message: `Connection '${varMatch[1]}' acquired from pool without a corresponding .release() in a finally block, risking pool exhaustion.`,
        cwe: ['CWE-404', 'CWE-772'],
        fixDescription: `Wrap usage in try { ... } finally { ${varMatch[1]}.release(); }.`,
      });
    }
  }

  if (language === 'python') {
    const pyOpenMatches = matchPattern(content, /^\s*([a-zA-Z_]\w*)\s*=\s*open\s*\(/g);
    for (const m of pyOpenMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      if (/\bwith\s+open\s*\(/.test(m.lineContent)) continue;
      const varMatch = m.match.match(/([a-zA-Z_]\w*)\s*=/);
      if (!varMatch) continue;
      const varName = varMatch[1];
      const forward = getForwardWindow(lines, m.line, 25);
      const closeRe = new RegExp(`\\b${varName}\\.close\\s*\\(`);
      if (closeRe.test(forward)) continue;
      pushFinding({
        ruleId: 'OPS-LEAK-001',
        line: m.line,
        column: m.column,
        severity: 'high',
        subcategory: 'unclosed-resource',
        title: 'Unclosed File Handle in Python',
        message: `File '${varName}' opened without a 'with open(...)' context manager or .close(), risking file descriptor exhaustion.`,
        cwe: ['CWE-404', 'CWE-772'],
        fixDescription: "Use 'with open(...) as f:' so the file descriptor is always closed automatically.",
      });
    }
  }

  if (language === 'java' || language === 'kotlin') {
    const javaIoMatches = matchPattern(
      content,
      /\bnew\s+(?:FileInputStream|FileOutputStream|Socket|Jedis)\s*\(/g,
    );
    for (const m of javaIoMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      if (/\btry\s*\(/.test(m.lineContent)) continue;
      const forward = getForwardWindow(lines, m.line, 25);
      if (/\.close\s*\(/.test(forward)) continue;
      pushFinding({
        ruleId: 'OPS-LEAK-001',
        line: m.line,
        column: m.column,
        severity: 'high',
        subcategory: 'unclosed-resource',
        title: 'Unclosed Java I/O or Network Resource',
        message:
          'Stream, socket, or Redis connection instantiated outside try-with-resources without a visible .close() call.',
        cwe: ['CWE-404', 'CWE-772'],
        fixDescription: 'Use Java try-with-resources (try (var res = new ...)) or close in a finally block.',
      });
    }
  }

  // ── OPS-LEAK-002: Uncleaned Timer or Event Listener ──────────────────────
  if (language === 'javascript' || language === 'typescript') {
    if (!/\bclearInterval\s*\(/.test(content)) {
      const intervalMatches = matchPattern(content, /\bsetInterval\s*\(/g);
      for (const m of intervalMatches) {
        if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
        const { insideRoute } = getEnclosingScopeInfo(lines, m.line, 35);
        const precedingEffect = getForwardWindow(lines, Math.max(1, m.line - 12), 13);
        const insideEffect = /\buseEffect\s*\(/.test(precedingEffect);
        if (!insideRoute && !insideEffect) continue;
        pushFinding({
          ruleId: 'OPS-LEAK-002',
          line: m.line,
          column: m.column,
          severity: 'medium',
          subcategory: 'timer-listener-leak',
          title: 'Uncleaned setInterval Timer in Handler or Effect',
          message:
            'setInterval() created inside a request handler or useEffect() without any clearInterval() cleanup, causing progressive memory and CPU leaks.',
          cwe: ['CWE-401', 'CWE-772'],
          confidence: 'medium',
          fixDescription:
            'Store the timer handle and call clearInterval(id) on cleanup/response finish.',
        });
      }
    }

    if (!/\.(?:off|removeListener|removeAllListeners)\s*\(/.test(content)) {
      const listenerMatches = matchPattern(
        content,
        /\b(?:process|emitter|eventBus|socket)\s*\.\s*(?:on|addListener)\s*\(/g,
      );
      for (const m of listenerMatches) {
        if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
        const { insideRoute } = getEnclosingScopeInfo(lines, m.line, 35);
        if (!insideRoute) continue;
        pushFinding({
          ruleId: 'OPS-LEAK-002',
          line: m.line,
          column: m.column,
          severity: 'medium',
          subcategory: 'timer-listener-leak',
          title: 'Uncleaned Event Listener Inside Request Handler',
          message:
            'Event listener registered inside a request handler without off/removeListener cleanup, risking MaxListenersExceededWarning and memory leaks.',
          cwe: ['CWE-401', 'CWE-772'],
          confidence: 'medium',
          fixDescription:
            'Register shared listeners once at startup or remove them in a cleanup/finish handler.',
        });
      }
    }
  }

  // ── OPS-LEAK-003: New DB / Cache Client Created Per Request ──────────────
  const clientCreationMatches = matchPattern(
    content,
    /(?:\bnew\s+(?:PrismaClient|Pool|MongoClient|Redis|ioredis)\s*\(|\b(?:mysql|mysql2)\.create(?:Connection|Pool)\s*\(|\bmongoose\.connect\s*\(|\bsqlalchemy\.create_engine\s*\()/g,
  );
  for (const m of clientCreationMatches) {
    if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
    const { insideRoute } = getEnclosingScopeInfo(lines, m.line, 35);
    if (!insideRoute) continue;
    pushFinding({
      ruleId: 'OPS-LEAK-003',
      line: m.line,
      column: m.column,
      severity: 'high',
      subcategory: 'per-request-db-client',
      title: 'Database or Cache Client Created Per Request',
      message:
        'Instantiating a new DB pool/client or Redis client inside a request handler leaks connections and exhausts database connection limits under load.',
      cwe: ['CWE-770', 'CWE-404'],
      fixDescription:
        'Move client/pool initialization to module scope and reuse a single shared instance across requests.',
    });
  }

  return findings;
}
