import type { Finding, Severity } from '../../../types/finding.js';
import type { ScanFileContext } from '../../../types/scanner.js';
import { createFinding, extractSnippet, matchPattern } from '../../base-scanner.js';
import {
  getForwardWindow,
  getParenCallWindow,
  getPrecedingWindow,
  getStatementWindow,
  isFrontendPath,
  isTestOrScriptPath,
  shouldSkipMatch,
} from './shared.js';

const EXTERNAL_IO_IN_TX_RE =
  /\b(?:fetch\s*\(|axios(?:\s*\.\s*(?:get|post|put|delete|patch|request))?\s*\(|requests\s*\.\s*(?:get|post|put|delete|patch|request)\s*\(|httpx\s*\.\s*(?:get|post|put|delete|patch|AsyncClient|Client)\b|urllib\.request\b|http\.(?:Get|Post|Do)\s*\(|(?:time\.)?[sS]leep\s*\(|Thread\.sleep\s*\(|usleep\s*\(|setTimeout\s*\(|sendMail\s*\(|generateContent\s*\(|(?:completions|messages|responses)\.create\s*\()/;

const ROLLBACK_RE = /\bROLLBACK\b|\.\s*(?:rollback|rollBack|Rollback)\s*\(|->\s*rollBack\s*\(/i;

const LOCK_TIMEOUT_GUARD_RE =
  /\b(?:NOWAIT|SKIP\s+LOCKED|lock_timeout|statement_timeout|innodb_lock_wait_timeout|SET\s+LOCAL\s+lock_timeout|LOCK_TIMEOUT)\b/i;

const POOL_BOUND_OR_TIMEOUT_RE =
  /\b(?:max|maxPoolSize|connectionLimit|pool_size|max_size|max_overflow|MaxOpenConns|connectionTimeoutMillis|acquireTimeout(?:Millis)?|connectTimeout|idleTimeoutMillis|pool_timeout|statement_timeout|timeout)\b/i;

/**
 * Analyze code for database connection pinning, lock contention, and transaction safety issues:
 * - OPS-DB-001: External network / sleep I/O inside a DB transaction
 * - OPS-DB-002: Manual DB transaction missing rollback handling
 * - OPS-DB-003: Blocking DB locks (FOR UPDATE without NOWAIT/SKIP LOCKED, LOCK TABLES, unbounded pools)
 * - OPS-DB-004: Dedicated / keep-alive DB connection held without close or pool
 */
export function analyzeDbOps(context: ScanFileContext): Finding[] {
  const findings: Finding[] = [];
  const { content, filePath, language } = context;

  if (content.length < 10 || isTestOrScriptPath(filePath) || isFrontendPath(filePath)) {
    return findings;
  }

  const lines = content.split('\n');
  const flaggedKeys = new Set<string>();

  const pushFinding = (opts: {
    ruleId: string;
    line: number;
    column: number;
    severity: Severity;
    confidence?: 'high' | 'medium' | 'low';
    subcategory: string;
    title: string;
    message: string;
    cwe: string[];
    fixDescription: string;
  }) => {
    const key = `${opts.ruleId}:${opts.line}`;
    if (flaggedKeys.has(key)) return;
    flaggedKeys.add(key);

    findings.push(
      createFinding({
        ruleId: opts.ruleId,
        scanner: 'ops',
        severity: opts.severity,
        confidence: opts.confidence ?? 'high',
        category: 'db-operations',
        subcategory: opts.subcategory,
        title: opts.title,
        message: opts.message,
        filePath,
        lineNumber: opts.line,
        column: opts.column,
        snippet: extractSnippet(content, opts.line),
        cwe: opts.cwe,
        owasp: ['A04:2021', 'API4:2023'],
        fix: {
          description: opts.fixDescription,
          references: [
            'https://cwe.mitre.org/data/definitions/667.html',
            'https://cwe.mitre.org/data/definitions/404.html',
          ],
        },
        tags: ['ops', 'database', opts.subcategory],
      }),
    );
  };

  // ── OPS-DB-001: External I/O or Sleep Inside DB Transaction ──────────────
  const txCallbackMatches = matchPattern(
    content,
    /(?:\.\s*(?:\$?transaction|inTransaction)\s*\(|\bwith(?:[A-Z]\w*)?(?:Transaction|Db|UserContext|WorkspaceContext|SystemContext)\s*\()/g,
  );
  for (const m of txCallbackMatches) {
    if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
    const txWin = getParenCallWindow(lines, m.line, 60);
    if (!/(?:=>|\bfunction\b)/.test(txWin)) continue;
    if (EXTERNAL_IO_IN_TX_RE.test(txWin)) {
      pushFinding({
        ruleId: 'OPS-DB-001',
        line: m.line,
        column: m.column,
        severity: 'high',
        subcategory: 'io-in-transaction',
        title: 'External Network or Blocking I/O Inside DB Transaction',
        message:
          'Slow external HTTP requests or sleep calls execute inside an open database transaction, holding row locks and pinning a pool connection for the full network duration.',
        cwe: ['CWE-667', 'CWE-400'],
        fixDescription:
          'Perform HTTP calls, webhooks, emails, and sleeps outside the database transaction (e.g., before starting the transaction or via an outbox/queue after COMMIT).',
      });
    }
  }

  // Python Django / SQLAlchemy context-manager transactions
  if (language === 'python') {
    const pyTxMatches = matchPattern(
      content,
      /\b(?:with|async\s+with)\s+[^\n]*(?:transaction\.atomic|session\.begin|conn\.begin)\s*\(/g,
    );
    for (const m of pyTxMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const baseIndent = m.lineContent.search(/\S/);
      const bodyLines: string[] = [];
      for (let i = m.line; i < Math.min(lines.length, m.line + 50); i++) {
        const line = lines[i];
        if (line.trim() === '' || line.trim().startsWith('#')) {
          bodyLines.push(line);
          continue;
        }
        if (line.search(/\S/) <= baseIndent) break;
        bodyLines.push(line);
      }
      if (EXTERNAL_IO_IN_TX_RE.test(bodyLines.join('\n'))) {
        pushFinding({
          ruleId: 'OPS-DB-001',
          line: m.line,
          column: m.column,
          severity: 'high',
          subcategory: 'io-in-transaction',
          title: 'External Network or Blocking I/O Inside DB Transaction',
          message:
            'External network or sleep I/O occurs inside a database transaction block, prolonging lock contention and exhausting DB connections under load.',
          cwe: ['CWE-667', 'CWE-400'],
          fixDescription:
            'Move HTTP requests and sleeps outside the transaction context manager (commit first, then trigger external side effects).',
        });
      }
    }
  }

  // Manual BEGIN ... COMMIT transactions across languages
  const manualBeginMatches = matchPattern(
    content,
    /(?:\.(?:query|execute|exec)\s*\(\s*[`"']\s*(?:BEGIN(?:\s+TRANSACTION)?|START\s+TRANSACTION)\s*[`"']|\.(?:beginTransaction|begin_transaction|BeginTx|Begin|startTransaction|StartTransaction)\s*\()/g,
  );
  for (const m of manualBeginMatches) {
    if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
    // Skip managed context managers like `with conn.begin():`
    if (/^\s*(?:async\s+)?(?:with|using)\b/.test(m.lineContent)) continue;

    // Slice forward up to COMMIT/ROLLBACK or 40 lines for OPS-DB-001 check
    const rawForward = getForwardWindow(lines, m.line, 40);
    const commitIdx = rawForward.search(/\bCOMMIT\b|\.\s*(?:commit|Commit)\s*\(|->\s*commit\s*\(/i);
    const txSegment = commitIdx >= 0 ? rawForward.slice(0, commitIdx) : rawForward;

    if (EXTERNAL_IO_IN_TX_RE.test(txSegment)) {
      pushFinding({
        ruleId: 'OPS-DB-001',
        line: m.line,
        column: m.column,
        severity: 'high',
        subcategory: 'io-in-transaction',
        title: 'External Network or Blocking I/O Inside DB Transaction',
        message:
          'External HTTP request or sleep call runs between BEGIN and COMMIT, keeping database locks and connections pinned while waiting on remote I/O.',
        cwe: ['CWE-667', 'CWE-400'],
        fixDescription:
          'Commit the database transaction before calling external APIs, or complete external fetches before issuing BEGIN.',
      });
    }

    // ── OPS-DB-002: Manual DB Transaction Missing Rollback Handling ────────
    if (!ROLLBACK_RE.test(rawForward)) {
      pushFinding({
        ruleId: 'OPS-DB-002',
        line: m.line,
        column: m.column,
        severity: 'high',
        subcategory: 'missing-rollback',
        title: 'Manual DB Transaction Missing Rollback Handler',
        message:
          'Explicit database transaction starts without a corresponding ROLLBACK / rollback() error handler; an exception can leave the connection locked in an aborted or idle-in-transaction state.',
        cwe: ['CWE-404', 'CWE-667'],
        fixDescription:
          'Wrap manual transactions in try/catch (or Go defer tx.Rollback()) and invoke ROLLBACK on error before releasing the connection, or use a callback/context-managed transaction helper.',
      });
    }
  }

  // Unmanaged ORM manual transaction variable (e.g. `const t = await sequelize.transaction()` without callback)
  const unmanagedOrmTxMatches = matchPattern(
    content,
    /\b(?:const|let|var)\s+[a-zA-Z_$][\w$]*\s*=\s*(?:await\s+)?[a-zA-Z_$][\w$.]*\.transaction\s*\(\s*\)/g,
  );
  for (const m of unmanagedOrmTxMatches) {
    if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
    const rawForward = getForwardWindow(lines, m.line, 40);
    if (!ROLLBACK_RE.test(rawForward)) {
      pushFinding({
        ruleId: 'OPS-DB-002',
        line: m.line,
        column: m.column,
        severity: 'high',
        subcategory: 'missing-rollback',
        title: 'Unmanaged ORM Transaction Missing Rollback Handler',
        message:
          'Unmanaged transaction handle created without a rollback() call in catch/error handling; failed requests can leak open transactions and hold locks.',
        cwe: ['CWE-404', 'CWE-667'],
        fixDescription:
          'Call rollback() inside a catch block (and release resources in finally), or pass a callback to .transaction(async (t) => ...).',
      });
    }
  }

  // ── OPS-DB-003: Blocking DB Locks & Unbounded Pool Config ────────────────
  const forUpdateMatches = matchPattern(
    content,
    /\bFOR\s+(?:UPDATE|NO\s+KEY\s+UPDATE|SHARE)\b/gi,
  );
  for (const m of forUpdateMatches) {
    if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
    const preWin = getPrecedingWindow(lines, m.line, 6);
    if (!/\bSELECT\b/i.test(preWin)) continue;
    const lockWin = `${getPrecedingWindow(lines, m.line, 8)}\n${m.lineContent}\n${getForwardWindow(lines, m.line, 4)}`;
    if (LOCK_TIMEOUT_GUARD_RE.test(lockWin)) continue;

    pushFinding({
      ruleId: 'OPS-DB-003',
      line: m.line,
      column: m.column,
      severity: 'medium',
      confidence: 'medium',
      subcategory: 'blocking-db-lock',
      title: 'Blocking Row Lock Without NOWAIT, SKIP LOCKED, or Lock Timeout',
      message:
        'SELECT ... FOR UPDATE acquires blocking row locks without NOWAIT, SKIP LOCKED, or a lock_timeout guard, risking cascading lock waits and connection pool exhaustion.',
      cwe: ['CWE-667', 'CWE-770'],
      fixDescription:
        'Add NOWAIT or SKIP LOCKED to fail fast or skip contended rows, and set a bounded lock_timeout / statement_timeout on the session.',
    });
  }

  const tableLockMatches = matchPattern(
    content,
    /\b(?:LOCK\s+TABLES\b|LOCK\s+TABLE\b[^\n;]*\bEXCLUSIVE\s+MODE\b)/gi,
  );
  for (const m of tableLockMatches) {
    if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
    pushFinding({
      ruleId: 'OPS-DB-003',
      line: m.line,
      column: m.column,
      severity: 'medium',
      subcategory: 'blocking-db-lock',
      title: 'Explicit Table-Level Lock Contention Risk',
      message:
        'Table-wide exclusive locking blocks concurrent reads/writes across the table and can stall all worker connections.',
      cwe: ['CWE-667', 'CWE-770'],
      fixDescription:
        'Avoid table-level locks in application code; use optimistic locking (version columns), atomic UPDATE statements, or bounded row locks.',
    });
  }

  // Explicit DB pool config object missing BOTH size limit and timeout settings
  const poolConfigMatches = matchPattern(
    content,
    /(?:\bnew\s+(?:pg\.)?Pool|\bmysql2?(?:\.promise)?\.createPool|\bcreate_engine|\basyncpg\.create_pool)\s*\(\s*(?!\s*\))/g,
  );
  for (const m of poolConfigMatches) {
    if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
    const callWin = getParenCallWindow(lines, m.line, 12);
    // Require inline options/kwargs configuration (skip bare single-DSN positional create_engine(DATABASE_URL))
    if (!/[:=]/.test(callWin)) continue;
    if (!POOL_BOUND_OR_TIMEOUT_RE.test(callWin)) {
      pushFinding({
        ruleId: 'OPS-DB-003',
        line: m.line,
        column: m.column,
        severity: 'medium',
        confidence: 'medium',
        subcategory: 'blocking-db-lock',
        title: 'Database Pool Configured Without Size Limit or Timeout',
        message:
          'Database pool configuration specifies connection options without explicit max pool size or connection/acquire timeout, risking connection exhaustion or indefinite request hangs.',
        cwe: ['CWE-667', 'CWE-770'],
        fixDescription:
          'Explicitly configure max pool size (e.g., max / pool_size) and connection/acquire/statement timeouts on the pool.',
      });
    }
  }

  // ── OPS-DB-004: Dedicated / Keep-Alive DB Connection Held Without Close ──
  const usesPgModule =
    language === 'javascript' || language === 'typescript'
      ? /\bfrom\s+['"]pg['"]|\brequire\s*\(\s*['"]pg['"]\s*\)/.test(content)
      : false;

  if (usesPgModule) {
    const pgClientMatches = matchPattern(content, /\bnew\s+(?:pg\.)?Client\s*\(/g);
    for (const m of pgClientMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const forwardWin = getForwardWindow(lines, m.line, 40);
      const isTopLevel = m.lineContent.search(/\S/) === 0;
      const hasFinallyEnd = /\bfinally\b[\s\S]*?\.\s*end\s*\(/.test(forwardWin);

      if (isTopLevel || !/\.\s*end\s*\(/.test(forwardWin) || (!hasFinallyEnd && /\.\s*connect\s*\(/.test(forwardWin))) {
        pushFinding({
          ruleId: 'OPS-DB-004',
          line: m.line,
          column: m.column,
          severity: 'high',
          subcategory: 'pinned-db-connection',
          title: 'Dedicated pg.Client Connection Held Without Pool or Guaranteed Close',
          message:
            'Using a dedicated pg.Client connection (especially persistent module-level or without finally { await client.end() }) pins a backend DB session/socket, causing lock retention and connection drops.',
          cwe: ['CWE-404', 'CWE-770'],
          fixDescription:
            'Use pg.Pool (with explicit max and timeouts) for shared server workloads, or wrap short-lived Client usage in try { await client.connect(); ... } finally { await client.end(); }.',
        });
      }
    }
  }

  if (language === 'python') {
    const pyDirectConnMatches = matchPattern(
      content,
      /\b(?:psycopg2|psycopg|pymysql|MySQLdb|mysql\.connector|asyncpg)\.connect\s*\(/g,
    );
    for (const m of pyDirectConnMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      // Safe if used via `with ...connect(...)` or `async with ...connect(...)`
      if (/^\s*(?:async\s+)?with\b/.test(m.lineContent)) continue;

      const forwardWin = getForwardWindow(lines, m.line, 40);
      const hasSafeClose =
        /\bfinally\s*:[\s\S]*?\.\s*close\s*\(/.test(forwardWin) ||
        /\bwith\s+closing\s*\(/.test(m.lineContent);
      if (!hasSafeClose) {
        pushFinding({
          ruleId: 'OPS-DB-004',
          line: m.line,
          column: m.column,
          severity: 'high',
          subcategory: 'pinned-db-connection',
          title: 'Dedicated Python DB Connection Held Without Context Manager or Finally Close',
          message:
            'Direct database .connect() opened without a with-context manager or finally: .close() block; exceptions or keep-alive references pin DB sessions and locks indefinitely.',
          cwe: ['CWE-404', 'CWE-770'],
          fixDescription:
            'Use a connection pool (e.g., psycopg_pool, asyncpg.create_pool, SQLAlchemy QueuePool) or wrap direct connections in `with driver.connect(...) as conn:` / `try ... finally: conn.close()`.',
        });
      }
    }
  }

  if (language === 'go') {
    const goConnMatches = matchPattern(content, /\.\s*Conn\s*\(/g);
    for (const m of goConnMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const stmtWin = getStatementWindow(lines, m.line, 4);
      if (!/(?:context\.|ctx\b)/.test(stmtWin)) continue;
      const forwardWin = getForwardWindow(lines, m.line, 20);
      if (!/\bdefer\s+[a-zA-Z_]\w*\.Close\s*\(/.test(forwardWin)) {
        pushFinding({
          ruleId: 'OPS-DB-004',
          line: m.line,
          column: m.column,
          severity: 'high',
          subcategory: 'pinned-db-connection',
          title: 'Pinned Go *sql.Conn Missing defer Close()',
          message:
            'Pinned database connection acquired via db.Conn(ctx) lacks `defer conn.Close()`, leaking an exclusive connection from the SQL pool on early returns or panics.',
          cwe: ['CWE-404', 'CWE-770'],
          fixDescription:
            'Immediately call `defer conn.Close()` right after checking err from `db.Conn(ctx)`.',
        });
      }
    }
  }

  return findings;
}
