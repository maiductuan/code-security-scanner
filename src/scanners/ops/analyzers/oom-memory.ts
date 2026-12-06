import type { Finding, Severity } from '../../../types/finding.js';
import type { ScanFileContext } from '../../../types/scanner.js';
import { createFinding, extractSnippet, matchPattern } from '../../base-scanner.js';
import {
  getForwardWindow,
  getParenCallWindow,
  getPrecedingWindow,
  getStatementWindow,
  isTestOrScriptPath,
  shouldSkipMatch,
} from './shared.js';

const PAGINATION_OR_BOUND_RE =
  /\b(?:limit|take|skip|offset|paginate|simplePaginate|cursorPaginate|pageable|PageRequest|pageSize|perPage|per_page|chunk|chunkById|batch|batchSize|FindInBatches|find_each|in_batches|yield_per|stream|setMaxResults|Paginator|paginate_queryset|findOne|findUnique|findFirst|findById|FirstOrDefault|SingleOrDefault|fetchone|aggregate|ROWNUM)\b|\bcursor\s*:|\.(?:cursor|first|lazy|iterator|count|exists|delete|update)\s*\(|\bFETCH\s+(?:FIRST|NEXT)\b|\bTOP\s+\d+\b|\[[^\]]*:[^\]]*\]/i;

const SINGLE_RECORD_SQL_WHERE_RE =
  /\bWHERE\b[\s\S]{0,120}?\b(?:[a-zA-Z_]\w*\.)?(?:id|uuid|guid|slug|email|username|user_id|code|token|key|_id)\b\s*=\s*/i;

const SQL_AGGREGATE_RE =
  /\bSELECT\s+(?:DISTINCT\s+)?(?:COUNT|SUM|AVG|MIN|MAX)\s*\(|\b(?:COUNT|SUM|AVG|MIN|MAX)\s*\([^)]*\)[\s\S]{0,1200}?\bGROUP\s+BY\b/i;
const SQL_EXISTS_CHECK_RE = /\bSELECT\s+1\s+FROM\b[\s\S]{0,200}?\bWHERE\b[\s\S]{0,120}?=/i;
const SQL_LIMIT_RE = /\b(?:LIMIT|ROWNUM)\b|\bFETCH\s+(?:FIRST|NEXT)\b|\bTOP\s+\d+\b/i;
const SQL_SYSTEM_CATALOG_RE =
  /\b(?:USER_SDO_GEOM_METADATA|information_schema|pg_catalog|pg_tables|pg_class|pg_namespace|sqlite_master|geometry_columns|spatial_ref_sys|sys\.tables|ALL_TABLES|USER_TABLES)\b/i;
const BOUNDED_USER_SCOPED_MODELS_RE =
  /\.(?:teamUser|backupCode|twoFactor(?:BackupCode)?|session|passkey|apiKey|device|role|permission|preference|setting)\.(?:findMany|findAll)\s*\(/i;

/**
 * Extract the SQL query body from the first SELECT string/template literal inside a call window.
 */
function extractSqlBody(stmtWin: string): string {
  for (let i = 0; i < stmtWin.length; i++) {
    const ch = stmtWin[i];
    if (ch !== '`' && ch !== '"' && ch !== "'") continue;
    const isTriple = (ch === '"' || ch === "'") && stmtWin.slice(i, i + 3) === ch.repeat(3);
    const delim = isTriple ? ch.repeat(3) : ch;
    let j = i + delim.length;
    while (j < stmtWin.length) {
      if (stmtWin[j] === '\\' && j + 1 < stmtWin.length) {
        j += 2;
        continue;
      }
      if (isTriple ? stmtWin.startsWith(delim, j) : stmtWin[j] === ch) {
        const body = stmtWin.slice(i + delim.length, j);
        if (/^\s*SELECT\b/i.test(body)) return body;
        i = j + delim.length - 1;
        break;
      }
      j++;
    }
    if (j >= stmtWin.length) {
      const body = stmtWin.slice(i + delim.length);
      if (/^\s*SELECT\b/i.test(body)) return body;
      break;
    }
  }
  return stmtWin;
}

/**
 * Replace parenthesized SQL subqueries `(SELECT ...)` with `()` so inner
 * `COUNT(*)` / `LIMIT 1` clauses inside scalar subqueries or LATERAL joins do
 * not hide an unbounded outer `SELECT`.
 */
function stripSubqueries(sql: string): string {
  let out = '';
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    if (ch === "'") {
      out += ch;
      i++;
      while (i < sql.length) {
        out += sql[i];
        if (sql[i] === '\\' && i + 1 < sql.length) {
          i++;
          out += sql[i];
          i++;
          continue;
        }
        if (sql[i] === "'") {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    if (ch === '(' && /^\s*SELECT\b/i.test(sql.slice(i + 1, i + 32))) {
      let depth = 1;
      i++;
      while (i < sql.length && depth > 0) {
        if (sql[i] === "'") {
          i++;
          while (i < sql.length) {
            if (sql[i] === '\\' && i + 1 < sql.length) {
              i += 2;
              continue;
            }
            if (sql[i] === "'") {
              i++;
              break;
            }
            i++;
          }
          continue;
        }
        if (sql[i] === '(') depth++;
        else if (sql[i] === ')') depth--;
        i++;
      }
      out += '()';
      continue;
    }

    out += ch;
    i++;
  }
  return out;
}

const NON_MODEL_PHP_FACADES = new Set([
  'Request', 'Input', 'Config', 'Cache', 'Session', 'Cookie', 'Route', 'View',
  'Validator', 'Arr', 'Str', 'Collection', 'Carbon', 'File', 'Storage', 'Log',
  'Auth', 'Gate', 'Event', 'Queue', 'Mail', 'Notification', 'Broadcast', 'Bus',
  'Artisan', 'App', 'URL', 'Redirect', 'Response', 'Schema', 'Migration',
  'Seeder', 'Factory', 'TestCase', 'Rule', 'Http', 'Process', 'Context',
  'Number', 'Date', 'Lang', 'DB', 'Hash', 'Crypt', 'Exception', 'Throwable',
]);

const EVICTION_OR_CAP_RE =
  /\b(?:delete|clear|shift|splice|pop|slice|LRU|LRUCache|TTLCache|WeakMap|WeakSet|evict|expire|ttl|maxSize|max_size|maxsize|MAX_|Caffeine|CacheBuilder|OrderedDict|maxsize)\b/;

const CLIENT_LIMIT_SOURCE_RE =
  /\b(?:req\.query\.(?:limit|pageSize|perPage|per_page|take|size|count)|(?:searchParams|url\.searchParams)\.get\s*\(\s*['"](?:limit|pageSize|page_size|perPage|per_page|take|size|count)['"]\s*\)|Query\s*\([^)]*\)|request\.args\.get\s*\(\s*['"](?:limit|page_size|per_page|size)['"]|request\.GET\.get\s*\(\s*['"](?:limit|page_size|per_page|size)['"]|\$request->(?:input|query)\s*\(\s*['"](?:limit|per_page|page_size|size)['"]|@RequestParam[^)]*\b(?:size|limit|pageSize)\b)/;

const CLAMP_GUARD_RE =
  /\b(?:Math\.min|min\s*\(|clamp|MAX_LIMIT|MAX_PAGE|MAX_SIZE|\.max\s*\(|@Max|<=|>\s*(?:100|200|500|1000|MAX_)|le\s*=\s*\d+|lt\s*=\s*\d+)\b/i;

/**
 * Analyze code for OOM-kill risks and unbounded memory usage:
 * - OPS-OOM-001: Unbounded DB / ORM queries without pagination or limit
 * - OPS-OOM-002: Unbounded HTTP body / file buffering in memory
 * - OPS-OOM-003: Unbounded client-controlled pagination limit
 * - OPS-OOM-004: Unbounded in-memory cache / collection growth
 */
export function analyzeOomMemory(context: ScanFileContext): Finding[] {
  const findings: Finding[] = [];
  const { content, filePath, language } = context;

  if (content.length < 10 || isTestOrScriptPath(filePath)) {
    return findings;
  }

  const lines = content.split('\n');
  const flaggedLines = new Set<number>();

  const pushFinding = (opts: {
    ruleId: string;
    line: number;
    column: number;
    title: string;
    message: string;
    subcategory: string;
    cwe: string[];
    fixDescription: string;
    severity?: Severity;
    confidence?: 'high' | 'medium' | 'low';
  }) => {
    const key = `${opts.ruleId}:${opts.line}`;
    if (flaggedLines.has(opts.line) && opts.ruleId === 'OPS-OOM-001') return;
    if (opts.ruleId === 'OPS-OOM-001') flaggedLines.add(opts.line);
    void key;

    findings.push(
      createFinding({
        ruleId: opts.ruleId,
        scanner: 'ops',
        severity: opts.severity ?? 'high',
        confidence: opts.confidence ?? 'high',
        category: 'oom-memory',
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
          references: [
            'https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/',
          ],
        },
        tags: ['ops', 'oom-kill', opts.subcategory],
      }),
    );
  };

  // ── OPS-OOM-001: Unbounded Database / ORM Queries ────────────────────────
  if (language === 'javascript' || language === 'typescript') {
    // Prisma / Sequelize / TypeORM / Knex
    const jsOrmMatches = matchPattern(
      content,
      /(?:\.(?:findMany|findAll|getMany)\s*\(|\b(?:repository|repo|\w+Repository|\w+Repo)\s*\.\s*find\s*\(|(?:knex|db)\s*\(\s*['"][^'"]+['"]\s*\)\s*\.select\s*\()/g,
    );
    for (const m of jsOrmMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const stmtWin = getStatementWindow(lines, m.line, 12);
      if (PAGINATION_OR_BOUND_RE.test(stmtWin)) continue;
      if (
        BOUNDED_USER_SCOPED_MODELS_RE.test(m.lineContent) &&
        /\bwhere\s*:[\s\S]{0,120}?\b(?:userId|user_id|teamId|team_id)\b/.test(stmtWin)
      ) {
        continue;
      }
      pushFinding({
        ruleId: 'OPS-OOM-001',
        line: m.line,
        column: m.column,
        subcategory: 'unbounded-query',
        title: 'Unbounded ORM Query Without Pagination',
        message:
          'ORM query loads all matching rows into memory without pagination (take/limit/cursor), risking an OOM kill on large tables.',
        cwe: ['CWE-400', 'CWE-770'],
        fixDescription:
          'Add pagination (take/limit + skip/cursor) with a bounded maximum page size, or stream results in batches.',
      });
    }

    // Mongoose / MongoDB Model.find(...) — exclude Array.prototype.find(cb)
    const mongoMatches = matchPattern(
      content,
      /\b(?:[A-Z][a-zA-Z0-9_]*|model|collection)\s*\.\s*find\s*\(/g,
    );
    for (const m of mongoMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const afterOpen = m.lineContent.slice(m.column - 1 + m.match.length).trimStart();
      // Skip JS Array.find callbacks like Items.find(x => ...), Items.find(({ id }) => ...), or Collection.find(fn)
      if (/^(?:function\b|\(\s*[\{\[]|\(?[a-zA-Z_$][\w$]*\)?\s*=>|[a-zA-Z_$][\w$]*\s*\))/.test(afterOpen)) {
        continue;
      }
      const stmtWin = getStatementWindow(lines, m.line, 10);
      if (PAGINATION_OR_BOUND_RE.test(stmtWin)) continue;
      pushFinding({
        ruleId: 'OPS-OOM-001',
        line: m.line,
        column: m.column,
        subcategory: 'unbounded-query',
        title: 'Unbounded MongoDB/Mongoose Query Without Limit',
        message:
          'Model.find() executes without .limit(), .cursor(), or .batchSize(), which can exhaust server memory on large collections.',
        cwe: ['CWE-400', 'CWE-770'],
        fixDescription:
          'Chain .limit(pageSize).skip(offset), use cursor-based pagination, or stream via .cursor().',
      });
    }

    // Supabase JS / PostgREST unbounded .from(table).select(...) without .range()/.limit()/.single()
    const supabaseMatches = matchPattern(content, /\.from\s*\(\s*['"][^'"]+['"]\s*\)/g);
    for (const m of supabaseMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const stmtWin = getStatementWindow(lines, m.line, 8);
      if (!/\.select\s*\(/.test(stmtWin)) continue;
      if (
        /\.(?:range|limit|single|maybeSingle|csv)\s*\(/.test(stmtWin) ||
        /\bhead\s*:\s*true\b/.test(stmtWin) ||
        /\.eq\s*\(\s*['"](?:id|uuid|guid|slug|email|user_id|_id)['"]/.test(stmtWin)
      ) {
        continue;
      }
      pushFinding({
        ruleId: 'OPS-OOM-001',
        line: m.line,
        column: m.column,
        subcategory: 'unbounded-query',
        title: 'Unbounded Supabase Query Without Range or Limit',
        message:
          'Supabase .from().select() executes without .range(), .limit(), or .single(), which can load all matching rows into memory.',
        cwe: ['CWE-400', 'CWE-770'],
        fixDescription:
          'Chain .range(offset, offset + pageSize - 1) or .limit(pageSize), or use { head: true } for count-only queries.',
      });
    }
  }

  // Raw SQL SELECT ... FROM (single-line or multi-line) without LIMIT/single-record WHERE
  const rawSqlMatches = matchPattern(
    content,
    /(?:\b(?:query|execute|select|Query|createQuery|createNativeQuery)|DB\s*::\s*select)\s*(?:<[^>\n]+>\s*)?\(/gi,
  );
  for (const m of rawSqlMatches) {
    if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
    const stmtWin = getParenCallWindow(lines, m.line, 50);
    if (!/[`"'][\s\n]*SELECT\b[\s\S]{1,3000}?\bFROM\b/i.test(stmtWin)) continue;
    const outerSql = stripSubqueries(extractSqlBody(stmtWin));
    if (
      SQL_LIMIT_RE.test(outerSql) ||
      SQL_AGGREGATE_RE.test(outerSql) ||
      SQL_EXISTS_CHECK_RE.test(outerSql) ||
      SQL_SYSTEM_CATALOG_RE.test(outerSql) ||
      /\bFROM\s*\(\s*\$\{[^}]+\}\s*\)/i.test(outerSql) ||
      SINGLE_RECORD_SQL_WHERE_RE.test(outerSql) ||
      /\b(?:paginate|simplePaginate|cursorPaginate|FindInBatches|yield_per|setMaxResults)\b/i.test(stmtWin)
    ) {
      continue;
    }
    pushFinding({
      ruleId: 'OPS-OOM-001',
      line: m.line,
      column: m.column,
      subcategory: 'unbounded-query',
      title: 'Unbounded SQL SELECT Without LIMIT',
      message:
        'SQL SELECT query executes without LIMIT or a unique-key WHERE filter; loading an entire table into memory can cause an OOM kill.',
      cwe: ['CWE-400', 'CWE-770'],
      fixDescription:
        'Add LIMIT/OFFSET (or keyset pagination) to the SQL query or stream rows using a database cursor.',
    });
  }

  // Python: Django .objects.all(), SQLAlchemy .query(...).all() / .scalars().all(), DB-API fetchall()
  if (language === 'python') {
    const djangoMatches = matchPattern(content, /\.objects\.all\s*\(\s*\)/g);
    for (const m of djangoMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      // Skip DRF ViewSet class attribute `queryset = Model.objects.all()`
      if (/^\s*queryset\s*=/.test(m.lineContent)) continue;
      const forward = getStatementWindow(lines, m.line, 4);
      const enclosing = m.lineContent + '\n' + forward;
      if (PAGINATION_OR_BOUND_RE.test(enclosing)) continue;
      pushFinding({
        ruleId: 'OPS-OOM-001',
        line: m.line,
        column: m.column,
        subcategory: 'unbounded-query',
        title: 'Unbounded Django QuerySet.all() Without Pagination',
        message:
          'QuerySet.objects.all() loads every row into memory without pagination, slicing, or .iterator(), risking OOM kills.',
        cwe: ['CWE-400', 'CWE-770'],
        fixDescription:
          'Paginate with Django Paginator / DRF pagination, slice the QuerySet, or stream with .iterator(chunk_size=...).',
      });
    }

    const saMatches = matchPattern(content, /\.(?:query|scalars)\s*\([^)]*\)(?:\.[\w]+\([^)]*\))*\.all\s*\(\s*\)/g);
    for (const m of saMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const win = getPrecedingWindow(lines, m.line, 4) + '\n' + getForwardWindow(lines, m.line, 4);
      if (PAGINATION_OR_BOUND_RE.test(win)) continue;
      pushFinding({
        ruleId: 'OPS-OOM-001',
        line: m.line,
        column: m.column,
        subcategory: 'unbounded-query',
        title: 'Unbounded SQLAlchemy .all() Without Limit',
        message:
          'SQLAlchemy query calls .all() without .limit(), .slice(), or .yield_per(), loading the entire result set into memory.',
        cwe: ['CWE-400', 'CWE-770'],
        fixDescription:
          'Apply .limit(page_size).offset(offset) or stream rows with .yield_per(batch_size).',
      });
    }

    const fetchAllMatches = matchPattern(content, /\b\w+\.fetchall\s*\(\s*\)/g);
    for (const m of fetchAllMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const preceding = getPrecedingWindow(lines, m.line, 12);
      // Avoid double-flagging if rawSqlMatches already flagged cursor.execute("SELECT ...") above
      const executeLineOffset = preceding.split('\n').length;
      let alreadyFlaggedNearby = false;
      for (let ln = Math.max(1, m.line - executeLineOffset); ln <= m.line; ln++) {
        if (flaggedLines.has(ln)) {
          alreadyFlaggedNearby = true;
          break;
        }
      }
      if (alreadyFlaggedNearby) continue;
      if (/\bSELECT\b[\s\S]*\bFROM\b/i.test(preceding)) {
        if (
          !SQL_LIMIT_RE.test(preceding) &&
          !SQL_AGGREGATE_RE.test(preceding) &&
          !SINGLE_RECORD_SQL_WHERE_RE.test(preceding)
        ) {
          pushFinding({
            ruleId: 'OPS-OOM-001',
            line: m.line,
            column: m.column,
            subcategory: 'unbounded-query',
            title: 'Unbounded cursor.fetchall() Without LIMIT',
            message:
              'cursor.fetchall() loads all rows from an unpaginated SELECT query into memory at once, risking an OOM kill.',
            cwe: ['CWE-400', 'CWE-770'],
            fixDescription:
              'Add LIMIT/OFFSET to the SQL query or iterate in batches using cursor.fetchmany(size).',
          });
        }
      }
    }
  }

  // PHP (Laravel Eloquent / Query Builder)
  if (language === 'php') {
    const eloquentAllMatches = matchPattern(content, /\b([A-Z][a-zA-Z0-9_]*)::all\s*\(\s*\)/g);
    for (const m of eloquentAllMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const classMatch = m.match.match(/^([A-Z][a-zA-Z0-9_]*)::all/);
      if (classMatch && NON_MODEL_PHP_FACADES.has(classMatch[1])) continue;
      const forward = getStatementWindow(lines, m.line, 3);
      if (PAGINATION_OR_BOUND_RE.test(forward)) continue;
      pushFinding({
        ruleId: 'OPS-OOM-001',
        line: m.line,
        column: m.column,
        subcategory: 'unbounded-query',
        title: 'Unbounded Laravel Eloquent ::all() Query',
        message:
          'Calling Model::all() loads the entire database table into PHP memory; large tables will trigger memory_limit exhaustion or OOM kills.',
        cwe: ['CWE-400', 'CWE-770'],
        fixDescription:
          'Use Model::query()->paginate($perPage), ->cursorPaginate(), ->chunk(), or ->lazy() instead of ::all().',
      });
    }

    const laravelGetMatches = matchPattern(content, /\bDB::table\s*\([^)]+\)/g);
    for (const m of laravelGetMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const stmtWin = getStatementWindow(lines, m.line, 8);
      if (!/->get\s*\(\s*\)/.test(stmtWin)) continue;
      if (
        PAGINATION_OR_BOUND_RE.test(stmtWin) ||
        /->where\s*\(\s*['"](?:id|uuid|slug|email)['"]/i.test(stmtWin)
      ) {
        continue;
      }
      pushFinding({
        ruleId: 'OPS-OOM-001',
        line: m.line,
        column: m.column,
        subcategory: 'unbounded-query',
        title: 'Unbounded Laravel DB::table()->get() Query',
        message:
          'DB::table()->get() loads all rows without paginate(), limit(), take(), or chunk().',
        cwe: ['CWE-400', 'CWE-770'],
        fixDescription: 'Use ->paginate($perPage), ->limit($limit), or ->chunk($size, ...).',
      });
    }
  }

  // Java (Spring Data JPA / Hibernate)
  if (language === 'java' || language === 'kotlin') {
    const springMatches = matchPattern(content, /\b\w+Repository\s*\.\s*findAll\s*\(\s*\)/g);
    for (const m of springMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      pushFinding({
        ruleId: 'OPS-OOM-001',
        line: m.line,
        column: m.column,
        subcategory: 'unbounded-query',
        title: 'Unbounded Spring Data Repository.findAll() Without Pageable',
        message:
          'Calling repository.findAll() without a Pageable argument loads every table record into JVM heap, risking OutOfMemoryError.',
        cwe: ['CWE-400', 'CWE-770'],
        fixDescription:
          'Pass a Pageable / PageRequest.of(page, size) parameter with a bounded page size.',
      });
    }

    const jpaMatches = matchPattern(content, /\.createQuery\s*\(/g);
    for (const m of jpaMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const stmtWin = getStatementWindow(lines, m.line, 6);
      if (!/\.getResultList\s*\(\s*\)/.test(stmtWin)) continue;
      if (PAGINATION_OR_BOUND_RE.test(stmtWin) || SINGLE_RECORD_SQL_WHERE_RE.test(stmtWin)) continue;
      pushFinding({
        ruleId: 'OPS-OOM-001',
        line: m.line,
        column: m.column,
        subcategory: 'unbounded-query',
        title: 'Unbounded JPA createQuery().getResultList() Without setMaxResults',
        message:
          'JPA query executes getResultList() without setMaxResults(), risking JVM OutOfMemoryError on large datasets.',
        cwe: ['CWE-400', 'CWE-770'],
        fixDescription: 'Set .setMaxResults(pageSize) and .setFirstResult(offset) on the Query.',
      });
    }
  }

  // Go (GORM)
  if (language === 'go') {
    const gormMatches = matchPattern(content, /\.Find\s*\(\s*&[a-zA-Z_]\w*\s*\)/g);
    for (const m of gormMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      // Walk backwards only across dot-chained lines so adjacent statements don't bleed together
      const chainLines: string[] = [m.lineContent];
      for (let idx = m.line - 2; idx >= Math.max(0, m.line - 8); idx--) {
        const prev = lines[idx];
        const next = lines[idx + 1];
        if (prev.trimEnd().endsWith('.') || next.trimStart().startsWith('.')) {
          chainLines.unshift(prev);
        } else {
          break;
        }
      }
      const chainWin = chainLines.join('\n');
      if (
        PAGINATION_OR_BOUND_RE.test(chainWin) ||
        /\.Where\s*\(\s*["'][^"']*\bid\b/i.test(chainWin)
      ) {
        continue;
      }
      pushFinding({
        ruleId: 'OPS-OOM-001',
        line: m.line,
        column: m.column,
        subcategory: 'unbounded-query',
        title: 'Unbounded GORM .Find() Query Without Limit',
        message:
          'GORM .Find(&slice) loads all matching rows into memory without .Limit(), .Scopes(), or .FindInBatches().',
        cwe: ['CWE-400', 'CWE-770'],
        fixDescription: 'Apply .Limit(limit).Offset(offset) or process via .FindInBatches().',
      });
    }
  }

  // Ruby (ActiveRecord)
  if (language === 'ruby') {
    const railsMatches = matchPattern(
      content,
      /(?:render\s+json:\s*[A-Z]\w*\.all\b|[A-Z]\w*\.all\.to_a\b)/g,
    );
    for (const m of railsMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const win = getForwardWindow(lines, m.line, 3);
      if (/\.(?:limit|page|paginate|find_each|in_batches)\b/.test(win)) continue;
      pushFinding({
        ruleId: 'OPS-OOM-001',
        line: m.line,
        column: m.column,
        subcategory: 'unbounded-query',
        title: 'Unbounded ActiveRecord .all Serialization',
        message:
          'Loading and rendering Model.all without .limit() or pagination can trigger worker OOM kills.',
        cwe: ['CWE-400', 'CWE-770'],
        fixDescription: 'Paginate with Kaminari/Pagy/will_paginate or apply .limit().',
      });
    }
  }

  // C# (Entity Framework Core)
  if (language === 'csharp') {
    const efMatches = matchPattern(
      content,
      /(?:_context|_db|dbContext|context)\.[A-Z]\w+(?:\.\w+\([^)]*\))*\.ToList(?:Async)?\s*\(\s*\)/g,
    );
    for (const m of efMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const win = getPrecedingWindow(lines, m.line, 4) + '\n' + m.lineContent;
      if (
        /\.(?:Take|Skip|FirstOrDefault|SingleOrDefault)\b/.test(win) ||
        /\.Where\s*\([^)]*\.\s*Id\s*==/i.test(win)
      ) {
        continue;
      }
      pushFinding({
        ruleId: 'OPS-OOM-001',
        line: m.line,
        column: m.column,
        subcategory: 'unbounded-query',
        title: 'Unbounded EF Core ToList() Without Take()',
        message:
          'EF Core query materializes an entire DbSet with ToList()/ToListAsync() without .Take() pagination.',
        cwe: ['CWE-400', 'CWE-770'],
        fixDescription: 'Apply .Skip((page - 1) * pageSize).Take(pageSize) before .ToListAsync().',
      });
    }
  }

  // ── OPS-OOM-002: Unbounded File / HTTP Body Buffering ────────────────────
  if (language === 'javascript' || language === 'typescript') {
    const multerMatches = matchPattern(content, /multer\s*\(\s*\{/g);
    for (const m of multerMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const win = getForwardWindow(lines, m.line, 10);
      if (/memoryStorage\s*\(\s*\)/.test(win) && !/\blimits\s*:|\bfileSize\s*:/.test(win)) {
        pushFinding({
          ruleId: 'OPS-OOM-002',
          line: m.line,
          column: m.column,
          subcategory: 'unbounded-buffer',
          title: 'Unbounded Multer memoryStorage() Upload',
          message:
            'multer({ storage: multer.memoryStorage() }) configured without limits.fileSize allows large uploads to exhaust Node.js heap.',
          cwe: ['CWE-400', 'CWE-789'],
          fixDescription:
            'Set limits: { fileSize: ... } on multer or stream uploads to disk/object storage.',
        });
      }
    }

    const bodyLimitMatches = matchPattern(
      content,
      /(?:express|bodyParser)\.(?:json|raw|text|urlencoded)\s*\(\s*\{[^}]*limit\s*:\s*['"](\d+)\s*(mb|gb)['"]/gi,
    );
    for (const m of bodyLimitMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const parsed = m.match.match(/(\d+)\s*(mb|gb)/i);
      if (!parsed) continue;
      const num = parseInt(parsed[1], 10);
      const unit = parsed[2].toLowerCase();
      if (unit === 'gb' || (unit === 'mb' && num >= 50)) {
        pushFinding({
          ruleId: 'OPS-OOM-002',
          line: m.line,
          column: m.column,
          subcategory: 'unbounded-buffer',
          title: 'Excessive HTTP Body Buffer Limit',
          message: `Body parser limit (${num}${unit}) buffers huge payloads in memory per concurrent request, risking OOM kills.`,
          cwe: ['CWE-400', 'CWE-789'],
          fixDescription:
            'Keep JSON/body parser limits small (e.g., 1mb-5mb) and stream large payloads.',
        });
      }
    }

    const dataEventMatches = matchPattern(content, /\breq\.on\s*\(\s*['"]data['"]/g);
    for (const m of dataEventMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const win = getForwardWindow(lines, m.line, 15);
      const accumulates = /(?:push\s*\(|Buffer\.concat|\+=)/.test(win);
      const hasCap = /(?:length\s*>|bytes\s*>|size\s*>|MAX_|destroy\s*\()/.test(win);
      if (accumulates && !hasCap) {
        pushFinding({
          ruleId: 'OPS-OOM-002',
          line: m.line,
          column: m.column,
          subcategory: 'unbounded-buffer',
          title: 'Unbounded Request Stream Buffering',
          message:
            'req.on("data") accumulates request chunks in memory without enforcing a maximum byte limit.',
          cwe: ['CWE-400', 'CWE-789'],
          fixDescription:
            'Track accumulated byte length and call req.destroy() when exceeding a safe maximum.',
        });
      }
    }
  }

  if (language === 'go') {
    const goReadAllMatches = matchPattern(
      content,
      /(?:io|ioutil)\.ReadAll\s*\(\s*(?:r|req|request|resp|response)\.Body\s*\)/g,
    );
    for (const m of goReadAllMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const preceding = getPrecedingWindow(lines, m.line, 15);
      if (/http\.MaxBytesReader|io\.LimitReader/.test(preceding)) continue;
      pushFinding({
        ruleId: 'OPS-OOM-002',
        line: m.line,
        column: m.column,
        subcategory: 'unbounded-buffer',
        title: 'Unbounded HTTP Body Read in Go',
        message:
          'io.ReadAll on HTTP Body without http.MaxBytesReader or io.LimitReader allows arbitrarily large payloads to trigger OOM kill.',
        cwe: ['CWE-400', 'CWE-789'],
        fixDescription:
          'Wrap the body with http.MaxBytesReader(w, r.Body, maxBytes) or io.LimitReader(resp.Body, maxBytes) before ReadAll.',
      });
    }
  }

  if (language === 'python') {
    const pyReadMatches = matchPattern(
      content,
      /(?:await\s+(?:file|upload|request)\.(?:read|body)\s*\(\s*\)|request\.get_data\s*\(\s*\))/g,
    );
    for (const m of pyReadMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const win = getPrecedingWindow(lines, m.line, 12) + '\n' + getForwardWindow(lines, m.line, 6);
      if (/MAX_CONTENT_LENGTH|content_length|size\s*>|len\([^)]+\)\s*>/.test(win)) continue;
      pushFinding({
        ruleId: 'OPS-OOM-002',
        line: m.line,
        column: m.column,
        subcategory: 'unbounded-buffer',
        title: 'Unbounded Request/Upload Buffering in Python',
        message:
          'Reading the entire request body or uploaded file into memory without a size limit can cause worker OOM kills.',
        cwe: ['CWE-400', 'CWE-789'],
        fixDescription:
          'Stream uploads in fixed chunks or enforce MAX_CONTENT_LENGTH / explicit byte size checks.',
      });
    }
  }

  if (language === 'java' || language === 'kotlin') {
    const javaBytesMatches = matchPattern(
      content,
      /(?:(?:file|multipartFile|request\.getInputStream\(\))\.(?:getBytes|readAllBytes)\s*\(\s*\)|IOUtils\.toByteArray\s*\()/g,
    );
    for (const m of javaBytesMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const preceding = getPrecedingWindow(lines, m.line, 12);
      if (/getSize\s*\(\s*\)\s*>|MAX_/.test(preceding)) continue;
      pushFinding({
        ruleId: 'OPS-OOM-002',
        line: m.line,
        column: m.column,
        subcategory: 'unbounded-buffer',
        title: 'Unbounded Byte Array Read in Java',
        message:
          'Buffering an entire multipart upload or HTTP input stream into memory without size validation risks OutOfMemoryError.',
        cwe: ['CWE-400', 'CWE-789'],
        fixDescription:
          'Validate file.getSize() against a strict upper bound or stream with BoundedInputStream.',
      });
    }
  }

  // ── OPS-OOM-003: Unbounded Client-Controlled Pagination Limit ───────────
  const clientLimitAssignments = matchPattern(
    content,
    /\b(?:const|let|var)?\s*(\$?[a-zA-Z_]\w*)\s*(?::\s*[a-zA-Z_[\]]+\s*)?=\s*[^\n]*(?:req\.query\.(?:limit|pageSize|perPage|per_page|take|size|count)|(?:searchParams|url\.searchParams)\.get\s*\(\s*['"](?:limit|pageSize|page_size|perPage|per_page|take|size|count)['"]\s*\)|Query\s*\([^)]*\)|request\.args\.get\s*\(\s*['"](?:limit|page_size|per_page|size)['"]|request\.GET\.get\s*\(\s*['"](?:limit|page_size|per_page|size)['"]|\$request->(?:input|query)\s*\(\s*['"](?:limit|per_page|page_size|size)['"])/g,
  );
  const clampedVars = new Set<string>();
  const rawLimitVars = new Map<string, number>();

  for (const m of clientLimitAssignments) {
    if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
    const varMatch = m.match.match(/(?:const|let|var)?\s*(\$?[a-zA-Z_]\w*)\s*(?::\s*[a-zA-Z_[\]]+\s*)?=/);
    if (!varMatch) continue;
    const varName = varMatch[1];
    const windowAfter = getForwardWindow(lines, m.line, 10);
    if (CLAMP_GUARD_RE.test(m.lineContent) || CLAMP_GUARD_RE.test(windowAfter)) {
      clampedVars.add(varName);
    } else {
      rawLimitVars.set(varName, m.line);
    }
  }

  const paginationUsageMatches = matchPattern(
    content,
    /(?:\.(?:limit|take|paginate|setMaxResults)\s*\(|PageRequest\.of\s*\([^,]+,|\b(?:limit|take)\s*:\s*|\bLIMIT\s+(?:\$\{\s*[^}]+\}|\$\d+|\$|%s|\?))/gi,
  );
  for (const m of paginationUsageMatches) {
    if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
    const lineWin = m.lineContent;
    const isSqlParamLimit = /^\s*LIMIT\b/i.test(m.match);
    const usageWin = isSqlParamLimit ? getStatementWindow(lines, m.line, 5) : lineWin;
    if (
      CLAMP_GUARD_RE.test(usageWin) ||
      CLAMP_GUARD_RE.test(getPrecedingWindow(lines, m.line, 8))
    ) {
      continue;
    }

    // Inline client limit expression
    if (CLIENT_LIMIT_SOURCE_RE.test(usageWin)) {
      pushFinding({
        ruleId: 'OPS-OOM-003',
        line: m.line,
        column: m.column,
        subcategory: 'unbounded-pagination-limit',
        title: 'Unbounded Client-Controlled Pagination Limit',
        message:
          'Client-supplied pagination limit/pageSize is passed directly to the query without an upper-bound cap; a caller passing limit=1000000 can trigger an OOM kill.',
        cwe: ['CWE-770'],
        fixDescription:
          'Clamp client-provided limits to a safe maximum (e.g., Math.min(Math.max(1, limit), 100)).',
      });
      continue;
    }

    // Variable derived from client limit earlier in scope
    for (const [varName, assignLine] of rawLimitVars.entries()) {
      if (clampedVars.has(varName)) continue;
      if (m.line >= assignLine && m.line - assignLine <= 15) {
        const escapedVar = varName.replace(/\$/g, '\\$');
        const varUseRe = new RegExp(`(?:^|[^\\w$])${escapedVar}(?:$|[^\\w$])`);
        const rhs = usageWin.slice(Math.max(0, m.column - 1));
        if (varUseRe.test(rhs)) {
          pushFinding({
            ruleId: 'OPS-OOM-003',
            line: m.line,
            column: m.column,
            subcategory: 'unbounded-pagination-limit',
            title: 'Unbounded Client-Controlled Pagination Limit',
            message: `Pagination parameter '${varName}' comes from client input without an upper-bound cap (e.g., Math.min(..., 100)).`,
            cwe: ['CWE-770'],
            fixDescription:
              'Clamp client-provided limits to a safe maximum (e.g., Math.min(Math.max(1, limit), 100)).',
          });
          break;
        }
      }
    }
  }

  // ── OPS-OOM-005: Excessive Hardcoded Query Limit (Load-All Cap) ──────────
  const BATCH_CONTEXT_RE =
    /\b(?:batch|chunk|export|stream|cursor|migrate|backfill|FindInBatches|yield_per|in_batches|find_each|bulk|batchSize)\b/i;

  const hardcodedSqlLimitMatches = matchPattern(content, /\bLIMIT\s+(\d{3,})\b/gi);
  for (const m of hardcodedSqlLimitMatches) {
    if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
    const numMatch = m.match.match(/(\d+)/);
    if (!numMatch) continue;
    const limitVal = parseInt(numMatch[1], 10);
    if (limitVal < 500) continue;

    const preWin = getPrecedingWindow(lines, m.line, 8);
    const stmtWin = `${preWin}\n${m.lineContent}\n${getForwardWindow(lines, m.line, 3)}`;
    if (BATCH_CONTEXT_RE.test(stmtWin)) continue;

    const hasSelectStar = /\bSELECT\s+\*(?:\s|,|$)/i.test(preWin + '\n' + m.lineContent);
    const hasOffsetOrCursor =
      /\bOFFSET\b/i.test(m.lineContent + '\n' + getForwardWindow(lines, m.line, 2)) ||
      /\bcursor\b/i.test(stmtWin);
    if (limitVal < 1000 && (!hasSelectStar || hasOffsetOrCursor)) continue;

    pushFinding({
      ruleId: 'OPS-OOM-005',
      line: m.line,
      column: m.column,
      severity: 'medium',
      confidence: 'medium',
      subcategory: 'excessive-query-limit',
      title: 'Excessive Hardcoded Query Limit',
      message: `Query uses a large hardcoded LIMIT ${limitVal} without pagination/streaming, risking oversized JSON payloads, memory spikes, or silent truncation.`,
      cwe: ['CWE-400', 'CWE-770'],
      fixDescription:
        'Replace large load-all limits with server-side pagination (e.g., LIMIT 25..100 with OFFSET or keyset cursor) or stream results in smaller batches.',
    });
  }

  const hardcodedOrmLimitMatches = matchPattern(
    content,
    /(?:\.(?:limit|take|setMaxResults|Take)\s*\(\s*(\d{4,})\s*\)|\b(?:limit|take)\s*:\s*(\d{4,})\b)/g,
  );
  for (const m of hardcodedOrmLimitMatches) {
    if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
    const numMatch = m.match.match(/(\d{4,})/);
    if (!numMatch) continue;
    const limitVal = parseInt(numMatch[1], 10);
    if (limitVal < 1000) continue;

    const contextWin = `${getPrecedingWindow(lines, m.line, 5)}\n${m.lineContent}\n${getForwardWindow(lines, m.line, 3)}`;
    if (BATCH_CONTEXT_RE.test(contextWin)) continue;

    pushFinding({
      ruleId: 'OPS-OOM-005',
      line: m.line,
      column: m.column,
      severity: 'medium',
      confidence: 'medium',
      subcategory: 'excessive-query-limit',
      title: 'Excessive Hardcoded Query Limit',
      message: `ORM query uses a large hardcoded page/batch limit (${limitVal}), risking memory spikes, slow responses, and truncated UI datasets.`,
      cwe: ['CWE-400', 'CWE-770'],
      fixDescription:
        'Use smaller paginated pages (e.g., 25-100 rows per request) or stream records in bounded batches.',
    });
  }

  // ── OPS-OOM-004: Unbounded In-Memory Cache / Collection Growth ───────────
  if (!EVICTION_OR_CAP_RE.test(content)) {
    const cacheDeclMatches = matchPattern(
      content,
      /(?:^(?:export\s+)?(?:const|let|var)\s+([a-zA-Z_$][\w$]*(?:Cache|Store|Sessions|History|Buffer|Metrics|Requests|Logs|Registry|cache|store|sessions|history|buffer|metrics|requests|logs|registry))\s*=\s*(?:new\s+(?:Map|Set)\s*\(|\[\s*\]|\{\s*\})|^([a-zA-Z_]\w*(?:_cache|_store|_sessions|_history|_buffer|_metrics))\s*=\s*(?:\{\s*\}|\[\s*\])|\bstatic\b[^=\n]*(?:HashMap|ConcurrentHashMap)\b[^=\n]*\b([a-zA-Z_]\w*(?:Cache|Store|Sessions|History|Buffer|cache|store))\s*=)/g,
    );
    for (const m of cacheDeclMatches) {
      if (shouldSkipMatch(context, m.line, m.column, m.lineContent)) continue;
      const nameMatch = m.lineContent.match(
        /\b([a-zA-Z_$][\w$]*(?:Cache|Store|Sessions|History|Buffer|Metrics|Requests|Logs|Registry|cache|store|sessions|history|buffer|metrics|requests|logs|registry))\b/,
      );
      if (!nameMatch) continue;
      const varName = nameMatch[1];
      const escaped = varName.replace(/\$/g, '\\$');
      const mutationRe = new RegExp(
        `\\b${escaped}\\s*(?:\\.\\s*(?:set|push|add|append|put)\\s*\\(|\\[[^\\]]+\\]\\s*=)`,
      );
      if (mutationRe.test(content)) {
        pushFinding({
          ruleId: 'OPS-OOM-004',
          line: m.line,
          column: m.column,
          subcategory: 'unbounded-memory-growth',
          title: 'Unbounded In-Memory Cache or Collection Growth',
          message: `Module-level collection '${varName}' grows on writes without any eviction, TTL, or max-size cap, leading to memory leaks and OOM kills.`,
          cwe: ['CWE-400', 'CWE-401'],
          confidence: 'medium',
          fixDescription:
            'Use a bounded LRU/TTL cache (e.g., lru-cache, cachetools.TTLCache, Caffeine) or external store like Redis.',
        });
      }
    }
  }

  return findings;
}
