// ─── Code Smells Analyzer ──────────────────────────────────────────────────
// Phát hiện code smells: tệp dài, import chưa dùng, magic numbers, console logs
// Detects long files, unused imports, magic numbers, console logs, TODO/FIXME, empty catch

import type { Finding, Severity } from '../../../types/finding.js';
import type { ScanFileContext } from '../../../types/scanner.js';
import type { QualityThresholds } from '../../../types/config.js';
import { createFinding, extractSnippet } from '../../base-scanner.js';

// ─── Default Thresholds ────────────────────────────────────────────────────

const DEFAULT_MAX_FILE_LENGTH = 500;

// ─── Main Analyzer Function ────────────────────────────────────────────────

/**
 * Analyze source code for code smells.
 * Phân tích mã nguồn để phát hiện code smells
 */
export function analyzeCodeSmells(context: ScanFileContext): Finding[] {
  const findings: Finding[] = [];
  const { content, filePath, language, config } = context;

  if (content.length < 10) return findings;

  const thresholds = config?.scanners?.quality?.thresholds;
  const maxFileLength = thresholds?.maxFileLength ?? DEFAULT_MAX_FILE_LENGTH;

  const lines = content.split('\n');

  // ── Detect long files ──
  findings.push(...detectLongFile(lines, filePath, content, maxFileLength));

  // ── Detect unused imports ──
  findings.push(...detectUnusedImports(lines, filePath, content, language));

  // ── Detect magic numbers ──
  findings.push(...detectMagicNumbers(lines, filePath, content, language));

  // ── Detect console.log / print statements ──
  findings.push(...detectConsoleLogs(lines, filePath, content));

  // ── Detect TODO/FIXME/HACK comments ──
  findings.push(...detectTodoComments(lines, filePath, content));

  // ── Detect empty catch blocks ──
  findings.push(...detectEmptyCatch(lines, filePath, content));

  return findings;
}

// ─── Long File Detection ───────────────────────────────────────────────────

function detectLongFile(lines: string[], filePath: string, content: string, maxFileLength: number): Finding[] {
  if (lines.length <= maxFileLength) return [];

  const severity: Severity = lines.length > maxFileLength * 3 ? 'medium' : 'low';

  return [
    createFinding({
      ruleId: 'QUA-SMELL-001',
      scanner: 'quality',
      severity,
      confidence: 'high',
      category: 'code-smells',
      subcategory: 'long-file',
      title: 'File Too Long',
      message: `File has ${lines.length} lines (threshold: ${maxFileLength}). Consider splitting into smaller modules.`,
      filePath,
      lineNumber: 1,
      snippet: lines.slice(0, 5).join('\n'),
      tags: ['code-smell', 'maintainability'],
      fix: {
        description: 'Split the file into smaller, focused modules. Group related functions and classes together.',
        references: [],
      },
    }),
  ];
}

// ─── Unused Import Detection ───────────────────────────────────────────────

/**
 * Strip inline comment outside quoted strings (# for Python/hash languages, // for C-style).
 */
function stripInlineCommentOutsideQuotes(line: string, isHashLang: boolean): string {
  let inSingle = false;
  let inDouble = false;
  let inBacktick = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '\\') {
      i++;
      continue;
    }
    if (ch === "'" && !inDouble && !inBacktick) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && !inBacktick) inDouble = !inDouble;
    else if (!isHashLang && ch === '`' && !inSingle && !inDouble) inBacktick = !inBacktick;
    else if (!inSingle && !inDouble && !inBacktick) {
      if (isHashLang && ch === '#') return line.slice(0, i);
      if (!isHashLang && ch === '/' && line[i + 1] === '/') return line.slice(0, i);
    }
  }
  return line;
}

/**
 * Unused import detection supporting Python & JS/TS modern syntax (multi-line imports,
 * `from __future__`, `type X` inline type imports, aliases `as`, `# noqa`).
 * Phát hiện import chưa sử dụng hỗ trợ cú pháp Python và JS/TS hiện đại
 */
function detectUnusedImports(lines: string[], filePath: string, content: string, language?: string): Finding[] {
  const findings: Finding[] = [];
  // Skip Python package __init__.py barrel files that exist to re-export symbols
  if (/(?:^|[\\/])__init__\.py$/i.test(filePath)) return findings;

  const isPython = language === 'python' || /\.py$/i.test(filePath);
  const imports: Array<{ name: string; line: number }> = [];
  const importLineIndices = new Set<number>();

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();

    if (isPython) {
      // Always skip future directives (compiler instruction, never referenced as identifier)
      if (/^from\s+__future__\s+import\b/.test(trimmed)) {
        importLineIndices.add(i);
        continue;
      }

      // Multi-line: from pkg import ( ... )
      const pyMultiMatch = trimmed.match(/^from\s+\S+\s+import\s*\((.*)$/);
      if (pyMultiMatch) {
        let endIdx = i;
        const collected: string[] = [pyMultiMatch[1]];
        let hasNoqa = /#\s*noqa\b|#\s*pylint:\s*disable/i.test(rawLine);
        importLineIndices.add(i);

        if (!pyMultiMatch[1].includes(')')) {
          for (let j = i + 1; j < lines.length; j++) {
            importLineIndices.add(j);
            endIdx = j;
            if (/#\s*noqa\b|#\s*pylint:\s*disable/i.test(lines[j])) hasNoqa = true;
            collected.push(lines[j]);
            if (lines[j].includes(')')) break;
          }
        }

        if (!hasNoqa) {
          const joined = collected
            .map((part) => stripInlineCommentOutsideQuotes(part, true))
            .join(' ')
            .replace(/\)/g, '');
          for (const item of joined.split(',')) {
            const clean = item.trim();
            if (!clean || clean === '*') continue;
            const parts = clean.split(/\s+as\s+/);
            const symbol = parts[parts.length - 1].trim();
            if (/^[A-Za-z_]\w*$/.test(symbol)) {
              imports.push({ name: symbol, line: i + 1 });
            }
          }
        }

        i = endIdx;
        continue;
      }

      // Single-line: from pkg import a, b as c
      const pyFromMatch = trimmed.match(/^from\s+\S+\s+import\s+(.+)/);
      if (pyFromMatch) {
        importLineIndices.add(i);
        if (!/#\s*noqa\b|#\s*pylint:\s*disable/i.test(rawLine)) {
          const spec = stripInlineCommentOutsideQuotes(pyFromMatch[1], true).trim();
          if (spec && spec !== '*') {
            for (const item of spec.split(',')) {
              const clean = item.trim();
              if (!clean || clean === '*') continue;
              const parts = clean.split(/\s+as\s+/);
              const symbol = parts[parts.length - 1].trim();
              if (/^[A-Za-z_]\w*$/.test(symbol)) {
                imports.push({ name: symbol, line: i + 1 });
              }
            }
          }
        }
        continue;
      }

      // Python: import pkg [as alias], pkg2 [as alias2]
      const pySimpleMatch = trimmed.match(/^import\s+(.+)/);
      if (pySimpleMatch) {
        importLineIndices.add(i);
        if (!/#\s*noqa\b|#\s*pylint:\s*disable/i.test(rawLine)) {
          const spec = stripInlineCommentOutsideQuotes(pySimpleMatch[1], true).trim();
          for (const item of spec.split(',')) {
            const m = item.trim().match(/^([\w.]+)(?:\s+as\s+(\w+))?$/);
            if (!m) continue;
            const boundName = m[2] ?? m[1].split('.')[0];
            if (/^[A-Za-z_]\w*$/.test(boundName)) {
              imports.push({ name: boundName, line: i + 1 });
            }
          }
        }
        continue;
      }
    } else if (/^import\b/.test(trimmed)) {
      importLineIndices.add(i);

      // Handle multi-line JS/TS import { ... } from '...'
      let stmt = rawLine;
      let endIdx = i;
      if (!trimmed.startsWith('import type ') && !/^import\s+["']/.test(trimmed)) {
        if (trimmed.includes('{') && !trimmed.includes('}')) {
          const parts: string[] = [rawLine];
          for (let j = i + 1; j < lines.length; j++) {
            importLineIndices.add(j);
            endIdx = j;
            parts.push(lines[j]);
            if (lines[j].includes('from ') || lines[j].includes('}')) {
              if (lines[j].includes('}') && !lines[j].includes('from ') && j + 1 < lines.length && /\bfrom\s+["']/.test(lines[j + 1])) {
                importLineIndices.add(j + 1);
                endIdx = j + 1;
                parts.push(lines[j + 1]);
              }
              break;
            }
          }
          stmt = parts.map((p) => stripInlineCommentOutsideQuotes(p, false)).join(' ');
        } else {
          stmt = stripInlineCommentOutsideQuotes(rawLine, false);
        }

        // Skip top-level `import type ...`
        if (!/^\s*import\s+type\b/.test(stmt)) {
          // Default import (optionally followed by `, { ... }`)
          const defaultMatch = stmt.match(/^\s*import\s+([A-Za-z_$][\w$]*)\s*(?:,|\s+from\b)/);
          if (defaultMatch && defaultMatch[1] !== 'type') {
            imports.push({ name: defaultMatch[1], line: i + 1 });
          }

          // Named imports: { Foo, type Bar, Baz as Qux }
          const namedMatch = stmt.match(/import(?:\s+[A-Za-z_$][\w$]*\s*,)?\s*\{([^}]+)\}\s*from\s+/);
          if (namedMatch) {
            for (const rawItem of namedMatch[1].split(',')) {
              const withoutType = rawItem.trim().replace(/^type\s+/, '').trim();
              if (!withoutType) continue;
              const aliasParts = withoutType.split(/\s+as\s+/);
              const boundName = aliasParts[aliasParts.length - 1].trim();
              if (/^[A-Za-z_$][\w$]*$/.test(boundName)) {
                imports.push({ name: boundName, line: i + 1 });
              }
            }
          }
        }
      }
      i = endIdx;
    }
  }

  // Check which imports are used in the rest of the file (excluding all import statement lines)
  const nonImportContent = lines
    .filter((_, idx) => !importLineIndices.has(idx))
    .join('\n');

  for (const imp of imports) {
    const usageRegex = new RegExp(`\\b${escapeRegex(imp.name)}\\b`);
    if (!usageRegex.test(nonImportContent)) {
      const snippet = extractSnippet(content, imp.line);
      findings.push(
        createFinding({
          ruleId: 'QUA-SMELL-002',
          scanner: 'quality',
          severity: 'low',
          confidence: 'medium',
          category: 'code-smells',
          subcategory: 'unused-import',
          title: 'Unused Import',
          message: `Import '${imp.name}' appears to be unused`,
          filePath,
          lineNumber: imp.line,
          snippet,
          tags: ['code-smell', 'dead-code'],
          fix: {
            description: 'Remove unused imports to keep the code clean and reduce bundle size.',
            references: [],
          },
        }),
      );
    }
  }

  return findings;
}

// ─── Magic Number Detection ────────────────────────────────────────────────

/** Numbers that are commonly used and not considered "magic" */
const ALLOWED_NUMBERS = new Set([
  '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '-1', '0.0', '1.0', '100', '0.5',
  '12', '14', '18', '22', '28', '36', '72', // font & border radius sizes
  '50', '100', '150', '200', '250', '300', '350', '400', '450', '500', '550', '600', '650', '700', '750', '800', '850', '900', '950', // UI dimensions & steps
  '99', '999', '9999', // z-indexes
  '1000', '2000', '3000', '4000', '5000', '10000', '30000', '60000', // timeouts / delays (ms)
  '60', '24', '3600', '86400', // time units (s/min/hr/day)
  '200', '201', '204', '301', '302', '304', '400', '401', '403', '404', '409', '422', '429', '500', '502', '503', '504', // HTTP status codes
  '1024', '2048', '4096', '8192', '16384', '32768', '65536', // powers of 2
  '80', '443', '3000', '5000', '8000', '8080', // common ports
  '16', '24', '32', '48', '64', '96', '128', '256', '320', '480', '640', '720', '750', '800', '1080', '1200', '1280', '1440', '1600', '1920', '2560', '3840', // standard image/screen sizes
  '70', '75', '80', '85', '90', '95', // image quality / compression levels
  '0755', '0775', '0644', '0600', '0700', '0777', // chmod permissions
  '15', '20', '25', '30', '50', // pagination limits
  '90', '180', '270', '360', // angles / degrees
]);

/**
 * Detect magic numbers in code while ignoring docstrings, comments, constants,
 * named arguments, DB schema column sizes, CSS styles, slices, and tests.
 * Phát hiện các số magic (không có tên biến mô tả)
 */
function detectMagicNumbers(lines: string[], filePath: string, content: string, language?: string): Finding[] {
  const findings: Finding[] = [];
  const seenNumbersInFile = new Set<string>();
  const magicNumberRegex = /(?<!\w)(-?\d+\.?\d*)\b/g;

  // Skip seeders, migrations, alembic versions, factories, configs, and test/spec/fixture files
  if (
    /(?:seeder|migration|factory|database[\\/](?:seeders|migrations|factories)|config[\\/]|alembic[\\/]versions|(?:^|[\\/])(?:tests?|__tests__|specs?|fixtures?|mocks?)[\\/])|(?:\.(?:test|spec)\.|(?:^|[\\/])test_)/i.test(
      filePath,
    )
  ) {
    return findings;
  }

  const isHashLang = language === 'python' || language === 'ruby' || language === 'yaml' || /\.(?:py|rb|ya?ml|sh)$/i.test(filePath);
  let inBlockComment = false;
  let pyDocDelim: '"""' | "'''" | null = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();

    // Track Python triple-quoted docstrings / multi-line strings
    if (isHashLang) {
      if (pyDocDelim) {
        if (trimmed.includes(pyDocDelim)) pyDocDelim = null;
        continue;
      }
      const docStart = trimmed.match(/^[rRuUbBfF]{0,2}(?:("""|'''))/) ?? line.match(/(?:="""|='''|"""|''')/);
      if (docStart && (/^[rRuUbBfF]{0,2}(?:"""|''')/.test(trimmed) || /^\s*[A-Za-z_]\w*\s*=\s*[rRuUbBfF]{0,2}(?:"""|''')/.test(line))) {
        const delim = trimmed.includes('"""') ? '"""' : "'''";
        const count = trimmed.split(delim).length - 1;
        if (count === 1) pyDocDelim = delim;
        if (/^[rRuUbBfF]{0,2}(?:"""|''')/.test(trimmed)) continue;
      }
    } else {
      // Track C-style /* ... */ multi-line comments
      if (inBlockComment) {
        if (trimmed.includes('*/')) inBlockComment = false;
        continue;
      }
      if (trimmed.startsWith('/*')) {
        if (!trimmed.includes('*/')) inBlockComment = true;
        continue;
      }
    }

    // Skip single-line comments
    if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('#')) continue;

    // Strip inline trailing comment outside quotes so e.g. `# vector(768)` is ignored
    const codeLine = stripInlineCommentOutsideQuotes(line, isHashLang);
    const codeTrimmed = codeLine.trim();
    if (!codeTrimmed) continue;

    if (/^\s*(?:import|from|require|use)\b/.test(codeLine)) continue;
    // Skip constant / enum definitions (both JS `const X =` and Python `MAX_SOURCE_CHARS = 1800`)
    if (/^\s*(?:const|final|static|readonly)\s+\w+\s*[:=]/.test(codeLine)) continue;
    if (/^\s*(?:export\s+)?(?:const|enum)\b/.test(codeLine)) continue;
    if (/^\s*[A-Z][A-Z0-9_]*\s*(?::[^=]+)?=\s*/.test(codeLine)) continue;

    // Skip array indices, SVG paths/coordinates, and CSS/Tailwind/style values
    if (/\[\s*\d+\s*\]/.test(codeTrimmed)) continue;
    if (/<(?:svg|path|circle|rect|line|polygon|polyline|ellipse|g)\b/i.test(codeTrimmed)) continue;
    if (/\b(?:viewBox|strokeWidth|width|height|cx|cy|r|rx|ry|x1|y1|x2|y2|rgba?|hsla?|fontSize|fontWeight|lineHeight|padding|margin|gap|borderRadius|minWidth|maxWidth|minHeight|maxHeight|zIndex)\b/i.test(codeTrimmed)) continue;
    // Skip common string/pagination/cookie/timeout/DB column helper calls where numbers are self-documenting
    if (/\b(?:limit|substr|mb_substr|slice|take|chunk|timeout|cookie|rand|random|round|max|min|padStart|padEnd|setTimeout|setInterval)\s*\(/i.test(codeTrimmed)) continue;

    const regex = new RegExp(magicNumberRegex.source, magicNumberRegex.flags);
    let m: RegExpExecArray | null;
    while ((m = regex.exec(codeLine)) !== null) {
      const num = m[1];
      if (seenNumbersInFile.has(num)) continue;
      if (ALLOWED_NUMBERS.has(num) || ALLOWED_NUMBERS.has(num.replace(/^0+/, '')) || ALLOWED_NUMBERS.has('0' + num)) continue;

      const before = codeLine.substring(0, m.index);
      const after = codeLine.substring(m.index + num.length);

      // Skip if inside a string literal
      const singleQuotes = (before.match(/'/g) || []).length;
      const doubleQuotes = (before.match(/"/g) || []).length;
      const backticks = (before.match(/`/g) || []).length;
      if (singleQuotes % 2 !== 0 || doubleQuotes % 2 !== 0 || backticks % 2 !== 0) continue;

      // Skip version numbers (e.g., "1.2.3")
      if (/\d+\.\d+\.\d+/.test(codeLine.substring(Math.max(0, m.index - 5), m.index + num.length + 5))) continue;

      // Skip named parameters / keyword arguments / default assignments (e.g. timeout_seconds: float = 15.0, Field(max_length=120))
      if (/\b[a-zA-Z_]\w*\s*(?::\s*[\w\[\] |<>?.]+)?=\s*$/.test(before)) continue;

      // Skip object/dict/CSS property values (e.g. "output_cost_per_1m_usd": 15.00, code: -32700, w: 120)
      if (/(?:["'][\w.-]+["']|\b[a-zA-Z_]\w*)\s*:\s*$/.test(before)) continue;

      // Skip JSX numeric prop values (e.g. h={11}, size={16})
      if (/\b[a-zA-Z_]\w*\s*=\s*\{\s*$/.test(before)) continue;

      // Skip DB/ORM column length specs (e.g. String(160), VARCHAR(255), Numeric(10, 2), Vector(768))
      if (/\b(?:String|VARCHAR|CHAR|NVARCHAR|Numeric|Decimal|DECIMAL|Vector|vector|FixedString)\s*\(\s*$/.test(before)) continue;

      // Skip Python/JS slicing syntax (e.g. [:160], [10:200])
      if (/\[\s*(?:-?\d+\s*)?:\s*$/.test(before) || /^\s*:\s*-?\d*\s*\]/.test(after)) continue;

      // Skip numbers that are small integers (-2 to 10)
      const numVal = parseFloat(num);
      if (Number.isNaN(numVal) || (numVal >= -2 && numVal <= 10)) continue;

      seenNumbersInFile.add(num);
      const snippet = extractSnippet(content, i + 1);
      findings.push(
        createFinding({
          ruleId: 'QUA-SMELL-003',
          scanner: 'quality',
          severity: 'low',
          confidence: 'low',
          category: 'code-smells',
          subcategory: 'magic-number',
          title: 'Magic Number',
          message: `Magic number ${num} – consider extracting to a named constant for readability`,
          filePath,
          lineNumber: i + 1,
          column: m.index + 1,
          snippet,
          tags: ['code-smell', 'readability'],
          fix: {
            description: 'Extract magic numbers into named constants to improve readability and maintainability.',
            references: [],
          },
        }),
      );

      if (m.index === regex.lastIndex) regex.lastIndex++;
    }
  }

  return findings;
}

// ─── Console Log Detection ─────────────────────────────────────────────────

/**
 * Detect console.log/print statements left in code.
 * Phát hiện console.log/print còn sót trong mã nguồn
 */
function detectConsoleLogs(lines: string[], filePath: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const consolePattern = /\bconsole\.(?:log|debug|info|warn|error|trace|dir|table)\s*\(/;
  const printPattern = /\b(?:print|println|puts|NSLog|System\.out\.print(?:ln)?)\s*\(/;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();

    // Skip comments
    if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('#') || trimmed.startsWith('/*')) continue;

    let match = consolePattern.exec(trimmed);
    if (!match) match = printPattern.exec(trimmed);

    if (match) {
      const snippet = extractSnippet(content, i + 1);
      findings.push(
        createFinding({
          ruleId: 'QUA-SMELL-004',
          scanner: 'quality',
          severity: 'low',
          confidence: 'medium',
          category: 'code-smells',
          subcategory: 'console-log',
          title: 'Console/Print Statement',
          message: 'Debug logging statement found – consider using a proper logger or removing before production',
          filePath,
          lineNumber: i + 1,
          column: match.index + 1,
          snippet,
          tags: ['code-smell', 'debug'],
          fix: {
            description: 'Replace console.log/print with a structured logging library (e.g., winston, pino, log4j).',
            references: [],
          },
        }),
      );
    }
  }

  return findings;
}

// ─── TODO/FIXME/HACK Comment Detection ─────────────────────────────────────

/**
 * Detect TODO, FIXME, HACK, XXX, BUG comments.
 * Chỉ quét trên các dòng comment thực sự (tránh bắt nhầm biến $tempId, temporary).
 */
function detectTodoComments(lines: string[], filePath: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const todoPattern = /(?:\/\/|\/\*|\*|#|<!--|{{--)\s*\b(TODO|FIXME|HACK|XXX|BUG|TEMP|WORKAROUND)\b[:\s-]*(.*)/i;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();

    // Must contain a comment token
    if (!/(?:\/\/|\/\*|\*|#|<!--|{{--)/.test(line)) continue;

    const match = todoPattern.exec(line);

    if (match) {
      const tag = match[1].toUpperCase();
      let description = match[2]?.trim() || '';
      // Clean trailing comment closures
      description = description.replace(/\s*(?:\*\/|-->|--\}\})\s*$/, '').trim();
      const severity: Severity = tag === 'FIXME' || tag === 'BUG' ? 'medium' : 'low';

      const snippet = extractSnippet(content, i + 1);
      findings.push(
        createFinding({
          ruleId: 'QUA-SMELL-005',
          scanner: 'quality',
          severity,
          confidence: 'high',
          category: 'code-smells',
          subcategory: 'todo-comment',
          title: `${tag} Comment`,
          message: `${tag} comment found${description ? ': ' + description : ''}`,
          filePath,
          lineNumber: i + 1,
          column: (match.index ?? 0) + 1,
          snippet,
          tags: ['code-smell', 'technical-debt', tag.toLowerCase()],
        }),
      );
    }
  }

  return findings;
}

// ─── Empty Catch Block Detection ───────────────────────────────────────────

/**
 * Detect empty catch blocks that silently swallow exceptions.
 * Phát hiện khối catch rỗng
 */
function detectEmptyCatch(lines: string[], filePath: string, content: string): Finding[] {
  const findings: Finding[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();

    // Match catch block
    if (/\bcatch\s*\(/.test(line)) {
      // Check if the catch block is empty
      // Pattern 1: catch (...) { } on same line
      if (/catch\s*\([^)]*\)\s*\{\s*\}/.test(line)) {
        const snippet = extractSnippet(content, i + 1);
        findings.push(createEmptyCatchFinding(filePath, i + 1, snippet));
        continue;
      }

      // Pattern 2: catch on one line, empty body on next lines
      if (i + 1 < lines.length) {
        const nextLine = lines[i + 1]?.trim();
        const nextNextLine = lines[i + 2]?.trim();

        // catch (...) {
        // }
        if (nextLine === '}' || (nextLine === '' && nextNextLine === '}')) {
          const snippet = extractSnippet(content, i + 1);
          findings.push(createEmptyCatchFinding(filePath, i + 1, snippet));
        }
      }
    }
  }

  return findings;
}

function createEmptyCatchFinding(filePath: string, line: number, snippet: string): Finding {
  return createFinding({
    ruleId: 'QUA-SMELL-006',
    scanner: 'quality',
    severity: 'medium',
    confidence: 'high',
    category: 'code-smells',
    subcategory: 'empty-catch',
    title: 'Empty Catch Block',
    message: 'Empty catch block silently swallows exceptions – at minimum, log the error',
    filePath,
    lineNumber: line,
    snippet,
    tags: ['code-smell', 'error-handling'],
    fix: {
      description: 'Add error handling logic to the catch block. At minimum, log the error. If intentionally ignoring, add a comment explaining why.',
      references: [],
    },
  });
}

// ─── Utility ───────────────────────────────────────────────────────────────

function escapeRegex(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
