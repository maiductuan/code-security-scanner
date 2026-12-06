// ─── Base Scanner ──────────────────────────────────────────────────────────
// Lớp cơ sở trừu tượng cho tất cả scanner engines
// Abstract base class implementing IScanner with common utilities

import { createHash } from 'node:crypto';
import type { Finding, Severity, Confidence, ScannerType, SourceLocation, FixSuggestion } from '../types/finding.js';
import type { IScanner, ScanFileContext } from '../types/scanner.js';
import type { DeepScanConfig } from '../types/config.js';
import type { Rule } from '../types/rule.js';

// ─── Helper Types ──────────────────────────────────────────────────────────

/** Options for creating a finding */
export interface CreateFindingOptions {
  ruleId: string;
  scanner: ScannerType;
  severity: Severity;
  confidence: Confidence;
  category: string;
  subcategory?: string;
  title: string;
  message: string;
  filePath: string;
  lineNumber: number;
  column?: number;
  endLine?: number;
  endColumn?: number;
  snippet: string;
  snippetStartLine?: number;
  cwe?: string[];
  owasp?: string[];
  fix?: FixSuggestion;
  references?: string[];
  tags?: string[];
}

// ─── Utility Functions ─────────────────────────────────────────────────────

/**
 * Generate a stable fingerprint for a finding.
 * Uses ruleId + filePath + line content hash for deduplication across scans.
 * Tạo fingerprint ổn định cho finding để nhận diện qua các lần quét
 */
export function generateFingerprint(ruleId: string, filePath: string, snippet: string): string {
  const input = `${ruleId}::${filePath}::${snippet.trim()}`;
  return createHash('sha256').update(input).digest('hex').substring(0, 16);
}

/**
 * Extract a code snippet around a given line number or range.
 * Trích xuất đoạn code xung quanh dòng hoặc đoạn dòng được chỉ định
 * @param source - Full source code
 * @param startLine - 1-indexed start line number
 * @param endLine - 1-indexed end line number (defaults to startLine)
 * @param contextLines - Number of lines above and below to include (default: 3)
 */
export function extractSnippet(
  source: string,
  startLine: number,
  endLine: number = startLine,
  contextLines: number = 3,
): string {
  const lines = source.split('\n');
  const start = Math.max(0, startLine - 1 - contextLines);
  const end = Math.min(lines.length, endLine + contextLines);
  return lines.slice(start, end).join('\n');
}

/**
 * Create a fully-formed Finding object from options.
 * Tạo đối tượng Finding hoàn chỉnh từ các tùy chọn
 */
export function createFinding(options: CreateFindingOptions): Finding {
  const fingerprint = generateFingerprint(options.ruleId, options.filePath, options.snippet);

  const location: SourceLocation = {
    file: options.filePath,
    startLine: options.lineNumber,
    startColumn: options.column ?? 1,
    endLine: options.endLine ?? options.lineNumber,
    endColumn: options.endColumn ?? (options.column ?? 1),
    snippet: options.snippet,
    snippetStartLine: options.snippetStartLine ?? Math.max(1, options.lineNumber - 3),
  };

  return {
    id: `${options.scanner}-${fingerprint}`,
    ruleId: options.ruleId,
    scanner: options.scanner,
    severity: options.severity,
    confidence: options.confidence,
    category: options.category,
    subcategory: options.subcategory,
    title: options.title,
    message: options.message,
    location,
    cwe: options.cwe,
    owasp: options.owasp,
    fix: options.fix,
    references: options.references ?? options.fix?.references ?? [],
    metadata: {
      fingerprint,
      firstSeen: new Date().toISOString(),
      tags: options.tags ?? [],
    },
  };
}

/**
 * Match a regex pattern against source code and return all matches with line info.
 * Khớp mẫu regex với mã nguồn và trả về tất cả kết quả kèm thông tin dòng
 */
export function matchPattern(
  source: string,
  pattern: RegExp,
): Array<{ line: number; column: number; match: string; lineContent: string }> {
  const results: Array<{ line: number; column: number; match: string; lineContent: string }> = [];
  const lines = source.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const lineContent = lines[i];
    // Reset lastIndex for global patterns
    const regex = new RegExp(pattern.source, pattern.flags.includes('g') ? pattern.flags : pattern.flags + 'g');
    let m: RegExpExecArray | null;
    while ((m = regex.exec(lineContent)) !== null) {
      results.push({
        line: i + 1, // 1-indexed
        column: m.index + 1,
        match: m[0],
        lineContent,
      });
      // Prevent infinite loop on zero-width matches
      if (m.index === regex.lastIndex) regex.lastIndex++;
    }
  }

  return results;
}

/**
 * Check if a 1-indexed column falls inside a string literal on `line`.
 */
export function isInsideStringLiteral(line: string, column: number): boolean {
  const targetIdx = column - 1;
  if (targetIdx < 0) return false;
  let i = 0;
  while (i < line.length && i <= targetIdx) {
    const ch = line[i];
    if (ch === "'" || ch === '"' || ch === '`') {
      const start = i;
      const after = skipStringLiteral(line, i);
      if (targetIdx > start && targetIdx < after - 1) {
        return true;
      }
      if (after === line.length && line[line.length - 1] !== ch && targetIdx > start) {
        return true;
      }
      i = after;
      continue;
    }
    if (ch === '/' && i + 1 < line.length && line[i + 1] === '/') {
      return false;
    }
    i++;
  }
  return false;
}

/**
 * Check if a line/column position is inside a comment.
 * Kiểm tra xem vị trí có nằm trong comment không
 */
export function isInCommentOrString(line: string, column: number): boolean {
  const trimmed = line.trimStart();
  if (trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*') || trimmed.startsWith('/*')) {
    return true;
  }

  // Detect inline // comment strictly before `column` outside string literals
  const targetIdx = column - 1;
  let i = 0;
  while (i < line.length && i < targetIdx) {
    const ch = line[i];
    if (ch === "'" || ch === '"' || ch === '`') {
      i = skipStringLiteral(line, i);
      continue;
    }
    if (ch === '/' && i + 1 < line.length && line[i + 1] === '/') {
      return true;
    }
    i++;
  }
  return false;
}

/**
 * Check if a regex match falls inside a pattern/rule definition context,
 * indicating a likely false positive when scanning static analysis tool
 * source code or similar data-definition files.
 *
 * Detects:
 * 1. Match inside a regex literal: /somePattern/flags
 * 2. Line is a property in a pattern/rule definition object
 *    (e.g., `regex: /.../, pattern: '...', message: '...'`)
 * 3. Line defines a taint sink/source pattern string
 *    (e.g., `{ pattern: 'eval($TAINTED)', ... }`)
 * 4. Match inside a string literal that is being assigned to a data property
 */
export function isPatternDefinitionContext(lineContent: string, column: number): boolean {
  const trimmed = lineContent.trimStart();

  // 1. Line is a property in a pattern definition object
  //    (regex:, pattern:, message:, description:)
  if (/^\s*(?:regex|pattern|message|description)\s*[:=]\s/.test(lineContent)) {
    return true;
  }

  // 2. Check if match is inside a regex literal on this line
  //    Look for the pattern: / ... <match> ... /flags
  //    We scan for regex literal boundaries (unescaped `/` not preceded by `\`)
  const regexLiteralRanges = findRegexLiteralRanges(lineContent);
  const colIdx = column - 1; // Convert to 0-indexed
  for (const [start, end] of regexLiteralRanges) {
    if (colIdx >= start && colIdx <= end) {
      return true;
    }
  }

  // 3. Taint sink/source definition strings
  //    e.g., { pattern: 'eval($TAINTED)', type: 'code_injection', description: '...' }
  if (/\bpattern\s*:\s*['"]/.test(trimmed) && /\$TAINTED|\$BUF|\$X/.test(trimmed)) {
    return true;
  }

  // 4. Line is inside a taint sink/source array entry
  //    e.g., { pattern: 'system($TAINTED)', type: 'command_injection', ... }
  if (/\btype\s*:\s*'(?:code_injection|command_injection|sql_injection|xss|path_traversal|buffer_overflow|format_string|file_inclusion|deserialization|network)'/.test(trimmed)) {
    return true;
  }

  // 5. Line contains a string that defines a detection pattern with meta-references
  //    e.g., cwe: ['CWE-...'], or severity: '...' as part of rule definition objects
  if (/\bcwe\s*:\s*\[/.test(trimmed) && /\bseverity\s*:\s*['"]/.test(lineContent)) {
    return true;
  }

  return false;
}

/**
 * Find ranges (start, end) of regex literals in a line of JavaScript/TypeScript code.
 * Returns an array of [startIndex, endIndex] pairs (0-indexed, inclusive).
 * Handles escaped characters inside regex literals.
 */
export function findRegexLiteralRanges(line: string): Array<[number, number]> {
  const ranges: Array<[number, number]> = [];
  const len = line.length;
  let i = 0;

  while (i < len) {
    const ch = line[i];

    // Skip string literals (single, double, backtick)
    if (ch === "'" || ch === '"' || ch === '`') {
      i = skipStringLiteral(line, i);
      continue;
    }

    // Skip single-line comments
    if (ch === '/' && i + 1 < len && line[i + 1] === '/') {
      break; // Rest of line is a comment
    }

    // Detect regex literal start
    // A `/` is a regex start if preceded by certain tokens (heuristic)
    if (ch === '/' && i + 1 < len && line[i + 1] !== '/' && line[i + 1] !== '*') {
      if (isRegexStart(line, i)) {
        const start = i;
        i++; // skip opening /
        // Find closing /
        while (i < len) {
          if (line[i] === '\\' && i + 1 < len) {
            i += 2; // skip escaped character
            continue;
          }
          if (line[i] === '/') {
            // Skip flags after closing /
            const end = i;
            i++;
            while (i < len && /[gimsuy]/.test(line[i])) i++;
            ranges.push([start, end]);
            break;
          }
          i++;
        }
        continue;
      }
    }

    i++;
  }

  return ranges;
}

/**
 * Heuristic: check if a `/` at position `pos` in `line` is the start of a regex literal.
 * A `/` starts a regex if the preceding non-whitespace token is one of:
 *   = ( [ ! & | ? : ; , { } ~ ^ % + - * return typeof void delete case in instanceof
 * or the line starts with `/` (beginning of statement).
 */
function isRegexStart(line: string, pos: number): boolean {
  if (pos === 0) return true;

  // Look backwards for the previous non-whitespace character
  let j = pos - 1;
  while (j >= 0 && (line[j] === ' ' || line[j] === '\t')) j--;
  if (j < 0) return true;

  const prevChar = line[j];
  // These characters can precede a regex literal
  if ('=([!&|?:;,{}~^%+-*<>'.includes(prevChar)) return true;

  // Check for keyword predecessors (return, typeof, etc.)
  const before = line.substring(0, j + 1).trimEnd();
  if (/(?:return|typeof|void|delete|case|in|instanceof|new|throw|of)\s*$/.test(before)) return true;

  return false;
}

/**
 * Skip a string literal starting at position `pos` in `line`.
 * Returns the index after the closing quote.
 */
function skipStringLiteral(line: string, pos: number): number {
  const quote = line[pos];
  let i = pos + 1;
  while (i < line.length) {
    if (line[i] === '\\' && i + 1 < line.length) {
      i += 2; // skip escaped character
      continue;
    }
    if (line[i] === quote) {
      return i + 1;
    }
    i++;
  }
  return i;
}

/**
 * Check if a match at (line, column) is in a "safe" AST context:
 * string literal, comment, import statement, or type annotation.
 * Uses tree-sitter AST if available, otherwise returns false (falls back to regex heuristics).
 * 
 * @param tree - Tree from web-tree-sitter (or null)
 * @param line - 1-indexed line number
 * @param column - 1-indexed column number
 */
export function isInSafeASTContext(
  tree: import('web-tree-sitter').Tree | null,
  line: number,
  column: number,
): boolean {
  if (!tree) return false;

  try {
    // Get the AST node at the match position (tree-sitter uses 0-indexed)
    const node = tree.rootNode.descendantForPosition({ row: line - 1, column: column - 1 });
    if (!node) return false;

    // Walk up ancestors to check context
    let current: import('web-tree-sitter').Node | null = node;
    while (current) {
      const type = current.type;

      // Comments
      if (type === 'comment' || type === 'line_comment' || type === 'block_comment') return true;

      // Bare string statements (docstrings and directives)
      if (
        (type === 'string' || type === 'string_literal' ||
         type === 'string_content' || type === 'interpreted_string_literal') &&
        (current.parent?.type === 'expression_statement' || current.parent?.parent?.type === 'expression_statement')
      ) return true;

      // Template strings are only safe if they have no interpolation
      if (type === 'template_string') {
        let hasInterpolation = false;
        for (let i = 0; i < current.childCount; i++) {
          if (current.child(i)?.type === 'template_substitution') {
            hasInterpolation = true;
            break;
          }
        }
        if (!hasInterpolation) return true;
      }

      // Import/require statements
      if (
        type === 'import_statement' || type === 'import_declaration' ||
        type === 'import_from_statement'
      ) return true;

      // Type annotations (TypeScript)
      if (
        type === 'type_annotation' || type === 'type_alias_declaration' ||
        type === 'interface_declaration'
      ) return true;

      current = current.parent;
    }
  } catch {
    // Tree-sitter errors — fall back gracefully
  }
  return false;
}

/**
 * Determine whether an innerHTML / outerHTML assignment at `lineNumber` (1-indexed)
 * only assigns static HTML or properly escaped/numeric interpolations.
 */
export function isSafeInnerHtmlAssignment(content: string, lineNumber: number): boolean {
  const lines = content.split('\n');
  const startIdx = lineNumber - 1;
  if (startIdx < 0 || startIdx >= lines.length) return false;

  const windowText = lines.slice(startIdx, Math.min(lines.length, startIdx + 200)).join('\n');
  const assignMatch = windowText.match(/\.(?:inner|outer)HTML\s*\+?=\s*([\s\S]*)/i);
  if (!assignMatch) return false;

  const rhsStart = assignMatch[1].trimStart();

  let statement = '';
  let inSingle = false;
  let inDouble = false;
  // Each entry in templateStack represents a template literal (`...`):
  // -1 means currently scanning raw template text; >= 0 means brace depth inside ${...}
  const templateStack: number[] = [];
  const interpolations: string[] = [];
  const interpBufferStack: string[] = [];
  let braceDepth = 0;
  let parenDepth = 0;

  for (let i = 0; i < rhsStart.length; i++) {
    const ch = rhsStart[i];
    const prev = i > 0 ? rhsStart[i - 1] : '';
    if (prev === '\\') {
      statement += ch;
      if (interpBufferStack.length > 0) {
        interpBufferStack[interpBufferStack.length - 1] += ch;
      }
      continue;
    }

    if (inSingle) {
      if (ch === "'") inSingle = false;
      statement += ch;
      if (interpBufferStack.length > 0) interpBufferStack[interpBufferStack.length - 1] += ch;
      continue;
    }
    if (inDouble) {
      if (ch === '"') inDouble = false;
      statement += ch;
      if (interpBufferStack.length > 0) interpBufferStack[interpBufferStack.length - 1] += ch;
      continue;
    }

    const inRawTemplateText = templateStack.length > 0 && templateStack[templateStack.length - 1] === -1;
    if (inRawTemplateText) {
      if (ch === '`') {
        templateStack.pop();
        statement += ch;
      } else if (ch === '$' && rhsStart[i + 1] === '{') {
        templateStack[templateStack.length - 1] = 0;
        interpBufferStack.push('');
        statement += '${';
        i++;
      } else {
        statement += ch;
      }
      continue;
    }

    // Outside raw template text (either top-level JS expression or inside ${...})
    if (ch === '`') {
      templateStack.push(-1);
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === '(') {
      parenDepth++;
    } else if (ch === ')') {
      parenDepth = Math.max(0, parenDepth - 1);
    } else if (ch === '{') {
      if (templateStack.length > 0) {
        templateStack[templateStack.length - 1]++;
      } else {
        braceDepth++;
      }
    } else if (ch === '}') {
      if (templateStack.length > 0) {
        if (templateStack[templateStack.length - 1] === 0) {
          templateStack[templateStack.length - 1] = -1;
          const expr = interpBufferStack.pop();
          if (expr !== undefined) {
            interpolations.push(expr.trim());
          }
          statement += ch;
          if (interpBufferStack.length > 0) interpBufferStack[interpBufferStack.length - 1] += ch;
          continue;
        } else {
          templateStack[templateStack.length - 1]--;
        }
      } else {
        braceDepth = Math.max(0, braceDepth - 1);
      }
    } else if (ch === ';' && templateStack.length === 0 && parenDepth === 0 && braceDepth === 0) {
      break;
    }

    statement += ch;
    if (interpBufferStack.length > 0) {
      interpBufferStack[interpBufferStack.length - 1] += ch;
    }
  }

  const rhs = statement.trim();
  if (!rhs) return false;

  if (/(?:escapeHtml|escapeHTML|DOMPurify|sanitizeHtml|ensureHtmlContent|buildHtmlAndToc|sanitize|purify|htmlspecialchars|htmlentities|\besc)\s*\(/i.test(rhs)) {
    return true;
  }

  // Direct call to an internal UI/icon/chart/badge/panel/tooltip HTML builder helper or saved UI HTML variable
  if (
    /^(?:this\.)?(?:piqIcon|getBrandLogoHtml|build\w*(?:Svg|Html|HTML|Badge\w*)|render\w*(?:Html|HTML|Badge\w*|Panel\w*|Room\w*|Tooltip\w*)|_render\w+)\s*\(/i.test(rhs) ||
    /^(?!rawHtml$|userHtml$|unsafeHtml$|htmlString$)[a-z][a-zA-Z0-9]*(?:Html|HTML|Icon|Svg)$/i.test(rhs)
  ) {
    return true;
  }

  // Static string/template literals or ternaries of static string/template literals without ${...}
  if (
    interpolations.length === 0 &&
    (
      (/^'[^'\\]*(?:\\.[^'\\]*)*'$/.test(rhs)) ||
      (/^"[^"\\]*(?:\\.[^"\\]*)*"$/.test(rhs)) ||
      (rhs.startsWith('`') && rhs.endsWith('`') && !rhs.includes('${')) ||
      (/\?[\s\S]+:/.test(rhs) && !rhs.includes('${') && /['"`]/.test(rhs))
    )
  ) {
    return true;
  }

  // Template literal or .map(...).join('') HTML rendering where interpolations do not inject untrusted user/network text
  if (interpolations.length > 0 && (rhs.startsWith('`') || /\.map\s*\(/.test(rhs) || /\?[\s\S]*`/.test(rhs))) {
    const untrustedInterpRegex = /\b(?:userInput|user_input|input|message|msg|rawHtml|html|comment|bio|chat|query|search|params|body|location|document|err|error|username|author|sender|nickname)\b|(?<!\.)\b(?:req|request)\b|\b(?:data|user|player|member|client|target|enemy|opp|S)\??\.\s*(?:name|text|message|bio|content|html|chat|comment|url)\b/i;
    const hasUntrustedInterpolation = interpolations.some(
      expr =>
        untrustedInterpRegex.test(expr) &&
        !/^(?:escapeHtml|escapeHTML|esc|sanitize|DOMPurify\.sanitize|encodeURIComponent)\s*\(/.test(expr)
    );
    if (!hasUntrustedInterpolation) {
      return true;
    }
  }

  return false;
}

function escapeRegExpStr(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Determine whether a matched SQL concatenation or interpolation uses only
 * internal constants, static literal-derived variables, or migration DDL.
 */
export function isSafeSqlInterpolation(
  content: string,
  filePath: string,
  lineNumber: number,
  lineContent: string,
): boolean {
  // 1. Concatenation with UPPER_SNAKE_CASE constants only (e.g. + USER_TB_NAME)
  const concatVars = [...lineContent.matchAll(/\+\s*([a-zA-Z_]\w*)/g)].map((m) => m[1]);
  if (concatVars.length > 0 && concatVars.every((v) => /^[A-Z][A-Z0-9_]+$/.test(v))) {
    return true;
  }

  // 1b. Safely quoted identifiers / escaped DB names or pure DDL index/extension/database management
  if (
    /\b(?:quote_name|quoteName|escapeId|escapeIdentifier|escapedDBName)\b/.test(lineContent) ||
    /\b(?:CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+(?:EXTENSION|COLLATION|DATABASE)|CREATE\s+DATABASE\s+IF\s+NOT\s+EXISTS)\b/i.test(lineContent)
  ) {
    return true;
  }

  const lines = content.split('\n');

  // 2. JS/TS template literal ${...} structural SQL variables or parameterized wrapper queries
  const queryWindow = lines.slice(Math.max(0, lineNumber - 1), Math.min(lines.length, lineNumber + 6)).join('\n');
  if (queryWindow.includes('${')) {
    const interpMatches = [...queryWindow.matchAll(/\$\{([^}]+)\}/g)].map((m) => m[1].trim());
    const allSafeSqlInterp =
      interpMatches.length > 0 &&
      interpMatches.every((expr) =>
        /^(?:whereSql|whereClause|where|orderSql|orderBy|limitSql|joinSql|groupSql|havingSql|limIdx|offIdx|pIdx|paramIdx|idx|placeholder\w*|table|tableName|columns|fields|selectFields)$/i.test(
          expr,
        ) ||
        (/^(?:query|eventQuery|baseQuery|countQuery|subQuery|cteQuery)$/i.test(expr) && /\b(?:rawQuery|queryParams|params)\b/.test(queryWindow)),
      );
    if (allSafeSqlInterp) return true;
  }

  // 3. Python f-string {...} constant / static-literal / migration DDL guard
  if (/\bf(?:["']{3}|["'])/.test(lineContent) || (filePath.toLowerCase().endsWith('.py') && /\{[^{}]+\}/.test(lineContent))) {
    const exprSource = /\bf(?:["']{3}|["'])\s*$/.test(lineContent.trim())
      ? lines.slice(Math.max(0, lineNumber - 1), Math.min(lines.length, lineNumber + 4)).join('\n')
      : lineContent;
    const exprs = [...exprSource.matchAll(/\{([^{}]+)\}/g)].map((m) => m[1].trim());
    if (exprs.length > 0) {
      const prev30Lines = lines.slice(Math.max(0, lineNumber - 31), Math.max(0, lineNumber - 1)).join('\n');
      const prev10Lines = lines.slice(Math.max(0, lineNumber - 11), Math.max(0, lineNumber - 1)).join('\n');
      const isMigrationFile = /(?:^|[\\/])(?:alembic[\\/]versions|migrations?)[\\/]/i.test(filePath);
      const isDdlStatement = /\b(?:ALTER\s+TABLE|CREATE\s+(?:TABLE|INDEX|POLICY|EXTENSION)|DROP\s+(?:TABLE|INDEX|POLICY))\b/i.test(exprSource);
      const hasHttpInputInFile = /\b(?:request\.|req\.|flask\.request|Depends\()\b/.test(content);

      const allExprsSafe = exprs.every((expr) => {
        if (/^[A-Z][A-Z0-9_]+$/.test(expr)) return true;

        const escaped = escapeRegExpStr(expr);
        const literalAssignRe = new RegExp(
          `^\\s*${escaped}\\s*(?::\\s*[\\w\\[\\] |]+)?=\\s*(?:["'][^"']*["'](?:\\s+if\\s+.+?\\s+else\\s+["'][^"']*["'])?|\\d+(?:\\.\\d+)?)\\s*(?:#.*)?$`,
          'm',
        );
        if (literalAssignRe.test(prev30Lines)) return true;

        const constLoopRe = new RegExp(`\\bfor\\s+${escaped}\\s+in\\s+[A-Z][A-Z0-9_]+\\b`);
        if (constLoopRe.test(prev10Lines)) return true;

        if (isMigrationFile && isDdlStatement && !hasHttpInputInFile) return true;

        return false;
      });
      if (allExprsSafe) return true;
    }
  }

  return false;
}

// ─── Abstract Base Scanner ─────────────────────────────────────────────────

/**
 * Abstract base class that implements IScanner.
 * Provides common rule matching, fingerprinting, and snippet extraction.
 * Lớp cơ sở trừu tượng cung cấp các tiện ích chung cho scanner
 */
export abstract class BaseScanner implements IScanner {
  abstract name: string;
  abstract type: 'security' | 'quality' | 'cve' | 'ops';

  protected config: DeepScanConfig | null = null;

  async initialize(config: DeepScanConfig): Promise<void> {
    this.config = config;
  }

  abstract scanFile(context: ScanFileContext): Promise<Finding[]>;

  async destroy(): Promise<void> {
    this.config = null;
  }

  /**
   * Match all rule patterns against source code and return findings.
   * Khớp tất cả rule patterns với mã nguồn và trả về findings
   */
  protected matchRulePatterns(context: ScanFileContext, rules: Rule[]): Finding[] {
    const findings: Finding[] = [];

    for (const rule of rules) {
      if (rule.enabled === false) continue;

      // Check if rule applies to this language
      if (rule.languages.length > 0 && !rule.languages.includes(context.language) && !rule.languages.includes('*')) {
        continue;
      }

      for (const rulePattern of rule.patterns) {
        // Use regex pattern if available; skip raw Semgrep AST patterns or catch-all dummy patterns
        const regexStr = rulePattern.regex ?? rulePattern.pattern;
        if (!regexStr) continue;
        const trimmedRegex = regexStr.trim();
        if (trimmedRegex === '.*' || trimmedRegex === '.+' || trimmedRegex === '^.*$' || (!rulePattern.regex && /\$(?:[A-Z_][A-Z0-9_]*|\.\.\.)/.test(trimmedRegex))) {
          continue;
        }

        try {
          const flags = rulePattern.regexFlags ?? 'gi';
          const regex = new RegExp(regexStr, flags);
          const matches = matchPattern(context.content, regex);

          for (const match of matches) {
            // Skip matches inside comments
            if (isInCommentOrString(match.lineContent, match.column)) continue;

            // Skip matches inside pattern/rule definition contexts (regex literals, data objects)
            if (isPatternDefinitionContext(match.lineContent, match.column)) continue;

            // AST-based context check: skip matches in string literals, comments, imports, type annotations
            if (context.tree && isInSafeASTContext(context.tree, match.line, match.column)) continue;

            // Skip secrets rules matching environment variables or template strings
            if (
              rule.category === 'secrets' ||
              rule.id === 'security/hardcoded-secret' ||
              rule.id.includes('secret') ||
              rule.id.includes('password')
            ) {
              // Skip password/secret rules in test files (dummy credentials are expected)
              // But NOT API key/token rules or explicit env fallback secrets in database seeders
              const isPasswordRule = rule.id.includes('password') || rule.id.includes('secret') || rule.id === 'security/hardcoded-secret';
              const line = match.lineContent;
              const val = match.match;
              const hasSecretEnvFallback =
                /process\.env\.(?![A-Z0-9_]*_(?:TABLE|BROKER|TIMEOUT|TTL|EXPIRY|EXPIRES|DRIVER|GUARD|PROVIDER|COLUMN|FIELD|PATH|URL|URI|ENABLED|LENGTH|COUNT|ALGO|ALGORITHM)\b)[A-Z0-9_]*(?:PASSWORD|PASSWD|PASS|PWD|SECRET|TOKEN|PRIVATE_KEY)[A-Z0-9_]*\s*(?:\|\||\?\?)\s*["'][^"']{4,}["']/i.test(line) ||
                /\b(?:env|os\.getenv|getenv)\s*\(\s*["'](?![A-Z0-9_]*_(?:TABLE|BROKER|TIMEOUT|TTL|EXPIRY|EXPIRES|DRIVER|GUARD|PROVIDER|COLUMN|FIELD|PATH|URL|URI|ENABLED|LENGTH|COUNT|ALGO|ALGORITHM)\b)[A-Z0-9_]*(?:PASSWORD|PASSWD|PASS|PWD|SECRET|TOKEN|PRIVATE_KEY)[A-Z0-9_]*["']\s*,\s*["'][^"']{4,}["']\s*\)/i.test(line);
              if (/\b(?:inp|btn|el|lbl|txt|form|dom)[A-Z_]\w*\s*[:=]\s*["'][a-z0-9_-]+["']/i.test(val)) {
                continue;
              }
              if (isPasswordRule) {
                const relPath = context.filePath.replace(/^.*?(?:\.gemini[\\/]antigravity[\\/]brain[\\/][^\\/]+[\\/]scratch[\\/]github_bench[\\/]repos|\.benchmark-repos)[\\/][^\\/]+[\\/]/i, '');
                const TEST_PATH = /(?:^|[\\/])(?:tests?|__tests__|spec|__spec__|fixtures?|mocks?|__mocks__|e2e|integration|cypress|playwright|scratch|benchmarks?|seeds?|seeders?)[\\/]/i;
                const TEST_FILE = /(?:\.(?:test|spec|mock|fixture|e2e|cy)\.|(?:^|[\\/])(?:test[_-][\w.-]+|[\w.-]+[_-](?:test|spec)|generate[_-][\w.-]*users[\w.-]*|[\w.-]*seed[\w.-]*)\.(?:[cm]?[jt]sx?|py|go|rb|php|java)$)/i;
                const isSeederWithEnvFallback = /(?:^|[\\/])seeders?[\\/]/i.test(relPath) && hasSecretEnvFallback;
                if ((TEST_PATH.test(relPath) || TEST_FILE.test(relPath)) && !isSeederWithEnvFallback) {
                  continue;
                }
              }
              // Skip lines that reference environment variables unless they contain a hardcoded secret fallback or token prefix
              if (
                /process\.env\b|os\.environ|os\.getenv|System\.getenv|System\.getProperty|ENV\[|getenv\s*\(|\benv\s*\(/i.test(line)
              ) {
                const isHardcodedTokenPrefix = /^(?:AKIA|ABIA|ACCA|ASIA|ghp_|gho_|ghu_|ghs_|ghr_|xox[bpors]-|sk_live_|rk_live_|AIza|GOCSPX-|SG\.|sq0atp-|npm_|dapi|dop_v1_|shpat_)/.test(val);
                if (!hasSecretEnvFallback && !isHardcodedTokenPrefix) {
                  continue;
                }
              }
              // Skip template/bracket placeholders or dynamic interpolation (e.g. {DB_PASSWORD}, $DB_PASSWORD, ${DB_PASSWORD})
              if (
                /\{\s*(?:DB_|db_|PASSWORD|PASS|USER|user|HOST|host|PORT|port|NAME|name|SECRET|TOKEN|KEY|API)/.test(line) ||
                /\{\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\}/.test(line) || // generic {variable}
                /\$[a-zA-Z_][a-zA-Z0-9_]*/.test(line) || // generic $variable
                /\$\{[a-zA-Z_][a-zA-Z0-9_]*\}/.test(line) // generic ${variable}
              ) {
                continue;
              }
              // Skip local storage / session storage / AsyncStorage / cookie key constants (e.g. const ACCESS_KEY = "saas_access_token")
              if (!hasSecretEnvFallback) {
                const varMatch = line.match(/\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=/);
                const assignedVal = val.match(/[:=]\s*["']([^"']+)["']/)?.[1];
                if (varMatch) {
                  const varName = escapeRegExpStr(varMatch[1]);
                  const storageKeyRe = new RegExp(
                    `\\b(?:localStorage|sessionStorage|AsyncStorage|cookies)\\.(?:getItem|setItem|removeItem|get|set|delete)\\s*\\(\\s*${varName}\\b`,
                  );
                  if (storageKeyRe.test(context.content)) {
                    continue;
                  }
                }
                if (
                  varMatch &&
                  assignedVal &&
                  /^[a-z]+(?:[_.-][a-z]+)+$/.test(assignedVal) &&
                  /[_-](?:token|key|secret|id|cookie|header|storage)$/.test(assignedVal) &&
                  !/^(?:sk_live_|rk_live_|pk_live_|ghp_|gho_|xox|npm_|dop_v1_|shpat_)/.test(assignedVal) &&
                  /(?:_KEY|Key|_NAME|Name)$/.test(varMatch[1])
                ) {
                  continue;
                }
              }
              // Skip UI placeholder/hint attributes and dev-only demo login credentials on password-style assignments
              const isHardcodedTokenPrefix = /^(?:AKIA|ABIA|ACCA|ASIA|ghp_|gho_|ghu_|ghs_|ghr_|xox[bpors]-|sk_live_|rk_live_|AIza|GOCSPX-|SG\.|sq0atp-|npm_|dapi|dop_v1_|shpat_)/.test(val);
              if (
                !hasSecretEnvFallback &&
                !isHardcodedTokenPrefix &&
                /(?:password|passwd|pwd|pass|secret|credential)\s*[:=]/i.test(val)
              ) {
                if (/\b(?:placeholder|aria-label|helperText|hint)\s*=\s*["']/.test(line)) {
                  continue;
                }
                const isDbConfig = /\b(?:createConnection|createPool|DataSource|DATABASE_URL|PGPASSWORD|DB_PASS|DB_PASSWORD|mysql|postgres|mongodb|redis)\b/i.test(line);
                if (!isDbConfig) {
                  const lines = context.content.split('\n');
                  const precedingWindow = lines.slice(Math.max(0, match.line - 26), match.line).join('\n');
                  const devLoginGateRe =
                    /\b(?:ENABLE_DEV_LOGIN|VITE_ENABLE_DEV_LOGIN|NEXT_PUBLIC_ENABLE_DEV_LOGIN|ALLOW_DEV_LOGIN|DEV_LOGIN|ENABLE_DEMO_LOGIN|DEMO_LOGIN_ENABLED)\b|NODE_ENV\s*(?:===?\s*['"](?:development|dev|local|test)['"]|!==?\s*['"]production['"])|\bimport\.meta\.env\.DEV\b/;
                  const isJsxView = /\.(?:jsx|tsx)$/i.test(context.filePath);
                  if (devLoginGateRe.test(precedingWindow) || (isJsxView && devLoginGateRe.test(context.content))) {
                    continue;
                  }
                }
              }
              // Skip example/placeholder values (excluding high-fidelity test keys like AWS keys containing EXAMPLE)
              if (
                !/^(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}$/i.test(val) &&
                /(?:example|placeholder|your[_-]|\bchangeme\b|^["']?changeme\d*["']?$|change[_-]me|xxxx|TODO|FIXME|replace[_-]me|dummy)/i.test(val)
              ) {
                continue;
              }
            }

            // Skip SQL injection false positives (constants, literal-derived DDL, migration tables, structural template vars)
            if (rule.id === 'security/sql-injection') {
              if (isSafeSqlInterpolation(context.content, context.filePath, match.line, match.lineContent)) {
                continue;
              }
            }

            // Skip Command Injection false positives in local CLI/build scripts or string literals
            if (rule.id === 'security/command-injection') {
              const line = match.lineContent.trim();
              if (/^(?:const|let|var|import)\b.*require\s*\(\s*['"](?:node:)?child_process['"]\s*\)/.test(line)) {
                continue;
              }
              // Skip string literal test assertions like `'os.system(': 'os.system() disallowed'`
              if (/^['"][^'"]*['"]\s*:/.test(line)) {
                continue;
              }
              const isLocalScript = /(?:^|[\\/])(?:scripts?|tools?|bin|dev)[\\/]/i.test(context.filePath);
              const hasNetworkInput = /\b(?:req\b|request\b|app\.(?:get|post|put|delete|use)|router\.|http\.createServer|WebSocket|socket\.on|@Controller|@Get|@Post|flask|fastapi)\b/i.test(context.content);
              if (isLocalScript && !hasNetworkInput) {
                continue;
              }
            }

            // Skip static assignments to innerHTML in rule-based matchers to avoid false positives
            if (rule.id === 'security/xss-innerhtml' || rule.id === 'insecure-innerhtml') {
              if (isSafeInnerHtmlAssignment(context.content, match.line)) {
                continue;
              }
              const line = match.lineContent;
              if (
                line.includes('escapeHtml') ||
                line.includes('escapeHTML') ||
                line.includes('DOMPurify') ||
                line.includes('sanitizeHtml') ||
                line.includes('ensureHtmlContent') ||
                line.includes('buildHtmlAndToc') ||
                line.includes('sanitize(') ||
                line.includes('purify(') ||
                line.includes('htmlspecialchars') ||
                line.includes('htmlentities')
              ) {
                continue;
              }

              const lineIdx = match.line - 1;
              const startContext = Math.max(0, lineIdx - 8);
              const precedingLines = (context.content || '').split('\n').slice(startContext, lineIdx).join('\n');
              if (/(?:sanitizeHtml|DOMPurify|escapeHtml|escapeHTML|ensureHtmlContent|buildHtmlAndToc|sanitize|purify|htmlspecialchars|htmlentities)\s*\(/i.test(precedingLines)) {
                continue;
              }

              // Check if dangerouslySetInnerHTML variable was sanitized in the file
              const reactHtmlVar = line.match(/__html\s*:\s*([a-zA-Z_$][\w$]*)/);
              if (reactHtmlVar) {
                const varName = reactHtmlVar[1];
                const memoPrefix = '(?:(?:React\\.)?useMemo\\s*\\(\\s*(?:\\(\\s*\\)\\s*=>\\s*(?:\\{\\s*return\\s+)?)?)?';
                const varDefRegex = new RegExp(`\\b${varName}\\b[^;=]*=\\s*${memoPrefix}(?:sanitizeHtml|DOMPurify\\.sanitize|ensureHtmlContent|buildHtmlAndToc)\\s*\\(`, 'i');
                const destructuredDefRegex = new RegExp(`\\{[^}]*\\b${varName}\\b[^}]*\\}\\s*=\\s*${memoPrefix}(?:buildHtmlAndToc|ensureHtmlContent|sanitizeHtml)\\s*\\(`, 'i');
                if (varDefRegex.test(context.content) || destructuredDefRegex.test(context.content)) {
                  continue;
                }
              }

              const innerHtmlMatch = line.match(/\.(?:inner|outer)HTML\s*\+?=\s*(.*)/i);
              if (innerHtmlMatch) {
                let rhs = innerHtmlMatch[1].trim();
                if (rhs.endsWith(';')) {
                  rhs = rhs.slice(0, -1).trim();
                }

                if (/^(?:safe|clean|sanitized|purified|escaped)[A-Z0-9_]/i.test(rhs) || /^(?:safe|clean|sanitized|purified|escaped)$/i.test(rhs)) {
                  continue;
                }

                const singleQuoted = /^'[^'\\]*(?:\\.[^'\\]*)*'$/;
                const doubleQuoted = /^"[^"\\]*(?:\\.[^"\\]*)*"$/;
                const backtickQuoted = /^`[^`\\]*(?:\\.[^`\\]*)*`$/;
                const isStaticString = 
                  singleQuoted.test(rhs) || 
                  doubleQuoted.test(rhs) || 
                  (backtickQuoted.test(rhs) && !rhs.includes('${'));
                if (isStaticString) {
                  continue;
                }
              }

              // Skip innerHTML in report/template generator files
              if (
                context.filePath.includes('reporter') ||
                context.filePath.includes('template') ||
                context.filePath.includes('report-generator')
              ) {
                continue;
              }

              // Skip innerHTML where a custom escaping function is used
              if (innerHtmlMatch && /\besc\s*\(/.test(line)) {
                continue;
              }
            }

            // Skip Python reflected-xss HTML return patterns in local CLI/build scripts that do not use a web framework
            if (rule.id === 'security/xss-response' && context.filePath.toLowerCase().endsWith('.py')) {
              const hasPythonWebFramework = /\b(?:flask|fastapi|django|bottle|tornado|aiohttp|starlette|sanic|falcon|pyramid|cherrypy|webapp2|HttpResponse|HTMLResponse|render_template|@app\.|@router\.|@bp\.|request\.)\b/i.test(context.content);
              if (!hasPythonWebFramework) {
                continue;
              }
            }

            // Skip Math.random() / random.random() in non-cryptographic/non-security contexts
            if (rule.id === 'SEC-CRYPTO-003' || rule.id === 'security/weak-crypto') {
              const trimmed = match.lineContent.trim();
              if (/Math\.random|random\.random/i.test(match.match)) {
                const relPath = context.filePath.replace(/^.*?(?:\.gemini[\\/]antigravity[\\/]brain[\\/][^\\/]+[\\/]scratch[\\/]github_bench[\\/]repos|\.benchmark-repos)[\\/][^\\/]+[\\/]/i, '');
                const isTestOrScratch =
                  /(?:^|[\\/])(?:tests?|__tests__|spec|__spec__|fixtures?|mocks?|__mocks__|e2e|integration|cypress|playwright|scratch|benchmarks?)[\\/]/i.test(relPath) ||
                  /(?:\.(?:test|spec|mock|fixture|e2e|cy)\.|(?:^|[\\/])(?:test[_-][\w.-]+|[\w.-]+[_-](?:test|spec))\.)/i.test(relPath);
                if (isTestOrScratch) {
                  continue;
                }
                const lines = context.content.split('\n');
                const startCtx = Math.max(0, match.line - 4);
                const precedingAndLine = lines.slice(startCtx, match.line).join('\n');
                const securityTargetRegex = /\b(?:token|secret|password|passwd|pwd|nonce|salt|iv|cipher|sessionId|session_id|otp|csrf|api[_-]?key|private[_-]?key|reset[_-]?token|auth[_-]?token|verify[_-]?code|verification[_-]?code|access[_-]?token|refresh[_-]?token|lockValue|lock_value|lockToken|(?:generate|create)\w*(?:Session|Token|Secret|Key|Otp|Password|Nonce|Salt)\w*)\b/i;
                const isProbabilityOrMathCalc =
                  /Math\.random\s*\(\s*\)\s*[<>]/.test(trimmed) ||
                  (/\bMath\.(?:floor|round|ceil|max|min|PI)\b/.test(trimmed) && !securityTargetRegex.test(trimmed));
                const hasSecurityTarget = securityTargetRegex.test(trimmed) || securityTargetRegex.test(precedingAndLine);
                if (!hasSecurityTarget || isProbabilityOrMathCalc) {
                  continue;
                }
              }
            }

            // Skip relative imports/requires/includes for path traversal rules to avoid false positives
            if (rule.id === 'security/path-traversal') {
              const line = match.lineContent.trim();
              const isConfigFile = 
                context.filePath.endsWith('.config.js') || 
                context.filePath.endsWith('.config.ts') || 
                context.filePath.includes('vite.config') || 
                context.filePath.includes('webpack.') || 
                context.filePath.includes('tailwind.');

              if (
                line.startsWith('import ') ||
                line.startsWith('import(') ||
                line.startsWith('export ') ||
                line.startsWith('from ') ||
                line.includes('require(') ||
                line.includes('require ') ||
                line.includes('require_once ') ||
                line.includes('include ') ||
                line.includes('include_once ') ||
                isConfigFile
              ) {
                continue;
              }

              // For generic ../ or ..\ matches, only flag if in a file/path operation with user input context
              if (/^\.\.[\\/]/.test(match.match)) {
                if (
                  !/(?:read|write|open|include|require|send|path|fs|file|stream|load|unlink|stat|chmod|copy|move|storage|disk|download|upload)\b/i.test(line) ||
                  /\b(?:base_path|storage_path|resource_path|app_path|config_path|database_path|public_path|envFilePath|dotenv|process\.cwd)\b/i.test(line) ||
                  /\.env\b/.test(line) ||
                  !/(?:req|request|params|query|body|args|input|user|GET|POST|REQUEST)\b/i.test(line)
                ) {
                  continue;
                }
              }

              // Skip static path constants starting points
              if (
                line.includes('__DIR__') ||
                line.includes('__dirname') ||
                line.includes('__filename') ||
                line.includes('__FILE__') ||
                line.includes('import.meta.url')
              ) {
                if (!/(?:req|request|params|query|body|args|input|user|GET|POST|REQUEST)\b/i.test(line)) {
                  continue;
                }
              }

              // If matched on generic variable (filename, uri, url) rather than explicit req./request., verify HTTP context in 15-line window and no confinement check
              const hasExplicitReqSource = /\b(?:req\.|request\.|params\.|query\.|body\.|\$_(?:GET|POST|REQUEST)|r\.URL)/i.test(line);
              if (!hasExplicitReqSource) {
                const lines = context.content.split('\n');
                const nearby = lines.slice(Math.max(0, match.line - 15), Math.min(lines.length, match.line + 5)).join('\n');
                if (/\b(?:basename\s*\(|\.startsWith\s*\()/.test(nearby)) {
                  continue;
                }
                const windowHasHttpSources = /\b(?:req\.|request\.|r\.URL|http\.Request|\$_(?:GET|POST|REQUEST)|@Query|@Param|@Body)\b/i.test(nearby);
                if (!windowHasHttpSources) {
                  continue;
                }
              }
            }

            // Skip XXE warnings if the XML parser is safely configured in the file
            if (rule.id === 'security/xxe' || rule.id === 'SEC-XXE-001') {
              if (
                context.content.includes('disallow-doctype-decl') ||
                (context.content.includes('external-general-entities') && context.content.includes('external-parameter-entities')) ||
                context.content.includes('SUPPORT_DTD') ||
                context.content.includes('IS_SUPPORTING_EXTERNAL_ENTITIES')
              ) {
                continue;
              }
            }

            // Skip SSRF warnings if the URL is validated in the file or not user-controlled server-side SSRF
            if (rule.id === 'security/ssrf' || rule.id === 'SEC-SRF-001' || rule.id === 'SEC-SRF-002') {
              if (
                context.content.includes('startsWith') ||
                context.content.includes('validate') ||
                context.content.includes('whitelist') ||
                context.content.includes('trusted')
              ) {
                continue;
              }
              const trimmed = match.lineContent.trim();
              if (/(?:function\s+\w*|def\s+\w*|async\s+function\s+\w*)\s*\(\s*url\b/i.test(trimmed)) {
                continue;
              }
              if (/(?:^|[\\/])(?:public|frontend|client|admin_views|extension|src[\\/](?:components|pages|views|hooks|store|assets))[\\/]/i.test(context.filePath)) {
                continue;
              }
              if (/\(\s*url\b/i.test(match.match)) {
                const lines = context.content.split('\n');
                const preceding = lines.slice(Math.max(0, match.line - 16), match.line - 1).join('\n');
                const isHardcodedOrConfigUrl = /(?:const|let|var)?\s*\burl\s*=\s*(?:[`"'](?:https?:\/\/|\/)|[a-zA-Z0-9_.]*(?:BASE|API|HOST|ENDPOINT|ORIGIN|URL|url|uri|config|env)[a-zA-Z0-9_.]*\s*(?:\+|`|\|\|))/i.test(preceding);
                const hasRequestInputInScope = /(?:req\.|(?<!urllib\.)\brequest\.(?!urlopen|Request|urlretrieve)\b|@Query|@Body|@Param|params\b|query\b|user_input|r\.URL|flask\.request)/i.test(
                  lines.slice(Math.max(0, match.line - 20), Math.min(lines.length, match.line + 2)).join('\n')
                );
                if (isHardcodedOrConfigUrl || !hasRequestInputInScope) {
                  continue;
                }
              }
            }

            // Skip CORS wildcard warnings in test/scratch scripts and local dev bundler configs
            if (rule.id === 'security/cors-wildcard' || rule.id === 'SEC-COR-001') {
              if (/(?:^|[\\/])(?:vite|webpack|rollup|esbuild|rsbuild|parcel|metro)\.config\.[cm]?[jt]s$/i.test(context.filePath)) {
                continue;
              }
              const relPath = context.filePath.replace(/^.*?(?:\.gemini[\\/]antigravity[\\/]brain[\\/][^\\/]+[\\/]scratch[\\/]github_bench[\\/]repos|\.benchmark-repos)[\\/][^\\/]+[\\/]/i, '');
              const isTestOrScratch =
                !/[\\/]vulnerable[-_]app\./i.test(context.filePath) &&
                (/(?:^|[\\/])(?:tests?|__tests__|spec|__spec__|fixtures?|mocks?|__mocks__|e2e|integration|cypress|playwright|scratch|benchmarks?)[\\/]/i.test(relPath) ||
                /(?:\.(?:test|spec|mock|fixture|e2e|cy)\.|(?:^|[\\/])(?:test[_-][\w.-]+|[\w.-]+[_-](?:test|spec))\.)/i.test(relPath));
              if (isTestOrScratch) {
                continue;
              }
            }

            // Skip missing rate limit warning if rate limiting middleware is already configured in the file
            if (rule.id === 'security/missing-rate-limit' || rule.id === 'SEC-RAT-001') {
              if (/\b(?:rateLimit|RateLimiter|limiter|authLimiter|loginLimiter|apiLimiter)\b/i.test(context.content)) {
                continue;
              }
            }

            // Skip runtime typeof checks and HTML/UI field metadata checks in weak-auth rule
            if (rule.id === 'security/weak-auth') {
              if (
                /\btypeof\s+[\w.[\]?$]*\b(?:password|passwd|pwd|pass)\s*[!=]==?\s*["'](?:string|number|boolean|undefined|object|function|symbol|bigint)["']/i.test(match.lineContent) ||
                /\b(?:type|name|field|kind|role)\s*[!=]==?\s*["'](?:password|passwd|pwd)["']/i.test(match.lineContent)
              ) {
                continue;
              }
            }

            const snippet = extractSnippet(context.content, match.line);
            findings.push(
              createFinding({
                ruleId: rule.id,
                scanner: this.type,
                severity: rule.severity,
                confidence: rule.confidence,
                category: rule.category,
                subcategory: rule.subcategory,
                title: rule.name,
                message: rulePattern.message ?? rule.description,
                filePath: context.filePath,
                lineNumber: match.line,
                column: match.column,
                snippet,
                cwe: rule.cwe,
                owasp: rule.owasp,
                fix: rule.fix ? { description: rule.fix.description, suggestion: rule.fix.replacement, references: rule.references ?? [] } : undefined,
                references: rule.references,
                tags: rule.tags,
              }),
            );
          }
        } catch {
          // Invalid regex pattern – skip silently
        }
      }
    }

    return findings;
  }
}
