// ─── Complexity Analyzer ───────────────────────────────────────────────────
// Phân tích độ phức tạp: cyclomatic, nesting depth, function length
// Calculates cyclomatic complexity, detects deep nesting and long functions

import type { Finding } from '../../../types/finding.js';
import type { ScanFileContext } from '../../../types/scanner.js';
import type { QualityThresholds } from '../../../types/config.js';
import { createFinding, extractSnippet } from '../../base-scanner.js';

// ─── Default Thresholds ────────────────────────────────────────────────────

const DEFAULT_THRESHOLDS: QualityThresholds = {
  maxComplexity: 10,
  maxCognitiveComplexity: 15,
  maxFileLength: 500,
  maxFunctionLength: 50,
  maxNestingDepth: 4,
  minCommentRatio: 0.1,
};

// ─── Regex Patterns for Decision Points ────────────────────────────────────

/** Decision point patterns for brace-delimited languages */
const DECISION_POINT_PATTERNS: RegExp[] = [
  /\bif\s*\(/,                      // if statements
  /\belse\s+if\s*\(/,              // else if
  /\bfor\s*\(/,                     // for loops
  /\bforeach\s*\(/,                 // PHP foreach loops
  /\bwhile\s*\(/,                   // while loops
  /\bdo\s*\{/,                      // do-while
  /\bcase\s+[^:]+:/,               // switch case
  /\bcatch\s*\(/,                   // catch blocks
  /\?\s*[^:?]+\s*:/,               // ternary operator
  /&&(?!=)/,                         // logical AND
  /\|\|(?!=)/,                       // logical OR
  /\?\?/,                           // nullish coalescing
];

/** Decision point patterns for Python */
const PYTHON_DECISION_PATTERNS: RegExp[] = [
  /\bif\b/,
  /\belif\b/,
  /\bfor\b/,
  /\bwhile\b/,
  /\bexcept\b/,
  /\band\b/,
  /\bor\b/,
];

/** Keywords that look like `keyword(...) {` but are control-flow statements, not function declarations */
const NON_FUNCTION_KEYWORDS = new Set([
  'if', 'else', 'elseif', 'for', 'foreach', 'while', 'switch', 'catch', 'match',
  'try', 'do', 'return', 'throw', 'new', 'array', 'fn', 'isset', 'empty', 'unset',
  'list', 'use', 'declare', 'synchronized', 'with', 'using',
]);

/** Function declaration/expression patterns */
const FUNCTION_PATTERNS: RegExp[] = [
  /(?:function\s+\w+|(?:const|let|var)\s+\w+\s*=\s*(?:async\s+)?function)\s*\(/,
  /(?:const|let|var)\s+\w+\s*=\s*(?:async\s+)?\([^)]*\)\s*=>/,
  /(?:const|let|var)\s+\w+\s*=\s*(?:async\s+)?\w+\s*=>/,
  /(?:public|private|protected|static|async)\s+\w+\s*\([^)]*\)\s*(?::\s*\w+[<\[\]>|&\s]*)?\s*\{/,
  /\w+\s*\([^)]*\)\s*\{/,  // method shorthand
  /^(?:async\s+)?def\s+\w+\s*\(/, // Python function def / async def
];

// ─── Nesting Depth Tracking ───────────────────────────────────────────────

interface NestingInfo {
  line: number;
  depth: number;
}

/**
 * Track control-flow / callback nesting depth throughout the file,
 * ignoring object literal / config braces so returned objects do not inflate depth.
 * Theo dõi độ sâu lồng nhau trong tệp, loại bỏ nhiễu từ JSX, Template literals và Object literals
 */
function calculateNestingDepths(lines: string[], filePath?: string): NestingInfo[] {
  const results: NestingInfo[] = [];
  let blockDepth = 0;
  const braceKindStack: Array<'block' | 'object'> = [];
  let inMultiLineComment = false;

  const isMarkupFile = filePath && /\.(?:jsx|tsx|vue|svelte|blade\.php|html)$/i.test(filePath);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();

    // Track multi-line comments
    if (line.includes('/*') && !line.includes('*/')) {
      inMultiLineComment = true;
    }
    if (line.includes('*/')) {
      inMultiLineComment = false;
      results.push({ line: i + 1, depth: blockDepth });
      continue;
    }
    if (inMultiLineComment || line.startsWith('//') || line.startsWith('#') || line.startsWith('*') || line.startsWith('<!--')) {
      results.push({ line: i + 1, depth: blockDepth });
      continue;
    }

    // Clean string literals to avoid counting braces inside strings
    let cleanLine = line
      .replace(/"(?:[^"\\]|\\.)*"/g, '""')
      .replace(/'(?:[^'\\]|\\.)*'/g, "''")
      .replace(/`(?:\\[\s\S]|[^`\\])*`/g, '``')
      .replace(/\{\{--[\s\S]*?--\}\}/g, '') // Blade comments
      .replace(/\{\{\s*[\s\S]*?\s*\}\}/g, '') // Blade echoes {{ ... }}
      .replace(/\{!\s*[\s\S]*?\s*!\}/g, '') // Blade raw echoes {!! ... !!}
      .replace(/\{\/\*[\s\S]*?\*\/\}/g, '') // JSX comments {/* ... */}
      .replace(/\$\{[^}]*\}/g, ''); // Template literal variables ${...}

    // In markup files (JSX/TSX/Blade), remove inline single-line JSX prop bindings like className={...} or style={{...}}
    if (isMarkupFile) {
      cleanLine = cleanLine
        .replace(/style=\{\{[^}]*\}\}/g, '')
        .replace(/=\s*\{[^}]*\}/g, '=val')
        .replace(/<[A-Za-z0-9_.-]+[^>]*>/g, '') // strip opening JSX/HTML tags
        .replace(/<\/[A-Za-z0-9_.-]+>/g, ''); // strip closing JSX/HTML tags
    }

    // Strip single-line object literals { a: 1, b: 2 } to avoid false block depth
    cleanLine = cleanLine.replace(/\{[^{}]*\}/g, '');

    let lineBlockOpens = 0;
    for (let k = 0; k < cleanLine.length; k++) {
      const ch = cleanLine[k];
      if (ch === '{') {
        const beforeBrace = cleanLine.slice(0, k).trimEnd();
        const isObjectLiteral =
          beforeBrace === '' ||
          /(?:return|export\s+default|[:=,(\[])$/.test(beforeBrace) && !/=>$/.test(beforeBrace);
        if (isObjectLiteral) {
          braceKindStack.push('object');
        } else {
          braceKindStack.push('block');
          blockDepth++;
          lineBlockOpens++;
        }
      } else if (ch === '}') {
        const popped = braceKindStack.pop();
        if (popped === 'block') {
          blockDepth = Math.max(0, blockDepth - 1);
        }
      }
    }

    // Report depth at start of this line's introduced block
    results.push({ line: i + 1, depth: lineBlockOpens > 0 ? blockDepth : blockDepth });
  }

  return results;
}

// ─── Function Extraction ───────────────────────────────────────────────────

interface FunctionInfo {
  name: string;
  startLine: number;
  endLine: number;
  complexity: number;
  lineCount: number;
}

/**
 * Find the end line index of a Python function purely via indentation & docstring tracking
 * (never counting dict/f-string braces `{` / `}`).
 */
function findPythonFunctionEnd(lines: string[], startIdx: number): { sigEndIdx: number; endIdx: number } {
  const baseIndent = lines[startIdx].length - lines[startIdx].trimStart().length;

  // Advance past multi-line signature parameters `def foo(\n ...\n) -> X:`
  let parenDepth = 0;
  let sigEndIdx = startIdx;
  for (let k = startIdx; k < Math.min(lines.length, startIdx + 40); k++) {
    const clean = lines[k].replace(/#.*$/, '');
    for (const ch of clean) {
      if (ch === '(') parenDepth++;
      else if (ch === ')') parenDepth = Math.max(0, parenDepth - 1);
    }
    sigEndIdx = k;
    if (parenDepth <= 0 && /:\s*$/.test(clean.trim())) {
      break;
    }
  }

  let endIdx = sigEndIdx;
  let pyDocDelim: '"""' | "'''" | null = null;

  for (let j = sigEndIdx + 1; j < lines.length; j++) {
    const raw = lines[j];
    const trimmed = raw.trim();

    if (pyDocDelim) {
      endIdx = j;
      if (trimmed.includes(pyDocDelim)) pyDocDelim = null;
      continue;
    }

    if (trimmed === '' || trimmed.startsWith('#')) continue;

    const indent = raw.length - raw.trimStart().length;
    if (indent <= baseIndent) break;

    endIdx = j;
    if (/^[rRuUbBfF]{0,2}(?:"""|''')/.test(trimmed)) {
      const delim = trimmed.includes('"""') ? '"""' : "'''";
      if (trimmed.split(delim).length - 1 === 1) {
        pyDocDelim = delim;
      }
    }
  }

  return { sigEndIdx, endIdx };
}

/**
 * Extract functions and calculate their complexity.
 * Trích xuất hàm và tính độ phức tạp cyclomatic
 */
function extractFunctions(lines: string[], language?: string): FunctionInfo[] {
  const functions: FunctionInfo[] = [];
  const isPythonFile = language === 'python';

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();

    // Skip comments
    if (trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*') || trimmed.startsWith('/*')) {
      continue;
    }

    const isPythonDef = isPythonFile && /^(?:async\s+)?def\s+(\w+)\s*\(/.test(trimmed);

    // Check if this line starts a function
    let funcName = '';
    if (isPythonDef) {
      const pyMatch = trimmed.match(/^(?:async\s+)?def\s+(\w+)\s*\(/);
      funcName = pyMatch?.[1] ?? '';
    } else {
      for (const pattern of FUNCTION_PATTERNS) {
        const match = pattern.exec(trimmed);
        if (match) {
          const nameMatch = trimmed.match(/(?:function\s+(\w+)|(?:const|let|var)\s+(\w+)\s*=|(?:async\s+)?def\s+(\w+)|(\w+)\s*\()/);
          funcName = nameMatch?.[1] || nameMatch?.[2] || nameMatch?.[3] || nameMatch?.[4] || 'anonymous';
          break;
        }
      }
    }

    if (!funcName || NON_FUNCTION_KEYWORDS.has(funcName)) continue;

    let endLine = i;

    if (isPythonDef || /^(?:async\s+)?def\s+/.test(trimmed)) {
      const bounds = findPythonFunctionEnd(lines, i);
      endLine = bounds.endIdx;
    } else {
      // Find the end of brace-delimited function by stripping strings/comments before counting braces
      let braceCount = 0;
      let startedBody = false;

      for (let j = i; j < lines.length; j++) {
        const cleaned = lines[j]
          .replace(/\/\/.*$/, '')
          .replace(/"(?:[^"\\]|\\.)*"/g, '""')
          .replace(/'(?:[^'\\]|\\.)*'/g, "''")
          .replace(/`(?:[^`\\]|\\.)*`/g, '``');
        for (const ch of cleaned) {
          if (ch === '{') {
            braceCount++;
            startedBody = true;
          } else if (ch === '}') {
            braceCount--;
          }
        }
        if (startedBody && braceCount <= 0) {
          endLine = j;
          break;
        }
        // Safety: don't look beyond 500 lines
        if (j - i > 500) {
          endLine = j;
          break;
        }
      }
    }

    // Calculate cyclomatic complexity for this function
    let complexity = 1; // Base complexity
    const patterns = isPythonDef || /^(?:async\s+)?def\s+/.test(trimmed) ? PYTHON_DECISION_PATTERNS : DECISION_POINT_PATTERNS;
    for (let j = i; j <= endLine; j++) {
      const funcLine = lines[j]
        .replace(isPythonFile ? /#.*$/ : /\/\/.*$/, '')
        .replace(/"(?:[^"\\]|\\.)*"/g, '""')
        .replace(/'(?:[^'\\]|\\.)*'/g, "''");
      for (const dpPattern of patterns) {
        const dpMatches = funcLine.match(new RegExp(dpPattern.source, 'g'));
        if (dpMatches) {
          complexity += dpMatches.length;
        }
      }
    }

    functions.push({
      name: funcName,
      startLine: i + 1,
      endLine: endLine + 1,
      complexity,
      lineCount: endLine - i + 1,
    });
  }

  return functions;
}

// ─── Main Analyzer Function ────────────────────────────────────────────────

/**
 * Analyze source code for complexity issues.
 * Phân tích mã nguồn về vấn đề độ phức tạp
 */
export function analyzeComplexity(context: ScanFileContext): Finding[] {
  const findings: Finding[] = [];
  const { content, filePath, language, config } = context;

  if (content.length < 10) return findings;

  // Skip test/spec/fixture files for complexity metrics
  if (/(?:^|[\\/])(?:tests?|__tests__|specs?|fixtures?|mocks?)[\\/]|(?:\.(?:test|spec)\.|(?:^|[\\/])test_)/i.test(filePath)) {
    return findings;
  }

  const thresholds = config?.scanners?.quality?.thresholds ?? DEFAULT_THRESHOLDS;
  const lines = content.split('\n');

  // Extract functions and analyze complexity
  const functions = extractFunctions(lines, language);

  for (const func of functions) {
    // Check cyclomatic complexity
    if (func.complexity > thresholds.maxComplexity) {
      const contextLines = 3;
      const snippet = extractSnippet(content, func.startLine, func.endLine, contextLines);
      const snippetStartLine = Math.max(1, func.startLine - contextLines);
      const severity = func.complexity > thresholds.maxComplexity * 4 ? 'high' : (func.complexity > thresholds.maxComplexity * 2 ? 'medium' : 'low');
      findings.push(
        createFinding({
          ruleId: 'QUA-CMPLX-001',
          scanner: 'quality',
          severity,
          confidence: 'high',
          category: 'complexity',
          subcategory: 'cyclomatic',
          title: 'High Cyclomatic Complexity',
          message: `Function '${func.name}' has cyclomatic complexity of ${func.complexity} (threshold: ${thresholds.maxComplexity})`,
          filePath,
          lineNumber: func.startLine,
          endLine: func.endLine,
          snippet,
          snippetStartLine,
          tags: ['complexity', 'maintainability'],
          fix: {
            description: 'Refactor the function to reduce complexity. Extract helper functions, use early returns, or simplify conditional logic.',
            references: [],
          },
        }),
      );
    }

    // Check function length
    if (func.lineCount > thresholds.maxFunctionLength) {
      const contextLines = 3;
      const snippet = extractSnippet(content, func.startLine, func.endLine, contextLines);
      const snippetStartLine = Math.max(1, func.startLine - contextLines);
      const severity = func.lineCount > thresholds.maxFunctionLength * 3 ? 'medium' : 'low';
      findings.push(
        createFinding({
          ruleId: 'QUA-CMPLX-002',
          scanner: 'quality',
          severity,
          confidence: 'high',
          category: 'complexity',
          subcategory: 'function-length',
          title: 'Long Function',
          message: `Function '${func.name}' has ${func.lineCount} lines (threshold: ${thresholds.maxFunctionLength})`,
          filePath,
          lineNumber: func.startLine,
          endLine: func.endLine,
          snippet,
          snippetStartLine,
          tags: ['complexity', 'maintainability'],
          fix: {
            description: 'Break the function into smaller, focused functions. Each function should do one thing well.',
            references: [],
          },
        }),
      );
    }
  }

  // Check nesting depth with file path awareness
  const nestingInfos = calculateNestingDepths(lines, filePath);
  let lastReportedLine = -1;

  for (const info of nestingInfos) {
    if (info.depth > thresholds.maxNestingDepth && info.line - lastReportedLine > 5) {
      const lineContent = lines[info.line - 1]?.trim();
      // Only report on lines that actually introduce control-flow nesting
      const isControlStatement = lineContent && (
        /^\s*(?:if|for|while|switch|catch|try|do)\b/.test(lineContent) ||
        /\b(?:function|\w+\s*\([^)]*\)\s*=>)\b/.test(lineContent)
      );

      if (isControlStatement) {
        const snippet = extractSnippet(content, info.line);
        const severity = info.depth > thresholds.maxNestingDepth + 3 ? 'medium' : 'low';
        findings.push(
          createFinding({
            ruleId: 'QUA-CMPLX-003',
            scanner: 'quality',
            severity,
            confidence: 'high',
            category: 'complexity',
            subcategory: 'nesting-depth',
            title: 'Deep Nesting',
            message: `Code is nested ${info.depth} levels deep (threshold: ${thresholds.maxNestingDepth})`,
            filePath,
            lineNumber: info.line,
            snippet,
            tags: ['complexity', 'readability'],
            fix: {
              description: 'Reduce nesting by using early returns, guard clauses, or extracting logic into helper functions.',
              references: [],
            },
          }),
        );
        lastReportedLine = info.line;
      }
    }
  }

  return findings;
}
