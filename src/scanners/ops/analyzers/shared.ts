import type { ScanFileContext } from '../../../types/scanner.js';
import { isInSafeASTContext, isPatternDefinitionContext } from '../../base-scanner.js';

const TEST_OR_SCRIPT_PATH_RE =
  /(?:^|[\\/])(?:tests?|__tests__|spec|__spec__|fixtures?|mocks?|__mocks__|e2e|integration|cypress|playwright|scratch|benchmarks?|seeds?|seeders?|migrations?|knex_migrations|scripts?|tools?|bin|samples?|playgrounds?|docs_src|caddytest|types|extra[\\/](?:release|push-examples))[\\/]/i;
const TEST_FILE_RE =
  /(?:\.(?:test|spec|mock|fixture|e2e|cy)\.|(?:^|[\\/])(?:test[_-][\w.-]+|[\w.-]+[_-](?:test|spec))\.)/i;
const FRONTEND_PATH_RE =
  /(?:^|[\\/])(?:public|frontend|client|admin_views|extension|src[\\/](?:components|pages|views|hooks|store|assets))[\\/]/i;

export function isTestOrScriptPath(filePath: string): boolean {
  return TEST_OR_SCRIPT_PATH_RE.test(filePath) || TEST_FILE_RE.test(filePath);
}

export function isFrontendPath(filePath: string): boolean {
  return FRONTEND_PATH_RE.test(filePath);
}

export function isCommentLine(lineContent: string): boolean {
  const trimmed = lineContent.trimStart();
  return (
    trimmed.startsWith('//') ||
    trimmed.startsWith('*') ||
    trimmed.startsWith('#') ||
    trimmed.startsWith('/*')
  );
}

export function shouldSkipMatch(
  context: ScanFileContext,
  line: number,
  column: number,
  lineContent: string,
): boolean {
  if (isCommentLine(lineContent)) return true;
  if (isPatternDefinitionContext(lineContent, column)) return true;
  if (context.tree && isInSafeASTContext(context.tree, line, column)) return true;
  return false;
}

/**
 * Extract a window of lines starting at 1-indexed `lineNumber` through `maxLines` lines.
 */
export function getForwardWindow(lines: string[], lineNumber: number, maxLines: number = 12): string {
  const startIdx = Math.max(0, lineNumber - 1);
  const endIdx = Math.min(lines.length, startIdx + maxLines);
  return lines.slice(startIdx, endIdx).join('\n');
}

const FN_BOUNDARY_RE =
  /^\s*(?:(?:export\s+)?(?:async\s+)?function\b|(?:public|private|protected|static|async)\s+(?:[\w.<>\[\],\s]+\s+)?\w+\s*\(|def\s+\w+\s*\(|class\s+\w+|func\s+\w+\s*\()/;

/**
 * Extract the current statement starting at 1-indexed `lineNumber`, stopping at `;`,
 * inline closed block `}`, or at a new function/method/class boundary.
 */
export function getStatementWindow(lines: string[], lineNumber: number, maxLines: number = 10): string {
  const startIdx = Math.max(0, lineNumber - 1);
  const endIdx = Math.min(lines.length, startIdx + maxLines);
  const collected: string[] = [];

  for (let i = startIdx; i < endIdx; i++) {
    const line = lines[i];
    if (i > startIdx && FN_BOUNDARY_RE.test(line)) {
      break;
    }
    collected.push(line);
    const trimmed = line.trimEnd();
    if (trimmed.endsWith(';') || (i === startIdx && trimmed.endsWith('}'))) {
      break;
    }
  }

  return collected.join('\n');
}

/**
 * Extract a parenthesis-delimited call window starting at `lineNumber`.
 */
export function getParenCallWindow(lines: string[], lineNumber: number, maxLines: number = 8): string {
  const startIdx = Math.max(0, lineNumber - 1);
  const endIdx = Math.min(lines.length, startIdx + maxLines);
  const collected: string[] = [];
  let depth = 0;
  let opened = false;

  for (let i = startIdx; i < endIdx; i++) {
    const line = lines[i];
    collected.push(line);
    for (let c = 0; c < line.length; c++) {
      if (line[c] === '(') {
        depth++;
        opened = true;
      } else if (line[c] === ')') {
        depth--;
      }
    }
    if (opened && depth <= 0) {
      break;
    }
  }

  return collected.join('\n');
}

/**
 * Extract a brace-delimited block (e.g., struct literal or config object) starting at `lineNumber`.
 */
export function getBraceBlockWindow(lines: string[], lineNumber: number, maxLines: number = 10): string {
  const startIdx = Math.max(0, lineNumber - 1);
  const endIdx = Math.min(lines.length, startIdx + maxLines);
  const collected: string[] = [];
  let depth = 0;
  let opened = false;

  for (let i = startIdx; i < endIdx; i++) {
    const line = lines[i];
    collected.push(line);
    for (let c = 0; c < line.length; c++) {
      if (line[c] === '{') {
        depth++;
        opened = true;
      } else if (line[c] === '}') {
        depth--;
      }
    }
    if (opened && depth <= 0) {
      break;
    }
  }

  return collected.join('\n');
}

/**
 * Extract a window of preceding lines ending at 1-indexed `lineNumber`.
 */
export function getPrecedingWindow(lines: string[], lineNumber: number, lookback: number = 15): string {
  const endIdx = Math.min(lines.length, lineNumber);
  const startIdx = Math.max(0, endIdx - lookback);
  return lines.slice(startIdx, endIdx).join('\n');
}

/**
 * Inspect surrounding lines above `lineNumber` (1-indexed) to check whether the line
 * sits inside an HTTP route handler or an async function.
 */
export function getEnclosingScopeInfo(
  lines: string[],
  lineNumber: number,
  lookback: number = 35,
): { insideRoute: boolean; insideAsync: boolean } {
  const targetIdx = Math.max(0, lineNumber - 1);
  const targetLine = lines[targetIdx] ?? '';
  const indent = targetLine.length - targetLine.trimStart().length;

  // Top-level code (0 indentation) cannot be inside a route handler body unless inline on same line
  const preceding = lines.slice(Math.max(0, targetIdx - lookback), targetIdx + 1);
  const routePattern =
    /(?:app|router)\.(?:get|post|put|patch|delete|all|use)\s*\(|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b|@(?:Get|Post|Put|Patch|Delete|RequestMapping|app\.route|router\.)|def\s+\w+\s*\(\s*(?:self\s*,\s*)?request\b|public\s+function\s+\w+\s*\([^)]*Request\b|\(\s*(?:req|request)\s*,\s*(?:res|reply|next)\s*(?:,\s*next)?\s*\)\s*(?:=>|\{)/;

  const asyncFnPattern =
    /\basync\s+(?:function\b|\([^)]*\)\s*=>|[a-zA-Z_$][\w$]*\s*=>|\w+\s*\([^)]*\)\s*\{)/;

  let insideRoute = false;
  let insideAsync = false;

  // Walk backwards tracking rough brace balance so we don't bleed past a closed prior function
  let braceBalance = 0;
  for (let i = preceding.length - 1; i >= 0; i--) {
    const line = preceding[i];
    if (i < preceding.length - 1) {
      for (let c = line.length - 1; c >= 0; c--) {
        if (line[c] === '}') braceBalance++;
        else if (line[c] === '{') braceBalance--;
      }
    }
    if (braceBalance <= 0) {
      if (routePattern.test(line)) {
        insideRoute = true;
      }
      if (asyncFnPattern.test(line)) {
        insideAsync = true;
      }
    }
  }

  // For Python (no braces): require indentation > 0 when matching def/route
  if (indent === 0 && !routePattern.test(targetLine)) {
    insideRoute = false;
  }

  return { insideRoute, insideAsync };
}
