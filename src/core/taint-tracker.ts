import type { TaintFlowStep, SourceLocation } from '../types/finding.js';
import type { TaintSource, TaintSink, Sanitizer } from '../types/scanner.js';
import { getLanguageConfig } from '../languages/registry.js';
import type { Tree } from 'web-tree-sitter';
import {
  buildFileCodeModel,
  getScopeAtLine,
  type AssignmentSite,
  type CallSite,
  type FileCodeModel,
  type ReturnSite,
  type SubscriptAssignmentSite,
} from './code-model.js';
import type { ProjectSymbolGraph } from './project-graph.js';
import { isSafeSqlInterpolation } from '../scanners/base-scanner.js';
import { analyzeFileConstants, type FileConstAnalysis } from './const-eval.js';

/**
 * Taint Tracker v3 - Flow-Sensitive, Dead-Branch-Aware, Collection-Aware & Cross-File Data Flow Engine
 *
 * Tracks tainted data per function scope in statement order with:
 * - AST constant folding & dead-branch pruning (`const-eval.ts`)
 * - Unconditional kill-sets (overwriting a variable with a constant/safe value clears taint)
 * - Key-aware Map/Properties/ConfigParser/dict & index-aware List/ArrayList modeling
 * - StringBuilder/StringBuffer append & container mutation propagation
 * - Dead-branch-aware intra-file helper summaries and cross-file symbol graph resolution
 */

export interface TaintResult {
  hasTaintedSink: boolean;
  sourceType: string;
  sinkType: string;
  flow: TaintFlowStep[];
}

export interface TaintAnalysisOptions {
  codeModel?: FileCodeModel;
  projectGraph?: ProjectSymbolGraph | null;
  includeEnvSources?: boolean;
}

/** Per-file taint summary exported for static analyzers to eliminate false positives on proven-clean variables */
export interface FileTaintSummary {
  results: TaintResult[];
  /** Variables proven clean (never tainted or killed by a constant/safe assignment) per scopeId */
  provenCleanVars: Map<number, Set<string>>;
  /** Variables currently tainted at end of scope per scopeId */
  taintedVarsByScope: Map<number, Set<string>>;
  /** AST constant/dead-branch analysis for the file */
  constInfo: FileConstAnalysis;
  /** True when the file contains explicit web/request handler entrypoints */
  hasWebHandler: boolean;
}

interface TaintedValue {
  id: string;
  sourceType: string;
  originLocation: SourceLocation;
  currentVariable: string;
  propagationPath: TaintFlowStep[];
  sanitized: Set<string>;
}

type CellState = TaintedValue | 'clean';

interface HelperFunctionSummary {
  name: string;
  params: string[];
  startLine: number;
  endLine: number;
  passthroughParamIndices: Set<number>;
  /** True when the helper has live return statements and returns only clean/constant data */
  returnsProvenClean: boolean;
  /** True when the helper pulls from an active taint source and returns it */
  returnsSource: boolean;
  sinkHits: Array<{
    paramIndex: number;
    sink: TaintSink;
    sinkLine: number;
    sinkSnippet: string;
  }>;
}

const FRONTEND_PATH_RE =
  /(?:^|[\\/])(?:public|frontend|client|admin_views|extension|src[\\/](?:components|pages|views|hooks|store|assets))[\\/]/i;
const LOCAL_SCRIPT_PATH_RE = /(?:^|[\\/])(?:scripts?|tools?|bin|dev)[\\/]/i;
const NOSQL_METHODS = new Set([
  'find',
  'findOne',
  'findOneAndUpdate',
  'update',
  'updateOne',
  'updateMany',
  'deleteOne',
  'deleteMany',
  'remove',
]);

/**
 * Strip plain non-interpolated string literals while preserving interpolated expressions
 * (`${...}` in JS/TS, `{...}` in Python f-strings, `#{...}` in Ruby, `$var` in PHP).
 * Prevents tainted variable names like `cookie` or `user` from matching English words inside static strings.
 */
function stripPlainStringLiterals(expr: string): string {
  // Fast path: no quotes at all
  if (!expr.includes('"') && !expr.includes("'") && !expr.includes('`')) return expr;

  let out = '';
  let i = 0;
  const len = expr.length;
  while (i < len) {
    const ch = expr[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      const isPyFString = i > 0 && (expr[i - 1] === 'f' || expr[i - 1] === 'F') && (i === 1 || !/\w/.test(expr[i - 2]));
      const quote = ch;
      let j = i + 1;
      let inner = '';
      while (j < len) {
        if (expr[j] === '\\' && j + 1 < len) {
          inner += expr[j] + expr[j + 1];
          j += 2;
          continue;
        }
        if (expr[j] === quote) {
          j++;
          break;
        }
        inner += expr[j];
        j++;
      }
      // Keep interpolated portions only
      if (quote === '`') {
        const interps = inner.match(/\$\{[^}]+\}/g);
        out += interps ? ` ${interps.join(' ')} ` : ' "" ';
      } else if (isPyFString) {
        const interps = inner.match(/\{[^{}]+\}/g);
        out += interps ? ` ${interps.join(' ')} ` : ' "" ';
      } else if (quote === '"' && (inner.includes('#{') || /\$[a-zA-Z_]/.test(inner))) {
        // Ruby #{...} or PHP "$var" interpolation
        const interps = inner.match(/#\{[^}]+\}|\$[a-zA-Z_]\w*(?:\[[^\]]+\])?/g);
        out += interps ? ` ${interps.join(' ')} ` : ' "" ';
      } else {
        out += ' "" ';
      }
      i = j;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function containsVariable(expr: string, varName: string): boolean {
  const cleaned = stripPlainStringLiterals(expr);
  const escaped = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`(?:^|[^a-zA-Z0-9_$])${escaped}(?![a-zA-Z0-9_$])`).test(cleaned);
}

function matchesSourceToken(expr: string, tok: string): boolean {
  if (!tok) return false;
  if (/^[a-zA-Z_]\w*$/.test(tok)) {
    const escaped = tok.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return new RegExp(`(?:^|[^a-zA-Z0-9_.])${escaped}(?![a-zA-Z0-9_])`).test(expr);
  }
  return expr.includes(tok);
}

function unquoteLiteral(raw: string): string | null {
  const s = raw.trim();
  if (s.length < 2) return null;
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return null;
}

function getSanitizerMatches(text: string, sanitizers: Sanitizer[]): Set<string> {
  const cleansed = new Set<string>();
  for (const s of sanitizers) {
    const sName = s.pattern.replace(/\$TAINTED|\$X|\(|\)/g, '').trim();
    if (sName.length > 0 && text.includes(sName)) {
      for (const c of s.cleanses) cleansed.add(c);
    }
  }
  return cleansed;
}

function makeLocation(filePath: string, line: number, snippet: string, column = 1): SourceLocation {
  return {
    file: filePath,
    startLine: line,
    startColumn: column,
    endLine: line,
    endColumn: Math.max(column, snippet.length),
    snippet,
  };
}

function getScopeText(lines: string[], model: FileCodeModel, scopeId: number): string {
  if (scopeId === 0) return lines.join('\n');
  const scope = model.scopes.find((s) => s.id === scopeId);
  if (!scope) return lines.join('\n');
  return lines.slice(Math.max(0, scope.startLine - 1), Math.min(lines.length, scope.endLine)).join('\n');
}

function eventOrder(startIndex: number | undefined, startLine: number): number {
  return startIndex !== undefined ? startIndex : startLine * 10000;
}

/**
 * Determine which argument indices of `call` should be inspected for `sink`.
 * Returns an empty array if `call` does not match `sink` or fails receiver/context guards.
 */
function matchCallSiteToSinkArgs(
  call: CallSite,
  sink: TaintSink,
  content: string,
  language: string,
): number[] {
  const sinkCall = sink.pattern.replace(/\(\$TAINTED\)|\$TAINTED|\$BUF,\s*/g, '').trim();
  if (!sinkCall) return [];

  // Constructor sinks: `new File`, `new FileInputStream`, `new ProcessBuilder`, etc.
  if (sinkCall.startsWith('new ')) {
    const targetClass = sinkCall.slice(4).replace(/\($/, '').trim();
    if (call.receiver === 'new' && call.methodName === targetClass) {
      return call.args.map((_, idx) => idx);
    }
    return [];
  }

  // Generic `exec(...)`
  if (sinkCall === 'exec' || sinkCall.startsWith('exec(')) {
    if (call.methodName !== 'exec') return [];
    if (language === 'python') {
      if (call.receiver) return [];
      return [0];
    }
    if (call.receiver && !/^(?:child_process|cp|shell|proc)$/i.test(call.receiver)) {
      return [];
    }
    return [0];
  }

  // Java `Runtime.exec(...)`
  if (sinkCall === 'Runtime.exec') {
    if (call.methodName !== 'exec') return [];
    if (!call.receiver || !/Runtime|getRuntime|\br\b/i.test(call.receiver)) return [];
    if (!/\bRuntime\b/.test(content)) return [];
    return call.args.length >= 2 ? [0, 1] : [0];
  }

  // Java `ProcessBuilder.command(...)`
  if (sinkCall === '.command' && sink.type === 'command_injection') {
    if (call.methodName !== 'command' || !call.receiver) return [];
    if (!/\bProcessBuilder\b/.test(content)) return [];
    return call.args.map((_, idx) => idx);
  }

  if (sinkCall === 'eval' || sinkCall.startsWith('eval(')) {
    if (call.methodName !== 'eval') return [];
    if (call.receiver && !/^(?:window|globalThis|global)$/i.test(call.receiver)) {
      return [];
    }
    return [0];
  }

  if (sink.type === 'format_string') {
    const base = sinkCall.replace(/\($/, '').trim();
    if (call.callee !== base && call.methodName !== base) return [];
    if (call.args.length === 0 || call.args[0].isLiteral) return [];
    return [0];
  }

  if (sinkCall.includes('prepareStatement') || sinkCall.includes('prepareCall')) {
    const expectedMethod = sinkCall.includes('prepareCall') ? 'prepareCall' : 'prepareStatement';
    if (call.methodName !== expectedMethod) return [];
    if (call.args.length === 0) return [];
    return [0];
  }

  // Java JDBC `.update(sql)` — strictly guard against MessageDigest.update(bytes) etc.
  if (sinkCall === '.update' && sink.type === 'sql_injection' && language === 'java') {
    if (call.methodName !== 'update' || !call.receiver) return [];
    if (!/(?:jdbc|template|sql|db|dao)/i.test(call.receiver)) return [];
    return [0];
  }

  // Python `.execute(sql)` — guard to DB cursors/connections
  if (sinkCall === '.execute' && sink.type === 'sql_injection' && language === 'python') {
    if (call.methodName !== 'execute' || !call.receiver) return [];
    if (!/\b(?:sqlite|psycopg|mysql|pymysql|sqlalchemy|cursor|db_|execute)\b/i.test(content)) return [];
    if (!/(?:cur|cursor|conn|con|db|session|engine|stmt)/i.test(call.receiver)) return [];
    return [0];
  }

  // Java Servlet PrintWriter XSS sinks
  if (sink.type === 'xss' && language === 'java') {
    const base = sinkCall.replace(/^\./, '').replace(/\($/, '').trim();
    if (call.methodName !== base || !call.receiver) return [];
    const isWriterReceiver =
      /getWriter\(\)$/.test(call.receiver) ||
      (/\b(?:PrintWriter|getWriter)\b/.test(content) && /^(?:out|writer|pw|respWriter)$/i.test(call.receiver));
    if (!isWriterReceiver) return [];
    return call.args.map((_, idx) => idx);
  }

  // Java & Python LDAP sinks
  if (sink.type === 'ldap_injection') {
    const base = sinkCall.replace(/^\./, '').replace(/\($/, '').trim();
    if (call.methodName !== base || !call.receiver) return [];
    if (language === 'java' && !/\b(?:javax\.naming\.directory|DirContext|LdapTemplate|InitialDirContext)\b/.test(content)) {
      return [];
    }
    if (language === 'python' && !/\bldap/i.test(content)) {
      return [];
    }
    return call.args.map((_, idx) => idx);
  }

  // Java & Python XPath sinks
  if (sink.type === 'xpath_injection') {
    if (sinkCall === 'elementpath.select') {
      if (call.callee !== 'elementpath.select' && call.methodName !== 'select') return [];
      if (!/\belementpath\b/.test(content)) return [];
      return call.args.length >= 2 ? [1] : [0];
    }
    const base = sinkCall.replace(/^\./, '').replace(/\($/, '').trim();
    if (base.includes('.')) {
      if (call.callee !== base && !call.callee.endsWith(`.${base}`)) return [];
    } else if (call.methodName !== base) {
      return [];
    }
    if (language === 'java') {
      if (!/\b(?:javax\.xml\.xpath|XPath)\b/.test(content)) return [];
      if (!call.receiver || !/xpath|xp/i.test(call.receiver)) return [];
      return [0];
    }
    if (language === 'python') {
      if (!/\b(?:lxml|etree|ElementTree|xml\.etree|xpath)\b/i.test(content)) return [];
      if ((base === 'find' || base === 'findall') && /\b(?:re\.|str\b|dict\b)/.test(call.receiver || '')) return [];
      return [0];
    }
    return [0];
  }

  // Java HttpSession Trust Boundary sinks
  if (sink.type === 'trust_boundary' && language === 'java') {
    const base = sinkCall.replace(/^\./, '').replace(/\($/, '').trim();
    if (call.methodName !== base || !call.receiver) return [];
    if (!/getSession\(\)$|session$/i.test(call.receiver)) return [];
    if (!/\b(?:HttpServletRequest|HttpSession|getSession)\b/.test(content)) return [];
    return call.args.map((_, idx) => idx);
  }

  // Python XXE minidom.parseString
  if (sink.type === 'xxe' && language === 'python') {
    if (call.methodName !== 'parseString') return [];
    if (!/feature_external_(?:ges|pes)\s*,\s*True|resolve_entities\s*=\s*True/.test(content)) return [];
    return [0];
  }

  if (sink.type === 'open_redirect' && call.callee === 'http.Redirect') {
    return [2];
  }

  // Python subprocess.call/run/Popen/check_output: safe when passing non-shell literal arg list without shell=True
  if (sink.type === 'command_injection' && language === 'python' && /^subprocess\./.test(sinkCall)) {
    const base = sinkCall.replace(/\($/, '').trim();
    if (call.callee !== base && !call.callee.endsWith(`.${base}`)) return [];
    if (call.args.length === 0) return [];
    const hasShellTrue = /\bshell\s*=\s*True\b/.test(call.fullText);
    const firstArg = call.args[0].text.trim();
    if (!hasShellTrue && firstArg.startsWith('[')) {
      // Safe parameterized array call unless invoking a shell binary (`["sh", "-c", ...]`, `["cmd.exe", ...]`)
      if (!/^\[\s*["'](?:\/bin\/)?(?:sh|bash|zsh|dash|ksh|cmd(?:\.exe)?|powershell(?:\.exe)?)["']/i.test(firstArg)) {
        return [];
      }
    }
    return [0];
  }

  // Go fmt.Fprintf(w, $TAINTED)
  if (sink.type === 'xss' && language === 'go' && (call.callee === 'fmt.Fprintf' || call.callee === 'fmt.Fprint')) {
    return [0];
  }

  const baseName = sinkCall.replace(/\($/, '').replace(/^\./, '').trim();
  if (!baseName) return [];

  if (baseName.includes('.')) {
    if (call.callee === baseName || call.callee.endsWith(`.${baseName}`)) {
      return [0];
    }
    return [];
  }

  if (call.callee === baseName || call.methodName === baseName) {
    return [0];
  }

  return [];
}

/**
 * Resolve a container read expression like `map.get("key")`, `map["key"]`, `conf.get("sec", "key")`,
 * `props.getProperty("key")`, `list.get(0)`, `list[0]`.
 * Returns:
 * - `TaintedValue` if the looked-up cell is tainted
 * - `'clean'` if the looked-up cell is explicitly modeled as clean
 * - `null` if the expression is not a modeled container lookup
 */
function resolveContainerRead(
  rhsText: string,
  mapState: Map<string, Map<string, CellState>>,
  listState: Map<string, CellState[]>,
): CellState | null {
  const s = rhsText.trim().replace(/^\([A-Za-z0-9_.<>\[\]\s]+\)\s*/, ''); // strip Java cast like (String) map.get("k")

  // 1. 2-arg ConfigParser.get("section", "key")
  const confGet = s.match(/^([a-zA-Z_$][\w$]*)\.get\s*\(\s*([^,]+)\s*,\s*([^)]+)\s*\)$/);
  if (confGet) {
    const container = mapState.get(confGet[1]);
    const sec = unquoteLiteral(confGet[2]);
    const key = unquoteLiteral(confGet[3]);
    if (container && sec !== null && key !== null) {
      const cell = container.get(`${sec}::${key}`);
      if (cell !== undefined) return cell;
    }
  }

  // 2. 1-arg map.get("key") / props.getProperty("key"[, default]) / list.get(0)
  const oneArgGet = s.match(/^([a-zA-Z_$][\w$]*)\.(?:get|getProperty)\s*\(\s*([^,)]+)(?:\s*,\s*([^)]+))?\s*\)$/);
  if (oneArgGet) {
    const varName = oneArgGet[1];
    const keyArg = oneArgGet[2].trim();
    const mapEntry = mapState.get(varName);
    if (mapEntry) {
      const k = unquoteLiteral(keyArg);
      if (k !== null && mapEntry.has(k)) {
        return mapEntry.get(k)!;
      }
      if (k !== null && oneArgGet[3]) {
        // Key not in map, fell back to literal default
        if (unquoteLiteral(oneArgGet[3]) !== null) return 'clean';
      }
    }
    const listEntry = listState.get(varName);
    if (listEntry && /^\d+$/.test(keyArg)) {
      const idx = Number(keyArg);
      if (idx >= 0 && idx < listEntry.length) {
        return listEntry[idx];
      }
    }
  }

  // 3. Subscript access: `map['key']` or `lst[0]`
  const subMatch = s.match(/^([a-zA-Z_$][\w$]*)\s*\[\s*([^\]]+)\s*\]$/);
  if (subMatch) {
    const varName = subMatch[1];
    const idxRaw = subMatch[2].trim();
    const mapEntry = mapState.get(varName);
    if (mapEntry) {
      const k = unquoteLiteral(idxRaw);
      if (k !== null && mapEntry.has(k)) {
        return mapEntry.get(k)!;
      }
    }
    const listEntry = listState.get(varName);
    if (listEntry && /^-?\d+$/.test(idxRaw)) {
      let idx = Number(idxRaw);
      if (idx < 0) idx = listEntry.length + idx;
      if (idx >= 0 && idx < listEntry.length) {
        return listEntry[idx];
      }
    }
  }

  return null;
}

/**
 * Apply container mutation calls (`map.put`, `props.setProperty`, `conf.set`, `list.add/append/remove/pop/set`, `sb.append`)
 * to the current scope's container & taint maps.
 */
function applyContainerMutationCall(
  call: CallSite,
  findTainted: (expr: string) => TaintedValue | null,
  sMap: Map<string, TaintedValue>,
  mapState: Map<string, Map<string, CellState>>,
  listState: Map<string, CellState[]>,
  filePath: string,
  lines: string[],
): boolean {
  if (!call.receiver || !/^[a-zA-Z_$][\w$]*$/.test(call.receiver)) return false;
  const recv = call.receiver;
  const m = call.methodName;

  // Map.put(k, v) / Properties.setProperty(k, v)
  if ((m === 'put' || m === 'setProperty') && call.args.length >= 2) {
    const keyLit = unquoteLiteral(call.args[0].text);
    if (keyLit !== null) {
      let entry = mapState.get(recv);
      if (!entry) {
        entry = new Map();
        mapState.set(recv, entry);
      }
      const valTaint = findTainted(call.args[1].text);
      entry.set(keyLit, valTaint ?? 'clean');
      return true;
    }
  }

  // ConfigParser.set(section, key, val)
  if (m === 'set' && call.args.length === 3) {
    const secLit = unquoteLiteral(call.args[0].text);
    const keyLit = unquoteLiteral(call.args[1].text);
    if (secLit !== null && keyLit !== null) {
      let entry = mapState.get(recv);
      if (!entry) {
        entry = new Map();
        mapState.set(recv, entry);
      }
      const valTaint = findTainted(call.args[2].text);
      entry.set(`${secLit}::${keyLit}`, valTaint ?? 'clean');
      return true;
    }
  }

  // List.add(val) / List.add(idx, val) / List.set(idx, val) / Python list.append(val) / StringBuilder.append(val)
  if (m === 'add' || m === 'append' || (m === 'set' && call.args.length === 2)) {
    const valArg = call.args.length === 2 ? call.args[1] : call.args[0];
    if (!valArg) return false;
    const valTaint = findTainted(valArg.text);

    // Check if receiver is a List/ArrayList vs StringBuilder/StringBuffer
    let arr = listState.get(recv);
    if (!arr) {
      arr = [];
      listState.set(recv, arr);
    }
    if (call.args.length === 2 && /^\d+$/.test(call.args[0].text.trim())) {
      const idx = Number(call.args[0].text.trim());
      if (m === 'set') arr[idx] = valTaint ?? 'clean';
      else arr.splice(idx, 0, valTaint ?? 'clean');
    } else {
      arr.push(valTaint ?? 'clean');
    }

    // Also propagate taint onto StringBuilder/StringBuffer receiver directly
    if (valTaint) {
      const loc = makeLocation(filePath, call.startLine, lines[call.startLine - 1]?.trim() || call.fullText);
      sMap.set(recv, {
        id: `taint_mut_${call.startLine}_${recv}`,
        sourceType: valTaint.sourceType,
        originLocation: valTaint.originLocation,
        currentVariable: recv,
        propagationPath: [
          ...valTaint.propagationPath,
          { location: loc, label: `Mutated container/builder: ${valTaint.currentVariable} -> ${recv}.${m}()`, kind: 'propagator' },
        ],
        sanitized: new Set(valTaint.sanitized),
      });
    }
    return true;
  }

  // List.remove(idx) / Python list.pop(idx)
  if (m === 'remove' || m === 'pop') {
    const arr = listState.get(recv);
    if (arr && arr.length > 0) {
      if (call.args.length === 0 && m === 'pop') {
        arr.pop();
      } else if (call.args.length >= 1 && /^-?\d+$/.test(call.args[0].text.trim())) {
        let idx = Number(call.args[0].text.trim());
        if (idx < 0) idx = arr.length + idx;
        if (idx >= 0 && idx < arr.length) arr.splice(idx, 1);
      }
      // Refresh list receiver taint in sMap based on remaining elements
      const remainingTaint = arr.find((cell): cell is TaintedValue => cell !== 'clean');
      if (!remainingTaint) {
        sMap.delete(recv);
      }
      return true;
    }
  }

  return false;
}

/**
 * Flow-sensitive, dead-branch-aware, container-aware intra-file helper analyzer.
 */
function extractIntraFileHelpers(
  model: FileCodeModel,
  lines: string[],
  content: string,
  language: string,
  activeSources: TaintSource[],
  sinks: TaintSink[],
  sanitizers: Sanitizer[],
  constInfo: FileConstAnalysis,
): Map<string, HelperFunctionSummary> {
  const summaries = new Map<string, HelperFunctionSummary>();

  for (const scope of model.scopes) {
    if (scope.name.startsWith('<')) continue;
    const endLine = Math.min(lines.length, scope.endLine);
    const passthroughParamIndices = new Set<number>();
    const sinkHits: HelperFunctionSummary['sinkHits'] = [];
    let returnsSource = false;

    const scopeAssigns = model.assignments.filter(
      (a) => a.scopeId === scope.id && !(a.startIndex !== undefined ? constInfo.isDeadOffset(a.startIndex) : constInfo.isDeadLine(a.startLine)),
    );
    const scopeSubs = (model.subscriptAssignments ?? []).filter(
      (a) => a.scopeId === scope.id && !(a.startIndex !== undefined ? constInfo.isDeadOffset(a.startIndex) : constInfo.isDeadLine(a.startLine)),
    );
    const scopeCalls = model.callSites.filter(
      (c) => c.scopeId === scope.id && !(c.startIndex !== undefined ? constInfo.isDeadOffset(c.startIndex) : constInfo.isDeadLine(c.startLine)),
    );
    const scopeReturns = (model.returns ?? []).filter(
      (r) => r.scopeId === scope.id && !(r.startIndex !== undefined ? constInfo.isDeadOffset(r.startIndex) : constInfo.isDeadLine(r.startLine)),
    );

    type Evt =
      | { kind: 'assign'; order: number; data: AssignmentSite }
      | { kind: 'sub'; order: number; data: SubscriptAssignmentSite }
      | { kind: 'call'; order: number; data: CallSite }
      | { kind: 'ret'; order: number; data: ReturnSite };

    const timeline: Evt[] = [
      ...scopeAssigns.map((a) => ({ kind: 'assign' as const, order: eventOrder(a.startIndex, a.startLine), data: a })),
      ...scopeSubs.map((s) => ({ kind: 'sub' as const, order: eventOrder(s.startIndex, s.startLine), data: s })),
      ...scopeCalls.map((c) => ({ kind: 'call' as const, order: eventOrder(c.startIndex, c.startLine), data: c })),
      ...scopeReturns.map((r) => ({ kind: 'ret' as const, order: eventOrder(r.startIndex, r.startLine), data: r })),
    ].sort((a, b) => a.order - b.order);

    const simulateForParam = (paramIdx: number | null) => {
      const sMap = new Map<string, TaintedValue>();
      const mapState = new Map<string, Map<string, CellState>>();
      const listState = new Map<string, CellState[]>();

      if (paramIdx !== null) {
        const paramName = scope.params[paramIdx];
        const loc = makeLocation(model.filePath, scope.startLine, lines[scope.startLine - 1]?.trim() || '');
        sMap.set(paramName, {
          id: `helper_param_${paramIdx}`,
          sourceType: 'param',
          originLocation: loc,
          currentVariable: paramName,
          propagationPath: [{ location: loc, label: `Param ${paramName}`, kind: 'source' }],
          sanitized: new Set(),
        });
      }

      const findTainted = (expr: string): TaintedValue | null => {
        for (const tv of sMap.values()) {
          if (containsVariable(expr, tv.currentVariable)) return tv;
        }
        if (paramIdx === null) {
          for (const src of activeSources) {
            const tok = src.pattern.replace('$TAINTED', '').replace('()', '');
            if (matchesSourceToken(expr, tok)) {
              const loc = makeLocation(model.filePath, scope.startLine, expr.slice(0, 80));
              return {
                id: `helper_src_${tok}`,
                sourceType: src.type,
                originLocation: loc,
                currentVariable: tok,
                propagationPath: [{ location: loc, label: `Source: ${src.description}`, kind: 'source' }],
                sanitized: new Set(),
              };
            }
          }
        }
        return null;
      };

      let reachedReturn = false;

      for (const evt of timeline) {
        if (evt.kind === 'sub') {
          const sub = evt.data;
          if (/^[a-zA-Z_$][\w$]*$/.test(sub.objectText)) {
            const kLit = unquoteLiteral(sub.keyText);
            if (kLit !== null) {
              let m = mapState.get(sub.objectText);
              if (!m) {
                m = new Map();
                mapState.set(sub.objectText, m);
              }
              m.set(kLit, findTainted(sub.rhsText) ?? 'clean');
            }
          }
        } else if (evt.kind === 'call') {
          const call = evt.data;
          applyContainerMutationCall(call, findTainted, sMap, mapState, listState, model.filePath, lines);
          if (paramIdx !== null && getSanitizerMatches(call.fullText, sanitizers).size === 0) {
            for (const sink of sinks) {
              const argIndices = matchCallSiteToSinkArgs(call, sink, content, language);
              for (const argIdx of argIndices) {
                const arg = call.args[argIdx];
                if (arg && !arg.isLiteral && findTainted(arg.text)) {
                  sinkHits.push({
                    paramIndex: paramIdx,
                    sink,
                    sinkLine: call.startLine,
                    sinkSnippet: lines[call.startLine - 1]?.trim() || call.fullText.split('\n')[0],
                  });
                }
              }
            }
          }
        } else if (evt.kind === 'assign') {
          const assign = evt.data;
          const rhsText =
            (assign.startIndex !== undefined ? constInfo.resolvedAssignmentRhs.get(assign.startIndex) : undefined) ??
            assign.rhsText;
          const isConditional = assign.startIndex !== undefined && constInfo.conditionalAssignments.has(assign.startIndex);
          const cleansed = getSanitizerMatches(rhsText, sanitizers);

          const containerCell = resolveContainerRead(rhsText, mapState, listState);
          const taintedSrc =
            containerCell === 'clean'
              ? null
              : containerCell !== null
                ? containerCell
                : findTainted(rhsText);

          for (const target of assign.targets) {
            if (taintedSrc && cleansed.size === 0) {
              sMap.set(target, { ...taintedSrc, currentVariable: target });
            } else if (!assign.isAugmented && !isConditional) {
              sMap.delete(target);
            }
          }
        } else if (evt.kind === 'ret') {
          const ret = evt.data;
          if (getSanitizerMatches(ret.exprText, sanitizers).size > 0) continue;
          const containerCell = resolveContainerRead(ret.exprText, mapState, listState);
          const tv =
            containerCell === 'clean'
              ? null
              : containerCell !== null
                ? containerCell
                : findTainted(ret.exprText);
          if (tv) reachedReturn = true;
        }
      }

      // Fallback return line scan when AST returns list is empty (fallback model)
      if (scopeReturns.length === 0 && !reachedReturn) {
        for (let ln = scope.startLine + 1; ln <= endLine; ln++) {
          if (constInfo.isDeadLine(ln)) continue;
          const bodyLine = lines[ln - 1].trim();
          if (!bodyLine || bodyLine.startsWith('//') || bodyLine.startsWith('#')) continue;
          if (getSanitizerMatches(bodyLine, sanitizers).size > 0) continue;
          if (/^return\b/.test(bodyLine) && findTainted(bodyLine.replace(/^return\b/, ''))) {
            reachedReturn = true;
          }
        }
      }

      return reachedReturn;
    };

    for (let pIdx = 0; pIdx < scope.params.length; pIdx++) {
      if (simulateForParam(pIdx)) {
        passthroughParamIndices.add(pIdx);
      }
    }
    if (simulateForParam(null)) {
      returnsSource = true;
    }

    const hasLiveReturn = scopeReturns.length > 0;
    const returnsProvenClean = hasLiveReturn && passthroughParamIndices.size === 0 && !returnsSource;

    if (passthroughParamIndices.size > 0 || sinkHits.length > 0 || returnsProvenClean || returnsSource) {
      summaries.set(scope.name, {
        name: scope.name,
        params: scope.params,
        startLine: scope.startLine,
        endLine,
        passthroughParamIndices,
        returnsProvenClean,
        returnsSource,
        sinkHits,
      });
    }
  }

  return summaries;
}

/**
 * Full flow-sensitive taint & cleanliness analysis for a file.
 * Returns both detected taint flows and per-scope proven-clean variable sets for static analyzers.
 */
export function evaluateFileTaintContext(
  content: string,
  filePath: string,
  language: string,
  tree?: Tree | null,
  options?: TaintAnalysisOptions,
): FileTaintSummary {
  const constInfo = analyzeFileConstants(tree ?? null);
  const provenCleanVars = new Map<number, Set<string>>();
  const taintedVarsByScope = new Map<number, Set<string>>();

  const hasWebHandler =
    /\b(?:HttpServletRequest|@WebServlet|@app\.route|@bp\.route|@router\.|req\.(?:query|body|params|headers|cookies)|request\.(?:getParameter|getHeader|getCookies|form|args|cookies|headers|GET|POST)|\$_(?:GET|POST|REQUEST|COOKIE))\b/.test(
      content,
    );

  const langConfig = getLanguageConfig(language);
  if (!langConfig || content.length < 10) {
    return { results: [], provenCleanVars, taintedVarsByScope, constInfo, hasWebHandler };
  }

  const model = options?.codeModel ?? buildFileCodeModel(content, filePath, language, tree ?? null);
  const lines = content.split('\n');
  const includeEnv = Boolean(options?.includeEnvSources);

  // Filter sources according to configuration & context
  const activeSources = langConfig.taintSources.filter((s) => {
    if (!includeEnv && s.type === 'environment') return false;
    if (
      !includeEnv &&
      (s.pattern === 'document.location' ||
        s.pattern === 'window.location' ||
        s.pattern === 'localStorage.getItem' ||
        s.pattern === 'document.getElementById') &&
      !FRONTEND_PATH_RE.test(filePath)
    ) {
      return false;
    }
    return true;
  });

  // Extract intra-file helper summaries (dead-branch & container aware)
  const helperSummaries = extractIntraFileHelpers(
    model,
    lines,
    content,
    language,
    activeSources,
    langConfig.taintSinks,
    langConfig.sanitizers,
    constInfo,
  );

  const scopeMaps = new Map<number, Map<string, TaintedValue>>();
  const getScopeMap = (scopeId: number): Map<string, TaintedValue> => {
    let m = scopeMaps.get(scopeId);
    if (!m) {
      m = new Map();
      scopeMaps.set(scopeId, m);
    }
    return m;
  };
  const getCleanSet = (scopeId: number): Set<string> => {
    let s = provenCleanVars.get(scopeId);
    if (!s) {
      s = new Set();
      provenCleanVars.set(scopeId, s);
    }
    return s;
  };

  // Seed 1: PHP cross-file tainted superglobals from included files
  if (language === 'php' && options?.projectGraph) {
    const phpImported = options.projectGraph.getPhpCrossFileTaintedVars(filePath);
    const rootMap = getScopeMap(0);
    for (const entry of phpImported) {
      if (!rootMap.has(entry.varName)) {
        const srcLoc = makeLocation(entry.sourceFile, entry.sourceLine, entry.sourceSnippet);
        rootMap.set(entry.varName, {
          id: `taint_php_${entry.varName}`,
          sourceType: 'user_input',
          originLocation: srcLoc,
          currentVariable: entry.varName,
          propagationPath: [
            {
              location: srcLoc,
              label: `Cross-file PHP source (${entry.varName}) from included file`,
              kind: 'source',
            },
          ],
          sanitized: new Set(),
        });
      }
    }
  }

  // Seed 2: Destructured request params in route handlers (`({ params, query, body }: Request)`)
  for (const scope of model.scopes) {
    if (scope.destructuredReqParams.length === 0) continue;
    const sMap = getScopeMap(scope.id);
    const snippet = lines[scope.startLine - 1]?.trim() || '';
    const loc = makeLocation(filePath, scope.startLine, snippet);
    for (const pName of scope.destructuredReqParams) {
      sMap.set(pName, {
        id: `taint_scope_${scope.id}_${pName}`,
        sourceType: 'user_input',
        originLocation: loc,
        currentVariable: pName,
        propagationPath: [{ location: loc, label: `Source: Destructured route parameter (${pName})`, kind: 'source' }],
        sanitized: new Set(),
      });
    }
  }

  // Seed 3: Annotated handler parameters (Java @RequestParam / @RequestBody / @PathVariable)
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#')) continue;
    for (const source of activeSources) {
      const token = source.pattern.replace('$TAINTED', '').replace('()', '');
      if (!token.startsWith('@') || !trimmed.includes(token)) continue;
      const scopeId = getScopeAtLine(model, i + 1);
      const sMap = getScopeMap(scopeId);
      const loc = makeLocation(filePath, i + 1, trimmed);
      const escapedToken = token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const paramMatches = trimmed.matchAll(
        new RegExp(`${escapedToken}(?:\\s*\\([^)]*\\))?\\s+(?:final\\s+)?(?:[\\w<>.?\\[\\]]+\\s+)+([a-zA-Z_]\\w*)`, 'g'),
      );
      for (const pm of paramMatches) {
        const pVar = pm[1];
        sMap.set(pVar, {
          id: `taint_annot_${i}_${pVar}`,
          sourceType: source.type,
          originLocation: loc,
          currentVariable: pVar,
          propagationPath: [{ location: loc, label: `Source: ${source.description}`, kind: 'source' }],
          sanitized: getSanitizerMatches(trimmed, langConfig.sanitizers),
        });
      }
    }
  }

  // Seed 4: Enhanced-for loop variable bindings (`for (Cookie theCookie : theCookies)`)
  const loopBindingsByScope = new Map<number, Array<{ target: string; iterable: string; line: number }>>();
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i].trim();
    const jm = ln.match(/^for\s*\(\s*(?:final\s+)?[\w.<>\[\]]+\s+([a-zA-Z_]\w*)\s*:\s*([a-zA-Z_]\w*)\s*\)/);
    if (jm) {
      const sid = getScopeAtLine(model, i + 1);
      const arr = loopBindingsByScope.get(sid) ?? [];
      arr.push({ target: jm[1], iterable: jm[2], line: i + 1 });
      loopBindingsByScope.set(sid, arr);
    }
    const pm = ln.match(/^for\s+([a-zA-Z_]\w*)\s+in\s+([a-zA-Z_]\w*(?:\.[^:]+)?)\s*:/);
    if (pm) {
      const sid = getScopeAtLine(model, i + 1);
      const arr = loopBindingsByScope.get(sid) ?? [];
      arr.push({ target: pm[1], iterable: pm[2], line: i + 1 });
      loopBindingsByScope.set(sid, arr);
    }
  }

  const results: TaintResult[] = [];
  const seenKeys = new Set<string>();
  const addResult = (res: TaintResult) => {
    const sinkLoc = res.flow[res.flow.length - 1]?.location;
    const key = `${res.sinkType}:${sinkLoc?.file ?? filePath}:${sinkLoc?.startLine ?? 0}`;
    if (!seenKeys.has(key)) {
      seenKeys.add(key);
      results.push(res);
    }
  };

  const hasHttpInputInFile = /\b(?:req\b|request\b|app\.(?:get|post|put|delete|use)|router\.|http\.createServer|WebSocket|socket\.on|@Controller|@Get|@Post|flask|fastapi|HttpServletRequest)\b/i.test(
    content,
  );
  const isLocalScript = LOCAL_SCRIPT_PATH_RE.test(filePath) && !hasHttpInputInFile;

  const isGuardedInScope = (sinkType: string, scopeId: number, call: CallSite): boolean => {
    const scopeTxt = getScopeText(lines, model, scopeId);
    const lineTxt = lines[call.startLine - 1] || call.fullText;

    if (sinkType === 'command_injection' || sinkType === 'code_injection') {
      if (isLocalScript) return true;
      if (/\bescapeshellarg\s*\(|\bshlex\.quote\s*\(|\bR\.exec\s*\(/.test(lineTxt)) return true;
      // Python eval/exec strict string-literal validation guard (e.g., `if not bar.startswith('\'') ... return`)
      if (sinkType === 'code_injection' && language === 'python') {
        if (/startswith\s*\(\s*['"]\\?['"]['"]\s*\).*endswith\s*\(\s*['"]\\?['"]['"]\s*\)/.test(scopeTxt)) {
          return true;
        }
      }
    }

    if (sinkType === 'ssrf') {
      if (FRONTEND_PATH_RE.test(filePath)) return true;
      if (/\b(?:startsWith|allowedHosts|whitelist|trusted|validateUrl)\b|\.hostname\s*===/.test(scopeTxt)) {
        return true;
      }
      if (/\b(?:getAxiosConfigWithProxy|this\.getConfig)\s*\(/.test(scopeTxt)) return true;
    }

    if (sinkType === 'open_redirect') {
      if (call.methodName === 'header' && !/location\s*:/i.test(call.args[0]?.text || '')) {
        return true;
      }
      if (/\.startsWith\s*\(\s*['"]\/['"]|\.origin\s*===/.test(scopeTxt)) return true;
      if (/\burlparse\s*\(/.test(scopeTxt) && /\.(?:netloc|hostname)\b/.test(scopeTxt)) return true;
    }

    if (sinkType === 'path_traversal' || sinkType === 'file_inclusion') {
      if (/\b(?:basename|filepath\.Base|os\.path\.basename)\s*\(|\.startsWith\s*\(|\bstrings\.HasPrefix\s*\(/.test(scopeTxt)) {
        return true;
      }
      // Early-return traversal rejection guard (e.g., `if '../' in bar: ... return`)
      if (/\bif\s+['"]\.\.(?:\/|\\\\)?['"]\s+in\s+\w+\s*:[\s\S]{0,200}\breturn\b/.test(scopeTxt)) {
        return true;
      }
    }

    if (sinkType === 'xpath_injection') {
      // Early-return quote/apostrophe rejection guard before single-quoted XPath predicate
      if (/\bif\s+['"](?:\\'|'|"|\\")['"]\s+in\s+\w+\s*:[\s\S]{0,200}\breturn\b/.test(scopeTxt)) {
        return true;
      }
    }

    if (sinkType === 'deserialization' && (language === 'java' || language === 'kotlin')) {
      if (/\b(?:setObjectInputFilter|ObjectInputFilter|resolveClass)\b/.test(content)) return true;
    }

    if (sinkType === 'sql_injection') {
      if (isSafeSqlInterpolation(content, filePath, call.startLine, lineTxt)) return true;
      if (language === 'ruby' && call.methodName === 'where') {
        const firstArg = call.args[0]?.text.trim() || '';
        if (/^(?:\{\s*)?(?::[a-zA-Z_]\w*\s*=>|[a-zA-Z_]\w*\s*:(?!:))/.test(firstArg)) {
          return true;
        }
      }
    }

    return false;
  };

  // Collect all scope IDs to process (global 0 first, then each function scope in file order)
  const scopeIds = [0, ...model.scopes.map((s) => s.id)];

  for (const scopeId of scopeIds) {
    const sMap = getScopeMap(scopeId);
    const cleanSet = getCleanSet(scopeId);
    const mapState = new Map<string, Map<string, CellState>>();
    const listState = new Map<string, CellState[]>();

    const scopeObj = model.scopes.find((s) => s.id === scopeId);
    const scopeDecoratorCtx = scopeObj
      ? lines.slice(Math.max(0, scopeObj.startLine - 4), scopeObj.startLine).join('\n')
      : '';
    // In Flask, `request.path` is only user-controlled if the route contains a dynamic `<...>` path variable
    const isStaticFlaskRoute =
      language === 'python' &&
      /@\w+\.route\s*\(\s*['"][^'"]+['"]/.test(scopeDecoratorCtx) &&
      !/@\w+\.route\s*\(\s*['"][^'"]*<[^>]+>/.test(scopeDecoratorCtx);

    const findTaintedInExpr = (expr: string, lineNum = 1): TaintedValue | null => {
      // Check modeled list/map variables first if expr is a direct identifier or contains a tainted var
      for (const tainted of sMap.values()) {
        if (containsVariable(expr, tainted.currentVariable)) {
          return tainted;
        }
      }
      if (scopeId !== 0) {
        const rootMap = scopeMaps.get(0);
        if (rootMap) {
          for (const tainted of rootMap.values()) {
            if (containsVariable(expr, tainted.currentVariable)) {
              return tainted;
            }
          }
        }
      }
      // Check if expr references a modeled list containing any tainted element
      for (const [listVar, cells] of listState.entries()) {
        if (containsVariable(expr, listVar)) {
          const hit = cells.find((c): c is TaintedValue => c !== 'clean');
          if (hit) return hit;
        }
      }
      // Check inline active sources
      for (const source of activeSources) {
        const tok = source.pattern.replace('$TAINTED', '').replace('()', '');
        if (tok === 'request.path' && isStaticFlaskRoute) continue;
        if (matchesSourceToken(expr, tok)) {
          const loc = makeLocation(filePath, lineNum, expr.slice(0, 120));
          return {
            id: `inline_${tok}_${lineNum}`,
            sourceType: source.type,
            originLocation: loc,
            currentVariable: tok,
            propagationPath: [{ location: loc, label: `Source: ${source.description}`, kind: 'source' }],
            sanitized: new Set(),
          };
        }
      }
      return null;
    };

    type ScopeEvt =
      | { kind: 'assign'; order: number; data: AssignmentSite }
      | { kind: 'sub'; order: number; data: SubscriptAssignmentSite }
      | { kind: 'loop'; order: number; data: { target: string; iterable: string; line: number } }
      | { kind: 'call'; order: number; data: CallSite }
      | { kind: 'ret'; order: number; data: ReturnSite };

    const isEventDead = (startIndex: number | undefined, startLine: number): boolean =>
      startIndex !== undefined ? constInfo.isDeadOffset(startIndex) : constInfo.isDeadLine(startLine);

    const events: ScopeEvt[] = [
      ...model.assignments
        .filter((a) => a.scopeId === scopeId && !isEventDead(a.startIndex, a.startLine))
        .map((a) => ({ kind: 'assign' as const, order: eventOrder(a.startIndex, a.startLine), data: a })),
      ...(model.subscriptAssignments ?? [])
        .filter((s) => s.scopeId === scopeId && !isEventDead(s.startIndex, s.startLine))
        .map((s) => ({ kind: 'sub' as const, order: eventOrder(s.startIndex, s.startLine), data: s })),
      ...(loopBindingsByScope.get(scopeId) ?? [])
        .filter((l) => !constInfo.isDeadLine(l.line))
        .map((l) => ({ kind: 'loop' as const, order: l.line * 10000 - 1, data: l })),
      ...model.callSites
        .filter((c) => c.scopeId === scopeId && !isEventDead(c.startIndex, c.startLine))
        .map((c) => ({ kind: 'call' as const, order: eventOrder(c.startIndex, c.startLine), data: c })),
      ...(model.returns ?? [])
        .filter((r) => r.scopeId === scopeId && !isEventDead(r.startIndex, r.startLine))
        .map((r) => ({ kind: 'ret' as const, order: eventOrder(r.startIndex, r.startLine), data: r })),
    ].sort((a, b) => a.order - b.order);

    for (const evt of events) {
      if (evt.kind === 'loop') {
        const { target, iterable, line } = evt.data;
        const tv = findTaintedInExpr(iterable, line);
        if (tv) {
          const loc = makeLocation(filePath, line, lines[line - 1]?.trim() || '');
          sMap.set(target, {
            id: `taint_loop_${line}_${target}`,
            sourceType: tv.sourceType,
            originLocation: tv.originLocation,
            currentVariable: target,
            propagationPath: [...tv.propagationPath, { location: loc, label: `Loop element: ${iterable} -> ${target}`, kind: 'propagator' }],
            sanitized: new Set(tv.sanitized),
          });
          cleanSet.delete(target);
        }
        continue;
      }

      if (evt.kind === 'sub') {
        const sub = evt.data;
        // 1. Python Flask `session[k] = v` / `flask.session[k] = v` Trust Boundary sink (CWE-501)
        if (language === 'python' && /^(?:flask\.)?session$/.test(sub.objectText)) {
          const keyTaint = findTaintedInExpr(sub.keyText, sub.startLine);
          const valTaint = findTaintedInExpr(sub.rhsText, sub.startLine);
          const hit = keyTaint || valTaint;
          if (hit && !hit.sanitized.has('trust_boundary')) {
            const sinkLoc = makeLocation(filePath, sub.startLine, lines[sub.startLine - 1]?.trim() || '');
            addResult({
              hasTaintedSink: true,
              sourceType: hit.sourceType,
              sinkType: 'trust_boundary',
              flow: [
                ...hit.propagationPath,
                { location: sinkLoc, label: `Sink: Flask session assignment (${sub.objectText}[...])`, kind: 'sink' },
              ],
            });
          }
          continue;
        }

        // 2. Dictionary/Map key assignment: `map['key'] = val`
        if (/^[a-zA-Z_$][\w$]*$/.test(sub.objectText)) {
          const kLit = unquoteLiteral(sub.keyText);
          if (kLit !== null) {
            let entry = mapState.get(sub.objectText);
            if (!entry) {
              entry = new Map();
              mapState.set(sub.objectText, entry);
            }
            const rhsTaint = findTaintedInExpr(sub.rhsText, sub.startLine);
            entry.set(kLit, rhsTaint ?? 'clean');
          }
        }
        continue;
      }

      if (evt.kind === 'assign') {
        const assign = evt.data;
        const rhsText =
          (assign.startIndex !== undefined ? constInfo.resolvedAssignmentRhs.get(assign.startIndex) : undefined) ??
          assign.rhsText;
        const isConditional = assign.startIndex !== undefined && constInfo.conditionalAssignments.has(assign.startIndex);
        const cleansed = getSanitizerMatches(rhsText, langConfig.sanitizers);

        let taintedSrc: TaintedValue | null = null;
        let viaHelper: string | null = null;
        let helperProvedClean = false;

        // 1. Check modeled container lookup on RHS (`map.get("keyA")`, `conf.get(...)`, `lst[0]`)
        const containerCell = resolveContainerRead(rhsText, mapState, listState);
        if (containerCell === 'clean') {
          taintedSrc = null;
          helperProvedClean = true;
        } else if (containerCell !== null) {
          taintedSrc = containerCell;
        } else {
          // 2. Check intra-file helper calls on RHS (e.g. `new Test().doSomething(request, param)`)
          const rhsHelperCall = model.callSites.find(
            (c) =>
              c.scopeId === scopeId &&
              c.startLine >= assign.startLine &&
              c.endLine <= assign.endLine &&
              helperSummaries.has(c.methodName),
          );
          if (rhsHelperCall) {
            const summary = helperSummaries.get(rhsHelperCall.methodName)!;
            if (summary.returnsProvenClean) {
              helperProvedClean = true;
              taintedSrc = null;
            } else if (summary.returnsSource) {
              const loc = makeLocation(filePath, assign.startLine, lines[assign.startLine - 1]?.trim() || rhsText);
              taintedSrc = {
                id: `taint_hsrc_${assign.startLine}`,
                sourceType: 'user_input',
                originLocation: loc,
                currentVariable: rhsHelperCall.methodName,
                propagationPath: [{ location: loc, label: `Source from helper ${summary.name}()`, kind: 'source' }],
                sanitized: new Set(),
              };
              viaHelper = summary.name;
            } else if (summary.passthroughParamIndices.size > 0) {
              for (const pIdx of summary.passthroughParamIndices) {
                const arg = rhsHelperCall.args[pIdx];
                if (!arg) continue;
                const argTaint = findTaintedInExpr(arg.text, assign.startLine);
                if (argTaint) {
                  taintedSrc = argTaint;
                  viaHelper = summary.name;
                  break;
                }
              }
              if (!taintedSrc) {
                helperProvedClean = true;
              }
            }
          }

          // 3. Check cross-file passthrough helpers via ProjectSymbolGraph
          if (!taintedSrc && !helperProvedClean && options?.projectGraph) {
            const rhsCall = model.callSites.find(
              (c) => c.scopeId === scopeId && c.startLine === assign.startLine && containsVariable(rhsText, c.callee),
            );
            if (rhsCall) {
              const ext = options.projectGraph.resolveImportedFunction(filePath, rhsCall.callee);
              if (ext && ext.passthroughParamIndices.length > 0) {
                for (const pIdx of ext.passthroughParamIndices) {
                  const arg = rhsCall.args[pIdx];
                  if (arg) {
                    const argTaint = findTaintedInExpr(arg.text, assign.startLine);
                    if (argTaint) {
                      taintedSrc = argTaint;
                      viaHelper = rhsCall.callee;
                      break;
                    }
                  }
                }
              }
            }
          }

          // 4. General RHS expression taint evaluation (sources & tainted variables)
          if (!taintedSrc && !helperProvedClean) {
            // Flask `make_response((body, headers_dict))`: setting a response header does not taint the HTML body for XSS
            const makeRespTuple =
              language === 'python'
                ? rhsText.match(/^make_response\s*\(\s*\(\s*([^,]+)\s*,\s*\{[\s\S]*\}\s*\)\s*\)$/)
                : null;
            taintedSrc = findTaintedInExpr(makeRespTuple ? makeRespTuple[1] : rhsText, assign.startLine);
          }
        }

        const snippet = lines[assign.startLine - 1]?.trim() || rhsText;
        const loc = makeLocation(filePath, assign.startLine, snippet);

        for (const target of assign.targets) {
          if (taintedSrc) {
            const mergedSanitized = new Set<string>([...taintedSrc.sanitized, ...cleansed]);
            // Note: If augmented assignment (`RESPONSE += escape_for_html(bar)`), only taint if THIS rhs isn't fully cleansed for xss
            if (assign.isAugmented && cleansed.has('xss') && !sMap.has(target)) {
              cleanSet.add(target);
              continue;
            }
            sMap.set(target, {
              id: `taint_${assign.startLine}_${target}`,
              sourceType: taintedSrc.sourceType,
              originLocation: taintedSrc.originLocation,
              currentVariable: target,
              propagationPath: [
                ...taintedSrc.propagationPath,
                {
                  location: loc,
                  label: viaHelper
                    ? `Inter-procedural passthrough (${viaHelper}): ${taintedSrc.currentVariable} -> ${target}`
                    : `Propagated: ${taintedSrc.currentVariable} -> ${target}`,
                  kind: 'propagator',
                },
              ],
              sanitized: mergedSanitized,
            });
            cleanSet.delete(target);
          } else if (!assign.isAugmented && !isConditional) {
            // Unconditional overwrite with a clean/constant value kills previous taint!
            sMap.delete(target);
            cleanSet.add(target);
          }
        }
        continue;
      }

      if (evt.kind === 'call') {
        const call = evt.data;

        // Apply container mutations first (`map.put`, `list.add`, `list.remove`, `sb.append`, `conf.set`)
        applyContainerMutationCall(
          call,
          (e) => findTaintedInExpr(e, call.startLine),
          sMap,
          mapState,
          listState,
          filePath,
          lines,
        );

        const lineClears = getSanitizerMatches(call.fullText, langConfig.sanitizers);

        // 1A. Registered language sinks
        for (const sink of langConfig.taintSinks) {
          const argIndices = matchCallSiteToSinkArgs(call, sink, content, language);
          if (argIndices.length === 0) continue;

          for (const argIdx of argIndices) {
            if (argIdx < 0 || argIdx >= call.args.length) continue;
            const arg = call.args[argIdx];
            if (arg.isLiteral && !arg.hasInterpolation) continue;
            if (lineClears.has(sink.type)) continue;

            const argClears = getSanitizerMatches(arg.text, langConfig.sanitizers);
            if (argClears.has(sink.type)) continue;

            // If arg is a container read, resolve exact cell
            const cell = resolveContainerRead(arg.text, mapState, listState);
            const tainted =
              cell === 'clean'
                ? null
                : cell !== null
                  ? cell
                  : findTaintedInExpr(arg.text, call.startLine);

            if (!tainted || tainted.sanitized.has(sink.type)) continue;
            if (isGuardedInScope(sink.type, scopeId, call)) continue;

            const sinkLoc = makeLocation(
              filePath,
              call.startLine,
              lines[call.startLine - 1]?.trim() || call.fullText.split('\n')[0],
              call.startColumn,
            );
            addResult({
              hasTaintedSink: true,
              sourceType: tainted.sourceType,
              sinkType: sink.type,
              flow: [
                ...tainted.propagationPath,
                { location: sinkLoc, label: `Sink: ${sink.description}`, kind: 'sink' },
              ],
            });
            break; // one finding per sink call
          }
        }

        // 1B. Multi-line MongoDB / NoSQL operator injection sink via CallSite
        if (
          (language === 'javascript' || language === 'typescript') &&
          NOSQL_METHODS.has(call.methodName) &&
          call.args.length > 0 &&
          call.args[0].text.trim().startsWith('{')
        ) {
          const filterText = call.args[0].text;
          const cleanedFilter = filterText.replace(/\b(?:String|Number|parseInt|Boolean|ObjectId)\s*\([^)]*\)/g, '');
          const tainted = findTaintedInExpr(cleanedFilter, call.startLine);
          if (tainted && !tainted.sanitized.has('nosql_injection') && !lineClears.has('nosql_injection')) {
            const sinkLoc = makeLocation(
              filePath,
              call.startLine,
              lines[call.startLine - 1]?.trim() || call.fullText.split('\n')[0],
              call.startColumn,
            );
            addResult({
              hasTaintedSink: true,
              sourceType: tainted.sourceType,
              sinkType: 'nosql_injection',
              flow: [
                ...tainted.propagationPath,
                { location: sinkLoc, label: `Sink: NoSQL query filter (${call.callee})`, kind: 'sink' },
              ],
            });
          }
        }

        // 1C. Intra-file helper sink wrappers
        const localHelper = helperSummaries.get(call.methodName);
        if (localHelper && (call.startLine < localHelper.startLine || call.startLine > localHelper.endLine)) {
          for (const hit of localHelper.sinkHits) {
            const arg = call.args[hit.paramIndex];
            if (!arg || arg.isLiteral) continue;
            const tainted = findTaintedInExpr(arg.text, call.startLine);
            if (!tainted || tainted.sanitized.has(hit.sink.type)) continue;

            addResult({
              hasTaintedSink: true,
              sourceType: tainted.sourceType,
              sinkType: hit.sink.type,
              flow: [
                ...tainted.propagationPath,
                {
                  location: makeLocation(filePath, call.startLine, lines[call.startLine - 1]?.trim() || call.fullText),
                  label: `Inter-procedural call to ${localHelper.name}(${tainted.currentVariable})`,
                  kind: 'propagator',
                },
                {
                  location: makeLocation(filePath, hit.sinkLine, hit.sinkSnippet),
                  label: `Sink in ${localHelper.name}(): ${hit.sink.description}`,
                  kind: 'sink',
                },
              ],
            });
          }
        }

        // 1D. Cross-file imported helper sinks (via ProjectSymbolGraph)
        if (options?.projectGraph) {
          const extSummary = options.projectGraph.resolveImportedFunction(filePath, call.callee);
          if (extSummary && extSummary.sinkHits.length > 0) {
            for (const hit of extSummary.sinkHits) {
              const arg = call.args[hit.paramIndex];
              if (!arg || arg.isLiteral) continue;
              const tainted = findTaintedInExpr(arg.text, call.startLine);
              if (!tainted || tainted.sanitized.has(hit.sinkType) || lineClears.has(hit.sinkType)) continue;
              if (isGuardedInScope(hit.sinkType, scopeId, call)) continue;

              addResult({
                hasTaintedSink: true,
                sourceType: tainted.sourceType,
                sinkType: hit.sinkType,
                flow: [
                  ...tainted.propagationPath,
                  {
                    location: makeLocation(filePath, call.startLine, lines[call.startLine - 1]?.trim() || call.fullText),
                    label: `Cross-file call to ${extSummary.name}() in ${extSummary.filePath}`,
                    kind: 'propagator',
                  },
                  {
                    location: makeLocation(extSummary.filePath, hit.sinkLine, hit.sinkSnippet),
                    label: `Cross-file sink in ${extSummary.name}(): ${hit.sinkDescription}`,
                    kind: 'sink',
                  },
                ],
              });
            }
          }
        }
        continue;
      }

      if (evt.kind === 'ret') {
        // Python Flask route returning unsanitized tainted HTML/response string (Reflected XSS)
        if (language === 'python' && scopeId > 0) {
          const scope = model.scopes.find((s) => s.id === scopeId);
          if (scope) {
            const decoratorCtx = lines.slice(Math.max(0, scope.startLine - 4), scope.startLine).join('\n');
            const isFlaskRoute = /@\w+\.route\s*\(/.test(decoratorCtx);
            const retExpr = evt.data.exprText.trim();
            if (
              isFlaskRoute &&
              !/^(?:redirect|make_response|render_template|jsonify|send_file|abort)\s*\(/.test(retExpr)
            ) {
              const retClears = getSanitizerMatches(retExpr, langConfig.sanitizers);
              const tainted = findTaintedInExpr(retExpr, evt.data.startLine);
              if (tainted && !tainted.sanitized.has('xss') && !retClears.has('xss')) {
                const sinkLoc = makeLocation(filePath, evt.data.startLine, lines[evt.data.startLine - 1]?.trim() || retExpr);
                addResult({
                  hasTaintedSink: true,
                  sourceType: tainted.sourceType,
                  sinkType: 'xss',
                  flow: [
                    ...tainted.propagationPath,
                    { location: sinkLoc, label: `Sink: Unescaped HTTP response return (${retExpr})`, kind: 'sink' },
                  ],
                });
              }
            }
          }
        }
      }
    }

    taintedVarsByScope.set(scopeId, new Set(sMap.keys()));
  }

  // Sink Pass 2: Non-call assignment sinks (`element.innerHTML = x`, PHP `echo $x`)
  const nonCallSinks = langConfig.taintSinks.filter(
    (s) => s.pattern === 'innerHTML' || s.pattern.startsWith('echo '),
  );
  if (nonCallSinks.length > 0) {
    for (let i = 0; i < lines.length; i++) {
      if (constInfo.isDeadLine(i + 1)) continue;
      const line = lines[i].trim();
      if (!line || line.startsWith('//') || line.startsWith('#')) continue;
      const scopeId = getScopeAtLine(model, i + 1);
      const lineClears = getSanitizerMatches(line, langConfig.sanitizers);
      const sMap = scopeMaps.get(scopeId);
      const rootMap = scopeMaps.get(0);

      const findNonCallTaint = (rhs: string): TaintedValue | null => {
        if (sMap) {
          for (const tv of sMap.values()) {
            if (containsVariable(rhs, tv.currentVariable)) return tv;
          }
        }
        if (rootMap) {
          for (const tv of rootMap.values()) {
            if (containsVariable(rhs, tv.currentVariable)) return tv;
          }
        }
        for (const source of activeSources) {
          const tok = source.pattern.replace('$TAINTED', '').replace('()', '');
          if (matchesSourceToken(rhs, tok)) {
            const loc = makeLocation(filePath, i + 1, line);
            return {
              id: `inline_nc_${i}_${tok}`,
              sourceType: source.type,
              originLocation: loc,
              currentVariable: tok,
              propagationPath: [{ location: loc, label: `Source: ${source.description}`, kind: 'source' }],
              sanitized: new Set(),
            };
          }
        }
        return null;
      };

      for (const sink of nonCallSinks) {
        if (sink.pattern === 'innerHTML' && !/\.innerHTML\s*\+?=/.test(line)) continue;
        if (sink.pattern.startsWith('echo ') && !/\becho\s+/.test(line)) continue;
        if (lineClears.has(sink.type)) continue;

        const rhs = sink.pattern === 'innerHTML' ? line.split(/\.innerHTML\s*\+?=/)[1] || '' : line.replace(/^\s*echo\s+/, '');
        const tainted = findNonCallTaint(rhs);
        if (!tainted || tainted.sanitized.has(sink.type)) continue;

        addResult({
          hasTaintedSink: true,
          sourceType: tainted.sourceType,
          sinkType: sink.type,
          flow: [
            ...tainted.propagationPath,
            {
              location: makeLocation(filePath, i + 1, line),
              label: `Sink: ${sink.description}`,
              kind: 'sink',
            },
          ],
        });
      }
    }
  }

  return { results, provenCleanVars, taintedVarsByScope, constInfo, hasWebHandler };
}

/**
 * Analyze a file for function-scoped and cross-file taint flows.
 */
export function analyzeTaintFlow(
  content: string,
  filePath: string,
  language: string,
  tree?: Tree | null,
  options?: TaintAnalysisOptions,
): TaintResult[] {
  return evaluateFileTaintContext(content, filePath, language, tree, options).results;
}
