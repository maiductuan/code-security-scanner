import type { TaintFlowStep, SourceLocation } from '../types/finding.js';
import type { TaintSource, TaintSink, Sanitizer } from '../types/scanner.js';
import { getLanguageConfig } from '../languages/registry.js';
import type { Tree } from 'web-tree-sitter';
import {
  buildFileCodeModel,
  getScopeAtLine,
  type CallSite,
  type FileCodeModel,
  type FunctionScope,
} from './code-model.js';
import type { ProjectSymbolGraph } from './project-graph.js';
import { isSafeSqlInterpolation } from '../scanners/base-scanner.js';

/**
 * Taint Tracker v2 - Function-Scoped, Sink-Argument-Aware & Cross-File Data Flow Engine
 *
 * Tracks tainted data per function scope through assignments, destructuring,
 * intra-file helper wrappers, and cross-file imported/included modules while verifying
 * exact sink argument positions and sanitization guards to minimize false positives.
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

interface TaintedValue {
  id: string;
  sourceType: string;
  originLocation: SourceLocation;
  currentVariable: string;
  propagationPath: TaintFlowStep[];
  sanitized: Set<string>;
}

interface HelperFunctionSummary {
  name: string;
  params: string[];
  startLine: number;
  endLine: number;
  passthroughParamIndices: Set<number>;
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

function containsVariable(expr: string, varName: string): boolean {
  const escaped = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`(?:^|[^a-zA-Z0-9_$])${escaped}(?![a-zA-Z0-9_$])`).test(expr);
}

function matchesSourceToken(expr: string, tok: string): boolean {
  if (!tok) return false;
  if (/^[a-zA-Z_]\w*$/.test(tok)) {
    const escaped = tok.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return new RegExp(`(?:^|[^a-zA-Z0-9_.])${escaped}(?![a-zA-Z0-9_])`).test(expr);
  }
  return expr.includes(tok);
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

function extractIntraFileHelpers(
  model: FileCodeModel,
  lines: string[],
  sinks: TaintSink[],
  sanitizers: Sanitizer[],
): Map<string, HelperFunctionSummary> {
  const summaries = new Map<string, HelperFunctionSummary>();

  for (const scope of model.scopes) {
    if (scope.name.startsWith('<') || scope.params.length === 0) continue;
    const endLine = Math.min(lines.length, scope.endLine);
    const passthroughParamIndices = new Set<number>();
    const sinkHits: HelperFunctionSummary['sinkHits'] = [];

    for (let pIdx = 0; pIdx < scope.params.length; pIdx++) {
      const paramName = scope.params[pIdx];
      const derivedVars = new Set<string>([paramName]);

      for (const assign of model.assignments) {
        if (assign.scopeId !== scope.id) continue;
        if (getSanitizerMatches(assign.rhsText, sanitizers).size > 0) continue;
        if (Array.from(derivedVars).some((v) => containsVariable(assign.rhsText, v))) {
          for (const t of assign.targets) derivedVars.add(t);
        }
      }

      for (let ln = scope.startLine + 1; ln <= endLine; ln++) {
        const bodyLine = lines[ln - 1].trim();
        if (!bodyLine || bodyLine.startsWith('//') || bodyLine.startsWith('#')) continue;
        if (getSanitizerMatches(bodyLine, sanitizers).size > 0) continue;

        const hasDerived = Array.from(derivedVars).some((v) => containsVariable(bodyLine, v));
        if (!hasDerived) continue;

        if (/^return\b/.test(bodyLine) || (ln === endLine && containsVariable(bodyLine, paramName))) {
          passthroughParamIndices.add(pIdx);
        }
      }

      for (const call of model.callSites) {
        if (call.scopeId !== scope.id) continue;
        if (getSanitizerMatches(call.fullText, sanitizers).size > 0) continue;
        for (const sink of sinks) {
          if (matchCallSiteToSink(call, sink) >= 0) {
            const argIdx = matchCallSiteToSink(call, sink);
            const arg = call.args[argIdx];
            if (arg && !arg.isLiteral && Array.from(derivedVars).some((v) => containsVariable(arg.text, v))) {
              sinkHits.push({
                paramIndex: pIdx,
                sink,
                sinkLine: call.startLine,
                sinkSnippet: lines[call.startLine - 1]?.trim() || call.fullText.split('\n')[0],
              });
            }
          }
        }
      }
    }

    if (passthroughParamIndices.size > 0 || sinkHits.length > 0) {
      summaries.set(scope.name, {
        name: scope.name,
        params: scope.params,
        startLine: scope.startLine,
        endLine,
        passthroughParamIndices,
        sinkHits,
      });
    }
  }

  return summaries;
}

/**
 * Determine if `call` matches `sink` and return the argument index to inspect (-1 if no match).
 */
function matchCallSiteToSink(call: CallSite, sink: TaintSink): number {
  const sinkCall = sink.pattern.replace(/\(\$TAINTED\)|\$TAINTED|\$BUF,\s*/g, '').trim();
  if (!sinkCall) return -1;

  if (sinkCall === 'exec' || sinkCall.startsWith('exec(')) {
    if (call.methodName !== 'exec') return -1;
    if (call.receiver && !/^(?:child_process|cp|shell|proc)$/i.test(call.receiver)) {
      return -1;
    }
    return 0;
  }

  if (sinkCall === 'eval' || sinkCall.startsWith('eval(')) {
    if (call.methodName !== 'eval') return -1;
    if (call.receiver && !/^(?:window|globalThis|global)$/i.test(call.receiver)) {
      return -1;
    }
    return 0;
  }

  if (sink.type === 'format_string') {
    const base = sinkCall.replace(/\($/, '').trim();
    if (call.callee !== base && call.methodName !== base) return -1;
    if (call.args.length === 0 || call.args[0].isLiteral) return -1;
    return 0;
  }

  if (sinkCall.includes('prepareStatement')) {
    if (call.methodName !== 'prepareStatement') return -1;
    if (call.args.length === 0 || !call.args[0].text.includes('+')) return -1;
    return 0;
  }

  if (sink.type === 'open_redirect' && call.callee === 'http.Redirect') {
    return 2;
  }

  const baseName = sinkCall.replace(/\($/, '').replace(/^\./, '').trim();
  if (!baseName) return -1;

  if (baseName.includes('.')) {
    if (call.callee === baseName || call.callee.endsWith(`.${baseName}`)) {
      return 0;
    }
    return -1;
  }

  if (call.callee === baseName || call.methodName === baseName) {
    return 0;
  }

  return -1;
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
  const langConfig = getLanguageConfig(language);
  if (!langConfig || content.length < 10) return [];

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

  // scopeId -> (varName -> TaintedValue)
  const scopeMaps = new Map<number, Map<string, TaintedValue>>();
  const getScopeMap = (scopeId: number): Map<string, TaintedValue> => {
    let m = scopeMaps.get(scopeId);
    if (!m) {
      m = new Map();
      scopeMaps.set(scopeId, m);
    }
    return m;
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

  // Seed 4: Direct assignment sources (and direct source calls on lines)
  for (const assign of model.assignments) {
    const matchedSource = activeSources.find((s) => {
      const tok = s.pattern.replace('$TAINTED', '').replace('()', '');
      return matchesSourceToken(assign.rhsText, tok);
    });
    if (!matchedSource) continue;

    const cleansed = getSanitizerMatches(assign.rhsText, langConfig.sanitizers);
    const sMap = getScopeMap(assign.scopeId);
    const snippet = lines[assign.startLine - 1]?.trim() || assign.rhsText;
    const loc = makeLocation(filePath, assign.startLine, snippet);

    for (const target of assign.targets) {
      sMap.set(target, {
        id: `taint_${assign.startLine}_${target}`,
        sourceType: matchedSource.type,
        originLocation: loc,
        currentVariable: target,
        propagationPath: [{ location: loc, label: `Source: ${matchedSource.description}`, kind: 'source' }],
        sanitized: new Set(cleansed),
      });
    }
  }

  // Seed 5: Inline direct source identifiers (when used directly inside sinks, e.g. `req.body`, `$_GET['id']`, etc.)
  // Helper: check if an argument/expression directly contains an active source token or any tainted variable in scope
  const findTaintedInExpr = (expr: string, scopeId: number): TaintedValue | null => {
    const sMap = scopeMaps.get(scopeId);
    if (sMap) {
      for (const tainted of sMap.values()) {
        if (containsVariable(expr, tainted.currentVariable)) {
          return tainted;
        }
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
    for (const source of activeSources) {
      const tok = source.pattern.replace('$TAINTED', '').replace('()', '');
      if (matchesSourceToken(expr, tok)) {
        return {
          id: `inline_${tok}`,
          sourceType: source.type,
          originLocation: makeLocation(filePath, 1, expr.slice(0, 120)),
          currentVariable: tok,
          propagationPath: [
            {
              location: makeLocation(filePath, 1, expr.slice(0, 120)),
              label: `Source: ${source.description}`,
              kind: 'source',
            },
          ],
          sanitized: new Set(),
        };
      }
    }
    return null;
  };

  // Extract intra-file helper summaries
  const helperSummaries = extractIntraFileHelpers(model, lines, langConfig.taintSinks, langConfig.sanitizers);

  // Two passes of function-scoped propagation through assignments (direct, destructuring, intra-file & cross-file passthroughs)
  for (let pass = 0; pass < 2; pass++) {
    for (const assign of model.assignments) {
      const sMap = getScopeMap(assign.scopeId);
      if (assign.targets.every((t) => sMap.has(t))) continue;

      const cleansed = getSanitizerMatches(assign.rhsText, langConfig.sanitizers);
      const taintedSrc = findTaintedInExpr(assign.rhsText, assign.scopeId);
      if (!taintedSrc) continue;

      // Determine if RHS passed through a passthrough helper (intra-file or cross-file)
      let viaHelper: string | null = null;
      for (const [helperName, summary] of helperSummaries.entries()) {
        if (summary.passthroughParamIndices.size > 0 && assign.rhsText.includes(`${helperName}(`)) {
          viaHelper = helperName;
          break;
        }
      }
      if (!viaHelper && options?.projectGraph) {
        const rhsCall = model.callSites.find(
          (c) => c.startLine === assign.startLine && containsVariable(assign.rhsText, c.callee),
        );
        if (rhsCall) {
          const ext = options.projectGraph.resolveImportedFunction(filePath, rhsCall.callee);
          if (ext && ext.passthroughParamIndices.length > 0) {
            viaHelper = rhsCall.callee;
          }
        }
      }

      const snippet = lines[assign.startLine - 1]?.trim() || assign.rhsText;
      const loc = makeLocation(filePath, assign.startLine, snippet);
      const mergedSanitized = new Set<string>([...taintedSrc.sanitized, ...cleansed]);

      for (const target of assign.targets) {
        if (sMap.has(target)) continue;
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
      }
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

  const hasHttpInputInFile = /\b(?:req\b|request\b|app\.(?:get|post|put|delete|use)|router\.|http\.createServer|WebSocket|socket\.on|@Controller|@Get|@Post|flask|fastapi)\b/i.test(
    content,
  );
  const isLocalScript = LOCAL_SCRIPT_PATH_RE.test(filePath) && !hasHttpInputInFile;

  const isGuardedInScope = (sinkType: string, scopeId: number, call: CallSite): boolean => {
    const scopeTxt = getScopeText(lines, model, scopeId);
    const lineTxt = lines[call.startLine - 1] || call.fullText;

    if (sinkType === 'command_injection' || sinkType === 'code_injection') {
      if (isLocalScript) return true;
      if (/\bescapeshellarg\s*\(|\bshlex\.quote\s*\(|\bR\.exec\s*\(/.test(lineTxt)) return true;
    }

    if (sinkType === 'ssrf') {
      if (FRONTEND_PATH_RE.test(filePath)) return true;
      if (/\b(?:startsWith|allowedHosts|whitelist|trusted|validateUrl)\b|\.hostname\s*===/.test(scopeTxt)) {
        return true;
      }
      // Require literal `req`/`url`/`target`/`endpoint` taint path; ignore config helpers
      if (/\b(?:getAxiosConfigWithProxy|this\.getConfig)\s*\(/.test(scopeTxt)) return true;
    }

    if (sinkType === 'open_redirect') {
      if (call.methodName === 'header' && !/location\s*:/i.test(call.args[0]?.text || '')) {
        return true;
      }
      if (/\.startsWith\s*\(\s*['"]\/['"]|\.origin\s*===/.test(scopeTxt)) return true;
    }

    if (sinkType === 'path_traversal' || sinkType === 'file_inclusion') {
      if (/\b(?:basename|filepath\.Base|os\.path\.basename)\s*\(|\.startsWith\s*\(|\bstrings\.HasPrefix\s*\(/.test(scopeTxt)) {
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

  // Sink Pass 1: Direct CallSite matching with exact argument inspection
  for (const call of model.callSites) {
    const lineClears = getSanitizerMatches(call.fullText, langConfig.sanitizers);

    // 1A. Registered language sinks
    for (const sink of langConfig.taintSinks) {
      const argIdx = matchCallSiteToSink(call, sink);
      if (argIdx < 0 || argIdx >= call.args.length) continue;
      const arg = call.args[argIdx];
      if (arg.isLiteral && !arg.hasInterpolation) continue;
      if (lineClears.has(sink.type)) continue;

      const tainted = findTaintedInExpr(arg.text, call.scopeId);
      if (!tainted || tainted.sanitized.has(sink.type)) continue;
      if (isGuardedInScope(sink.type, call.scopeId, call)) continue;

      const sinkLoc = makeLocation(filePath, call.startLine, lines[call.startLine - 1]?.trim() || call.fullText.split('\n')[0], call.startColumn);
      addResult({
        hasTaintedSink: true,
        sourceType: tainted.sourceType,
        sinkType: sink.type,
        flow: [
          ...tainted.propagationPath,
          { location: sinkLoc, label: `Sink: ${sink.description}`, kind: 'sink' },
        ],
      });
    }

    // 1B. Multi-line MongoDB / NoSQL operator injection sink via CallSite
    if (
      (language === 'javascript' || language === 'typescript') &&
      NOSQL_METHODS.has(call.methodName) &&
      call.args.length > 0 &&
      call.args[0].text.trim().startsWith('{')
    ) {
      const filterText = call.args[0].text;
      // Strip scalar coercions like String(x), Number(x), parseInt(x), Boolean(x), new ObjectId(x)
      const cleanedFilter = filterText.replace(/\b(?:String|Number|parseInt|Boolean|ObjectId)\s*\([^)]*\)/g, '');
      const tainted = findTaintedInExpr(cleanedFilter, call.scopeId);
      if (tainted && !tainted.sanitized.has('nosql_injection') && !lineClears.has('nosql_injection')) {
        const sinkLoc = makeLocation(filePath, call.startLine, lines[call.startLine - 1]?.trim() || call.fullText.split('\n')[0], call.startColumn);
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
        const tainted = findTaintedInExpr(arg.text, call.scopeId);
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
          const tainted = findTaintedInExpr(arg.text, call.scopeId);
          if (!tainted || tainted.sanitized.has(hit.sinkType) || lineClears.has(hit.sinkType)) continue;
          if (isGuardedInScope(hit.sinkType, call.scopeId, call)) continue;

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
  }

  // Sink Pass 2: Non-call assignment sinks (`element.innerHTML = x`, PHP `echo $x`)
  const nonCallSinks = langConfig.taintSinks.filter(
    (s) => s.pattern === 'innerHTML' || s.pattern.startsWith('echo '),
  );
  if (nonCallSinks.length > 0) {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line || line.startsWith('//') || line.startsWith('#')) continue;
      const scopeId = getScopeAtLine(model, i + 1);
      const lineClears = getSanitizerMatches(line, langConfig.sanitizers);

      for (const sink of nonCallSinks) {
        if (sink.pattern === 'innerHTML' && !/\.innerHTML\s*\+?=/.test(line)) continue;
        if (sink.pattern.startsWith('echo ') && !/\becho\s+/.test(line)) continue;
        if (lineClears.has(sink.type)) continue;

        const rhs = sink.pattern === 'innerHTML' ? line.split(/\.innerHTML\s*\+?=/)[1] || '' : line.replace(/^\s*echo\s+/, '');
        const tainted = findTaintedInExpr(rhs, scopeId);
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

  return results;
}
