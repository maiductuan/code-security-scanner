import type { TaintFlowStep, SourceLocation } from '../types/finding.js';
import type { TaintSource, TaintSink, Sanitizer } from '../types/scanner.js';
import { getLanguageConfig } from '../languages/registry.js';
import type { Tree, Node } from 'web-tree-sitter';

/**
 * Taint Tracker - Intra-file & Inter-procedural Data Flow Analysis
 *
 * Tracks tainted (untrusted) data from sources through variable assignments
 * and intra-file helper functions (passthroughs & sink wrappers) to sinks.
 * Combines AST traversal (when tree-sitter is available) with multi-language
 * regex/inter-procedural analysis.
 */

export interface TaintResult {
  hasTaintedSink: boolean;
  sourceType: string;
  sinkType: string;
  flow: TaintFlowStep[];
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

/**
 * Analyze a file for taint flow issues (including intra-file inter-procedural flows)
 */
export function analyzeTaintFlow(
  content: string,
  filePath: string,
  language: string,
  tree?: Tree | null
): TaintResult[] {
  const langConfig = getLanguageConfig(language);
  if (!langConfig) return [];

  const combined: TaintResult[] = [];
  const seenKeys = new Set<string>();

  const addUnique = (items: TaintResult[]) => {
    for (const item of items) {
      const sinkLoc = item.flow[item.flow.length - 1]?.location;
      const key = `${item.sinkType}:${sinkLoc?.startLine ?? 0}`;
      if (!seenKeys.has(key)) {
        seenKeys.add(key);
        combined.push(item);
      }
    }
  };

  if (tree) {
    addUnique(
      analyzeTaintFlowAST(
        tree,
        content,
        filePath,
        langConfig.taintSources,
        langConfig.taintSinks,
        langConfig.sanitizers,
      ),
    );
  }

  addUnique(
    analyzeTaintFlowRegex(
      content,
      filePath,
      langConfig.taintSources,
      langConfig.taintSinks,
      langConfig.sanitizers,
    ),
  );

  return combined;
}

// ─── AST-Based Tracker ───────────────────────────────────────────────────────

function analyzeTaintFlowAST(
  tree: Tree,
  content: string,
  filePath: string,
  sources: TaintSource[],
  sinks: TaintSink[],
  sanitizers: Sanitizer[]
): TaintResult[] {
  const results: TaintResult[] = [];
  const taintedVars = new Map<string, TaintedValue>();

  const getLocation = (node: Node): SourceLocation => ({
    file: filePath,
    startLine: node.startPosition.row + 1,
    startColumn: node.startPosition.column,
    endLine: node.endPosition.row + 1,
    endColumn: node.endPosition.column,
    snippet: node.text.split('\n')[0],
  });

  function traverse(node: Node) {
    // 1. Variable Declarations (var/let/const x = y)
    if (node.type === 'variable_declarator') {
      const idNode = node.childForFieldName('name') || node.children.find(n => n.type === 'identifier');
      const valueNode = node.childForFieldName('value');
      if (idNode && valueNode) {
        checkAssignment(idNode, valueNode);
      }
    }

    // 2. Assignments (x = y) and Go short declarations (x := y)
    if (node.type === 'assignment_expression' || node.type === 'assignment' || node.type === 'short_var_declaration') {
      const leftNode = node.childForFieldName('left');
      const rightNode = node.childForFieldName('right');
      if (leftNode && rightNode) {
        checkAssignment(leftNode, rightNode);
      }
    }

    // 3. Sinks (eval, db.query, etc.)
    if (node.type === 'call_expression' || node.type === 'call') {
      const funcNode = node.childForFieldName('function');
      const argsNode = node.childForFieldName('arguments');

      if (funcNode && argsNode) {
        const funcName = funcNode.text;
        const matchedSink = sinks.find(s => {
          const sName = s.pattern.replace(/\$TAINTED|\(|\)/g, '').replace(/[^a-zA-Z0-9_.]/g, '');
          if (sName === 'exec') {
            return funcName === 'exec' || /(?:child_process|cp|shell|proc)\s*\.\s*exec$/i.test(funcName);
          }
          if (sName === 'eval') {
            return funcName === 'eval' || /^(?:window|globalThis|global)\s*\.\s*eval$/.test(funcName);
          }
          return funcName === sName || funcName.endsWith(`.${sName}`);
        });

        if (matchedSink) {
          // For format_string sinks (printf, format!), if the first argument is a string literal, it is safe
          const realArgs: Node[] = [];
          for (let i = 0; i < argsNode.childCount; i++) {
            const c = argsNode.child(i);
            if (c && c.type !== '(' && c.type !== ')' && c.type !== ',') {
              realArgs.push(c);
            }
          }
          if (matchedSink.type === 'format_string' && realArgs.length > 0) {
            const firstArgText = realArgs[0].text.trim();
            if (/^["'`]/.test(firstArgText) || realArgs[0].type.includes('string')) {
              return;
            }
          }
          // For prepareStatement, only flag if SQL query argument is built dynamically (e.g. contains +)
          if (matchedSink.pattern.includes('prepareStatement') && realArgs.length > 0) {
            if (!realArgs[0].text.includes('+')) {
              return;
            }
          }

          for (const arg of realArgs) {
            const taintedArg = findTaintedVarInExpression(arg, taintedVars);
            if (taintedArg && !taintedArg.sanitized.has(matchedSink.type)) {
              results.push({
                hasTaintedSink: true,
                sourceType: taintedArg.sourceType,
                sinkType: matchedSink.type,
                flow: [
                  ...taintedArg.propagationPath,
                  {
                    location: getLocation(node),
                    label: `Sink: ${matchedSink.description} (${matchedSink.type})`,
                    kind: 'sink',
                  },
                ],
              });
            }
          }
        }
      }
    }

    for (let i = 0; i < node.childCount; i++) {
      traverse(node.child(i)!);
    }
  }

  function checkAssignment(leftNode: Node, rightNode: Node) {
    const varName = leftNode.text.trim();
    const rightText = rightNode.text;

    const matchedSource = sources.find(s => {
      const sName = s.pattern.replace(/\$TAINTED|\(|\)/g, '').replace(/[^a-zA-Z0-9_.$]/g, '');
      return sName.length > 0 && rightText.includes(sName);
    });

    if (matchedSource) {
      const initialSanitized = new Set<string>();
      for (const s of sanitizers) {
        const sName = s.pattern.replace(/\$TAINTED|\$X|\(|\)/g, '').replace(/[^a-zA-Z0-9_.]/g, '');
        if (sName.length > 0 && rightText.includes(sName)) {
          for (const c of s.cleanses) initialSanitized.add(c);
        }
      }
      taintedVars.set(varName, {
        id: `taint_${varName}`,
        sourceType: matchedSource.type,
        originLocation: getLocation(rightNode),
        currentVariable: varName,
        sanitized: initialSanitized,
        propagationPath: [
          {
            location: getLocation(rightNode),
            label: `Source: ${matchedSource.description}`,
            kind: 'source',
          },
        ],
      });
      return;
    }

    const taintedSource = findTaintedVarInExpression(rightNode, taintedVars);
    if (taintedSource) {
      const isSanitized = sanitizers.some(s => {
        const sName = s.pattern.replace(/\$TAINTED|\$X|\(|\)/g, '').replace(/[^a-zA-Z0-9_.]/g, '');
        return sName.length > 0 && rightText.includes(sName);
      });

      if (!isSanitized) {
        taintedVars.set(varName, {
          ...taintedSource,
          currentVariable: varName,
          propagationPath: [
            ...taintedSource.propagationPath,
            {
              location: getLocation(leftNode),
              label: `Propagated to ${varName}`,
              kind: 'propagator',
            },
          ],
        });
      }
    }
  }

  function findTaintedVarInExpression(node: Node, map: Map<string, TaintedValue>): TaintedValue | null {
    if (node.type === 'identifier' && map.has(node.text)) {
      return map.get(node.text)!;
    }
    let found: TaintedValue | null = null;
    function walk(n: Node) {
      if (found) return;
      if (n.type === 'identifier' && map.has(n.text)) {
        found = map.get(n.text)!;
        return;
      }
      for (let i = 0; i < n.childCount; i++) walk(n.child(i)!);
    }
    walk(node);
    return found;
  }

  traverse(tree.rootNode);
  return results;
}

// ─── Multi-Language & Inter-Procedural Tracker ───────────────────────────────

function extractHelperFunctions(
  lines: string[],
  sinks: TaintSink[],
  sanitizers: Sanitizer[],
): Map<string, HelperFunctionSummary> {
  const summaries = new Map<string, HelperFunctionSummary>();
  const funcHeaderRegex =
    /^(?:export\s+)?(?:async\s+)?(?:function\s+([a-zA-Z_]\w*)\s*\(([^)]*)\)|func\s+(?:\([^)]+\)\s*)?([a-zA-Z_]\w*)\s*\(([^)]*)\)|def\s+([a-zA-Z_]\w*)\s*\(([^)]*)\)|(?:public|private|protected|static|\s)*function\s+([a-zA-Z_]\w*)\s*\(([^)]*)\))/;

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    const m = trimmed.match(funcHeaderRegex);
    if (!m) continue;

    const funcName = m[1] || m[3] || m[5] || m[7];
    const rawParams = m[2] ?? m[4] ?? m[6] ?? m[8] ?? '';
    if (!funcName) continue;

    const params = rawParams
      .split(',')
      .map(p => p.trim())
      .filter(Boolean)
      .map(p => {
        // Handle Go `in string`, TS `in: string`, PHP `$in`, Python `in=default`, JS `...args`
        const clean = p.replace(/^\.\.\./, '').split(/\s*[:=]\s*/)[0].trim();
        const parts = clean.split(/\s+/);
        // In Go (`in string`), parameter name is first; in Java/C (`String in`), parameter name is last
        if (parts.length >= 2) {
          const first = parts[0];
          const last = parts[parts.length - 1];
          if (/^(?:string|int|bool|float\d*|byte|rune|error|interface\{\}|any)$/i.test(last) || last.startsWith('[]') || last.startsWith('*')) {
            return first;
          }
          return last;
        }
        return parts[0];
      })
      .filter(p => p && p !== '_' && p !== 'self' && p !== 'this');

    if (params.length === 0) continue;

    const endLine = Math.min(lines.length, i + 45);
    const passthroughParamIndices = new Set<number>();
    const sinkHits: HelperFunctionSummary['sinkHits'] = [];

    for (let pIdx = 0; pIdx < params.length; pIdx++) {
      const paramName = params[pIdx];
      const escapedParam = paramName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const paramRegex = new RegExp(`(?:^|[^a-zA-Z0-9_])${escapedParam}(?![a-zA-Z0-9_])`);

      // Track local aliases derived from param inside helper function
      const derivedVars = new Set<string>([paramName]);

      for (let j = i + 1; j < endLine; j++) {
        const bodyLine = lines[j].trim();
        if (!bodyLine || bodyLine.startsWith('//') || bodyLine.startsWith('#')) continue;
        // Stop if another top-level function begins
        if (j > i + 1 && funcHeaderRegex.test(bodyLine)) break;

        const hasDerived = Array.from(derivedVars).some(v => {
          const esc = v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          return new RegExp(`(?:^|[^a-zA-Z0-9_])${esc}(?![a-zA-Z0-9_])`).test(bodyLine);
        });

        if (!hasDerived) continue;

        const isSanitized = sanitizers.some(s => {
          const sName = s.pattern.replace(/\$TAINTED|\$X|\(|\)/g, '').trim();
          return sName.length > 0 && bodyLine.includes(sName);
        });
        if (isSanitized) continue;

        // Check if assigned to a local variable inside helper
        const localAssign = bodyLine.match(/^(?:(?:const|let|var|final|auto)\s+)?(\$?[a-zA-Z_]\w*)\s*:?=\s*(.+)$/);
        if (localAssign) {
          derivedVars.add(localAssign[1]);
        }

        // Check if returned by helper
        if (/^return\b/.test(bodyLine) || (paramRegex.test(bodyLine) && j === endLine - 1)) {
          passthroughParamIndices.add(pIdx);
        }

        // Check if passed to a sink inside helper
        for (const sink of sinks) {
          if (matchesSinkOnLine(bodyLine, sink)) {
            sinkHits.push({
              paramIndex: pIdx,
              sink,
              sinkLine: j + 1,
              sinkSnippet: bodyLine,
            });
          }
        }
      }
    }

    if (passthroughParamIndices.size > 0 || sinkHits.length > 0) {
      summaries.set(funcName, {
        name: funcName,
        params,
        startLine: i + 1,
        endLine,
        passthroughParamIndices,
        sinkHits,
      });
    }
  }

  return summaries;
}

function matchesSinkOnLine(line: string, sink: TaintSink): boolean {
  const sinkCall = sink.pattern.replace(/\(\$TAINTED\)|\$TAINTED|\$BUF,\s*/g, '').trim();
  if (!sinkCall) return false;
  if (sinkCall === 'exec' || sinkCall.startsWith('exec(')) {
    if (/\.\s*exec\s*\(/.test(line) && !/(?:child_process|cp|shell|proc)\s*\.\s*exec\s*\(/i.test(line)) {
      return false;
    }
    return /\bexec\s*\(/.test(line);
  }
  if (sinkCall === 'eval' || sinkCall.startsWith('eval(')) {
    if (/\.\s*eval\s*\(/.test(line) && !/(?:window|globalThis|global)\s*\.\s*eval\s*\(/i.test(line)) {
      return false;
    }
    return /\beval\s*\(/.test(line);
  }
  // Format string sinks (printf, format!) are safe when the format string (1st arg) is a string literal
  if (sink.type === 'format_string') {
    const base = sinkCall.replace(/\($/, '').trim();
    const esc = base.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const callRegex = new RegExp(`(?:^|[^a-zA-Z0-9_])${esc}\\s*\\(\\s*(?![\`"'])`);
    return callRegex.test(line);
  }
  // Java prepareStatement is safe unless SQL string concatenation (+) is used
  if (sinkCall.includes('prepareStatement')) {
    return /\.prepareStatement\s*\([^)]*\+/.test(line);
  }
  const baseName = sinkCall.replace(/\($/, '').replace(/^\./, '').trim();
  const escapedBase = baseName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (sink.pattern.includes('(')) {
    return new RegExp(`(?:^|[^a-zA-Z0-9_])${escapedBase}\\s*\\(`).test(line);
  }
  return new RegExp(`(?:^|[^a-zA-Z0-9_])${escapedBase}(?![a-zA-Z0-9_])`).test(line);
}

function containsVariable(line: string, varName: string): boolean {
  const escaped = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`(?:^|[^a-zA-Z0-9_])${escaped}(?![a-zA-Z0-9_])`).test(line);
}

function analyzeTaintFlowRegex(
  content: string,
  filePath: string,
  sources: TaintSource[],
  sinks: TaintSink[],
  sanitizers: Sanitizer[]
): TaintResult[] {
  const results: TaintResult[] = [];
  const lines = content.split('\n');
  const helperSummaries = extractHelperFunctions(lines, sinks, sanitizers);
  const taintedMap = findTaintSourcesRegex(lines, sources, sanitizers, filePath);

  // Two passes of intra-file & inter-procedural taint propagation
  for (let pass = 0; pass < 2; pass++) {
    propagateTaintRegex(lines, taintedMap, helperSummaries, sanitizers, filePath);
  }

  // Check direct and inter-procedural sink hits
  for (const tainted of taintedMap.values()) {
    const sinkHits = findTaintSinksRegex(lines, tainted, sinks, sanitizers, helperSummaries, filePath);
    results.push(...sinkHits);
  }
  return results;
}

function findTaintSourcesRegex(
  lines: string[],
  sources: TaintSource[],
  sanitizers: Sanitizer[],
  filePath: string
): Map<string, TaintedValue> {
  const taintedMap = new Map<string, TaintedValue>();
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('//') || line.startsWith('#')) continue;

    for (const source of sources) {
      const token = source.pattern.replace('$TAINTED', '').replace('()', '');
      if (token && line.includes(token)) {
        const loc: SourceLocation = {
          file: filePath,
          startLine: i + 1,
          startColumn: 0,
          endLine: i + 1,
          endColumn: line.length,
          snippet: line,
        };
        const initialSanitized = new Set<string>();
        for (const s of sanitizers) {
          const sName = s.pattern.replace(/\$TAINTED|\$X|\(|\)/g, '').trim();
          if (sName.length > 0 && line.includes(sName)) {
            for (const c of s.cleanses) initialSanitized.add(c);
          }
        }

        // Handle parameter annotations like `@RequestParam String username_login, @RequestParam String password_login`
        if (token.startsWith('@')) {
          const escapedToken = token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          const paramMatches = line.matchAll(
            new RegExp(`${escapedToken}(?:\\s*\\([^)]*\\))?\\s+(?:final\\s+)?(?:[\\w<>\\[\\],.?]+\\s+)+([a-zA-Z_]\\w*)`, 'g'),
          );
          let matchedAnnotation = false;
          for (const pm of paramMatches) {
            const pVar = pm[1];
            matchedAnnotation = true;
            taintedMap.set(pVar, {
              id: `taint_${i}_${pVar}`,
              sourceType: source.type,
              originLocation: loc,
              currentVariable: pVar,
              propagationPath: [{ location: loc, label: `Source: ${source.description}`, kind: 'source' }],
              sanitized: new Set(initialSanitized),
            });
          }
          if (matchedAnnotation) continue;
        }

        const assignMatch = line.match(/^(?:(?:const|let|var|final|auto|my|local|\w+)\s+)?(\$?[a-zA-Z_]\w*)\s*:?=\s*.*$/);
        const varName = assignMatch ? assignMatch[1] : `__tainted_${i}`;
        taintedMap.set(varName, {
          id: `taint_${i}_${varName}`,
          sourceType: source.type,
          originLocation: loc,
          currentVariable: varName,
          propagationPath: [{ location: loc, label: `Source: ${source.description}`, kind: 'source' }],
          sanitized: initialSanitized,
        });
      }
    }
  }
  return taintedMap;
}

function propagateTaintRegex(
  lines: string[],
  taintedMap: Map<string, TaintedValue>,
  helperSummaries: Map<string, HelperFunctionSummary>,
  sanitizers: Sanitizer[],
  filePath: string
): void {
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('//') || line.startsWith('#')) continue;

    const assignMatch = line.match(/^(?:(?:const|let|var|final|auto|my|local|\w+)\s+)?(\$?[a-zA-Z_]\w*)\s*:?=\s*(.+)$/);
    if (!assignMatch) continue;

    const newVar = assignMatch[1];
    const rhs = assignMatch[2];
    if (taintedMap.has(newVar)) continue;

    for (const tainted of Array.from(taintedMap.values())) {
      if (!containsVariable(rhs, tainted.currentVariable)) continue;

      const isSanitized = sanitizers.some(s => {
        const sName = s.pattern.replace(/\$TAINTED|\$X|\(|\)/g, '').trim();
        return sName.length > 0 && rhs.includes(sName);
      });
      if (isSanitized) continue;

      // Check if propagated via an inter-procedural helper function call
      let viaHelper: string | null = null;
      for (const [helperName, summary] of helperSummaries.entries()) {
        if (summary.passthroughParamIndices.size > 0 && rhs.includes(`${helperName}(`)) {
          viaHelper = helperName;
          break;
        }
      }

      const loc: SourceLocation = {
        file: filePath,
        startLine: i + 1,
        startColumn: 0,
        endLine: i + 1,
        endColumn: line.length,
        snippet: line,
      };

      taintedMap.set(newVar, {
        id: `taint_${i}_${newVar}`,
        sourceType: tainted.sourceType,
        originLocation: tainted.originLocation,
        currentVariable: newVar,
        propagationPath: [
          ...tainted.propagationPath,
          {
            location: loc,
            label: viaHelper
              ? `Inter-procedural passthrough (${viaHelper}): ${tainted.currentVariable} → ${newVar}`
              : `Propagated: ${tainted.currentVariable} → ${newVar}`,
            kind: 'propagator',
          },
        ],
        sanitized: new Set(tainted.sanitized),
      });
      break;
    }
  }
}

function findTaintSinksRegex(
  lines: string[],
  tainted: TaintedValue,
  sinks: TaintSink[],
  sanitizers: Sanitizer[],
  helperSummaries: Map<string, HelperFunctionSummary>,
  filePath: string
): TaintResult[] {
  const results: TaintResult[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('//') || line.startsWith('#')) continue;

    // Check sanitizers
    for (const sanitizer of sanitizers) {
      const sName = sanitizer.pattern.replace(/\$TAINTED|\$X|\(|\)/g, '').trim();
      if (sName && line.includes(sName) && containsVariable(line, tainted.currentVariable)) {
        for (const c of sanitizer.cleanses) {
          tainted.sanitized.add(c);
        }
      }
    }

    if (!containsVariable(line, tainted.currentVariable)) continue;

    // 1. Direct sink hits
    for (const sink of sinks) {
      if (tainted.sanitized.has(sink.type)) continue;
      if (matchesSinkOnLine(line, sink)) {
        results.push({
          hasTaintedSink: true,
          sourceType: tainted.sourceType,
          sinkType: sink.type,
          flow: [
            ...tainted.propagationPath,
            {
              location: {
                file: filePath,
                startLine: i + 1,
                startColumn: 0,
                endLine: i + 1,
                endColumn: line.length,
                snippet: line,
              },
              label: `Sink: ${sink.description}`,
              kind: 'sink',
            },
          ],
        });
      }
    }

    // 2. Inter-procedural sink wrapper hits (calling a helper function in the file that feeds a sink)
    for (const [helperName, summary] of helperSummaries.entries()) {
      if (summary.sinkHits.length === 0) continue;
      if (i + 1 >= summary.startLine && i + 1 <= summary.endLine) continue;
      if (!new RegExp(`\\b${helperName}\\s*\\(`).test(line)) continue;

      for (const hit of summary.sinkHits) {
        if (tainted.sanitized.has(hit.sink.type)) continue;
        results.push({
          hasTaintedSink: true,
          sourceType: tainted.sourceType,
          sinkType: hit.sink.type,
          flow: [
            ...tainted.propagationPath,
            {
              location: {
                file: filePath,
                startLine: i + 1,
                startColumn: 0,
                endLine: i + 1,
                endColumn: line.length,
                snippet: line,
              },
              label: `Inter-procedural call to ${helperName}(${tainted.currentVariable})`,
              kind: 'propagator',
            },
            {
              location: {
                file: filePath,
                startLine: hit.sinkLine,
                startColumn: 0,
                endLine: hit.sinkLine,
                endColumn: hit.sinkSnippet.length,
                snippet: hit.sinkSnippet,
              },
              label: `Sink in ${helperName}(): ${hit.sink.description}`,
              kind: 'sink',
            },
          ],
        });
      }
    }
  }
  return results;
}
