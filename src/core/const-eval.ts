import type { Tree, Node } from 'web-tree-sitter';

export type ConstVal = number | string | boolean;

export interface DeadRange {
  startIndex: number;
  endIndex: number;
  startLine: number;
  endLine: number;
}

export interface FileConstAnalysis {
  /** Byte/char ranges proven unreachable by constant condition evaluation */
  deadRanges: DeadRange[];
  /** Assignments whose RHS was a conditional/ternary whose condition resolved statically, mapped by assignment startIndex */
  resolvedAssignmentRhs: Map<number, string>;
  /** Assignments inside a non-constant conditional branch (cannot unconditionally kill taint), keyed by assignment startIndex */
  conditionalAssignments: Set<number>;
  /** Known compile-time constant string/number/boolean values per scopeId -> (varName -> ConstVal) */
  scopeConstants: Map<number, Map<string, ConstVal>>;
  /** Check if a given source offset (or 1-indexed line when offset unavailable) falls inside a proven dead branch */
  isDeadOffset: (offset: number) => boolean;
  isDeadLine: (line: number) => boolean;
}

const SCOPE_TYPES = new Set([
  'function_declaration',
  'arrow_function',
  'function_expression',
  'method_definition',
  'function_definition',
  'method_declaration',
  'func_literal',
]);

function unquoteString(raw: string): string | null {
  const s = raw.trim();
  if (s.length < 2) return null;
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s
      .slice(1, -1)
      .replace(/\\'/g, "'")
      .replace(/\\"/g, '"')
      .replace(/\\n/g, '\n')
      .replace(/\\t/g, '\t')
      .replace(/\\\\/g, '\\');
  }
  return null;
}

/**
 * Safely evaluate a tree-sitter AST expression node against known compile-time constants.
 * Returns `undefined` if the expression depends on any non-constant / runtime value.
 */
export function evalAstConst(node: Node | null | undefined, env: Map<string, ConstVal>): ConstVal | undefined {
  if (!node) return undefined;

  const t = node.type;

  // Parenthesized expression
  if (t === 'parenthesized_expression') {
    for (let i = 0; i < node.namedChildCount; i++) {
      const c = node.namedChild(i);
      if (c) return evalAstConst(c, env);
    }
    return undefined;
  }

  // Numeric literals
  if (
    t === 'decimal_integer_literal' ||
    t === 'integer' ||
    t === 'int_literal' ||
    t === 'number' ||
    t === 'float' ||
    t === 'decimal_floating_point_literal' ||
    t === 'float_literal'
  ) {
    const cleaned = node.text.replace(/[lLfFdD_]$/, '');
    const num = Number(cleaned);
    return Number.isFinite(num) ? num : undefined;
  }

  // Boolean literals
  if (t === 'true') return true;
  if (t === 'false') return false;

  // String & character literals
  if (
    t === 'string_literal' ||
    t === 'character_literal' ||
    t === 'string' ||
    t === 'interpreted_string_literal' ||
    t === 'raw_string_literal'
  ) {
    // Reject f-strings or interpolated strings containing runtime expressions
    if (/^[fF]['"]/.test(node.text) && node.text.includes('{')) return undefined;
    if (node.text.includes('${')) return undefined;
    const uq = unquoteString(node.text);
    return uq !== null ? uq : undefined;
  }

  // Identifiers
  if (t === 'identifier') {
    return env.get(node.text);
  }

  // Cast expression (Java): (char) ..., (int) ...
  if (t === 'cast_expression') {
    const valNode = node.childForFieldName('value');
    return evalAstConst(valNode, env);
  }

  // Unary expressions
  if (t === 'unary_expression' || t === 'unary_operator' || t === 'not_operator') {
    const op =
      node.childForFieldName('operator')?.text ||
      (node.childCount > 0 ? node.child(0)?.text : '');
    const arg =
      node.childForFieldName('operand') ||
      node.childForFieldName('argument') ||
      node.namedChild(0);
    const val = evalAstConst(arg, env);
    if (val === undefined) return undefined;
    if (op === '-' && typeof val === 'number') return -val;
    if (op === '+' && typeof val === 'number') return +val;
    if ((op === '!' || op === 'not') && typeof val === 'boolean') return !val;
    return undefined;
  }

  // Binary / boolean / comparison expressions
  if (
    t === 'binary_expression' ||
    t === 'binary_operator' ||
    t === 'boolean_operator' ||
    t === 'comparison_operator'
  ) {
    // Python chained comparison_operator: e.g. `a > b` or `'x' not in s`
    if (t === 'comparison_operator' && node.childCount >= 3) {
      const lVal = evalAstConst(node.child(0), env);
      const rVal = evalAstConst(node.child(node.childCount - 1), env);
      const opParts: string[] = [];
      for (let i = 1; i < node.childCount - 1; i++) {
        const txt = node.child(i)?.text?.trim();
        if (txt) opParts.push(txt);
      }
      const op = opParts.join(' ');
      return applyBinaryOp(op, lVal, rVal);
    }

    const leftNode = node.childForFieldName('left') || node.namedChild(0);
    const rightNode = node.childForFieldName('right') || node.namedChild(node.namedChildCount - 1);
    let op = node.childForFieldName('operator')?.text || '';
    if (!op && node.childCount >= 3) {
      op = node.child(1)?.text || '';
    }
    const lVal = evalAstConst(leftNode, env);
    const rVal = evalAstConst(rightNode, env);
    return applyBinaryOp(op, lVal, rVal);
  }

  // Ternary / conditional expression
  if (t === 'ternary_expression') {
    const cond = evalAstConst(node.childForFieldName('condition'), env);
    if (cond === true) return evalAstConst(node.childForFieldName('consequence'), env);
    if (cond === false) return evalAstConst(node.childForFieldName('alternative'), env);
    return undefined;
  }
  if (t === 'conditional_expression') {
    // Python: <consequence> if <condition> else <alternative>
    if (node.namedChildCount === 3) {
      const cond = evalAstConst(node.namedChild(1), env);
      if (cond === true) return evalAstConst(node.namedChild(0), env);
      if (cond === false) return evalAstConst(node.namedChild(2), env);
    }
    return undefined;
  }

  // Subscript (Python / JS): possible[0], s[1:3]
  if (t === 'subscript' || t === 'subscript_expression') {
    const objNode = node.childForFieldName('value') || node.childForFieldName('object') || node.namedChild(0);
    const idxNode = node.childForFieldName('subscript') || node.childForFieldName('index') || node.namedChild(1);
    const objVal = evalAstConst(objNode, env);
    if (typeof objVal === 'string' && idxNode) {
      if (idxNode.type === 'slice') {
        const parts = idxNode.text.split(':');
        if (parts.length === 2) {
          const start = parts[0].trim() ? evalSimpleExprText(parts[0].trim(), env) : 0;
          const end = parts[1].trim() ? evalSimpleExprText(parts[1].trim(), env) : objVal.length;
          if (typeof start === 'number' && typeof end === 'number') {
            const normStart = start < 0 ? Math.max(0, objVal.length + start) : start;
            const normEnd = end < 0 ? Math.max(0, objVal.length + end) : end;
            return objVal.slice(normStart, normEnd);
          }
        }
        return undefined;
      }
      const idxVal = evalAstConst(idxNode, env);
      if (typeof idxVal === 'number') {
        const realIdx = idxVal < 0 ? objVal.length + idxVal : idxVal;
        if (realIdx >= 0 && realIdx < objVal.length) return objVal[realIdx];
      }
    }
    return undefined;
  }

  // Method calls on constant strings (Java/JS/Python)
  if (t === 'method_invocation' || t === 'call_expression' || t === 'call') {
    const text = node.text.trim();

    // Python len(x)
    const lenMatch = text.match(/^len\s*\(\s*([^)]+)\s*\)$/);
    if (lenMatch) {
      const inner = evalSimpleExprText(lenMatch[1], env);
      if (typeof inner === 'string') return inner.length;
    }

    const objNode = node.childForFieldName('object') || node.childForFieldName('function')?.childForFieldName('object');
    const methodName =
      node.childForFieldName('name')?.text ||
      node.childForFieldName('function')?.childForFieldName('property')?.text ||
      node.childForFieldName('function')?.childForFieldName('attribute')?.text;
    const argsNode = node.childForFieldName('arguments') || node.childForFieldName('argument_list');

    if (objNode && methodName && argsNode) {
      const objVal = evalAstConst(objNode, env);
      const args: Node[] = [];
      for (let i = 0; i < argsNode.namedChildCount; i++) {
        const c = argsNode.namedChild(i);
        if (c) args.push(c);
      }

      if (typeof objVal === 'string') {
        if (methodName === 'charAt' && args.length === 1) {
          const idx = evalAstConst(args[0], env);
          if (typeof idx === 'number' && idx >= 0 && idx < objVal.length) return objVal[idx];
        } else if (methodName === 'length' && args.length === 0) {
          return objVal.length;
        } else if (methodName === 'equals' && args.length === 1) {
          const rhs = evalAstConst(args[0], env);
          if (typeof rhs === 'string') return objVal === rhs;
        } else if (methodName === 'equalsIgnoreCase' && args.length === 1) {
          const rhs = evalAstConst(args[0], env);
          if (typeof rhs === 'string') return objVal.toLowerCase() === rhs.toLowerCase();
        } else if (methodName === 'contains' && args.length === 1) {
          const rhs = evalAstConst(args[0], env);
          if (typeof rhs === 'string') return objVal.includes(rhs);
        } else if (methodName === 'indexOf' && args.length === 1) {
          const rhs = evalAstConst(args[0], env);
          if (typeof rhs === 'string') return objVal.indexOf(rhs);
        } else if (methodName === 'substring' && args.length >= 1) {
          const a = evalAstConst(args[0], env);
          const b = args.length >= 2 ? evalAstConst(args[1], env) : objVal.length;
          if (typeof a === 'number' && typeof b === 'number') return objVal.substring(a, b);
        } else if (methodName === 'toUpperCase' || methodName === 'upper') {
          return objVal.toUpperCase();
        } else if (methodName === 'toLowerCase' || methodName === 'lower') {
          return objVal.toLowerCase();
        } else if (methodName === 'trim' || methodName === 'strip') {
          return objVal.trim();
        }
      }
    }
  }

  return undefined;
}

function applyBinaryOp(op: string, l: ConstVal | undefined, r: ConstVal | undefined): ConstVal | undefined {
  if (l === undefined || r === undefined) return undefined;

  if (op === '+') {
    if (typeof l === 'number' && typeof r === 'number') return l + r;
    if (typeof l === 'string' || typeof r === 'string') return String(l) + String(r);
    return undefined;
  }
  if (typeof l === 'number' && typeof r === 'number') {
    if (op === '-') return l - r;
    if (op === '*') return l * r;
    if (op === '/') return r !== 0 ? l / r : undefined;
    if (op === '//') return r !== 0 ? Math.floor(l / r) : undefined;
    if (op === '%') return r !== 0 ? l % r : undefined;
    if (op === '>') return l > r;
    if (op === '<') return l < r;
    if (op === '>=') return l >= r;
    if (op === '<=') return l <= r;
  }
  if (op === '==' || op === '===') return l === r;
  if (op === '!=' || op === '!==') return l !== r;
  if (op === '&&' || op === 'and') return Boolean(l) && Boolean(r);
  if (op === '||' || op === 'or') return Boolean(l) || Boolean(r);
  if (op === 'in' && typeof l === 'string' && typeof r === 'string') return r.includes(l);
  if (op === 'not in' && typeof l === 'string' && typeof r === 'string') return !r.includes(l);
  return undefined;
}

function evalSimpleExprText(raw: string, env: Map<string, ConstVal>): ConstVal | undefined {
  const s = raw.trim();
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return Number(s);
  const uq = unquoteString(s);
  if (uq !== null) return uq;
  if (env.has(s)) return env.get(s);
  return undefined;
}

/**
 * Resolve a ternary/conditional RHS node when its condition is statically constant.
 * Returns the text of the taken branch expression if statically decidable, else null.
 */
function resolveConditionalRhs(rhsNode: Node | null, env: Map<string, ConstVal>): string | null {
  if (!rhsNode) return null;
  if (rhsNode.type === 'parenthesized_expression' && rhsNode.namedChildCount === 1) {
    return resolveConditionalRhs(rhsNode.namedChild(0), env);
  }
  if (rhsNode.type === 'ternary_expression') {
    const cond = evalAstConst(rhsNode.childForFieldName('condition'), env);
    if (cond === true) return rhsNode.childForFieldName('consequence')?.text ?? null;
    if (cond === false) return rhsNode.childForFieldName('alternative')?.text ?? null;
  }
  if (rhsNode.type === 'conditional_expression' && rhsNode.namedChildCount === 3) {
    const cond = evalAstConst(rhsNode.namedChild(1), env);
    if (cond === true) return rhsNode.namedChild(0)?.text ?? null;
    if (cond === false) return rhsNode.namedChild(2)?.text ?? null;
  }
  return null;
}

/**
 * Analyze an entire tree-sitter `Tree` for compile-time constants, unreachable branches,
 * and statically-resolved ternary/switch/match assignments.
 */
export function analyzeFileConstants(tree: Tree | null): FileConstAnalysis {
  const deadRanges: DeadRange[] = [];
  const resolvedAssignmentRhs = new Map<number, string>();
  const conditionalAssignments = new Set<number>();
  const scopeConstants = new Map<number, Map<string, ConstVal>>();

  const isDeadOffset = (offset: number): boolean =>
    deadRanges.some((r) => offset >= r.startIndex && offset <= r.endIndex);
  const isDeadLine = (line: number): boolean =>
    deadRanges.some((r) => line >= r.startLine && line <= r.endLine);

  if (!tree) {
    return { deadRanges, resolvedAssignmentRhs, conditionalAssignments, scopeConstants, isDeadOffset, isDeadLine };
  }

  let nextScopeId = 1;

  function markDead(node: Node | null | undefined) {
    if (!node) return;
    deadRanges.push({
      startIndex: node.startIndex,
      endIndex: node.endIndex,
      startLine: node.startPosition.row + 1,
      endLine: node.endPosition.row + 1,
    });
  }

  function collectModifiedVars(node: Node, out: Set<string>) {
    if (node.type === 'assignment_expression' || node.type === 'assignment' || node.type === 'augmented_assignment') {
      const left = node.childForFieldName('left');
      if (left && /^[a-zA-Z_$][\w$]*$/.test(left.text.trim())) {
        out.add(left.text.trim());
      }
    } else if (node.type === 'variable_declarator') {
      const name = node.childForFieldName('name');
      if (name && /^[a-zA-Z_$][\w$]*$/.test(name.text.trim())) {
        out.add(name.text.trim());
      }
    }
    for (let i = 0; i < node.childCount; i++) {
      const c = node.child(i);
      if (c) collectModifiedVars(c, out);
    }
  }

  function walk(node: Node, env: Map<string, ConstVal>, scopeId: number, inUnknownBranch: boolean) {
    // Enter a new function/method scope with fresh local constant environment
    if (SCOPE_TYPES.has(node.type)) {
      const newScopeId = nextScopeId++;
      const childEnv = new Map<string, ConstVal>();
      scopeConstants.set(newScopeId, childEnv);
      for (let i = 0; i < node.childCount; i++) {
        const c = node.child(i);
        if (c) walk(c, childEnv, newScopeId, false);
      }
      return;
    }

    // Track variable declarations and assignments
    if (node.type === 'variable_declarator') {
      const nameNode = node.childForFieldName('name');
      const valNode = node.childForFieldName('value');
      if (nameNode && valNode) {
        if (inUnknownBranch) conditionalAssignments.add(node.startIndex);
        const resolvedTernary = resolveConditionalRhs(valNode, env);
        if (resolvedTernary !== null) {
          resolvedAssignmentRhs.set(node.startIndex, resolvedTernary);
        }
        const varName = nameNode.text.trim();
        if (/^[a-zA-Z_$][\w$]*$/.test(varName)) {
          const val = evalAstConst(valNode, env);
          if (!inUnknownBranch && val !== undefined) {
            env.set(varName, val);
          } else {
            env.delete(varName);
          }
        }
      }
      return;
    }

    if (
      node.type === 'assignment_expression' ||
      node.type === 'assignment' ||
      node.type === 'augmented_assignment' ||
      node.type === 'short_var_declaration'
    ) {
      const leftNode = node.childForFieldName('left');
      const rightNode = node.childForFieldName('right');
      if (leftNode && rightNode) {
        if (inUnknownBranch) conditionalAssignments.add(node.startIndex);
        const resolvedTernary = resolveConditionalRhs(rightNode, env);
        if (resolvedTernary !== null) {
          resolvedAssignmentRhs.set(node.startIndex, resolvedTernary);
        }
        const varName = leftNode.text.trim();
        if (/^[a-zA-Z_$][\w$]*$/.test(varName)) {
          if (node.type === 'augmented_assignment') {
            env.delete(varName);
          } else {
            const val = evalAstConst(rightNode, env);
            if (!inUnknownBranch && val !== undefined) {
              env.set(varName, val);
            } else {
              env.delete(varName);
            }
          }
        }
      }
      return;
    }

    // `if` statements (Java, JS/TS, Python, Go)
    if (node.type === 'if_statement') {
      const condNode = node.childForFieldName('condition');
      const consNode = node.childForFieldName('consequence');
      const altNode = node.childForFieldName('alternative');
      const condVal = evalAstConst(condNode, env);

      // Python `if_statement` can have multiple `elif_clause` and `else_clause` children
      const pyClauses: Node[] = [];
      for (let i = 0; i < node.namedChildCount; i++) {
        const c = node.namedChild(i);
        if (c && (c.type === 'elif_clause' || c.type === 'else_clause')) {
          pyClauses.push(c);
        }
      }

      if (condVal === true) {
        if (consNode) walk(consNode, env, scopeId, inUnknownBranch);
        if (altNode) markDead(altNode);
        for (const cl of pyClauses) markDead(cl);
        return;
      }

      if (condVal === false) {
        if (consNode) markDead(consNode);
        if (altNode) {
          walk(altNode, env, scopeId, inUnknownBranch);
        } else if (pyClauses.length > 0) {
          let matched = false;
          for (const cl of pyClauses) {
            if (matched) {
              markDead(cl);
              continue;
            }
            if (cl.type === 'else_clause') {
              walk(cl, env, scopeId, inUnknownBranch);
              matched = true;
            } else if (cl.type === 'elif_clause') {
              const eCond = evalAstConst(cl.childForFieldName('condition'), env);
              const eCons = cl.childForFieldName('consequence');
              if (eCond === true) {
                if (eCons) walk(eCons, env, scopeId, inUnknownBranch);
                matched = true;
              } else if (eCond === false) {
                markDead(cl);
              } else {
                // Unknown elif -> walk remaining conservatively
                const modVars = new Set<string>();
                collectModifiedVars(cl, modVars);
                walk(cl, new Map(env), scopeId, true);
                for (const v of modVars) env.delete(v);
              }
            }
          }
        }
        return;
      }

      // Unknown runtime condition: walk both branches as conditional and invalidate modified vars
      const modVars = new Set<string>();
      if (consNode) {
        collectModifiedVars(consNode, modVars);
        walk(consNode, new Map(env), scopeId, true);
      }
      if (altNode) {
        collectModifiedVars(altNode, modVars);
        walk(altNode, new Map(env), scopeId, true);
      }
      for (const cl of pyClauses) {
        collectModifiedVars(cl, modVars);
        walk(cl, new Map(env), scopeId, true);
      }
      for (const v of modVars) env.delete(v);
      return;
    }

    // Java / JS `switch` statements
    if (node.type === 'switch_expression' || node.type === 'switch_statement') {
      const condNode = node.childForFieldName('condition') || node.childForFieldName('value');
      const bodyNode = node.childForFieldName('body');
      const selVal = evalAstConst(condNode, env);

      if (selVal !== undefined && bodyNode) {
        const groups: Node[] = [];
        for (let i = 0; i < bodyNode.namedChildCount; i++) {
          const c = bodyNode.namedChild(i);
          if (c && (c.type === 'switch_block_statement_group' || c.type === 'switch_case' || c.type === 'switch_default')) {
            groups.push(c);
          }
        }

        if (groups.length > 0) {
          let matchIdx = -1;
          let defaultIdx = -1;
          for (let g = 0; g < groups.length; g++) {
            const grp = groups[g];
            const txt = grp.text;
            if (/^\s*default\s*:/.test(txt)) {
              defaultIdx = g;
              continue;
            }
            // Extract all `case <lit>:` labels in this group
            const labelMatches = txt.matchAll(/\bcase\s+([^:\n]+)\s*:/g);
            for (const lm of labelMatches) {
              const labelVal = evalSimpleExprText(lm[1].trim(), env);
              if (labelVal !== undefined && String(labelVal) === String(selVal)) {
                matchIdx = g;
                break;
              }
            }
            if (matchIdx !== -1) break;
          }

          const startIdx = matchIdx !== -1 ? matchIdx : defaultIdx;
          if (startIdx !== -1) {
            // Respect Java/JS fallthrough until break/return/throw
            const activeIndices = new Set<number>();
            for (let g = startIdx; g < groups.length; g++) {
              activeIndices.add(g);
              if (/\b(?:break|return|throw)\b/.test(groups[g].text)) break;
            }
            for (let g = 0; g < groups.length; g++) {
              if (activeIndices.has(g)) {
                walk(groups[g], env, scopeId, inUnknownBranch);
              } else {
                markDead(groups[g]);
              }
            }
            return;
          }
        }
      }
    }

    // Python 3.10+ `match` statement
    if (node.type === 'match_statement') {
      const subjectNode = node.childForFieldName('subject');
      const bodyNode = node.childForFieldName('body');
      const selVal = evalAstConst(subjectNode, env);

      if (selVal !== undefined && bodyNode) {
        const clauses: Node[] = [];
        for (let i = 0; i < bodyNode.namedChildCount; i++) {
          const c = bodyNode.namedChild(i);
          if (c && c.type === 'case_clause') clauses.push(c);
        }

        if (clauses.length > 0) {
          let matchedIdx = -1;
          for (let i = 0; i < clauses.length; i++) {
            const headerLine = clauses[i].text.split('\n')[0];
            const patMatch = headerLine.match(/^\s*case\s+(.+?)\s*:/);
            if (!patMatch) continue;
            const rawPat = patMatch[1].trim();
            if (rawPat === '_') {
              matchedIdx = i;
              break;
            }
            const alternatives = rawPat.split('|').map((s) => s.trim());
            for (const alt of alternatives) {
              const altVal = evalSimpleExprText(alt, env);
              if (altVal !== undefined && String(altVal) === String(selVal)) {
                matchedIdx = i;
                break;
              }
            }
            if (matchedIdx !== -1) break;
          }

          if (matchedIdx !== -1) {
            for (let i = 0; i < clauses.length; i++) {
              if (i === matchedIdx) {
                walk(clauses[i], env, scopeId, inUnknownBranch);
              } else {
                markDead(clauses[i]);
              }
            }
            return;
          }
        }
      }
    }

    // Loops invalidate variables mutated inside them from constant env
    if (
      node.type === 'for_statement' ||
      node.type === 'enhanced_for_statement' ||
      node.type === 'while_statement' ||
      node.type === 'do_statement'
    ) {
      const modVars = new Set<string>();
      collectModifiedVars(node, modVars);
      for (let i = 0; i < node.childCount; i++) {
        const c = node.child(i);
        if (c) walk(c, new Map(env), scopeId, true);
      }
      for (const v of modVars) env.delete(v);
      return;
    }

    for (let i = 0; i < node.childCount; i++) {
      const c = node.child(i);
      if (c) walk(c, env, scopeId, inUnknownBranch);
    }
  }

  const rootEnv = new Map<string, ConstVal>();
  scopeConstants.set(0, rootEnv);
  walk(tree.rootNode, rootEnv, 0, false);

  return { deadRanges, resolvedAssignmentRhs, conditionalAssignments, scopeConstants, isDeadOffset, isDeadLine };
}
