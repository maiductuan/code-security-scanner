import type { Tree, Node } from 'web-tree-sitter';

export interface FunctionScope {
  id: number;
  name: string;
  params: string[];
  destructuredReqParams: string[];
  startLine: number;
  endLine: number;
  isAsync: boolean;
  isExported: boolean;
  isMethod: boolean;
  isRepr: boolean;
  isRouteHandler: boolean;
}

export interface CallArg {
  text: string;
  isLiteral: boolean;
  hasInterpolation: boolean;
  startLine: number;
  endLine: number;
}

export interface CallSite {
  callee: string;
  receiver: string | null;
  methodName: string;
  args: CallArg[];
  startLine: number;
  endLine: number;
  startColumn: number;
  startIndex?: number;
  fullText: string;
  scopeId: number;
}

export interface AssignmentSite {
  targets: string[];
  rhsText: string;
  startLine: number;
  endLine: number;
  startColumn?: number;
  startIndex?: number;
  scopeId: number;
  isDestructuring: boolean;
  /** True for +=, .=, etc. which append rather than overwrite */
  isAugmented?: boolean;
}

export interface ReturnSite {
  exprText: string;
  startLine: number;
  endLine: number;
  startIndex?: number;
  scopeId: number;
}

export interface SubscriptAssignmentSite {
  objectText: string;
  keyText: string;
  rhsText: string;
  startLine: number;
  startIndex?: number;
  scopeId: number;
}

export interface FileCodeModel {
  filePath: string;
  language: string;
  scopes: FunctionScope[];
  callSites: CallSite[];
  assignments: AssignmentSite[];
  returns?: ReturnSite[];
  subscriptAssignments?: SubscriptAssignmentSite[];
}

const REQUEST_DESTRUCTURED_KEYS = new Set(['params', 'query', 'body', 'headers', 'cookies']);

const SCOPE_AST_TYPES = new Set([
  'function_declaration',
  'arrow_function',
  'function_expression',
  'method_definition',
  'function_definition',
  'method_declaration',
  'func_literal',
]);

const CALL_AST_TYPES = new Set(['call_expression', 'call', 'method_invocation']);

const CONTROL_KEYWORDS = new Set([
  'if', 'else', 'for', 'while', 'do', 'switch', 'case', 'catch', 'with',
  'return', 'throw', 'typeof', 'instanceof', 'new', 'await', 'function',
  'async', 'class', 'import', 'export', 'super', 'this',
]);

const STRING_LITERAL_RE =
  /^(?:'[^'\\]*(?:\\.[^'\\]*)*'|"[^"\\]*(?:\\.[^"\\]*)*"|`[^`\\$]*(?:\\.[^`\\$]*)*`|-?\d+(?:\.\d+)?|true|false|null|undefined|None|True|False)$/;

/**
 * Determine whether an argument expression represents a static literal or has dynamic interpolation.
 */
function classifyArgText(raw: string): { isLiteral: boolean; hasInterpolation: boolean } {
  const trimmed = raw.trim();
  if (!trimmed) return { isLiteral: true, hasInterpolation: false };
  const isLiteral = STRING_LITERAL_RE.test(trimmed);
  const hasInterpolation =
    !isLiteral &&
    (/\$\{[^}]+\}/.test(trimmed) ||
      /\+\s*[a-zA-Z_$]/.test(trimmed) ||
      /[a-zA-Z_$]\s*\+/.test(trimmed) ||
      /%\s*(?:\(|[a-zA-Z_])/.test(trimmed) ||
      /\.format\s*\(/.test(trimmed) ||
      /\bf["']/.test(trimmed) ||
      /\$[a-zA-Z_]/.test(trimmed));
  return { isLiteral, hasInterpolation };
}

/**
 * Split top-level comma-separated argument text while respecting strings, comments, and nested brackets.
 */
function splitBalancedArgs(argText: string, baseStartLine: number): CallArg[] {
  const args: CallArg[] = [];
  const len = argText.length;
  let current = '';
  let argStartLine = baseStartLine;
  let curLine = baseStartLine;
  let parenDepth = 0;
  let braceDepth = 0;
  let bracketDepth = 0;
  let inSingle = false;
  let inDouble = false;
  let inBacktick = false;

  const pushCurrent = (endLine: number) => {
    const trimmed = current.trim();
    if (trimmed.length > 0) {
      const { isLiteral, hasInterpolation } = classifyArgText(trimmed);
      args.push({
        text: trimmed,
        isLiteral,
        hasInterpolation,
        startLine: argStartLine,
        endLine,
      });
    }
    current = '';
  };

  for (let i = 0; i < len; i++) {
    const ch = argText[i];
    if (ch === '\n') {
      curLine++;
    }

    if (inSingle) {
      current += ch;
      if (ch === '\\' && i + 1 < len) {
        current += argText[++i];
        continue;
      }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      current += ch;
      if (ch === '\\' && i + 1 < len) {
        current += argText[++i];
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (inBacktick) {
      current += ch;
      if (ch === '\\' && i + 1 < len) {
        current += argText[++i];
        continue;
      }
      if (ch === '`') inBacktick = false;
      continue;
    }

    if (ch === "'") {
      inSingle = true;
      current += ch;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      current += ch;
      continue;
    }
    if (ch === '`') {
      inBacktick = true;
      current += ch;
      continue;
    }

    if (ch === '(') parenDepth++;
    else if (ch === ')' && parenDepth > 0) parenDepth--;
    else if (ch === '{') braceDepth++;
    else if (ch === '}' && braceDepth > 0) braceDepth--;
    else if (ch === '[') bracketDepth++;
    else if (ch === ']' && bracketDepth > 0) bracketDepth--;
    else if (ch === ',' && parenDepth === 0 && braceDepth === 0 && bracketDepth === 0) {
      pushCurrent(curLine);
      argStartLine = curLine;
      continue;
    }

    if (!current.trim() && ch !== '\n' && ch !== ' ' && ch !== '\t' && ch !== '\r') {
      argStartLine = curLine;
    }
    current += ch;
  }

  pushCurrent(curLine);
  return args;
}

/**
 * Extract parameter names and any Express-style destructured `{ params, query, body }` keys.
 */
function parseParamList(rawParams: string): { params: string[]; destructuredReqParams: string[] } {
  const params: string[] = [];
  const destructuredReqParams: string[] = [];

  if (!rawParams.trim()) return { params, destructuredReqParams };

  const destructMatches = rawParams.matchAll(/\{([^}]+)\}(?:\s*:\s*Request\b)?/g);
  for (const dm of destructMatches) {
    const inner = dm[1];
    for (const part of inner.split(',')) {
      const key = part.trim().split(/\s*[:=]\s*/)[0].trim();
      if (REQUEST_DESTRUCTURED_KEYS.has(key)) {
        destructuredReqParams.push(key);
      }
    }
  }

  // Extract flat top-level parameter identifiers (outside braces)
  const strippedBraces = rawParams.replace(/\{[^}]*\}/g, '');
  for (const seg of strippedBraces.split(',')) {
    const clean = seg.trim().replace(/^\.\.\./, '').split(/\s*[:=]\s*/)[0].trim();
    if (!clean) continue;
    const parts = clean.split(/\s+/);
    let pName = parts[0];
    if (parts.length >= 2) {
      const first = parts[0];
      const last = parts[parts.length - 1];
      if (/^(?:string|int|bool|float\d*|byte|rune|error|interface\{\}|any|\*?\w+\.\w+|\[\]\w+)$/i.test(last) || last.startsWith('*') || last.startsWith('[')) {
        pName = first;
      } else {
        pName = last;
      }
    }
    if (pName && pName !== '_' && pName !== 'self' && pName !== 'this' && /^[a-zA-Z_$][\w$]*$/.test(pName)) {
      params.push(pName);
    }
  }

  return { params, destructuredReqParams };
}

/**
 * Split a callee expression like `a.b.c` into `{ callee, receiver, methodName }`.
 */
function parseCalleeParts(calleeRaw: string): { callee: string; receiver: string | null; methodName: string } {
  const callee = calleeRaw.replace(/\s+/g, '').trim();
  const lastDot = callee.lastIndexOf('.');
  const lastScope = callee.lastIndexOf('::');
  const lastArrow = callee.lastIndexOf('->');
  const sepIdx = Math.max(lastDot, lastScope, lastArrow);

  if (sepIdx === -1) {
    return { callee, receiver: null, methodName: callee };
  }
  const sepLen = sepIdx === lastDot ? 1 : 2;
  const receiver = callee.slice(0, sepIdx) || null;
  const methodName = callee.slice(sepIdx + sepLen);
  return { callee, receiver, methodName };
}

/**
 * Build `FileCodeModel` in a single AST pass when tree-sitter `Tree` is available.
 */
function buildFromTree(content: string, filePath: string, language: string, tree: Tree): FileCodeModel {
  const scopes: FunctionScope[] = [];
  const callSites: CallSite[] = [];
  const assignments: AssignmentSite[] = [];
  const returns: ReturnSite[] = [];
  const subscriptAssignments: SubscriptAssignmentSite[] = [];

  let nextScopeId = 1;
  const scopeStack: number[] = [0];

  function extractParamsFromAst(fnNode: Node): { params: string[]; destructuredReqParams: string[] } {
    const paramsNode = fnNode.childForFieldName('parameters') || fnNode.childForFieldName('parameter');
    if (paramsNode) {
      return parseParamList(paramsNode.text.replace(/^\(|\)$/g, ''));
    }
    // Single-param arrow function `req => ...`
    for (let i = 0; i < fnNode.childCount; i++) {
      const c = fnNode.child(i);
      if (c && c.type === 'identifier') {
        return { params: [c.text], destructuredReqParams: [] };
      }
    }
    return { params: [], destructuredReqParams: [] };
  }

  function isExportedNode(node: Node): boolean {
    let cur: Node | null = node.parent;
    let hops = 0;
    while (cur && hops < 3) {
      if (cur.type === 'export_statement') return true;
      cur = cur.parent;
      hops++;
    }
    return false;
  }

  function walk(node: Node) {
    let pushedScope = false;

    if (SCOPE_AST_TYPES.has(node.type)) {
      const id = nextScopeId++;
      const nameNode = node.childForFieldName('name');
      let name = nameNode?.text || '<anonymous>';
      if (name === '<anonymous>' && node.parent?.type === 'variable_declarator') {
        const varId = node.parent.childForFieldName('name');
        if (varId) name = varId.text;
      }

      const { params, destructuredReqParams } = extractParamsFromAst(node);
      const startLine = node.startPosition.row + 1;
      const endLine = node.endPosition.row + 1;
      const headerSlice = node.text.slice(0, Math.min(node.text.length, 160));
      const isAsync = /^\s*(?:export\s+)?async\b/.test(headerSlice);
      const isExported = isExportedNode(node) || (language === 'python' && node.startPosition.column === 0);
      const isMethod = node.type === 'method_definition' || node.type === 'method_declaration';
      const isRepr = name === '__repr__' || name === '__str__';
      const isRouteHandler =
        destructuredReqParams.length > 0 ||
        params.some((p) => /^(?:req|request|ctx|c)$/i.test(p)) ||
        /\b(?:Request|Response|NextFunction|HttpRequest)\b/.test(headerSlice);

      scopes.push({
        id,
        name,
        params,
        destructuredReqParams,
        startLine,
        endLine,
        isAsync,
        isExported,
        isMethod,
        isRepr,
        isRouteHandler,
      });
      scopeStack.push(id);
      pushedScope = true;
    }

    const currentScopeId = scopeStack[scopeStack.length - 1];

    if (CALL_AST_TYPES.has(node.type)) {
      const funcNode =
        node.childForFieldName('function') ||
        node.childForFieldName('name') ||
        node.children.find((c) => c.type === 'identifier' || c.type === 'member_expression');
      const argsNode = node.childForFieldName('arguments') || node.childForFieldName('argument_list');

      // Java method_invocation stores object separately
      const objectNode = node.childForFieldName('object');
      const rawCallee =
        objectNode && funcNode
          ? `${objectNode.text}.${funcNode.text}`
          : funcNode?.text || '';

      if (rawCallee && argsNode) {
        const { callee, receiver, methodName } = parseCalleeParts(rawCallee);
        if (!CONTROL_KEYWORDS.has(methodName)) {
          const argList: CallArg[] = [];
          for (let i = 0; i < argsNode.childCount; i++) {
            const c = argsNode.child(i);
            if (!c || c.type === '(' || c.type === ')' || c.type === ',') continue;
            const { isLiteral, hasInterpolation } = classifyArgText(c.text);
            argList.push({
              text: c.text,
              isLiteral,
              hasInterpolation,
              startLine: c.startPosition.row + 1,
              endLine: c.endPosition.row + 1,
            });
          }

          callSites.push({
            callee,
            receiver,
            methodName,
            args: argList,
            startLine: node.startPosition.row + 1,
            endLine: node.endPosition.row + 1,
            startColumn: node.startPosition.column + 1,
            startIndex: node.startIndex,
            fullText: node.text.length > 2500 ? node.text.slice(0, 2500) : node.text,
            scopeId: currentScopeId,
          });
        }
      }
    } else if (node.type === 'object_creation_expression' || node.type === 'new_expression') {
      const typeNode = node.childForFieldName('type') || node.childForFieldName('constructor');
      const argsNode = node.childForFieldName('arguments');
      if (typeNode && argsNode) {
        const cleanType = typeNode.text.replace(/<[^>]*>/g, '').replace(/\s+/g, '').trim();
        const simpleType = cleanType.includes('.') ? cleanType.slice(cleanType.lastIndexOf('.') + 1) : cleanType;
        if (simpleType && !CONTROL_KEYWORDS.has(simpleType)) {
          const argList: CallArg[] = [];
          for (let i = 0; i < argsNode.childCount; i++) {
            const c = argsNode.child(i);
            if (!c || c.type === '(' || c.type === ')' || c.type === ',') continue;
            const { isLiteral, hasInterpolation } = classifyArgText(c.text);
            argList.push({
              text: c.text,
              isLiteral,
              hasInterpolation,
              startLine: c.startPosition.row + 1,
              endLine: c.endPosition.row + 1,
            });
          }
          callSites.push({
            callee: `new ${simpleType}`,
            receiver: 'new',
            methodName: simpleType,
            args: argList,
            startLine: node.startPosition.row + 1,
            endLine: node.endPosition.row + 1,
            startColumn: node.startPosition.column + 1,
            startIndex: node.startIndex,
            fullText: node.text.length > 2500 ? node.text.slice(0, 2500) : node.text,
            scopeId: currentScopeId,
          });
        }
      }
    }

    if (node.type === 'variable_declarator') {
      const left = node.childForFieldName('name');
      const right = node.childForFieldName('value');
      if (left && right) {
        const { targets, isDestructuring } = extractTargets(left.text);
        if (targets.length > 0) {
          assignments.push({
            targets,
            rhsText: right.text,
            startLine: node.startPosition.row + 1,
            endLine: node.endPosition.row + 1,
            startColumn: node.startPosition.column + 1,
            startIndex: node.startIndex,
            scopeId: currentScopeId,
            isDestructuring,
            isAugmented: false,
          });
        }
      }
    } else if (
      node.type === 'assignment_expression' ||
      node.type === 'assignment' ||
      node.type === 'augmented_assignment' ||
      node.type === 'augmented_assignment_expression' ||
      node.type === 'short_var_declaration'
    ) {
      const left = node.childForFieldName('left');
      const right = node.childForFieldName('right');
      const opNode = node.childForFieldName('operator');
      const isAug =
        node.type === 'augmented_assignment' ||
        node.type === 'augmented_assignment_expression' ||
        Boolean(opNode && opNode.text !== '=' && opNode.text !== ':=');
      if (left && right) {
        if (left.type === 'subscript' || left.type === 'subscript_expression' || left.type === 'array_access') {
          const objNode = left.childForFieldName('value') || left.childForFieldName('object') || left.childForFieldName('array') || left.namedChild(0);
          const keyNode = left.childForFieldName('subscript') || left.childForFieldName('index') || left.namedChild(1);
          if (objNode && keyNode) {
            subscriptAssignments.push({
              objectText: objNode.text.trim(),
              keyText: keyNode.text.trim(),
              rhsText: right.text,
              startLine: node.startPosition.row + 1,
              startIndex: node.startIndex,
              scopeId: currentScopeId,
            });
          }
        }
        const { targets, isDestructuring } = extractTargets(left.text);
        if (targets.length > 0) {
          assignments.push({
            targets,
            rhsText: right.text,
            startLine: node.startPosition.row + 1,
            endLine: node.endPosition.row + 1,
            startColumn: node.startPosition.column + 1,
            startIndex: node.startIndex,
            scopeId: currentScopeId,
            isDestructuring,
            isAugmented: isAug,
          });
        }
      }
    } else if (node.type === 'return_statement') {
      const exprText = node.text.replace(/^return\b\s*/, '').replace(/;\s*$/, '').trim();
      if (exprText) {
        returns.push({
          exprText,
          startLine: node.startPosition.row + 1,
          endLine: node.endPosition.row + 1,
          startIndex: node.startIndex,
          scopeId: currentScopeId,
        });
      }
    }

    for (let i = 0; i < node.childCount; i++) {
      const child = node.child(i);
      if (child) walk(child);
    }

    if (pushedScope) {
      scopeStack.pop();
    }
  }

  walk(tree.rootNode);
  return { filePath, language, scopes, callSites, assignments, returns, subscriptAssignments };
}

function extractTargets(rawLeft: string): { targets: string[]; isDestructuring: boolean } {
  const trimmed = rawLeft.trim();
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    const inner = trimmed.slice(1, -1);
    const targets: string[] = [];
    for (const part of inner.split(',')) {
      const p = part.trim().split('=')[0].trim();
      if (!p) continue;
      const colonIdx = p.indexOf(':');
      const name = (colonIdx !== -1 ? p.slice(colonIdx + 1) : p).trim();
      if (/^[$a-zA-Z_][\w$]*$/.test(name)) {
        targets.push(name);
      }
    }
    return { targets, isDestructuring: true };
  }

  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const targets = trimmed
      .slice(1, -1)
      .split(',')
      .map((s) => s.trim().split('=')[0].trim())
      .filter((s) => /^[$a-zA-Z_][\w$]*$/.test(s));
    return { targets, isDestructuring: true };
  }

  // Handle Go multi-value `x, err` or simple identifier
  const targets = trimmed
    .split(',')
    .map((s) => s.trim())
    .filter((s) => /^[$a-zA-Z_][\w$]*$/.test(s) && s !== '_');
  return { targets, isDestructuring: targets.length > 1 };
}

/**
 * Fallback builder when tree-sitter `Tree` is null (PHP, Ruby, C#, C++, Rust, or unit tests passing null).
 */
function buildFallbackModel(content: string, filePath: string, language: string): FileCodeModel {
  const scopes: FunctionScope[] = [];
  const callSites: CallSite[] = [];
  const assignments: AssignmentSite[] = [];
  const lines = content.split('\n');

  // 1. Detect function scopes via language patterns + brace/indent tracking
  const funcDeclRe =
    /^\s*(export\s+)?(async\s+)?(?:function\s+([a-zA-Z_$][\w$]*)\s*\(([^)]*)\)|(?:public|private|protected|static|\s)*function\s+([a-zA-Z_]\w*)\s*\(([^)]*)\)|func\s+(?:\([^)]+\)\s*)?([a-zA-Z_]\w*)\s*\(([^)]*)\)|def\s+([a-zA-Z_]\w*)\s*\(([^)]*)\))/;
  const arrowDeclRe =
    /^\s*(export\s+)?(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*(async\s+)?\(([^)]*)\)\s*(?::[^=>{]+)?=>\s*(?:\{|\(|return\b)/;

  let nextScopeId = 1;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) continue;

    let name = '';
    let rawParams = '';
    let isExported = false;
    let isAsync = false;

    const fm = line.match(funcDeclRe);
    if (fm) {
      isExported = Boolean(fm[1]) || (language === 'python' && line.search(/\S/) === 0);
      isAsync = Boolean(fm[2]);
      name = fm[3] || fm[5] || fm[7] || fm[9] || '';
      rawParams = fm[4] ?? fm[6] ?? fm[8] ?? fm[10] ?? '';
    } else {
      const am = line.match(arrowDeclRe) || line.match(/^\s*return\s+(async\s+)?\(\s*(\{[^)]*\}(?:[^)]*)|[^)]*)\s*\)\s*(?::[^=>{]+)?=>\s*\{/);
      if (am) {
        if (line.match(arrowDeclRe)) {
          isExported = Boolean(am[1]);
          name = am[2];
          isAsync = Boolean(am[3]);
          rawParams = am[4] ?? '';
        } else {
          isAsync = Boolean(am[1]);
          name = '<handler>';
          rawParams = am[2] ?? '';
        }
      }
    }

    if (!name) continue;

    // Estimate endLine via brace depth or Python indentation
    let endLine = i + 1;
    if (language === 'python') {
      const baseIndent = line.length - line.trimStart().length;
      for (let j = i + 1; j < lines.length; j++) {
        const t = lines[j].trim();
        if (!t) continue;
        const ind = lines[j].length - lines[j].trimStart().length;
        if (ind <= baseIndent && !t.startsWith('#')) break;
        endLine = j + 1;
      }
    } else {
      let depth = 0;
      let seenOpen = false;
      for (let j = i; j < Math.min(lines.length, i + 250); j++) {
        for (let c = 0; c < lines[j].length; c++) {
          if (lines[j][c] === '{') {
            depth++;
            seenOpen = true;
          } else if (lines[j][c] === '}') {
            depth--;
          }
        }
        endLine = j + 1;
        if (seenOpen && depth <= 0) break;
      }
    }

    const { params, destructuredReqParams } = parseParamList(rawParams);
    scopes.push({
      id: nextScopeId++,
      name,
      params,
      destructuredReqParams,
      startLine: i + 1,
      endLine,
      isAsync,
      isExported,
      isMethod: false,
      isRepr: name === '__repr__' || name === '__str__',
      isRouteHandler:
        destructuredReqParams.length > 0 ||
        params.some((p) => /^(?:req|request|ctx|c)$/i.test(p)) ||
        /\b(?:Request|Response|NextFunction)\b/.test(rawParams),
    });
  }

  // Helper to resolve scope at line
  const scopeAt = (lineNum: number): number => {
    let bestId = 0;
    let bestSpan = Infinity;
    for (const s of scopes) {
      if (lineNum >= s.startLine && lineNum <= s.endLine) {
        const span = s.endLine - s.startLine;
        if (span < bestSpan) {
          bestSpan = span;
          bestId = s.id;
        }
      }
    }
    return bestId;
  };

  // 2. Scan multi-line balanced call sites using index scan across content
  const callStartRe = /([a-zA-Z_$][\w$]*(?:(?:\s*\.\s*|\s*->\s*|\s*::\s*)[a-zA-Z_$][\w$]*)*)\s*\(/g;
  // Precompute line offsets for O(log N) line lookup
  const lineStarts: number[] = [0];
  for (let i = 0; i < content.length; i++) {
    if (content[i] === '\n') lineStarts.push(i + 1);
  }
  const offsetToLineCol = (offset: number): { line: number; col: number } => {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (lineStarts[mid] <= offset) lo = mid + 1;
      else hi = mid - 1;
    }
    const lineIdx = Math.max(0, hi);
    return { line: lineIdx + 1, col: offset - lineStarts[lineIdx] + 1 };
  };

  let cm: RegExpExecArray | null;
  while ((cm = callStartRe.exec(content)) !== null) {
    const rawCallee = cm[1];
    const parsedCallee = parseCalleeParts(rawCallee);
    let { receiver } = parsedCallee;
    const { callee, methodName } = parsedCallee;
    if (CONTROL_KEYWORDS.has(methodName)) continue;

    // Preserve non-null receiver for chained/literal calls like `/re/.exec(x)` or `fn().bar(x)`
    if (receiver === null && cm.index > 0) {
      let prevIdx = cm.index - 1;
      while (prevIdx > 0 && (content[prevIdx] === ' ' || content[prevIdx] === '\t')) prevIdx--;
      if (content[prevIdx] === '.' || content.slice(Math.max(0, prevIdx - 1), prevIdx + 1) === '->' || content.slice(Math.max(0, prevIdx - 1), prevIdx + 1) === '::') {
        receiver = '<expr>';
      }
    }

    const { line: startLine, col: startColumn } = offsetToLineCol(cm.index);
    const lineText = lines[startLine - 1] ?? '';
    const beforeMatch = lineText.slice(0, Math.max(0, startColumn - 1)).trimStart();
    if (
      beforeMatch.startsWith('//') ||
      beforeMatch.startsWith('#') ||
      beforeMatch.startsWith('*') ||
      beforeMatch.startsWith('/*') ||
      /\b(?:function|async|def|func|class)\s+$/.test(lineText.slice(0, Math.max(0, startColumn - 1)))
    ) {
      continue;
    }

    // Find matching closing paren within reasonable window (up to 4000 chars)
    const openIdx = cm.index + cm[0].length - 1;
    const maxEnd = Math.min(content.length, openIdx + 4000);
    let depth = 1;
    let closeIdx = -1;
    let inS = false;
    let inD = false;
    let inB = false;
    for (let k = openIdx + 1; k < maxEnd; k++) {
      const ch = content[k];
      if (inS) {
        if (ch === '\\') k++;
        else if (ch === "'") inS = false;
        continue;
      }
      if (inD) {
        if (ch === '\\') k++;
        else if (ch === '"') inD = false;
        continue;
      }
      if (inB) {
        if (ch === '\\') k++;
        else if (ch === '`') inB = false;
        continue;
      }
      if (ch === "'") inS = true;
      else if (ch === '"') inD = true;
      else if (ch === '`') inB = true;
      else if (ch === '(') depth++;
      else if (ch === ')') {
        depth--;
        if (depth === 0) {
          closeIdx = k;
          break;
        }
      }
    }
    if (closeIdx === -1) continue;

    const endLine = offsetToLineCol(closeIdx).line;
    const argBody = content.slice(openIdx + 1, closeIdx);
    const args = splitBalancedArgs(argBody, startLine);
    const fullText = content.slice(cm.index, Math.min(closeIdx + 1, cm.index + 2500));

    callSites.push({
      callee,
      receiver,
      methodName,
      args,
      startLine,
      endLine,
      startColumn,
      fullText,
      scopeId: scopeAt(startLine),
    });
  }

  // Capture parentless PHP include/require statements as callSites (e.g. `include $file;`)
  if (language === 'php') {
    const phpIncludeRe = /\b(include|include_once|require|require_once)\s+(\$[a-zA-Z_]\w*(?:\[[^\]]+\])?)\s*;/g;
    let pm: RegExpExecArray | null;
    while ((pm = phpIncludeRe.exec(content)) !== null) {
      const { line: startLine, col: startColumn } = offsetToLineCol(pm.index);
      const argText = pm[2];
      callSites.push({
        callee: pm[1],
        receiver: null,
        methodName: pm[1],
        args: [{ text: argText, isLiteral: false, hasInterpolation: false, startLine, endLine: startLine }],
        startLine,
        endLine: startLine,
        startColumn,
        fullText: pm[0],
        scopeId: scopeAt(startLine),
      });
    }
  }

  // 3. Extract assignments (including JS destructuring, Go :=, PHP $, Python =)
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) continue;
    const m = trimmed.match(
      /^(?:(?:const|let|var|final|auto|my|local|String|int|long|float|double|boolean|char|byte|[A-Z][\w.<>\[\]]*)\s+)?(\{[^}]+\}|\[[^\]]+\]|[$a-zA-Z_][\w$]*(?:\s*,\s*[$a-zA-Z_][\w$]*)*)(?:\s*:\s*[^=]+)?\s*(?::=|=)\s*(.+)$/,
    );
    if (!m) continue;
    const rhsText = m[2].replace(/;$/, '').trim();
    // Skip equality comparisons captured accidentally (`==`) or arrow function definitions
    if (rhsText.startsWith('=')) continue;
    const { targets, isDestructuring } = extractTargets(m[1]);
    if (targets.length === 0) continue;
    assignments.push({
      targets,
      rhsText,
      startLine: i + 1,
      endLine: i + 1,
      scopeId: scopeAt(i + 1),
      isDestructuring,
    });
  }

  return { filePath, language, scopes, callSites, assignments };
}

/**
 * Build a unified FileCodeModel (scopes, multi-line call sites, and assignments) for a source file.
 */
export function buildFileCodeModel(
  content: string,
  filePath: string,
  language: string,
  tree: Tree | null,
): FileCodeModel {
  if (tree) {
    try {
      return buildFromTree(content, filePath, language, tree);
    } catch {
      // Fall back to lightweight multi-line parser if AST traversal encounters an unexpected grammar node
    }
  }
  return buildFallbackModel(content, filePath, language);
}

/**
 * Return the innermost function scope ID containing `line` (1-indexed), or `0` for top-level scope.
 */
export function getScopeAtLine(model: FileCodeModel, line: number): number {
  let bestId = 0;
  let bestSpan = Infinity;
  for (const scope of model.scopes) {
    if (line >= scope.startLine && line <= scope.endLine) {
      const span = scope.endLine - scope.startLine;
      if (span < bestSpan) {
        bestSpan = span;
        bestId = scope.id;
      }
    }
  }
  return bestId;
}
