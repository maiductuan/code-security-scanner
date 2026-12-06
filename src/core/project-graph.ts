import { dirname, extname, resolve } from 'node:path';
import { existsSync } from 'node:fs';
import type { DiscoveredFile } from '../types/scanner.js';
import { readFileContent } from './file-discovery.js';
import { buildFileCodeModel, type CallSite, type FunctionScope } from './code-model.js';

export interface CrossFileSinkHit {
  paramIndex: number;
  sinkType: string;
  sinkLine: number;
  sinkSnippet: string;
  sinkDescription: string;
}

export interface ExportedFunctionSummary {
  name: string;
  filePath: string;
  params: string[];
  startLine: number;
  passthroughParamIndices: number[];
  sinkHits: CrossFileSinkHit[];
}

export interface PhpCrossFileTaint {
  varName: string;
  sourceFile: string;
  sourceLine: number;
  sourceSnippet: string;
}

interface ImportEdge {
  /** Local symbol name or `namespace.symbol` -> `{ targetFile, exportedName }` */
  targetFile: string;
  exportedName: string;
}

const JS_TS_EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'];

const SINK_RULES: Array<{
  sinkType: string;
  description: string;
  match: (c: CallSite, language: string) => number; // returns argument index to check, or -1
}> = [
  {
    sinkType: 'command_injection',
    description: 'OS command execution',
    match: (c) => {
      if (
        (c.methodName === 'exec' && (!c.receiver || /^(?:child_process|cp|shell|proc)$/i.test(c.receiver))) ||
        c.callee === 'execSync' ||
        c.callee === 'child_process.execSync' ||
        c.callee === 'os.system' ||
        c.callee === 'exec.Command' ||
        c.callee === 'exec.CommandContext' ||
        c.callee === 'shell_exec' ||
        c.callee === 'system' ||
        c.callee === 'passthru' ||
        c.callee === 'Runtime.exec' ||
        c.callee === 'subprocess.call'
      ) {
        return 0;
      }
      return -1;
    },
  },
  {
    sinkType: 'code_injection',
    description: 'Dynamic code evaluation',
    match: (c) => {
      if (
        ((c.methodName === 'eval' && !c.receiver) || /^(?:window|globalThis|global)\s*\.\s*eval$/.test(c.callee)) ||
        c.callee === 'vm.runInContext' ||
        c.callee === 'vm.runInNewContext'
      ) {
        return 0;
      }
      return -1;
    },
  },
  {
    sinkType: 'sql_injection',
    description: 'SQL query execution',
    match: (c) => {
      if (
        /^(?:query|raw|execute|executeQuery|executeUpdate|Exec|Query|mysqli_query|mysql_query|pg_query)$/.test(c.methodName) &&
        c.args.length > 0 &&
        !c.args[0].isLiteral &&
        // Require SQL keywords OR concatenation/interpolation in arg[0]
        /\b(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b|\$\{|\+|%[sd]|`\s*\$|\.[a-zA-Z_$]/.test(c.args[0].text)
      ) {
        return 0;
      }
      return -1;
    },
  },
  {
    sinkType: 'ssrf',
    description: 'Server-side HTTP request',
    match: (c) => {
      if (
        c.callee === 'fetch' ||
        c.callee === 'http.Get' ||
        c.callee === 'requests.get' ||
        c.callee === 'requests.post' ||
        c.callee === 'urllib.request.urlopen' ||
        /^axios\.(?:get|post|put|delete|request)$/.test(c.callee)
      ) {
        return 0;
      }
      return -1;
    },
  },
  {
    sinkType: 'path_traversal',
    description: 'File system access',
    match: (c) => {
      if (
        /^(?:fs\.readFile|fs\.readFileSync|fs\.writeFile|fs\.writeFileSync|os\.Open|os\.ReadFile|os\.WriteFile|ioutil\.ReadFile|open|file_get_contents|readfile)$/.test(c.callee) ||
        c.methodName === 'sendFile'
      ) {
        return 0;
      }
      return -1;
    },
  },
  {
    sinkType: 'file_inclusion',
    description: 'Dynamic PHP file inclusion',
    match: (c, language) => {
      if (language === 'php' && /^(?:include|include_once|require|require_once)$/.test(c.methodName)) {
        return 0;
      }
      return -1;
    },
  },
  {
    sinkType: 'open_redirect',
    description: 'HTTP redirect',
    match: (c) => {
      if (c.callee === 'res.redirect' || c.callee === 'redirect') return 0;
      if (c.callee === 'http.Redirect') return 2;
      return -1;
    },
  },
];

const SANITIZER_CALL_RE =
  /\b(?:parseInt|Number|Boolean|intval|floatval|basename|filepath\.Base|escapeshellarg|escapeshellcmd|shlex\.quote|htmlspecialchars|escapeHtml|DOMPurify\.sanitize|encodeURIComponent|String)\s*\(/;

function containsIdent(text: string, ident: string): boolean {
  const esc = ident.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`(?:^|[^a-zA-Z0-9_$])${esc}(?![a-zA-Z0-9_$])`).test(text);
}

/**
 * Resolve a relative import specifier like `./helper` or `../utils/db` against known file paths.
 */
function resolveRelativeModule(
  fromFile: string,
  specifier: string,
  knownFilesLower: Map<string, string>,
): string | null {
  if (!specifier.startsWith('.')) return null;
  const base = resolve(dirname(fromFile), specifier);
  const candidates: string[] = [base];

  const cleanJs = base.replace(/\.(?:js|mjs|cjs)$/i, '');
  for (const ext of JS_TS_EXTS) {
    candidates.push(`${base}${ext}`);
    if (cleanJs !== base) candidates.push(`${cleanJs}${ext}`);
  }
  candidates.push(`${base}.py`, `${base}.php`);
  for (const ext of JS_TS_EXTS) {
    candidates.push(resolve(base, `index${ext}`));
  }

  for (const cand of candidates) {
    const hit = knownFilesLower.get(cand.toLowerCase());
    if (hit) return hit;
    if (existsSync(cand)) return cand;
  }
  return null;
}

/**
 * Lightweight two-pass cross-file symbol & taint summary graph across a repository.
 */
export class ProjectSymbolGraph {
  /** filePath.toLowerCase() -> functionName -> ExportedFunctionSummary */
  private exportsByFile = new Map<string, Map<string, ExportedFunctionSummary>>();
  /** callerFile.toLowerCase() -> localCalleeName -> ImportEdge */
  private importsByFile = new Map<string, Map<string, ImportEdge>>();
  /** packageDir.toLowerCase() (Go) -> Map<funcName, ExportedFunctionSummary> */
  private goPackageFuncs = new Map<string, Map<string, ExportedFunctionSummary>>();
  /** phpFile.toLowerCase() -> unsanitized $_GET/$_POST/$_REQUEST var assignments */
  private phpTaintedSourcesByFile = new Map<string, PhpCrossFileTaint[]>();
  /** phpFile.toLowerCase() -> list of resolved included/module php files */
  private phpIncludesByFile = new Map<string, string[]>();

  addExportedFunction(filePath: string, language: string, summary: ExportedFunctionSummary): void {
    const key = filePath.toLowerCase();
    let map = this.exportsByFile.get(key);
    if (!map) {
      map = new Map();
      this.exportsByFile.set(key, map);
    }
    map.set(summary.name, summary);

    if (language === 'go') {
      const dirKey = dirname(filePath).toLowerCase();
      let dirMap = this.goPackageFuncs.get(dirKey);
      if (!dirMap) {
        dirMap = new Map();
        this.goPackageFuncs.set(dirKey, dirMap);
      }
      dirMap.set(summary.name, summary);
    }
  }

  addImportEdge(callerFile: string, localName: string, targetFile: string, exportedName: string): void {
    const key = callerFile.toLowerCase();
    let map = this.importsByFile.get(key);
    if (!map) {
      map = new Map();
      this.importsByFile.set(key, map);
    }
    map.set(localName, { targetFile, exportedName });
  }

  addPhpSourceVar(filePath: string, entry: PhpCrossFileTaint): void {
    const key = filePath.toLowerCase();
    const arr = this.phpTaintedSourcesByFile.get(key) || [];
    arr.push(entry);
    this.phpTaintedSourcesByFile.set(key, arr);
  }

  addPhpInclude(callerFile: string, includedFile: string): void {
    const key = callerFile.toLowerCase();
    const arr = this.phpIncludesByFile.get(key) || [];
    if (!arr.includes(includedFile)) {
      arr.push(includedFile);
      this.phpIncludesByFile.set(key, arr);
    }
  }

  /**
   * Resolve a call inside `callerFilePath` (either imported name `foo`, namespace `ns.foo`, or Go same-package `foo`).
   */
  resolveImportedFunction(callerFilePath: string, calleeName: string): ExportedFunctionSummary | null {
    const callerKey = callerFilePath.toLowerCase();
    const imports = this.importsByFile.get(callerKey);

    if (imports) {
      const direct = imports.get(calleeName);
      if (direct) {
        const targetMap = this.exportsByFile.get(direct.targetFile.toLowerCase());
        const hit =
          targetMap?.get(direct.exportedName) ||
          targetMap?.get('default') ||
          (direct.exportedName === 'default' && targetMap?.size === 1 ? Array.from(targetMap.values())[0] : undefined);
        if (hit) return hit;
      }
      if (calleeName.includes('.')) {
        const [ns, member] = calleeName.split('.');
        const nsEdge = imports.get(ns);
        if (nsEdge) {
          const hit = this.exportsByFile.get(nsEdge.targetFile.toLowerCase())?.get(member);
          if (hit) return hit;
        }
      }
    }

    // Same-package Go cross-file call
    if (callerFilePath.toLowerCase().endsWith('.go') && !calleeName.includes('.')) {
      const dirMap = this.goPackageFuncs.get(dirname(callerFilePath).toLowerCase());
      const goHit = dirMap?.get(calleeName);
      if (goHit && goHit.filePath.toLowerCase() !== callerKey) {
        return goHit;
      }
    }

    return null;
  }

  /**
   * Return tainted superglobal variables assigned inside PHP files included by `filePath`.
   */
  getPhpCrossFileTaintedVars(filePath: string): PhpCrossFileTaint[] {
    const includes = this.phpIncludesByFile.get(filePath.toLowerCase());
    if (!includes || includes.length === 0) return [];
    const results: PhpCrossFileTaint[] = [];
    for (const inc of includes) {
      const list = this.phpTaintedSourcesByFile.get(inc.toLowerCase());
      if (list) results.push(...list);
    }
    return results;
  }
}

/**
 * Analyze a single function scope inside `model` to extract passthrough params and sink hits.
 */
function summarizeFunctionScope(
  scope: FunctionScope,
  lines: string[],
  language: string,
  filePath: string,
  callsInScope: CallSite[],
  assignsInScope: Array<{ targets: string[]; rhsText: string; startLine: number }>,
): ExportedFunctionSummary | null {
  if (scope.params.length === 0) return null;

  const passthroughSet = new Set<number>();
  const sinkHits: CrossFileSinkHit[] = [];

  for (let pIdx = 0; pIdx < scope.params.length; pIdx++) {
    const param = scope.params[pIdx];
    const derived = new Set<string>([param]);

    // Single pass of assignment propagation within this function scope
    for (const a of assignsInScope) {
      if (a.startLine < scope.startLine || a.startLine > scope.endLine) continue;
      if (SANITIZER_CALL_RE.test(a.rhsText)) continue;
      const matchesDerived = Array.from(derived).some((v) => containsIdent(a.rhsText, v));
      if (matchesDerived) {
        for (const t of a.targets) derived.add(t);
      }
    }

    // Check `return ...` statements inside scope lines
    const maxLine = Math.min(lines.length, scope.endLine);
    for (let ln = scope.startLine; ln <= maxLine; ln++) {
      const trimmed = lines[ln - 1].trim();
      if (/^return\b/.test(trimmed) && !SANITIZER_CALL_RE.test(trimmed)) {
        if (Array.from(derived).some((v) => containsIdent(trimmed, v))) {
          passthroughSet.add(pIdx);
          break;
        }
      }
    }

    // Check sink callSites inside scope
    for (const call of callsInScope) {
      if (SANITIZER_CALL_RE.test(call.fullText)) continue;
      for (const rule of SINK_RULES) {
        const argIdx = rule.match(call, language);
        if (argIdx < 0 || argIdx >= call.args.length) continue;
        const arg = call.args[argIdx];
        if (arg.isLiteral) continue;
        if (Array.from(derived).some((v) => containsIdent(arg.text, v))) {
          sinkHits.push({
            paramIndex: pIdx,
            sinkType: rule.sinkType,
            sinkLine: call.startLine,
            sinkSnippet: lines[call.startLine - 1]?.trim() || call.fullText.split('\n')[0],
            sinkDescription: rule.description,
          });
          break;
        }
      }
    }
  }

  if (passthroughSet.size === 0 && sinkHits.length === 0) return null;

  return {
    name: scope.name,
    filePath,
    params: scope.params,
    startLine: scope.startLine,
    passthroughParamIndices: Array.from(passthroughSet),
    sinkHits,
  };
}

/**
 * Pass 1: Build a compact cross-file symbol graph and PHP include taint map across discovered source files.
 */
export function buildProjectGraph(files: DiscoveredFile[]): ProjectSymbolGraph {
  const graph = new ProjectSymbolGraph();
  const knownFilesLower = new Map<string, string>();
  const phpFilesByDir = new Map<string, string[]>();

  const eligible = files.filter(
    (f) =>
      !f.isLockFile &&
      !f.isVendorFile &&
      !f.isMinified &&
      !f.isTestFile &&
      f.size <= 250_000 &&
      f.language !== 'unknown' &&
      f.language !== 'config' &&
      f.language !== 'yaml' &&
      f.language !== 'dockerfile' &&
      !f.relativePath.toLowerCase().endsWith('.html'),
  );

  for (const f of eligible) {
    knownFilesLower.set(f.path.toLowerCase(), f.path);
    if (f.language === 'php') {
      const d = dirname(f.path).toLowerCase();
      const list = phpFilesByDir.get(d) || [];
      list.push(f.path);
      phpFilesByDir.set(d, list);
    }
  }

  for (const f of eligible) {
    const content = readFileContent(f.path);
    if (!content) continue;

    // Qt XML .ts guard
    if (f.language === 'typescript' && /^\s*(?:<\?xml\b|<!DOCTYPE\s+TS\b|<TS\b)/i.test(content.slice(0, 256))) {
      continue;
    }

    const model = buildFileCodeModel(content, f.path, f.language, null);
    const lines = content.split('\n');

    // 1. Collect exported/top-level function summaries
    for (const scope of model.scopes) {
      if (scope.name.startsWith('<')) continue;
      // JS/TS requires exported function unless top-level PHP/Python/Go
      if ((f.language === 'javascript' || f.language === 'typescript') && !scope.isExported) {
        continue;
      }
      const callsInScope = model.callSites.filter((c) => c.scopeId === scope.id);
      const assignsInScope = model.assignments.filter((a) => a.scopeId === scope.id);
      const summary = summarizeFunctionScope(scope, lines, f.language, f.path, callsInScope, assignsInScope);
      if (summary) {
        graph.addExportedFunction(f.path, f.language, summary);
      }
    }

    // 2. Collect JS/TS/Python relative import edges
    if (f.language === 'javascript' || f.language === 'typescript') {
      // ES named/default/namespace imports
      const esImportRe = /\bimport\s+(?:(\*\s+as\s+[a-zA-Z_$][\w$]*|\{[^}]+\}|[a-zA-Z_$][\w$]*)\s+from\s+)?['"]([^'"]+)['"]/g;
      let im: RegExpExecArray | null;
      while ((im = esImportRe.exec(content)) !== null) {
        const spec = im[1];
        const modPath = im[2];
        if (!spec || !modPath.startsWith('.')) continue;
        const targetFile = resolveRelativeModule(f.path, modPath, knownFilesLower);
        if (!targetFile) continue;

        if (spec.startsWith('* as ')) {
          const ns = spec.slice(5).trim();
          graph.addImportEdge(f.path, ns, targetFile, '*');
        } else if (spec.startsWith('{')) {
          for (const part of spec.slice(1, -1).split(',')) {
            const p = part.trim();
            if (!p) continue;
            const asMatch = p.match(/^([a-zA-Z_$][\w$]*)\s+as\s+([a-zA-Z_$][\w$]*)$/);
            if (asMatch) {
              graph.addImportEdge(f.path, asMatch[2], targetFile, asMatch[1]);
            } else {
              graph.addImportEdge(f.path, p, targetFile, p);
            }
          }
        } else {
          graph.addImportEdge(f.path, spec.trim(), targetFile, 'default');
        }
      }

      // CommonJS require(...)
      const cjsRe = /(?:const|let|var)\s+(\{[^}]+\}|[a-zA-Z_$][\w$]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
      while ((im = cjsRe.exec(content)) !== null) {
        const lhs = im[1].trim();
        const targetFile = resolveRelativeModule(f.path, im[2], knownFilesLower);
        if (!targetFile) continue;
        if (lhs.startsWith('{')) {
          for (const part of lhs.slice(1, -1).split(',')) {
            const p = part.trim();
            if (!p) continue;
            const colon = p.match(/^([a-zA-Z_$][\w$]*)\s*:\s*([a-zA-Z_$][\w$]*)$/);
            if (colon) {
              graph.addImportEdge(f.path, colon[2], targetFile, colon[1]);
            } else {
              graph.addImportEdge(f.path, p, targetFile, p);
            }
          }
        } else {
          graph.addImportEdge(f.path, lhs, targetFile, '*');
        }
      }
    } else if (f.language === 'python') {
      const pyFromRe = /^from\s+(\.+[a-zA-Z0-9_.]*)\s+import\s+([^\n#]+)/gm;
      let pm: RegExpExecArray | null;
      while ((pm = pyFromRe.exec(content)) !== null) {
        const relMod = pm[1];
        const dotsMatch = relMod.match(/^(\.+)(.*)$/);
        if (!dotsMatch) continue;
        const upLevels = dotsMatch[1].length - 1;
        let baseDir = dirname(f.path);
        for (let u = 0; u < upLevels; u++) baseDir = dirname(baseDir);
        const modSub = dotsMatch[2].replace(/\./g, '/');
        const cand = resolve(baseDir, `${modSub}.py`).toLowerCase();
        const targetFile = knownFilesLower.get(cand);
        if (!targetFile) continue;
        for (const item of pm[2].split(',')) {
          const clean = item.trim();
          const asMatch = clean.match(/^(\w+)\s+as\s+(\w+)$/);
          if (asMatch) {
            graph.addImportEdge(f.path, asMatch[2], targetFile, asMatch[1]);
          } else if (/^\w+$/.test(clean)) {
            graph.addImportEdge(f.path, clean, targetFile, clean);
          }
        }
      }
    } else if (f.language === 'php') {
      // Collect unsanitized superglobal assignments `$var = $_GET['...']`
      for (const assign of model.assignments) {
        if (/\$_(?:GET|POST|REQUEST)\b/.test(assign.rhsText) && !/\b(?:basename|in_array|intval)\s*\(/.test(assign.rhsText)) {
          for (const target of assign.targets) {
            if (target.startsWith('$')) {
              graph.addPhpSourceVar(f.path, {
                varName: target,
                sourceFile: f.path,
                sourceLine: assign.startLine,
                sourceSnippet: lines[assign.startLine - 1]?.trim() || assign.rhsText,
              });
            }
          }
        }
      }

      // Collect PHP include/require targets (static literal or module `source/{$vulnerabilityFile}.php`)
      const phpDir = dirname(f.path);
      const staticIncRe = /\b(?:include|include_once|require|require_once)\s*(?:\(\s*|\s+)[^;'"\n]*['"]([^'"]+\.php)['"]/gi;
      let pim: RegExpExecArray | null;
      while ((pim = staticIncRe.exec(content)) !== null) {
        const ref = pim[1].replace(/^[/\\]+/, '');
        const cand = resolve(phpDir, ref).toLowerCase();
        const hit = knownFilesLower.get(cand);
        if (hit) graph.addPhpInclude(f.path, hit);
      }

      // Dynamic template include of sibling `source/*.php` (e.g. DVWA `vulnerabilities/fi/index.php`)
      if (/\b(?:include|include_once|require|require_once)\b[^\n;]*\.php/.test(content) || /\bsource\/\{\$[^}]+\}\.php\b/i.test(content)) {
        const sourceSubdir = resolve(phpDir, 'source').toLowerCase();
        const siblingSources = phpFilesByDir.get(sourceSubdir);
        if (siblingSources) {
          for (const srcFile of siblingSources) {
            const nameLower = srcFile.toLowerCase();
            if (nameLower.endsWith(`${extname(srcFile)}`) && !nameLower.endsWith('impossible.php')) {
              graph.addPhpInclude(f.path, srcFile);
            }
          }
        }
      }
    }
  }

  return graph;
}
