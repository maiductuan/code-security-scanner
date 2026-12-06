// ─── File Operations Analyzer ──────────────────────────────────────────────
// Phát hiện lỗ hổng thao tác tệp: path traversal, quyền truy cập không an toàn
// Detects path traversal, unsafe permissions, temp file issues

import type { Finding, Severity, Confidence } from '../../../types/finding.js';
import type { ScanFileContext } from '../../../types/scanner.js';
import { createFinding, extractSnippet, matchPattern, isPatternDefinitionContext, isInSafeASTContext } from '../../base-scanner.js';

// ─── Pattern Definitions ───────────────────────────────────────────────────

interface FileOpsPattern {
  regex: RegExp;
  message: string;
  severity: Severity;
  confidence: Confidence;
  subcategory: string;
  ruleId: string;
  cwe: string[];
}

const FILE_OPS_PATTERNS: FileOpsPattern[] = [
  // ── Path Traversal ──
  {
    regex: /\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|unlink|unlinkSync|stat|statSync|access|accessSync|open|openSync)\b\s*\(\s*(?:req|request|params|query|body|args|input|user)\b/i,
    message: 'File operation with user-controlled path – vulnerable to path traversal',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'path-traversal',
    ruleId: 'SEC-FILE-001',
    cwe: ['CWE-22'],
  },
  {
    regex: /\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync)\b\s*\(\s*(?:["'`][^"'`]*["'`]\s*\+\s*\w+|\w+\s*\+\s*["'`])/i,
    message: 'File path built with string concatenation – potential path traversal',
    severity: 'high',
    confidence: 'medium',
    subcategory: 'path-traversal',
    ruleId: 'SEC-FILE-001',
    cwe: ['CWE-22'],
  },
  {
    regex: /\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync)\b\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`/i,
    message: 'File path with template literal interpolation – potential path traversal',
    severity: 'high',
    confidence: 'medium',
    subcategory: 'path-traversal',
    ruleId: 'SEC-FILE-001',
    cwe: ['CWE-22'],
  },
  {
    regex: /path\.(?:join|resolve)\s*\(\s*[^,)]+,\s*(?:req|request|params|query|body|args|input|user)\b/i,
    message: 'path.join/resolve with user input – validate that the result stays within allowed directory',
    severity: 'medium',
    confidence: 'high',
    subcategory: 'path-traversal',
    ruleId: 'SEC-FILE-001',
    cwe: ['CWE-22'],
  },
  {
    regex: /(?<!\.)\.\.(?:\/|\\(?![nrt"'0\\]))/,
    message: 'Relative path traversal pattern (../) detected – verify this is safe',
    severity: 'low',
    confidence: 'low',
    subcategory: 'path-traversal',
    ruleId: 'SEC-FILE-001',
    cwe: ['CWE-22'],
  },
  {
    // Python open() with user input
    regex: /\bopen\b\s*\(\s*(?:request\.|req\.|params|user_input)\b/i,
    message: 'Python open() with potentially user-controlled path – path traversal risk',
    severity: 'high',
    confidence: 'medium',
    subcategory: 'path-traversal',
    ruleId: 'SEC-FILE-001',
    cwe: ['CWE-22'],
  },
  {
    // Express static file serving with user input
    regex: /\bres\.sendFile\b\s*\(\s*(?:req|request)\b/i,
    message: 'res.sendFile with user-controlled path – path traversal risk',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'path-traversal',
    ruleId: 'SEC-FILE-001',
    cwe: ['CWE-22'],
  },
  {
    // Express res.sendFile(path.resolve(..., var)) when request params/query flow into handler without confinement
    regex: /\bres\.sendFile\s*\(\s*path\.(?:resolve|join)\s*\([^)]+\)/i,
    message: 'res.sendFile(path.resolve/join) without directory confinement – potential path traversal risk',
    severity: 'high',
    confidence: 'high',
    subcategory: 'path-traversal',
    ruleId: 'SEC-FILE-001',
    cwe: ['CWE-22'],
  },
  {
    // PHP file inclusion (with or without parentheses, direct superglobal or variable)
    regex: /(?:include|require|include_once|require_once)\s*(?:\(\s*|\s+)(?:\$_(?:GET|POST|REQUEST)\b|\$[a-zA-Z_]\w*)/i,
    message: 'PHP file inclusion with user input – Local/Remote File Inclusion vulnerability',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'path-traversal',
    ruleId: 'SEC-FILE-001',
    cwe: ['CWE-98'],
  },
  {
    // PHP file_get_contents / readfile / fopen / unlink with dynamic path interpolation or superglobals
    regex: /\b(?:file_get_contents|readfile|fopen|file_put_contents)\s*\(\s*[^)]*(?:\$_(?:GET|POST|REQUEST)|"[^"]*(?:\$[a-zA-Z_]\w*|\{\$[a-zA-Z_]\w*\})[^"]*")/i,
    message: 'PHP file operation with dynamic path interpolation – vulnerable to path traversal (CWE-22)',
    severity: 'high',
    confidence: 'high',
    subcategory: 'path-traversal',
    ruleId: 'SEC-FILE-001',
    cwe: ['CWE-22'],
  },
  {
    // Ruby on Rails send_file with dynamic variable
    regex: /\bsend_file\s*(?:\(\s*|\s+)(?![`"':])[a-zA-Z_]\w*/,
    message: 'Rails send_file called with dynamic path – validate path to prevent arbitrary file download (CWE-22)',
    severity: 'high',
    confidence: 'medium',
    subcategory: 'path-traversal',
    ruleId: 'SEC-FILE-001',
    cwe: ['CWE-22'],
  },

  // ── Unsafe File Permissions ──
  {
    regex: /chmod\s*\(\s*[^,]+,\s*(?:0o?777|0o?766|0o?667|511|438)/i,
    message: 'File permissions set to world-writable (777/766) – restrict to minimum necessary',
    severity: 'high',
    confidence: 'high',
    subcategory: 'permissions',
    ruleId: 'SEC-FILE-002',
    cwe: ['CWE-732'],
  },
  {
    regex: /chmod\s*\(\s*[^,]+,\s*(?:0o?666|0o?664|0o?646)/i,
    message: 'File permissions set to world-readable/writable (666) – restrict permissions',
    severity: 'medium',
    confidence: 'high',
    subcategory: 'permissions',
    ruleId: 'SEC-FILE-002',
    cwe: ['CWE-732'],
  },
  {
    regex: /(?:writeFile|writeFileSync|appendFile)\s*\([^)]*mode\s*:\s*(?:0o?777|0o?766|0o?666)/i,
    message: 'File created with overly permissive mode',
    severity: 'high',
    confidence: 'high',
    subcategory: 'permissions',
    ruleId: 'SEC-FILE-002',
    cwe: ['CWE-732'],
  },
  {
    regex: /umask\s*\(\s*0+\s*\)/i,
    message: 'umask set to 0 – all new files will have maximum permissions',
    severity: 'high',
    confidence: 'high',
    subcategory: 'permissions',
    ruleId: 'SEC-FILE-002',
    cwe: ['CWE-732'],
  },

  // ── Temporary File Issues ──
  {
    regex: /(?:\/tmp\/|\\temp\\|tempnam|tmpnam|mktemp(?!dir))\b/i,
    message: 'Use of predictable temporary file path – use mkdtemp/mkstemp for secure temp files',
    severity: 'medium',
    confidence: 'medium',
    subcategory: 'temp-files',
    ruleId: 'SEC-FILE-003',
    cwe: ['CWE-377'],
  },
  {
    regex: /(?:tmpfile|tempfile\.NamedTemporaryFile)\s*\([^)]*delete\s*=\s*False/i,
    message: 'Temporary file not auto-deleted – may leave sensitive data on disk',
    severity: 'medium',
    confidence: 'medium',
    subcategory: 'temp-files',
    ruleId: 'SEC-FILE-003',
    cwe: ['CWE-459'],
  },
  {
    regex: /(?:writeFile|writeFileSync)\s*\(\s*["']\/tmp\//i,
    message: 'Writing to predictable /tmp path – may be vulnerable to symlink attacks',
    severity: 'medium',
    confidence: 'medium',
    subcategory: 'temp-files',
    ruleId: 'SEC-FILE-003',
    cwe: ['CWE-377'],
  },

  // ── Unsafe file upload ──
  {
    regex: /multer\s*\(\s*\{[^}]*(?:dest|storage)[^}]*\}/i,
    message: 'File upload detected – ensure proper validation of file type, size, and content',
    severity: 'low',
    confidence: 'low',
    subcategory: 'file-upload',
    ruleId: 'SEC-FILE-004',
    cwe: ['CWE-434'],
  },
  {
    regex: /\b(?:req\.files?|file|upload\w*)\.originalname\s*(?:;|\)|,)/i,
    message: 'Original filename used directly – sanitize filenames to prevent directory traversal in uploads',
    severity: 'medium',
    confidence: 'medium',
    subcategory: 'file-upload',
    ruleId: 'SEC-FILE-004',
    cwe: ['CWE-434'],
  },
  {
    // Go/Generic path traversal with variables in ReadFile/Open/etc.
    regex: /\b(?:ioutil\.|os\.)(?:ReadFile|Open|OpenFile|Create|WriteFile|Remove)\b\s*\(\s*[^'"`)]*\b(?:req|request|params|query|body|args|input|user|filename|uri|url|payload)\b/i,
    message: 'File read/open using dynamic path – potential path traversal risk',
    severity: 'high',
    confidence: 'medium',
    subcategory: 'path-traversal',
    ruleId: 'SEC-FILE-001',
    cwe: ['CWE-22'],
  },
  {
    // Python/Go/Generic path construction with potentially user-controlled variables
    regex: /\b(?:filepath\.|path\.|os\.path\.)Join\b\s*\(\s*[^,]+,\s*\b(?:req|request|params|query|body|args|input|user|filename|uri|url)\b/i,
    message: 'Path construction using variables – verify input is sanitized to prevent path traversal',
    severity: 'medium',
    confidence: 'medium',
    subcategory: 'path-traversal',
    ruleId: 'SEC-FILE-001',
    cwe: ['CWE-22'],
  },
];

// ─── Main Analyzer Function ────────────────────────────────────────────────

/**
 * Analyze source code for file operation vulnerabilities.
 */
export function analyzeFileOps(context: ScanFileContext): Finding[] {
  const findings: Finding[] = [];
  const { content, filePath } = context;

  if (content.length < 10) return findings;

  for (const pattern of FILE_OPS_PATTERNS) {
    const matches = matchPattern(content, pattern.regex);
    for (const match of matches) {
      // Skip matches in safe AST contexts (string literals, comments, imports, type annotations)
      if (context.tree && isInSafeASTContext(context.tree, match.line, match.column)) continue;

      // Skip infrastructure / daemon config files and Docker build manifests for temp-file rule,
      // plus project-local ./tmp/ paths, unix sockets, and PHP tempnam followed by chmod
      if (pattern.ruleId === 'SEC-FILE-003') {
        if (
          context.language === 'dockerfile' ||
          /\.(?:conf|cnf|ini|cfg|toml|service|socket)$/i.test(filePath) ||
          /(?:^|[\\/])(?:dockerfile(?:\.[^/\\]+)?|[^/\\]+\.dockerfile|(?:docker-)?compose(?:\.[^/\\]+)?\.ya?ml)$/i.test(filePath)
        ) {
          continue;
        }
        if (/['"`]\.\/tmp\/|unix:\/\/\/tmp\/|CURLOPT_UNIX_SOCKET_PATH/i.test(match.lineContent)) {
          continue;
        }
        if (context.language === 'php' && /\btempnam\s*\(/i.test(match.lineContent)) {
          const phpLines = content.split('\n');
          const nextPhp = phpLines.slice(match.line - 1, Math.min(phpLines.length, match.line + 5)).join('\n');
          if (/\bchmod\s*\(/i.test(nextPhp)) {
            continue;
          }
        }
      }

      // Skip comments and import/export statements
      const trimmed = match.lineContent.trimStart();
      if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('#') || trimmed.startsWith('/*')) {
        continue;
      }

      // Skip matches inside pattern/rule definition contexts
      if (isPatternDefinitionContext(match.lineContent, match.column)) continue;
      const isConfigFile = 
        filePath.endsWith('.config.js') || 
        filePath.endsWith('.config.ts') || 
        filePath.includes('vite.config') || 
        filePath.includes('webpack.') || 
        filePath.includes('tailwind.');

      const isPhpLfiPattern = pattern.cwe.includes('CWE-98');
      if (
        trimmed.startsWith('import ') ||
        trimmed.startsWith('export ') ||
        trimmed.startsWith('from ') ||
        trimmed.includes('require(') ||
        (!isPhpLfiPattern && (trimmed.includes('require ') || trimmed.includes('require_once ') || trimmed.includes('include ') || trimmed.includes('include_once '))) ||
        isConfigFile
      ) {
        continue;
      }

      // Guard PHP LFI/RFI: allow direct superglobals; for local variable $var, require assignment from $_GET/$_POST/$_REQUEST nearby without basename()/in_array()
      if (isPhpLfiPattern) {
        if (!/\$_(?:GET|POST|REQUEST)\b/.test(match.match)) {
          const varMatch = match.match.match(/\$([a-zA-Z_]\w*)$/);
          if (!varMatch) continue;
          const varName = varMatch[1];
          const phpLines = content.split('\n');
          const prePhp = phpLines.slice(Math.max(0, match.line - 16), match.line).join('\n');
          const assignsFromReq = new RegExp(`\\$${varName}\\s*=[^;\\n]*\\$_(?:GET|POST|REQUEST)\\b`).test(prePhp);
          const hasLfiGuard = /\b(?:basename|in_array)\s*\(/.test(prePhp);
          if (!assignsFromReq || hasLfiGuard) {
            continue;
          }
        }
      }

      // Skip static path constants starting points
      if (
        trimmed.includes('__DIR__') ||
        trimmed.includes('__dirname') ||
        trimmed.includes('__filename') ||
        trimmed.includes('__FILE__') ||
        trimmed.includes('import.meta.url')
      ) {
        if (!/(?:req|request|params|query|body|args|input|user|GET|POST|REQUEST)\b/i.test(trimmed)) {
          continue;
        }
      }

      // For the generic ../ pattern, reduce noise – only flag if in a file ops context with user input
      if (pattern.ruleId === 'SEC-FILE-001' && pattern.confidence === 'low') {
        if (
          trimmed.startsWith('<') ||
          !/\b(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|open|openSync|include|include_once|require|require_once|sendFile|send_file|path\.join|path\.resolve|filepath\.Join|os\.path\.join|fs\.)\b/i.test(match.lineContent) ||
          /\b(?:base_path|storage_path|resource_path|app_path|config_path|database_path|public_path|envFilePath|dotenv|process\.cwd)\b/i.test(match.lineContent) ||
          /\.env\b/.test(match.lineContent) ||
          !(
            /\b(?:req|request|params|query|body|args|user_input|userInput)\b/i.test(match.lineContent) ||
            /\$_(?:GET|POST|REQUEST)\b/.test(match.lineContent)
          )
        ) {
          continue;
        }
      }

      // Skip multer low-severity warning if fileFilter, limits, or custom diskStorage filename generator are configured in the file
      if (pattern.ruleId === 'SEC-FILE-004' && pattern.confidence === 'low') {
        if (/\b(?:fileFilter|limits|filename)\s*:/.test(content)) {
          continue;
        }
      }

      // Guard Express res.sendFile(path.resolve/join(...)): require request params/query in file without confinement
      const isSendFilePathResolve = /res\.sendFile\s*\(\s*path\./i.test(match.match);
      if (isSendFilePathResolve) {
        const hasReqParamsInFile = /\b(?:params\.|req\.params|req\.query|req\.body)\b/.test(content);
        const hasConfinement = content.includes('.startsWith(') || content.includes('basename(');
        if (!hasReqParamsInFile || hasConfinement) {
          continue;
        }
      }

      if (
        /\bsend_file\b/.test(match.match) &&
        /\bRails\.root\.join\s*\(\s*(?:["'][^"']*["']\s*(?:,\s*["'][^"']*["']\s*)*)\)/.test(match.lineContent)
      ) {
        continue;
      }

      // For medium/high path-traversal patterns, skip if path confinement (.startsWith / basename) is used nearby;
      // for generic variable names (not explicit req./request./$_GET), also require an HTTP request source in the 15-line window
      if (pattern.ruleId === 'SEC-FILE-001' && pattern.confidence !== 'low' && !isSendFilePathResolve && !isPhpLfiPattern) {
        const lines = content.split('\n');
        const nearby = lines.slice(Math.max(0, match.line - 15), Math.min(lines.length, match.line + 5)).join('\n');
        if (/\b(?:basename\s*\(|\.startsWith\s*\(|filepath\.Base\s*\(|strings\.HasPrefix\s*\()/.test(nearby)) {
          continue;
        }
        const hasExplicitReqSource = /(?:\b(?:req\.|request\.|params\.|query\.|body\.|r\.URL)|\$_(?:GET|POST|REQUEST))/i.test(match.lineContent);
        if (!hasExplicitReqSource) {
          const hasGoHttpPayload =
            context.language === 'go' &&
            /\bpayload\b/.test(match.lineContent) &&
            content.includes('"net/http"');
          const windowHasHttpSources =
            hasGoHttpPayload ||
            /(?:\b(?:req\.|request\.|r\.URL|http\.Request|params\[)|\$_(?:GET|POST|REQUEST)\b|@(?:Query|Param|Body)\b)/i.test(nearby);
          if (!windowHasHttpSources) {
            continue;
          }
        }
      }

      const snippet = extractSnippet(content, match.line);
      findings.push(
        createFinding({
          ruleId: pattern.ruleId,
          scanner: 'security',
          severity: pattern.severity,
          confidence: pattern.confidence,
          category: 'file-ops',
          subcategory: pattern.subcategory,
          title: 'File Operation Issue',
          message: pattern.message,
          filePath,
          lineNumber: match.line,
          column: match.column,
          snippet,
          cwe: pattern.cwe,
          owasp: ['A01:2021'],
          fix: {
            description: 'Validate and sanitize file paths. Use path.resolve() and verify the resolved path is within the allowed directory. Set restrictive file permissions.',
            references: [
              'https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html',
              'https://owasp.org/www-community/attacks/Path_Traversal',
            ],
          },
          tags: ['file-ops'],
        }),
      );
    }
  }

  return findings;
}
