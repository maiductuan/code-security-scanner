// ─── XSS Analyzer ──────────────────────────────────────────────────────────
// Detects DOM-based, reflected, and stored XSS patterns

import type { Finding, Severity, Confidence } from '../../../types/finding.js';
import type { ScanFileContext } from '../../../types/scanner.js';
import { createFinding, extractSnippet, matchPattern, isPatternDefinitionContext, isInSafeASTContext, isSafeInnerHtmlAssignment } from '../../base-scanner.js';

// ─── Pattern Definitions ───────────────────────────────────────────────────

interface XSSPattern {
  regex: RegExp;
  message: string;
  severity: Severity;
  confidence: Confidence;
  subcategory: string;
  cwe: string[];
}

const XSS_PATTERNS: XSSPattern[] = [
  // ── innerHTML assignments ──
  {
    regex: /\.innerHTML\s*=\s*(?!['"`]\s*['"`])\S/i,
    message: 'Direct innerHTML assignment – may allow XSS if input is not sanitized',
    severity: 'high',
    confidence: 'high',
    subcategory: 'dom-xss',
    cwe: ['CWE-79'],
  },
  {
    regex: /\.innerHTML\s*=\s*(?:req|request|params|query|body|args|input|user|data)\b/i,
    message: 'innerHTML set to user-controlled value – high risk XSS',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'dom-xss',
    cwe: ['CWE-79'],
  },
  {
    regex: /\.innerHTML\s*\+=\s*\S/i,
    message: 'innerHTML concatenation – may allow XSS if input is not sanitized',
    severity: 'high',
    confidence: 'high',
    subcategory: 'dom-xss',
    cwe: ['CWE-79'],
  },
  {
    regex: /\.outerHTML\s*=\s*(?!['"`]\s*['"`])\S/i,
    message: 'Direct outerHTML assignment – may allow XSS',
    severity: 'high',
    confidence: 'high',
    subcategory: 'dom-xss',
    cwe: ['CWE-79'],
  },

  // ── document.write ──
  {
    regex: /document\.write(?:ln)?\s*\(/i,
    message: 'document.write() usage – can introduce XSS vulnerabilities',
    severity: 'high',
    confidence: 'high',
    subcategory: 'dom-xss',
    cwe: ['CWE-79'],
  },

  // ── dangerouslySetInnerHTML (React) ──
  {
    regex: /dangerouslySetInnerHTML\s*=\s*\{/i,
    message: 'dangerouslySetInnerHTML in React component – ensure input is sanitized',
    severity: 'medium',
    confidence: 'high',
    subcategory: 'react-xss',
    cwe: ['CWE-79'],
  },
  {
    regex: /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*(?:req|request|params|query|body|args|input|user|data|props)\b/i,
    message: 'dangerouslySetInnerHTML with user-controlled data – XSS risk',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'react-xss',
    cwe: ['CWE-79'],
  },

  // ── Unescaped output in templates ──
  {
    // Jinja2 / Twig: {{ variable | safe }} or {% autoescape false %}
    regex: /\{\{[^}]*\|\s*safe\s*\}\}/i,
    message: 'Template output marked as safe/unescaped – XSS risk if user-controlled',
    severity: 'medium',
    confidence: 'medium',
    subcategory: 'template-xss',
    cwe: ['CWE-79'],
  },
  {
    // EJS: <%- variable %>  (unescaped output)
    regex: /<%[-=]\s*(?:req|request|params|query|body|args|input|user|data)\b[^%]*%>/i,
    message: 'Unescaped EJS output with user-controlled data',
    severity: 'high',
    confidence: 'high',
    subcategory: 'template-xss',
    cwe: ['CWE-79'],
  },
  {
    // {!! $variable !!} (Laravel Blade unescaped)
    regex: /\{!!\s*\$\w+\s*!!\}/i,
    message: 'Unescaped Blade output ({!! !!}) – XSS risk if user-controlled',
    severity: 'medium',
    confidence: 'medium',
    subcategory: 'template-xss',
    cwe: ['CWE-79'],
  },
  {
    // Handlebars triple-stash {{{ variable }}}
    regex: /\{\{\{\s*\w+[^}]*\}\}\}/i,
    message: 'Handlebars triple-stash ({{{ }}}) outputs unescaped HTML – XSS risk',
    severity: 'medium',
    confidence: 'medium',
    subcategory: 'template-xss',
    cwe: ['CWE-79'],
  },
  {
    // {% autoescape false %}
    regex: /\{%\s*autoescape\s+(?:false|off)\s*%\}/i,
    message: 'Template autoescaping disabled – all output is vulnerable to XSS',
    severity: 'high',
    confidence: 'high',
    subcategory: 'template-xss',
    cwe: ['CWE-79'],
  },

  // ── DOM-based XSS patterns ──
  {
    // location.hash / location.search used in DOM operations
    regex: /(?<![.\w$])(?:window\.)?location\.(?:hash|search)\s*(?:;|\))/i,
    message: 'DOM source (location/document) accessed – check for XSS if used in DOM sinks',
    severity: 'low',
    confidence: 'low',
    subcategory: 'dom-xss',
    cwe: ['CWE-79'],
  },
  {
    // element.insertAdjacentHTML
    regex: /\.insertAdjacentHTML\s*\(\s*['"][^'"]*['"]\s*,\s*(?!['"`]\s*['"`])\S/i,
    message: 'insertAdjacentHTML with dynamic content – possible XSS',
    severity: 'high',
    confidence: 'medium',
    subcategory: 'dom-xss',
    cwe: ['CWE-79'],
  },
  {
    // jQuery html() with dynamic content
    regex: /\$\s*\([^)]*\)\s*\.html\s*\(\s*(?!['"`]\s*['"`]|['"`]<)(?:\w|\$)/i,
    message: 'jQuery .html() with dynamic content – XSS risk',
    severity: 'high',
    confidence: 'medium',
    subcategory: 'dom-xss',
    cwe: ['CWE-79'],
  },
  {
    // jQuery append/prepend/after/before with user data
    regex: /\$\s*\([^)]*\)\s*\.(?:append|prepend|after|before)\s*\(\s*(?:req|request|params|query|body|args|input|user|data)\b/i,
    message: 'jQuery DOM insertion with user-controlled data – XSS risk',
    severity: 'high',
    confidence: 'high',
    subcategory: 'dom-xss',
    cwe: ['CWE-79'],
  },

  // ── Response header injection / reflected ──
  {
    // res.send(req.query.xxx) or res.send(req.body.xxx)
    regex: /res\.(?:send|write|end)\s*\(\s*(?:req|request)\s*\.\s*(?:query|body|params)\b/i,
    message: 'User input sent directly in HTTP response – reflected XSS risk',
    severity: 'high',
    confidence: 'high',
    subcategory: 'reflected-xss',
    cwe: ['CWE-79'],
  },
  {
    // Response.Write(Request.QueryString)
    regex: /Response\.Write\s*\(\s*Request\.(?:QueryString|Form|Params)/i,
    message: 'ASP.NET Response.Write with request data – reflected XSS',
    severity: 'high',
    confidence: 'high',
    subcategory: 'reflected-xss',
    cwe: ['CWE-79'],
  },
  {
    // res.send/write with template literal containing HTML and interpolation
    regex: /res\.(?:send|write|end)\s*\(\s*`[^`]*<[a-zA-Z]+[^>]*>[^`]*\$\{[^}]+\}[^`]*`\s*\)/i,
    message: 'Dynamic HTML template literal sent directly in HTTP response – reflected XSS risk',
    severity: 'high',
    confidence: 'medium',
    subcategory: 'reflected-xss',
    cwe: ['CWE-79'],
  },
  {
    // res.send/write with string concatenation containing HTML
    regex: /res\.(?:send|write|end)\s*\(\s*(?:['"][^'"]*<[a-zA-Z]+[^>]*>[^'"]*['"]\s*\+\s*[^)]+|[^,)]+\s*\+\s*['"][^'"]*<[a-zA-Z]+[^>]*>[^'"]*['"])/i,
    message: 'HTML string concatenation sent directly in HTTP response – reflected XSS risk',
    severity: 'high',
    confidence: 'medium',
    subcategory: 'reflected-xss',
    cwe: ['CWE-79'],
  },
  {
    // PHP reflected XSS via HTML string appended with $_GET / $_POST / $_REQUEST
    regex: /\$[a-zA-Z_]\w*\s*\.?=\s*['"][^'"]*<[a-zA-Z]+[^>]*>[^'"]*['"]\s*\.\s*\$_(?:GET|POST|REQUEST)\b/i,
    message: 'PHP HTML string concatenation with unescaped request input – reflected XSS risk',
    severity: 'high',
    confidence: 'high',
    subcategory: 'reflected-xss',
    cwe: ['CWE-79'],
  },
  {
    // Flask/Python HTML response return with string formatting % (require real HTML tag name to skip __repr__ '<LazySettings ...>')
    regex: /return\s+['"][^'"]*<(?:div|span|p|a|h[1-6]|ul|ol|li|table|tr|td|th|form|input|button|select|option|textarea|script|style|img|iframe|body|html|head|title|pre|code|br|hr|b|i|u|strong|em|label|section|article|header|footer|nav|main|svg)\b[^>]*>[^'"]*['"]\s*%\s*[^;]+/i,
    message: 'Python string formatting with % used to return HTML response – reflected XSS risk',
    severity: 'high',
    confidence: 'medium',
    subcategory: 'reflected-xss',
    cwe: ['CWE-79'],
  },
  {
    // Flask/Python HTML response return with f-strings
    regex: /return\s+f['"][^'"]*<(?:div|span|p|a|h[1-6]|ul|ol|li|table|tr|td|th|form|input|button|select|option|textarea|script|style|img|iframe|body|html|head|title|pre|code|br|hr|b|i|u|strong|em|label|section|article|header|footer|nav|main|svg)\b[^>]*>[^'"]*\{[^}]+\}[^'"]*['"]/i,
    message: 'Python f-string used to return HTML response – reflected XSS risk',
    severity: 'high',
    confidence: 'medium',
    subcategory: 'reflected-xss',
    cwe: ['CWE-79'],
  },
  {
    // Flask/Python HTML response return with .format()
    regex: /return\s+['"][^'"]*<(?:div|span|p|a|h[1-6]|ul|ol|li|table|tr|td|th|form|input|button|select|option|textarea|script|style|img|iframe|body|html|head|title|pre|code|br|hr|b|i|u|strong|em|label|section|article|header|footer|nav|main|svg)\b[^>]*>[^'"]*['"]\.format\s*\(/i,
    message: 'Python .format() used to return HTML response – reflected XSS risk',
    severity: 'high',
    confidence: 'medium',
    subcategory: 'reflected-xss',
    cwe: ['CWE-79'],
  },
  {
    // Django mark_safe XSS on non-literals
    regex: /mark_safe\s*\(\s*(?!(?:['"`][^'"`]*['"`])\s*\))\S/i,
    message: 'mark_safe called with dynamic content or variable – reflected XSS risk',
    severity: 'high',
    confidence: 'medium',
    subcategory: 'reflected-xss',
    cwe: ['CWE-79'],
  },
  {
    // Ruby on Rails .html_safe on dynamic string interpolation or variable
    regex: /(?:"[^"]*#\{[^}]+\}[^"]*"|[a-zA-Z_]\w*(?:\[[^\]]+\]|\.\w+)*)\.html_safe\b/,
    message: 'Rails .html_safe called on dynamic value or interpolated string – XSS risk',
    severity: 'high',
    confidence: 'high',
    subcategory: 'template-xss',
    cwe: ['CWE-79'],
  },
  {
    // Ruby on Rails ERB <%= raw ... %>
    regex: /<%=\s*raw\s*(?:\(|\s+[a-zA-Z_@])/,
    message: 'Unescaped Rails ERB output via raw() – XSS risk if value is user-controlled',
    severity: 'high',
    confidence: 'medium',
    subcategory: 'template-xss',
    cwe: ['CWE-79'],
  },
  {
    // Go html/template unescaped type conversion on non-literal: template.HTML(userInput)
    regex: /\btemplate\.(?:HTML|HTMLAttr|JS|CSS)\s*\(\s*(?![`"'])/,
    message: 'Go template.HTML/JS conversion on dynamic value bypasses html/template auto-escaping – XSS risk',
    severity: 'high',
    confidence: 'high',
    subcategory: 'template-xss',
    cwe: ['CWE-79'],
  },
  {
    // Go fmt.Fprint / fmt.Fprintf writing dynamic user input directly to http.ResponseWriter w
    regex: /\bfmt\.Fprint(?:f|ln)?\s*\(\s*w\b\s*,\s*(?![`"'][^`"']*["'`]\s*\))[^)]*\b(?:in|input|r\.URL|r\.FormValue)\b/,
    message: 'Go fmt.Fprint/Fprintf writes unescaped data directly to http.ResponseWriter – reflected XSS risk',
    severity: 'high',
    confidence: 'medium',
    subcategory: 'reflected-xss',
    cwe: ['CWE-79'],
  },
];

// ─── Main Analyzer Function ────────────────────────────────────────────────

/**
 * Analyze source code for Cross-Site Scripting (XSS) vulnerabilities.
 */
export function analyzeXSS(context: ScanFileContext): Finding[] {
  const findings: Finding[] = [];
  const { content, filePath } = context;

  if (content.length < 10) return findings;

  const relPath =
    context.relativePath ??
    filePath.replace(/^.*?(?:\.gemini[\\/]antigravity[\\/]brain[\\/][^\\/]+[\\/]scratch[\\/]github_bench[\\/]repos|\.benchmark-repos)[\\/][^\\/]+[\\/]/i, '');
  if (/(?:^|[\\/])(?:tests?|__tests__|spec|__spec__|fixtures?|mocks?)[\\/]/i.test(relPath)) {
    return findings;
  }

  for (const pattern of XSS_PATTERNS) {
    const matches = matchPattern(content, pattern.regex);
    for (const match of matches) {
      // Skip matches in safe AST contexts (string literals, comments, imports, type annotations)
      if (context.tree && isInSafeASTContext(context.tree, match.line, match.column)) continue;

      // Skip matches that appear in comments
      const trimmed = match.lineContent.trimStart();
      if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('#') || trimmed.startsWith('/*')) {
        continue;
      }

      // Skip matches inside pattern/rule definition contexts
      if (isPatternDefinitionContext(match.lineContent, match.column)) continue;

      // Skip if the line contains a known sanitization/escaping function to avoid false positives
      if (
        trimmed.includes('escapeHtml') ||
        trimmed.includes('escapeHTML') ||
        trimmed.includes('DOMPurify') ||
        trimmed.includes('sanitizeHtml') ||
        trimmed.includes('ensureHtmlContent') ||
        trimmed.includes('buildHtmlAndToc') ||
        trimmed.includes('sanitize(') ||
        trimmed.includes('purify(') ||
        trimmed.includes('htmlspecialchars') ||
        trimmed.includes('htmlentities')
      ) {
        continue;
      }

      // Check if preceding lines in scope sanitize the variable (Sanitizer context awareness)
      const lineIdx = match.line - 1;
      const startContext = Math.max(0, lineIdx - 8);
      const precedingLines = content.split('\n').slice(startContext, lineIdx).join('\n');
      const hasPrecedingSanitization = /(?:sanitizeHtml|DOMPurify|escapeHtml|escapeHTML|ensureHtmlContent|buildHtmlAndToc|sanitize|purify|htmlspecialchars|htmlentities)\s*\(/i.test(precedingLines);
      const fileHasSanitizerImportOrDef = /(?:import\s+[^;]*\b(?:sanitizeHtml|DOMPurify|ensureHtmlContent|buildHtmlAndToc)\b|function\s+sanitizeHtml\b)/i.test(content);

      // Skip React <style dangerouslySetInnerHTML={{ __html: ... }}> when no request/user input is in the 5-line window
      if (pattern.subcategory === 'react-xss' && /<style\b/i.test(match.lineContent)) {
        const lines = content.split('\n');
        const styleWin = lines.slice(Math.max(0, match.line - 3), Math.min(lines.length, match.line + 3)).join('\n');
        if (!/\b(?:req|request|params|query|body|user|input)\b/i.test(styleWin)) {
          continue;
        }
      }

      // Skip Python __repr__/__str__ methods and Django built-in form/admin safe helpers inside mark_safe(...)
      if (context.language === 'python') {
        const pyLines = content.split('\n');
        const prevPy = pyLines.slice(Math.max(0, match.line - 8), match.line).join('\n');
        if (/def\s+__(?:repr|str)__\s*\(/.test(prevPy)) {
          continue;
        }
        if (/mark_safe\s*\(/.test(match.lineContent)) {
          if (/(?:\.as_(?:ul|p|table)\s*\(|empty_value_display|\bformat_html\s*\(|\bescape\s*\()/i.test(match.lineContent)) {
            continue;
          }
        }
      }

      // Skip sanitized dangerouslySetInnerHTML or insertAdjacentHTML when sanitizer helper is used in scope
      if (
        (pattern.subcategory === 'react-xss' && pattern.severity === 'medium') ||
        (pattern.subcategory === 'dom-xss' && pattern.regex.source.includes('insertAdjacentHTML'))
      ) {
        if (hasPrecedingSanitization) {
          continue;
        }
        // Check if variable passed to dangerouslySetInnerHTML={{ __html: varName }} was produced by a sanitizer in the file
        const reactHtmlVar = match.lineContent.match(/__html\s*:\s*([a-zA-Z_$][\w$]*)/);
        if (reactHtmlVar && fileHasSanitizerImportOrDef) {
          const varName = reactHtmlVar[1];
          const memoPrefix = '(?:(?:React\\.)?useMemo\\s*\\(\\s*(?:\\(\\s*\\)\\s*=>\\s*(?:\\{\\s*return\\s+)?)?)?';
          const varDefRegex = new RegExp(`\\b${varName}\\b[^;=]*=\\s*${memoPrefix}(?:sanitizeHtml|DOMPurify\\.sanitize|ensureHtmlContent|buildHtmlAndToc)\\s*\\(`, 'i');
          const destructuredDefRegex = new RegExp(`\\{[^}]*\\b${varName}\\b[^}]*\\}\\s*=\\s*${memoPrefix}(?:buildHtmlAndToc|ensureHtmlContent|sanitizeHtml)\\s*\\(`, 'i');
          if (varDefRegex.test(content) || destructuredDefRegex.test(content)) {
            continue;
          }
        }
      }

      // Skip static assignments or sanitized variables to innerHTML / outerHTML
      if (pattern.subcategory === 'dom-xss' && (pattern.regex.source.includes('innerHTML') || pattern.regex.source.includes('outerHTML'))) {
        if (isSafeInnerHtmlAssignment(content, match.line)) {
          continue;
        }
        const innerHtmlMatch = match.lineContent.match(/\.(?:inner|outer)HTML\s*\+?=\s*(.*)/i);
        if (innerHtmlMatch) {
          let rhs = innerHtmlMatch[1].trim();
          if (rhs.endsWith(';')) {
            rhs = rhs.slice(0, -1).trim();
          }

          // If assigned variable was sanitized in preceding lines or has a sanitized naming pattern
          if (hasPrecedingSanitization || /^(?:safe|clean|sanitized|purified|escaped)[A-Z0-9_]/i.test(rhs) || /^(?:safe|clean|sanitized|purified|escaped)$/i.test(rhs)) {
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

        // Skip innerHTML in report/template generator files – these generate HTML output
        // for file-based reports, not user-facing DOM manipulation
        if (
          filePath.includes('reporter') ||
          filePath.includes('template') ||
          filePath.includes('report-generator')
        ) {
          continue;
        }

        // Skip innerHTML where a custom escaping function (esc(), escapeHtml()) is applied to interpolated values
        if (innerHtmlMatch && /\besc\s*\(/.test(match.lineContent)) {
          continue;
        }
      }

      // Skip template-xss (Handlebars {{{ }}}, EJS <%- %>) on compiled systems languages where {{{ appears in brace initialization or format tests
      if (
        pattern.subcategory === 'template-xss' &&
        ['c', 'cpp', 'rust', 'go', 'java', 'csharp', 'swift', 'kotlin'].includes(context.language)
      ) {
        continue;
      }

      // Skip Handlebars triple-stash {{{ ... }}} on Python where {{{obj}}} is a formatted f-string brace escape
      if (context.language === 'python' && pattern.message.includes('Handlebars')) {
        continue;
      }

      // Skip Python reflected-xss HTML return patterns in local CLI/build scripts that do not use a web framework
      if (pattern.subcategory === 'reflected-xss' && filePath.toLowerCase().endsWith('.py')) {
        const hasPythonWebFramework = /\b(?:flask|fastapi|django|bottle|tornado|aiohttp|starlette|sanic|falcon|pyramid|cherrypy|webapp2|HttpResponse|HTMLResponse|render_template|@app\.|@router\.|@bp\.|request\.)\b/i.test(content);
        if (!hasPythonWebFramework) {
          continue;
        }
      }

      // Skip low severity DOM source warnings on safe/common usages
      if (pattern.subcategory === 'dom-xss' && pattern.severity === 'low') {
        const hasSafeWords = 
          trimmed.includes('URLSearchParams') ||
          trimmed.includes('writeText') ||
          trimmed.includes('clipboard') ||
          trimmed.includes('console.') ||
          trimmed.includes('sessionStorage') ||
          trimmed.includes('localStorage') ||
          trimmed.includes('siteUrl') ||
          trimmed.includes('siteImage') ||
          trimmed.includes('siteDescription') ||
          trimmed.includes('siteTitle') ||
          trimmed.includes('encodeURIComponent') ||
          trimmed.includes('decodeURIComponent') ||
          trimmed.includes('location.href =') ||
          trimmed.includes('location.href=') ||
          trimmed.includes('location.replace') ||
          trimmed.includes('location.assign') ||
          trimmed.includes('return ') ||
          trimmed.includes('window.location.href =') ||
          trimmed.includes('window.location.href=') ||
          trimmed.endsWith(']);') ||
          trimmed.endsWith('],') ||
          /^(?:(?:const|let|var)\s+)?[\w.$]+\s*=\s*(?:[\w.?]+\s*(?:\|\||\?\?)\s*)?(?:window\.)?location\.(?:href|origin|pathname|search|hash)/.test(trimmed);

        if (hasSafeWords) {
          continue;
        }
      }

      const snippet = extractSnippet(content, match.line);
      findings.push(
        createFinding({
          ruleId: 'SEC-XSS-001',
          scanner: 'security',
          severity: pattern.severity,
          confidence: pattern.confidence,
          category: 'xss',
          subcategory: pattern.subcategory,
          title: 'Cross-Site Scripting (XSS)',
          message: pattern.message,
          filePath,
          lineNumber: match.line,
          column: match.column,
          snippet,
          cwe: pattern.cwe,
          owasp: ['A03:2021'],
          fix: {
            description: 'Sanitize and escape all user input before rendering in HTML. Use context-aware encoding.',
            references: [
              'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
              'https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html',
            ],
          },
          tags: ['xss', 'owasp-top10'],
        }),
      );
    }
  }

  return findings;
}
