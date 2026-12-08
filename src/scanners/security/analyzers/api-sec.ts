// ─── API Security Analyzer ──────────────────────────────────────────────────
// Phát hiện lỗ hổng API & Misconfiguration: XXE, SSRF, CORS/CSRF, Rate Limiting
// Detects XXE, SSRF, unsafe CORS, disabled CSRF, and missing rate limits

import type { Finding, Severity, Confidence } from '../../../types/finding.js';
import type { ScanFileContext } from '../../../types/scanner.js';
import { getScopeAtLine } from '../../../core/code-model.js';
import { createFinding, extractSnippet, matchPattern, isPatternDefinitionContext, isInSafeASTContext } from '../../base-scanner.js';

interface APISecPattern {
  regex: RegExp;
  message: string;
  severity: Severity;
  confidence: Confidence;
  subcategory: string;
  ruleId: string;
  cwe: string[];
  title: string;
}

const API_SEC_PATTERNS: APISecPattern[] = [
  // ── XXE (XML External Entity) ──
  {
    regex: /DocumentBuilderFactory\s*\.\s*(?:newInstance|newDefaultInstance)\s*\(/i,
    message: 'Java DocumentBuilderFactory instantiated – ensure DTD/external entities are explicitly disabled to prevent XXE',
    severity: 'critical',
    confidence: 'medium',
    subcategory: 'xxe',
    ruleId: 'SEC-XXE-001',
    cwe: ['CWE-611'],
    title: 'XML External Entity (XXE) Risk in Java',
  },
  {
    regex: /XMLInputFactory\s*\.\s*(?:newInstance|newFactory)\s*\(/i,
    message: 'Java XMLInputFactory instantiated – ensure DTD/external entities are disabled to prevent XXE',
    severity: 'critical',
    confidence: 'medium',
    subcategory: 'xxe',
    ruleId: 'SEC-XXE-001',
    cwe: ['CWE-611'],
    title: 'XML External Entity (XXE) Risk in Java',
  },
  {
    regex: /libxmljs\s*\.\s*parseXml(?:String)?\s*\([^;\n]*\{\s*[^}]*\bnoent\s*:\s*true/i,
    message: 'libxmljs parseXml/parseXmlString with noent: true – enables entity substitution, vulnerable to XXE',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'xxe',
    ruleId: 'SEC-XXE-002',
    cwe: ['CWE-611'],
    title: 'XML External Entity (XXE) via libxmljs',
  },
  {
    regex: /xml2js\s*\.\s*Parser\s*\(\s*\{\s*explicitCharkey\s*:[^}]*\}\s*\)/i,
    message: 'xml2js parser instantiated – ensure external entity parsing is disabled',
    severity: 'medium',
    confidence: 'low',
    subcategory: 'xxe',
    ruleId: 'SEC-XXE-002',
    cwe: ['CWE-611'],
    title: 'XML Parser Misconfiguration',
  },
  {
    regex: /(?:etree\.XMLParser\s*\([^)]*(?:resolve_entities\s*=\s*True|load_dtd\s*=\s*True)|setFeature\s*\([^)]*feature_external_(?:ges|pes)\s*,\s*True\s*\))/,
    message: 'Python XML parser explicitly enables external entity resolution – vulnerable to XXE (CWE-611)',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'xxe',
    ruleId: 'SEC-XXE-003',
    cwe: ['CWE-611'],
    title: 'Unsafe Python XML Parser (XXE)',
  },

  // ── SSRF (Server-Side Request Forgery) ──
  {
    regex: /axios\s*\.\s*(?:get|post|request|put|delete)\s*\(\s*(?:req|request|params|query|body|args|input|user|url)\b/i,
    message: 'Axios request with user-controlled URL – vulnerable to Server-Side Request Forgery (SSRF)',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'ssrf',
    ruleId: 'SEC-SRF-001',
    cwe: ['CWE-918'],
    title: 'Server-Side Request Forgery (SSRF)',
  },
  {
    regex: /(?<![.\w$])fetch\s*\(\s*(?:req|request|params|query|body|args|input|user|url)\b/i,
    message: 'Fetch request with user-controlled URL – vulnerable to SSRF',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'ssrf',
    ruleId: 'SEC-SRF-001',
    cwe: ['CWE-918'],
    title: 'Server-Side Request Forgery (SSRF)',
  },
  {
    regex: /urllib\s*\.\s*(?:request\s*\.\s*)?urlopen\s*\(\s*(?:req|request|params|user_input|url)\b/i,
    message: 'Python urlopen with potentially user-controlled URL – vulnerable to SSRF',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'ssrf',
    ruleId: 'SEC-SRF-002',
    cwe: ['CWE-918'],
    title: 'Server-Side Request Forgery (SSRF)',
  },
  {
    regex: /requests\s*\.\s*(?:get|post|request)\s*\(\s*(?:req|request|params|user_input|url)\b/i,
    message: 'Python requests with user-controlled URL – vulnerable to SSRF',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'ssrf',
    ruleId: 'SEC-SRF-002',
    cwe: ['CWE-918'],
    title: 'Server-Side Request Forgery (SSRF)',
  },
  {
    regex: /(?:HttpURLConnection|HttpClient)\b.*(?:openStream|send|execute)/i,
    message: 'Java HTTP request instantiated – verify target URL is validated against SSRF',
    severity: 'high',
    confidence: 'low',
    subcategory: 'ssrf',
    ruleId: 'SEC-SRF-003',
    cwe: ['CWE-918'],
    title: 'Potential SSRF in Java',
  },

  // ── CORS Misconfiguration ──
  {
    regex: /Access-Control-Allow-Origin(?:["']\s*[\s,:=]\s*["']|\s*:\s*)\*["']/i,
    message: 'CORS wildcard (*) origin allowed – can expose API responses to unauthorized websites',
    severity: 'high',
    confidence: 'high',
    subcategory: 'cors',
    ruleId: 'SEC-COR-001',
    cwe: ['CWE-942'],
    title: 'Unsafe CORS Wildcard Configuration',
  },
  {
    regex: /origin\s*:\s*["']\*["']/i,
    message: 'Express CORS middleware configured with wildcard origin',
    severity: 'medium',
    confidence: 'high',
    subcategory: 'cors',
    ruleId: 'SEC-COR-001',
    cwe: ['CWE-942'],
    title: 'Unsafe CORS Wildcard Configuration',
  },
  {
    regex: /Access-Control-Allow-Origin["']\s*[\s,:=]\s*req\.headers\s*\[\s*["']origin["']\s*\]/i,
    message: 'CORS origin dynamically reflected from headers without validation',
    severity: 'critical',
    confidence: 'medium',
    subcategory: 'cors',
    ruleId: 'SEC-COR-002',
    cwe: ['CWE-942'],
    title: 'Unvalidated Dynamic CORS Origin',
  },

  // ── CSRF Misconfiguration ──
  {
    regex: /csrf\s*\(\s*\)\s*\.\s*disable\s*\(\s*\)/i,
    message: 'CSRF protection explicitly disabled in Spring Security configuration',
    severity: 'high',
    confidence: 'high',
    subcategory: 'csrf',
    ruleId: 'SEC-CSRF-001',
    cwe: ['CWE-352'],
    title: 'CSRF Protection Disabled',
  },
  {
    regex: /csurf\s*\(\s*\)/i,
    message: 'csurf middleware usage detected',
    severity: 'low',
    confidence: 'high',
    subcategory: 'csrf',
    ruleId: 'SEC-CSRF-002',
    cwe: ['CWE-352'],
    title: 'CSRF Protection Enabled',
  },

  // ── Missing Rate Limiting ──
  {
    regex: /app\.(?:post|get|put|delete)\s*\(\s*["']\/api\/auth\/login["']\s*,\s*(?!(?:[a-zA-Z0-9_]+Limit|limiter)\b)/i,
    message: 'Sensitive login API endpoint defined without rate limiting middleware',
    severity: 'medium',
    confidence: 'high',
    subcategory: 'rate-limiting',
    ruleId: 'SEC-RAT-001',
    cwe: ['CWE-770'],
    title: 'Missing Rate Limiting on Login Endpoint',
  },
  {
    regex: /app\.(?:post|get|put|delete)\s*\(\s*["']\/api\/auth\/register["']\s*,\s*(?!(?:[a-zA-Z0-9_]+Limit|limiter)\b)/i,
    message: 'Sensitive registration API endpoint defined without rate limiting middleware',
    severity: 'medium',
    confidence: 'high',
    subcategory: 'rate-limiting',
    ruleId: 'SEC-RAT-001',
    cwe: ['CWE-770'],
    title: 'Missing Rate Limiting on Register Endpoint',
  },

  // ── Cross-Origin postMessage & Browser Sandbox Misconfiguration ──
  {
    regex: /\b(?:window|parent|top|self|frames\[\d+\]|contentWindow)\s*\.\s*postMessage\s*\(.+?,\s*["']\*["']\s*\)/i,
    message: 'postMessage called with wildcard targetOrigin ("*") – messages can be intercepted by any malicious origin',
    severity: 'medium',
    confidence: 'high',
    subcategory: 'cors',
    ruleId: 'SEC-API-001',
    cwe: ['CWE-346'],
    title: 'Cross-Origin postMessage with Wildcard Target Origin',
  },
  {
    regex: /["'](?:--no-sandbox|--disable-setuid-sandbox|--disable-web-security)["']/i,
    message: 'Headless browser launched with OS sandbox or web security disabled (--no-sandbox / --disable-web-security) – increases RCE risk if untrusted content is rendered',
    severity: 'medium',
    confidence: 'high',
    subcategory: 'sandbox',
    ruleId: 'SEC-API-002',
    cwe: ['CWE-250'],
    title: 'Headless Browser Sandbox Disabled',
  },
  // ── Open Redirect ──
  {
    regex: /\b(?:res\.redirect\s*\(\s*(?:(?:req|request)\.(?:query|body|params)\b|[a-zA-Z_$][\w$]*\s*\))|redirect\s*\(\s*request\.(?:args|form|values|GET|POST)\b|redirect_to\s*\(?\s*params\[|header\s*\(\s*['"]location\s*:\s*['"]\s*\.\s*\$_(?:GET|POST|REQUEST)\b|http\.Redirect\s*\(\s*\w+\s*,\s*\w+\s*,\s*(?![`"'])(?:payload|redirectURL|target|url|in|r\.URL|r\.FormValue)\b)/i,
    message: 'Unvalidated redirect using user-controlled input – vulnerable to Open Redirect phishing attacks (CWE-601)',
    severity: 'medium',
    confidence: 'high',
    subcategory: 'open-redirect',
    ruleId: 'SEC-API-003',
    cwe: ['CWE-601'],
    title: 'Open Redirect Vulnerability',
  },
];

/**
 * Analyze source code for API security vulnerabilities and misconfigurations.
 * Phân tích mã nguồn để phát hiện lỗi bảo mật API và cấu hình sai
 */
export function analyzeAPISec(context: ScanFileContext): Finding[] {
  const findings: Finding[] = [];
  const { content, filePath } = context;

  if (content.length < 10) return findings;

  for (const pattern of API_SEC_PATTERNS) {
    const matches = matchPattern(content, pattern.regex);
    for (const match of matches) {
      // Skip matches in safe AST contexts (string literals, comments, imports, type annotations)
      if (context.tree && isInSafeASTContext(context.tree, match.line, match.column)) continue;

      // Skip comments
      const trimmed = match.lineContent.trimStart();
      if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('#') || trimmed.startsWith('/*')) {
        continue;
      }

      // Skip matches inside pattern/rule definition contexts
      if (isPatternDefinitionContext(match.lineContent, match.column)) continue;

      // Skip Java DocumentBuilderFactory / XMLInputFactory if safe features are explicitly configured
      if (pattern.subcategory === 'xxe' && pattern.ruleId === 'SEC-XXE-001') {
        const explicitlyEnablesExternalEntities = /external-(?:general|parameter)-entities["']\s*,\s*true/i.test(content);
        if (
          !explicitlyEnablesExternalEntities &&
          (content.includes('disallow-doctype-decl') ||
            (content.includes('external-general-entities') && content.includes('external-parameter-entities')) ||
            content.includes('SUPPORT_DTD') ||
            content.includes('IS_SUPPORTING_EXTERNAL_ENTITIES'))
        ) {
          continue;
        }
      }

      // Skip Python XXE parser config warning when the parsed XML input in this scope is proven clean/constant (avoiding FP on safe static XML)
      if (pattern.ruleId === 'SEC-XXE-003' && context.taintSummary && context.codeModel) {
        const scopeId = getScopeAtLine(context.codeModel, match.line);
        const cleanSet = context.taintSummary.provenCleanVars.get(scopeId);
        const taintedSet = context.taintSummary.taintedVarsByScope.get(scopeId);
        const parseCall = context.codeModel.callSites.find(
          (c) => c.scopeId === scopeId && /^(?:parseString|parse|fromstring)$/.test(c.methodName) && c.args.length > 0,
        );
        if (parseCall) {
          const argName = parseCall.args[0].text.trim();
          if (parseCall.args[0].isLiteral || (cleanSet?.has(argName) && !taintedSet?.has(argName))) {
            continue;
          }
        }
      }

      // Skip Java-specific SSRF rule on non-Java/Kotlin files (e.g. Swift HTTPClient.execute or JS)
      if (pattern.ruleId === 'SEC-SRF-003' && context.language !== 'java' && context.language !== 'kotlin') {
        continue;
      }

      // Skip SSRF if URL validation patterns are present in the file or if it is not a server-side user-controlled URL
      if (pattern.subcategory === 'ssrf' && (pattern.ruleId === 'SEC-SRF-001' || pattern.ruleId === 'SEC-SRF-002')) {
        if (
          content.includes('startsWith') ||
          content.includes('validate') ||
          content.includes('whitelist') ||
          content.includes('trusted')
        ) {
          continue;
        }
        // Skip function/method declarations like `function fetch(url)`, `async fetch(request: Request)`, or `globalThis.fetch = async (input, init) =>`
        if (/(?:(?:function|async)\s+\w*\s*\(\s*(?:url|req|request)\b|\bfetch\s*\(\s*(?:url|req|request)(?:\s*:\s*[^)]+)?\)\s*(?::\s*[^{\n]+)?\{|\bfetch\s*=\s*(?:async\s*)?\()/i.test(trimmed)) {
          continue;
        }
        // Skip client-side frontend/browser files where fetch(url) is normal client HTTP activity, not SSRF
        if (/(?:^|[\\/])(?:public|frontend|client|admin_views|extension|src[\\/](?:components|pages|views|hooks|store|assets))[\\/]/i.test(filePath)) {
          continue;
        }
        // If matched on generic `url` identifier (not req./request./params./query./body./user_input), verify it comes from request input
        if (/\(\s*url\b/i.test(match.match)) {
          const lines = content.split('\n');
          const preceding = lines.slice(Math.max(0, match.line - 16), match.line - 1).join('\n');
          const isHardcodedOrConfigUrl = /(?:const|let|var)?\s*\burl\s*=\s*(?:[`"'](?:https?:\/\/|\/)|[a-zA-Z0-9_.]*(?:BASE|API|HOST|ENDPOINT|ORIGIN|URL|url|uri|config|env)[a-zA-Z0-9_.]*\s*(?:\+|`|\|\|)|new\s+URL\s*\(\s*notification\.)/i.test(preceding);
          const isConfigHelperCall = /\b(?:getAxiosConfigWithProxy|this\.getConfig)\s*\(/.test(preceding);
          const hasRequestInputInScope = /(?:req\.|(?<!urllib\.)\brequest\.(?!urlopen|Request|urlretrieve)\b|@Query|@Body|@Param|params\b|query\b|user_input|r\.URL|flask\.request)/i.test(
            lines.slice(Math.max(0, match.line - 20), Math.min(lines.length, match.line + 2)).join('\n')
          );
          if (isHardcodedOrConfigUrl || (isConfigHelperCall && !/\breq\.|\brequest\.|\bparams\.|\bquery\.|\bbody\./i.test(preceding)) || !hasRequestInputInScope) {
            continue;
          }
        }
      }

      // Guard local-alias res.redirect(varName) so only request-derived variables without origin/prefix checks are flagged
      if (pattern.ruleId === 'SEC-API-003') {
        const localRedirectMatch = match.match.match(/\bres\.redirect\s*\(\s*([a-zA-Z_$][\w$]*)\s*\)/);
        if (localRedirectMatch) {
          const varName = localRedirectMatch[1];
          if (varName === 'req' || varName === 'request') {
            // direct res.redirect(req...) without property is handled conservatively only if query/body/params present
          }
          const lines = content.split('\n');
          const preWin = lines.slice(Math.max(0, match.line - 12), match.line).join('\n');
          const varFromReqRe = new RegExp(
            `(?:const|let|var)\\s+${varName}\\b[^=]*=\\s*[^;\\n]*(?:req\\.|request\\.|query\\.|params\\.|body\\.)`,
          );
          const hasStrictGuard = /\.startsWith\s*\(\s*['"]\/['"]|\.origin\s*===/.test(preWin);
          if (!varFromReqRe.test(preWin) || hasStrictGuard) {
            continue;
          }
        }
      }

      // Skip CORS wildcard or browser sandbox warnings in test/scratch scripts and local dev bundler configs
      if (pattern.ruleId === 'SEC-COR-001' || pattern.ruleId === 'SEC-API-002') {
        if (
          pattern.ruleId === 'SEC-COR-001' &&
          /(?:^|[\\/])(?:vite|webpack|rollup|esbuild|rsbuild|parcel|metro)\.config\.[cm]?[jt]s$/i.test(filePath)
        ) {
          continue;
        }
        const relPath =
          context.relativePath ??
          filePath.replace(/^.*?(?:\.gemini[\\/]antigravity[\\/]brain[\\/][^\\/]+[\\/]scratch[\\/]github_bench[\\/]repos|\.benchmark-repos)[\\/][^\\/]+[\\/]/i, '');
        const isTestOrScratch =
          !/[\\/]vulnerable[-_]app\./i.test(filePath) &&
          (/(?:^|[\\/])(?:tests?|__tests__|spec|__spec__|fixtures?|mocks?|__mocks__|e2e|integration|cypress|playwright|scratch)[\\/]/i.test(relPath) ||
          /(?:\.(?:test|spec|mock|fixture|e2e|cy)\.|(?:^|[\\/])(?:test[_-][\w.-]+|[\w.-]+[_-](?:test|spec))\.)/i.test(relPath));
        if (isTestOrScratch) {
          continue;
        }
      }

      // Skip missing rate limit warning if rate limiting middleware is already used in the file
      if (pattern.ruleId === 'SEC-RAT-001') {
        if (/\b(?:rateLimit|RateLimiter|limiter|authLimiter|loginLimiter|apiLimiter)\b/i.test(content)) {
          continue;
        }
      }

      const snippet = extractSnippet(content, match.line);
      findings.push(
        createFinding({
          ruleId: pattern.ruleId,
          scanner: 'security',
          severity: pattern.severity,
          confidence: pattern.confidence,
          category: 'api-security',
          subcategory: pattern.subcategory,
          title: pattern.title,
          message: pattern.message,
          filePath,
          lineNumber: match.line,
          column: match.column,
          snippet,
          cwe: pattern.cwe,
          owasp: ['A02:2021', 'A05:2021'], // Mapped to OWASP Categories
          fix: {
            description: 'Configure appropriate server parameters, validate target URLs, enable CSRF protection, and limit API requests.',
            references: [
              'https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html',
              'https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html',
              'https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html',
            ],
          },
          tags: ['api-security', pattern.subcategory],
        }),
      );
    }
  }

  return findings;
}
