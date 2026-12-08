import type { Finding } from '../../../types/finding.js';
import type { ScanFileContext } from '../../../types/scanner.js';
import { buildFileCodeModel } from '../../../core/code-model.js';
import { createFinding, extractSnippet, isSafeSqlInterpolation } from '../../base-scanner.js';

const TEST_OR_FIXTURE_PATH_RE =
  /(?:^|[\\/])(?:tests?|__tests__|spec|__spec__|fixtures?|mocks?|__mocks__|e2e|integration|cypress|playwright|scratch)[\\/]/i;

const NOSQL_MUTATING_OR_QUERY_METHODS = new Set([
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

const SQL_EXEC_METHODS = new Set([
  'query',
  'execute',
  'raw',
  'executeQuery',
  'executeUpdate',
]);

const ANGULAR_TRUST_RE = /^bypassSecurityTrust(?:Html|Script|Url|ResourceUrl)$/;

/**
 * Multi-line AST & Call-Site Structural Security Analyzer:
 * - Multi-line MongoDB / NoSQL operator injection (SEC-INJ-007)
 * - Multi-line dynamic SQL queries across line breaks (SEC-INJ-001)
 * - Angular DomSanitizer bypassSecurityTrust* and Vue v-html unsafe bindings (SEC-XSS-002)
 */
export function analyzeAstStructural(context: ScanFileContext): Finding[] {
  const findings: Finding[] = [];
  const { content, filePath, language } = context;

  if (content.length < 10 || TEST_OR_FIXTURE_PATH_RE.test(context.relativePath ?? filePath)) {
    return findings;
  }

  const isJsTs = language === 'javascript' || language === 'typescript';
  const model = context.codeModel ?? buildFileCodeModel(content, filePath, language, context.tree);
  const seenKeys = new Set<string>();

  const pushUnique = (finding: Finding) => {
    const key = `${finding.ruleId}:${finding.location.startLine}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    findings.push(finding);
  };

  for (const call of model.callSites) {
    // 1. Multi-line MongoDB / NoSQL operator injection (`db.col.update(\n  { _id: req.body.id },\n ...`)
    if (
      isJsTs &&
      call.endLine > call.startLine &&
      NOSQL_MUTATING_OR_QUERY_METHODS.has(call.methodName) &&
      call.args.length > 0
    ) {
      const firstArg = call.args[0].text.trim();
      if (firstArg.startsWith('{')) {
        const sanitizedStripped = firstArg.replace(/\b(?:String|Number|parseInt|Boolean|ObjectId)\s*\([^)]*\)/g, '');
        if (/:\s*req\.(?:body|query|params)\b/i.test(sanitizedStripped)) {
          pushUnique(
            createFinding({
              ruleId: 'SEC-INJ-007',
              scanner: 'security',
              severity: 'high',
              confidence: 'high',
              category: 'injection',
              subcategory: 'nosql-injection',
              title: 'Multi-line NoSQL Operator Injection',
              message: `Multi-line NoSQL query (${call.callee}) passes unvalidated request object into filter – vulnerable to operator injection (CWE-943).`,
              filePath,
              lineNumber: call.args[0].startLine,
              column: call.startColumn,
              snippet: extractSnippet(content, call.args[0].startLine),
              cwe: ['CWE-943'],
              owasp: ['A03:2021'],
              fix: {
                description: 'Validate and coerce query values to scalar primitives (e.g. String(req.body.id)) or strip $-prefixed keys.',
                references: [
                  'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection',
                ],
              },
              tags: ['nosql', 'mongodb', 'injection', 'ast-structural'],
            }),
          );
        }
      }
    }

    // 2. Multi-line SQL injection (`db.query(\n  `SELECT ... ${input}`,\n ...)` or `+ userInput`)
    if (
      call.endLine > call.startLine &&
      SQL_EXEC_METHODS.has(call.methodName) &&
      call.args.length > 0 &&
      !call.args[0].isLiteral
    ) {
      const argText = call.args[0].text;
      const hasSqlKeyword = /\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b/i.test(argText);
      const hasDynamicConcatOrInterp = /\$\{[^}]+\}|["'`]\s*\+\s*[a-zA-Z_]\w*|[a-zA-Z_]\w*\s*\+\s*["'`]/.test(argText);
      if (hasSqlKeyword && hasDynamicConcatOrInterp) {
        const lines = content.split('\n');
        const callLine = lines[call.startLine - 1] || call.fullText.split('\n')[0];
        if (!isSafeSqlInterpolation(content, filePath, call.startLine, callLine)) {
          pushUnique(
            createFinding({
              ruleId: 'SEC-INJ-001',
              scanner: 'security',
              severity: 'critical',
              confidence: 'high',
              category: 'injection',
              subcategory: 'sql-injection',
              title: 'Multi-line SQL Injection',
              message: `Multi-line SQL query (${call.callee}) uses dynamic string interpolation or concatenation – vulnerable to SQL injection.`,
              filePath,
              lineNumber: call.args[0].startLine,
              column: call.startColumn,
              snippet: extractSnippet(content, call.args[0].startLine),
              cwe: ['CWE-89'],
              owasp: ['A03:2021'],
              fix: {
                description: 'Use parameterized queries / prepared statements instead of interpolating values into SQL.',
                references: ['https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html'],
              },
              tags: ['sql', 'injection', 'ast-structural'],
            }),
          );
        }
      }
    }

    // 3. Angular DomSanitizer bypassSecurityTrust* on dynamic values
    if (isJsTs && ANGULAR_TRUST_RE.test(call.methodName) && call.args.length > 0 && !call.args[0].isLiteral) {
      pushUnique(
        createFinding({
          ruleId: 'SEC-XSS-002',
          scanner: 'security',
          severity: 'high',
          confidence: 'high',
          category: 'xss',
          subcategory: 'dom-xss',
          title: 'Angular Sanitizer Bypass XSS',
          message: `${call.methodName}() explicitly bypasses Angular built-in XSS sanitization on a non-literal value (CWE-79).`,
          filePath,
          lineNumber: call.startLine,
          column: call.startColumn,
          snippet: extractSnippet(content, call.startLine),
          cwe: ['CWE-79'],
          owasp: ['A03:2021'],
          fix: {
            description: 'Avoid DomSanitizer.bypassSecurityTrust* on untrusted input, or sanitize HTML first with DOMPurify.',
            references: ['https://angular.dev/best-practices/security#preventing-cross-site-scripting-xss'],
          },
          tags: ['xss', 'angular', 'ast-structural'],
        }),
      );
    }
  }

  // 4. Vue template v-html with unsanitized dynamic expression
  const lowerPath = filePath.toLowerCase();
  if (lowerPath.endsWith('.vue') || lowerPath.endsWith('.html')) {
    const lines = content.split('\n');
    const vHtmlRe = /\bv-html\s*=\s*["']([^"']+)["']/gi;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      vHtmlRe.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = vHtmlRe.exec(line)) !== null) {
        const expr = m[1].trim();
        if (!expr || /^['"]/.test(expr)) continue;
        if (/\b(?:sanitize|DOMPurify|escapeHtml|escapeHTML|purify)\b/i.test(expr)) continue;
        pushUnique(
          createFinding({
            ruleId: 'SEC-XSS-002',
            scanner: 'security',
            severity: 'high',
            confidence: 'medium',
            category: 'xss',
            subcategory: 'dom-xss',
            title: 'Vue v-html Unescaped HTML Binding',
            message: `Vue v-html renders unescaped dynamic expression "${expr}" – XSS risk if untrusted input reaches this binding.`,
            filePath,
            lineNumber: i + 1,
            column: m.index + 1,
            snippet: extractSnippet(content, i + 1),
            cwe: ['CWE-79'],
            owasp: ['A03:2021'],
            fix: {
              description: 'Sanitize HTML via DOMPurify before passing it to v-html, or use text interpolation {{ ... }}.',
              references: ['https://vuejs.org/guide/best-practices/security.html'],
            },
            tags: ['xss', 'vue', 'ast-structural'],
          }),
        );
      }
    }
  }

  return findings;
}
