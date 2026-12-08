// ─── Injection Analyzer ────────────────────────────────────────────────────
// Detects injection vulnerabilities (SQL, Command, LDAP, SSTI) using regex patterns

import type { Finding } from '../../../types/finding.js';
import type { ScanFileContext } from '../../../types/scanner.js';
import { getScopeAtLine } from '../../../core/code-model.js';
import { createFinding, extractSnippet, matchPattern, isInCommentOrString, isPatternDefinitionContext, isInSafeASTContext, isSafeSqlInterpolation } from '../../base-scanner.js';

// ─── SQL Injection Detection ───────────────────────────────────────────────

/** Patterns that indicate SQL injection via string concatenation */
const SQL_CONCAT_PATTERNS: Array<{ regex: RegExp; message: string }> = [
  {
    // query("SELECT * FROM users WHERE id = " + userId)
    regex: /(?:query|execute|exec|raw|prepare)\s*\(\s*(?:"(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|UNION|EXEC)\b[^"]*"|'(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|UNION|EXEC)\b[^']*'|`(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|UNION|EXEC)\b[^`]*`)\s*\+/i,
    message: 'SQL query built with string concatenation – vulnerable to SQL injection',
  },
  {
    // "SELECT * FROM " + table + " WHERE id = " + id
    regex: /["'`](?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\s+[\w\s*,]+(?:FROM|INTO|SET|TABLE)\s+["'`]\s*\+\s*[a-zA-Z_]\w*/i,
    message: 'SQL query built with string concatenation – use parameterized queries',
  },
  {
    // sql = "SELECT * FROM users WHERE email = '" + email (C#, Java, JS, Python)
    regex: /(?:\b(?:string|var|let|const|String)\s+\w+|\b(?:sql|query|cmdText|CommandText|stmt|q)\b)\s*\+?=\s*(?:"\s*(?:SELECT\b[^"]*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^"]*"|'\s*(?:SELECT\b[^']*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^']*')\s*\+\s*[a-zA-Z_]\w*/i,
    message: 'SQL query built with string concatenation in WHERE/VALUES clause – vulnerable to SQL injection',
  },
  {
    // c.execute("SELECT * FROM users WHERE username = '{}'".format(username)) or sql = "SELECT ...".format(...) (Python .format / % SQLi)
    regex: /(?:\b\w+\s*\.\s*execute\s*\(\s*|\b(?:sql|query|stmt|q)\s*=\s*)(?:"(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^"]*(?:\{[^}]*\}[^"]*"\s*\.format\s*\(|%[sd][^"]*"\s*%)|'(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^']*(?:\{[^}]*\}[^']*'\s*\.format\s*\(|%[sd][^']*'\s*%))/i,
    message: 'Python .format() or %-formatting used in SQL query – vulnerable to SQL injection. Use parameterized queries.',
  },
  {
    // `SELECT * FROM users WHERE id = ${userId}`  (template literal)
    regex: /(?:query|execute|exec|raw)\s*\(\s*`[^`]*(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^`]*\$\{[^}]+\}[^`]*`/i,
    message: 'SQL query with template literal interpolation – vulnerable to SQL injection',
  },
  {
    // query(`...${req.body.id}...`)
    regex: /(?:query|execute|exec|raw)\s*\(\s*`[^`]*\$\{\s*(?:req|request|params|query|body|args|input|user)\b[^}]*\}[^`]*`/i,
    message: 'SQL query interpolates user-controlled input directly',
  },
  {
    // f"SELECT * FROM users WHERE name = '{name}'"  (Python f-string, supporting escaped quotes)
    regex: /(?:f"\s*(?:SELECT\b(?:[^"\\]|\\.)*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+(?:TABLE|DATABASE)|CREATE\s+(?:TABLE|DATABASE)|ALTER\s+TABLE)\b(?:[^"\\]|\\.)*\{[^}]+\}(?:[^"\\]|\\.)*"|f'\s*(?:SELECT\b(?:[^'\\]|\\.)*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+(?:TABLE|DATABASE)|CREATE\s+(?:TABLE|DATABASE)|ALTER\s+TABLE)\b(?:[^'\\]|\\.)*\{[^}]+\}(?:[^'\\]|\\.)*')/i,
    message: 'Python f-string used in SQL query – vulnerable to SQL injection',
  },
  {
    // "SELECT ... WHERE id = %s" % user_id  (Python % formatting)
    regex: /["'](?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^"']*%s[^"']*["']\s*%/i,
    message: 'Python %-format used in SQL query – use parameterized queries instead',
  },
  {
    // "SELECT ... WHERE id = #{id}"  (Ruby interpolation)
    regex: /["'](?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^"']*#\{[^}]+\}[^"']*["']/i,
    message: 'String interpolation in SQL query – vulnerable to SQL injection',
  },
  {
    // .where("name = '" + params[:name] + "'")
    regex: /\.where\s*\(\s*["'][^"']*["']\s*\+/i,
    message: 'ORM .where() with string concatenation – use parameterized form',
  },
  {
    // Go fmt.Sprintf("SELECT ... %s", input) or Java String.format("SELECT ... %s", input)
    regex: /(?:fmt\.Sprintf|String\.format)\s*\(\s*(?:"(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\b[^"]*%[svqxXdf][^"]*"|`(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\b[^`]*%[svqxXdf][^`]*`)/i,
    message: 'Formatted string (fmt.Sprintf / String.format) used to build SQL query – vulnerable to SQL injection. Use parameterized placeholders (?, $1).',
  },
  {
    // PHP SQL variable assignment with double-quoted variable interpolation: $query = "SELECT ... '$id'"
    regex: /\$(?:query|sql|stmt|q)\s*\.?=\s*"(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^"]*(?:\$[a-zA-Z_]\w*|\{\$[a-zA-Z_]\w*\})[^"]*"/i,
    message: 'PHP SQL query string built with variable interpolation – vulnerable to SQL injection. Use prepared statements.',
  },
  {
    // PHP SQL variable assignment with dot concatenation: $query = "SELECT ... " . $id
    regex: /\$(?:query|sql|stmt|q)\s*\.?=\s*["'](?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^"']*["']\s*\.\s*\$(?:_GET|_POST|_REQUEST|[a-zA-Z_]\w*)/i,
    message: 'PHP SQL query built with string concatenation – vulnerable to SQL injection. Use prepared statements.',
  },
];

/** Patterns for SQL injection in various ORMs/frameworks */
const SQL_ORM_PATTERNS: Array<{ regex: RegExp; message: string }> = [
  {
    // sequelize.query("SELECT ..." + input)
    regex: /sequelize\.query\s*\(\s*["'`][^"'`]*["'`]\s*\+/i,
    message: 'Sequelize raw query with string concatenation',
  },
  {
    // knex.raw("SELECT ..." + input)
    regex: /knex\.raw\s*\(\s*["'`][^"'`]*["'`]\s*\+/i,
    message: 'Knex raw query with string concatenation',
  },
  {
    // connection.query("..." + userInput)
    regex: /(?:connection|conn|db|client|pool)\.query\s*\(\s*["'`][^"'`]*["'`]\s*\+/i,
    message: 'Database query with string concatenation',
  },
  {
    // cursor.execute("..." + var)  (Python)
    regex: /cursor\.execute\s*\(\s*["'][^"']*["']\s*(?:\+|%)/i,
    message: 'Cursor execute with string concatenation or format – use parameterized queries',
  },
  {
    // PHP/Laravel DB raw queries with string concatenation using dot (.)
    regex: /(?:DB\s*::\s*(?:select|statement|insert|update|delete|raw)|whereRaw|havingRaw|orderByRaw|selectRaw|groupByRaw)\s*\(\s*["'][^"']*["']\s*\.\s*\$\w+/i,
    message: 'Laravel raw SQL query built with string concatenation – vulnerable to SQL injection',
  },
  {
    // PHP/Laravel DB raw queries with double-quoted variable interpolation: orderByRaw("... $var ...") or DB::raw("... {$var} ...")
    regex: /(?:DB\s*::\s*(?:select|statement|insert|update|delete|raw)|whereRaw|havingRaw|orderByRaw|selectRaw|groupByRaw)\s*\(\s*"[^"]*(?:\$[a-zA-Z_]\w*|\{\$[a-zA-Z_]\w*\})[^"]*"/i,
    message: 'Laravel raw SQL query with variable interpolation – vulnerable to SQL injection. Use parameterized bindings [?].',
  },
  {
    // General PHP SQL query with variable interpolation
    regex: /(?:mysql_query|mysqli_query|pg_query|sqlite_query|\$pdo->query|\$db->query)\s*\(\s*"[^"]*(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^"]*(?:\$[a-zA-Z_]\w*|\{\$[a-zA-Z_]\w*\})[^"]*"/i,
    message: 'SQL query with PHP variable interpolation – vulnerable to SQL injection. Use prepared statements.',
  },
  {
    // Ruby on Rails ActiveRecord string interpolation: User.where("id = '#{params[:id]}'")
    regex: /\.(?:where|find_by_sql|rewhere|order|group|having|joins|from|lock)\s*\(\s*"[^"]*#\{[^}]+\}[^"]*"/i,
    message: 'Rails ActiveRecord query with string interpolation – vulnerable to SQL injection. Use hash or array conditions.',
  },
  {
    // C# / .NET FromSqlRaw / ExecuteSqlRaw / SqlCommand with string interpolation or concatenation
    regex: /(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|SqlCommand)\s*\(\s*(?:\$"[^"]*\{[^}]+\}[^"]*"|["'][^"']*["']\s*\+\s*\w+)/i,
    message: '.NET SQL query built with string interpolation or concatenation – use FromSqlInterpolated or SqlParameter.',
  },
];

// ─── Command Injection Detection ───────────────────────────────────────────

const COMMAND_INJECTION_PATTERNS: Array<{ regex: RegExp; message: string }> = [
  {
    // exec("rm -rf " + userInput)
    regex: /(?:child_process\s*\.\s*)?exec\s*\(\s*(?:["'`][^"'`]*["'`]\s*\+\s*\w+|\w+\s*\+\s*["'`])/i,
    message: 'Command execution with string concatenation – vulnerable to command injection',
  },
  {
    // exec(`command ${userInput}`)
    regex: /(?:child_process\s*\.\s*)?exec\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`/i,
    message: 'Command execution with template literal interpolation',
  },
  {
    // execSync(userInput)
    regex: /execSync\s*\(\s*(?:req|request|params|query|body|args|input|user)\b/i,
    message: 'execSync called with user-controlled input',
  },
  {
    // os.system(user_input) or os.popen(...)
    regex: /os\.(?:system|popen)\s*\(\s*(?:["'][^"']*["']\s*(?:\+|%|\.\s*format)|f["'])/i,
    message: 'os.system/popen with dynamic input – vulnerable to command injection',
  },
  {
    // subprocess.call(cmd, shell=True)
    regex: /subprocess\.(?:call|run|Popen|check_output)\s*\([^)]*shell\s*=\s*True/i,
    message: 'subprocess with shell=True – vulnerable to command injection',
  },
  {
    // spawn with user input in arguments  
    regex: /spawn\s*\(\s*(?:req|request|params|query|body|args|input|user)\b/i,
    message: 'spawn called with user-controlled input',
  },
  {
    // eval(userInput)
    regex: /\beval\s*\(\s*(?:parseInt\s*\(\s*)?(?:req|request|params|query|body|args|input|user|code|expr|expression|formula|preTax|afterTax|roth)\b/i,
    message: 'eval() called with user-controlled or dynamic input – code injection risk',
  },
  {
    // new Function(userInput)
    regex: /new\s+Function\s*\(\s*(?:req|request|params|query|body|args|input|user)\b/i,
    message: 'new Function() with user input – code injection risk',
  },
  {
    // Runtime.getRuntime().exec(input) or new ProcessBuilder(command) (Java)
    regex: /(?:Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec|new\s+ProcessBuilder)\s*\(\s*(?:(?![`"']\s*\))\w+|["'](?:sh|bash|zsh|cmd(?:\.exe)?|powershell)["']\s*,\s*["'](?:-c|\/c)["']\s*,\s*(?![`"']))/i,
    message: 'Java Runtime.exec / ProcessBuilder called with potentially user-controlled argument',
  },
  {
    // Go exec.Command / exec.CommandContext with dynamic command binary or shell -c
    regex: /\bexec\.Command(?:Context)?\s*\(\s*(?:(?:ctx|r\.Context\(\)|context\.\w+\([^)]*\))\s*,\s*)?(?:(?![`"'])(?:[a-zA-Z_]\w*(?:\[[^\]]+\])?)\s*,|["'](?:sh|bash|zsh|cmd(?:\.exe)?|powershell)["']\s*,\s*["'](?:-c|\/c)["']\s*,\s*(?![`"']))/,
    message: 'Go exec.Command called with dynamic executable or shell -c – vulnerable to command injection',
  },
  {
    // PHP shell_exec / exec / system / passthru / popen with string concatenation or variable interpolation
    regex: /\b(?:shell_exec|exec|system|passthru|popen|proc_open)\s*\(\s*(?:["'][^"']*["']\s*\.\s*\$[a-zA-Z_]\w*|\$[a-zA-Z_]\w*\s*\.\s*["']|"[^"]*\$[a-zA-Z_]\w*[^"]*"|\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b)/i,
    message: 'PHP command execution with dynamic variable concatenation – vulnerable to command injection. Use escapeshellarg().',
  },
  {
    // PHP eval() with dynamic concatenation or variable (skip $this->redis->eval(...) and method declarations)
    regex: /(?<!->|::|\bfunction\s+)\beval\s*\(\s*(?:['"][^'"]*['"]\s*\.\s*(?:file_get_contents|\$[a-zA-Z_]\w*)|\$[a-zA-Z_]\w*)/i,
    message: 'PHP eval() called with dynamic content – remote code execution risk',
  },
  {
    // Node.js vm.runInContext / vm.runInNewContext sandbox escape RCE
    regex: /\bvm\.runIn(?:New)?Context\s*\(/,
    message: 'Node.js vm.runInContext/runInNewContext is not a security sandbox – untrusted input leads to Remote Code Execution',
  },
];

// ─── NoSQL Injection Detection ─────────────────────────────────────────────

const NOSQL_INJECTION_PATTERNS: Array<{ regex: RegExp; message: string }> = [
  {
    regex: /\.(?:find|findOne|findOneAndUpdate|update|updateOne|updateMany|deleteOne|deleteMany|remove)\s*\(\s*\{[^}]*:\s*req\.(?:body|query|params)\b/i,
    message: 'MongoDB/NoSQL query passes unvalidated request object into filter – vulnerable to NoSQL operator injection (CWE-943)',
  },
  {
    regex: /\$where\s*:\s*(?![`"'][^`"']*["'`]\s*[,}])\S/i,
    message: 'MongoDB $where operator with dynamic value – vulnerable to JavaScript/NoSQL injection (CWE-943)',
  },
];

// ─── LDAP Injection Detection ──────────────────────────────────────────────

const LDAP_INJECTION_PATTERNS: Array<{ regex: RegExp; message: string }> = [
  {
    // "(uid=" + username + ")"
    regex: /["']\s*\(\s*(?:uid|cn|sn|mail|memberOf|objectClass)\s*=\s*["']\s*\+\s*\w+/i,
    message: 'LDAP filter built with string concatenation – vulnerable to LDAP injection',
  },
  {
    // `(uid=${req.body.username})`
    regex: /`\s*\([^`]*(?:uid|cn|sn|mail|memberOf)=[^`]*\$\{[^}]+\}[^`]*\)`/i,
    message: 'LDAP filter with template literal interpolation',
  },
  {
    // ldap.search("..." + input)
    regex: /ldap\w*\.(?:search|bind|modify)\s*\(\s*["'`][^"'`]*["'`]\s*\+/i,
    message: 'LDAP operation with string concatenation',
  },
];

// ─── Template Injection (SSTI) Detection ───────────────────────────────────

const TEMPLATE_INJECTION_PATTERNS: Array<{ regex: RegExp; message: string }> = [
  {
    // render_template_string(user_input)
    regex: /render_template_string\s*\(\s*(?:req|request|params|query|body|args|input|user)\b/i,
    message: 'render_template_string with user input – SSTI vulnerability',
  },
  {
    // Template(user_input).render()
    regex: /(?:Template|Jinja2?|Environment)\s*\(\s*(?:req|request|params|query|body|args|input|user)\b/i,
    message: 'Template engine initialized with user-controlled input',
  },
  {
    // nunjucks.renderString(userInput)
    regex: /(?:nunjucks|swig|pug|ejs|handlebars|mustache)\s*\.(?:render|renderString|compile)\s*\(\s*(?:req|request|params|query|body|args|input|user)\b/i,
    message: 'Template engine renders user-controlled input – SSTI risk',
  },
  {
    // res.render with user-controlled template name
    regex: /res\.render\s*\(\s*(?:req|request|params|query|body|args|input|user)\b/i,
    message: 'res.render with user-controlled template name',
  },
  {
    // Jinja2 Environment with user input
    regex: /Environment\s*\([^)]*\)\s*\.from_string\s*\(\s*(?:req|request|params|query|body|args|input|user)\b/i,
    message: 'Jinja2 Environment.from_string with user input – SSTI',
  },
];

// ─── Insecure Deserialization & Unsafe Reflection Detection ────────────────

const DESERIALIZATION_PATTERNS: Array<{ regex: RegExp; message: string }> = [
  {
    // Ruby Marshal.load / YAML.load
    regex: /\b(?:Marshal|YAML)\.load\s*\(\s*(?![`"'])/,
    message: 'Insecure deserialization via Marshal.load / YAML.load – can lead to Remote Code Execution (CWE-502)',
  },
  {
    // Ruby on Rails constantize on request params
    regex: /\bparams(?:\[[^\]]+\])+(?:\.\w+)*\.constantize\b/,
    message: 'Unsafe reflection via constantize on user-controlled params – arbitrary class instantiation risk',
  },
  {
    // Ruby on Rails Mass Assignment permit!
    regex: /\bparams(?:\.\w+\([^)]*\))*\.permit!(?!\w)/,
    message: 'Rails Strong Parameters bypassed with permit! – vulnerable to mass assignment (CWE-915)',
  },
  {
    // Python pickle.loads / cPickle.loads / yaml.unsafe_load / marshal.loads
    regex: /\b(?:c?pickle\.loads?|yaml\.unsafe_load|marshal\.loads?|jsonpickle\.decode)\s*\(\s*(?![`"'])/,
    message: 'Insecure deserialization in Python (pickle/yaml.unsafe_load) – use yaml.safe_load or JSON instead',
  },
  {
    // PHP unserialize on request input
    regex: /\bunserialize\s*\(\s*\$(?:_GET|_POST|_REQUEST|_COOKIE)/i,
    message: 'PHP unserialize() called on user input – vulnerable to PHP Object Injection (CWE-502)',
  },
  {
    // Java ObjectInputStream / XMLDecoder .readObject() deserialization
    regex: /\b(?:ObjectInputStream|XMLDecoder)\b[^;]*\.readObject\s*\(|\b(?:ois|in|inputStream|decoder)\.readObject\s*\(/,
    message: 'Insecure Java deserialization via readObject() – vulnerable to Remote Code Execution (CWE-502)',
  },
  {
    // Node.js node-serialize unserialize() or C# BinaryFormatter.Deserialize()
    regex: /\b(?:serialize\.unserialize|BinaryFormatter\s*\(\s*\)\s*\.Deserialize|(?:formatter|bf)\.Deserialize)\s*\(/,
    message: 'Insecure object deserialization (node-serialize / BinaryFormatter) – vulnerable to Remote Code Execution (CWE-502)',
  },
];

// ─── Main Analyzer Function ────────────────────────────────────────────────

/**
 * Analyze source code for injection vulnerabilities.
 */
export function analyzeInjection(context: ScanFileContext): Finding[] {
  const findings: Finding[] = [];
  const { content, filePath } = context;

  // Skip empty files or very small files
  if (content.length < 10) return findings;

  // Run SQL injection detection
  findings.push(...detectPatterns(context, SQL_CONCAT_PATTERNS, {
    ruleId: 'SEC-INJ-001',
    category: 'injection',
    subcategory: 'sql-injection',
    title: 'SQL Injection',
    severity: 'critical',
    confidence: 'high',
    cwe: ['CWE-89'],
    owasp: ['A03:2021'],
    tags: ['sql', 'injection', 'owasp-top10'],
    fix: {
      description: 'Use parameterized queries or prepared statements instead of string concatenation.',
      references: ['https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html'],
    },
  }));

  findings.push(...detectPatterns(context, SQL_ORM_PATTERNS, {
    ruleId: 'SEC-INJ-002',
    category: 'injection',
    subcategory: 'sql-injection',
    title: 'SQL Injection via ORM',
    severity: 'critical',
    confidence: 'medium',
    cwe: ['CWE-89'],
    owasp: ['A03:2021'],
    tags: ['sql', 'injection', 'orm'],
    fix: {
      description: 'Use the ORM\'s parameterized query methods instead of raw query with concatenation.',
      references: ['https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html'],
    },
  }));

  // Run command injection detection
  findings.push(...detectPatterns(context, COMMAND_INJECTION_PATTERNS, {
    ruleId: 'SEC-INJ-003',
    category: 'injection',
    subcategory: 'command-injection',
    title: 'Command Injection',
    severity: 'critical',
    confidence: 'high',
    cwe: ['CWE-78'],
    owasp: ['A03:2021'],
    tags: ['command', 'injection', 'rce'],
    fix: {
      description: 'Use parameterized command execution (e.g., execFile, spawn with array args) and validate/sanitize user input.',
      references: ['https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html'],
    },
  }));

  // Run LDAP injection detection
  findings.push(...detectPatterns(context, LDAP_INJECTION_PATTERNS, {
    ruleId: 'SEC-INJ-004',
    category: 'injection',
    subcategory: 'ldap-injection',
    title: 'LDAP Injection',
    severity: 'high',
    confidence: 'medium',
    cwe: ['CWE-90'],
    owasp: ['A03:2021'],
    tags: ['ldap', 'injection'],
    fix: {
      description: 'Escape special LDAP characters in user input or use parameterized LDAP filters.',
      references: ['https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html'],
    },
  }));

  // Run template injection detection
  findings.push(...detectPatterns(context, TEMPLATE_INJECTION_PATTERNS, {
    ruleId: 'SEC-INJ-005',
    category: 'injection',
    subcategory: 'template-injection',
    title: 'Server-Side Template Injection (SSTI)',
    severity: 'critical',
    confidence: 'high',
    cwe: ['CWE-1336'],
    owasp: ['A03:2021'],
    tags: ['ssti', 'template', 'injection', 'rce'],
    fix: {
      description: 'Never render user-controlled strings as templates. Use static templates with data binding.',
      references: ['https://portswigger.net/web-security/server-side-template-injection'],
    },
  }));

  // Run insecure deserialization & unsafe reflection detection
  findings.push(...detectPatterns(context, DESERIALIZATION_PATTERNS, {
    ruleId: 'SEC-INJ-006',
    category: 'injection',
    subcategory: 'deserialization',
    title: 'Insecure Deserialization / Unsafe Reflection',
    severity: 'critical',
    confidence: 'high',
    cwe: ['CWE-502', 'CWE-470'],
    owasp: ['A08:2021'],
    tags: ['deserialization', 'rce', 'owasp-top10'],
    fix: {
      description: 'Avoid deserializing untrusted data with pickle, Marshal.load, YAML.load, or unserialize. Use safe formats like JSON or yaml.safe_load, and whitelist allowed classes.',
      references: ['https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html'],
    },
  }));

  // Run NoSQL injection detection
  findings.push(...detectPatterns(context, NOSQL_INJECTION_PATTERNS, {
    ruleId: 'SEC-INJ-007',
    category: 'injection',
    subcategory: 'nosql-injection',
    title: 'NoSQL Operator Injection',
    severity: 'high',
    confidence: 'high',
    cwe: ['CWE-943'],
    owasp: ['A03:2021'],
    tags: ['nosql', 'mongodb', 'injection'],
    fix: {
      description: 'Validate and coerce query inputs to expected scalar types (e.g. String(req.body.id)) or sanitize MongoDB $-prefixed operators.',
      references: ['https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection'],
    },
  }));

  return findings;
}

// ─── Internal Helper ───────────────────────────────────────────────────────

interface PatternMeta {
  ruleId: string;
  category: string;
  subcategory: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  confidence: 'high' | 'medium' | 'low';
  cwe: string[];
  owasp: string[];
  tags: string[];
  fix: { description: string; references: string[] };
}

function detectPatterns(
  context: ScanFileContext,
  patterns: Array<{ regex: RegExp; message: string }>,
  meta: PatternMeta,
): Finding[] {
  const findings: Finding[] = [];
  const { content, filePath } = context;

  for (const { regex, message } of patterns) {
    const matches = matchPattern(content, regex);
    for (const match of matches) {
      // Skip matches in safe AST contexts (string literals, comments, imports, type annotations)
      if (context.tree && isInSafeASTContext(context.tree, match.line, match.column)) continue;

      // Skip matches inside comments or pattern/rule definition contexts
      if (isInCommentOrString(match.lineContent, match.column)) continue;
      if (isPatternDefinitionContext(match.lineContent, match.column)) continue;

      // Skip matches inside proven-unreachable dead branches
      if (context.taintSummary?.constInfo.isDeadLine(match.line)) continue;

      // Helper: check if all dynamic variable references in a matched line/expression are proven clean (constant/safe) in this scope
      const areLineVarsProvenClean = (exprText: string): boolean => {
        const ts = context.taintSummary;
        const model = context.codeModel;
        if (!ts || !model) return false;
        const scopeId = getScopeAtLine(model, match.line);
        const cleanSet = ts.provenCleanVars.get(scopeId);
        const taintedSet = ts.taintedVarsByScope.get(scopeId);
        if (!cleanSet || cleanSet.size === 0) return false;

        // Extract dynamic variable names from `+ var`, `{var}`, `${var}`, or call arguments `fn(var, ...)` / `fn(wrapper(var))`
        const vars = new Set<string>();
        for (const m of exprText.matchAll(/\+\s*([a-zA-Z_$][\w$]*)\b/g)) vars.add(m[1]);
        for (const m of exprText.matchAll(/\b([a-zA-Z_$][\w$]*)\s*\+\s*["'`]/g)) vars.add(m[1]);
        for (const m of exprText.matchAll(/\$?\{\s*([a-zA-Z_$][\w$]*)\s*\}/g)) vars.add(m[1]);
        const callMatch = exprText.match(/(?:exec|ProcessBuilder|Popen|call|run|check_output|loads?|unsafe_load|decode)\s*\((.+)\)/);
        if (callMatch) {
          const argSegment = callMatch[1];
          // Collect leaf identifier arguments (skipping dotted prefixes like `base64.urlsafe_b64decode` and keyword names like `shell=True`)
          for (const im of argSegment.matchAll(/(?<![.\w])([a-zA-Z_$][\w$]*)\b(?!\s*[.(])/g)) {
            const id = im[1];
            if (!/^(?:True|False|None|true|false|null|shell|capture_output|encoding|utf|text|stdout|stderr|timeout|env|cwd)$/.test(id)) {
              // Skip keyword argument names (`name=val`)
              const afterIdx = (im.index ?? 0) + id.length;
              if (!/^\s*=(?!=)/.test(argSegment.slice(afterIdx))) {
                vars.add(id);
              }
            }
          }
        }

        if (vars.size === 0) return false;
        for (const v of vars) {
          if (taintedSet?.has(v)) return false;
          if (!cleanSet.has(v)) return false;
        }
        return true;
      };

      // Skip SQL false positives: constants, literal-derived DDL, migration tables, structural template vars, or proven-clean vars
      if (meta.ruleId === 'SEC-INJ-001' || meta.ruleId === 'SEC-INJ-002') {
        if (isSafeSqlInterpolation(content, filePath, match.line, match.lineContent)) {
          continue;
        }
        if (areLineVarsProvenClean(match.lineContent)) {
          continue;
        }
      }

      // For Command Injection / vm.runInContext, skip local CLI/build/dev scripts and safe/escaped/proven-clean invocations
      if (meta.ruleId === 'SEC-INJ-003') {
        const isLocalScript = /(?:^|[\\/])(?:scripts?|tools?|bin|dev)[\\/]/i.test(context.relativePath ?? filePath);
        const hasNetworkInput = /\b(?:req\b|request\b|app\.(?:get|post|put|delete|use)|router\.|http\.createServer|WebSocket|socket\.on|@Controller|@Get|@Post|flask|fastapi|HttpServletRequest)\b/i.test(content);
        if (isLocalScript && !hasNetworkInput) continue;

        if (/\bescapeshellarg\s*\(/.test(match.lineContent) || /\bR\.exec\s*\(/.test(match.lineContent)) {
          continue;
        }
        if (areLineVarsProvenClean(match.lineContent)) {
          continue;
        }
        if (/vm\.runIn(?:New)?Context\s*\(/.test(match.match)) {
          const lines = content.split('\n');
          const vmWin = lines.slice(Math.max(0, match.line - 11), Math.min(lines.length, match.line + 11)).join('\n');
          if (!/\b(?:req|request|body|query|params)\.|safeEval\b/.test(vmWin)) {
            continue;
          }
        }
      }

      // Skip deserialization warnings when deserialized argument is proven clean/constant, or Java allowlist is configured
      if (meta.ruleId === 'SEC-INJ-006') {
        if (areLineVarsProvenClean(match.lineContent)) {
          continue;
        }
        if ((context.language === 'java' || context.language === 'kotlin') && /\b(?:setObjectInputFilter|ObjectInputFilter|resolveClass)\b/.test(content)) {
          continue;
        }
      }

      const snippet = extractSnippet(content, match.line);
      findings.push(
        createFinding({
          ruleId: meta.ruleId,
          scanner: 'security',
          severity: meta.severity,
          confidence: meta.confidence,
          category: meta.category,
          subcategory: meta.subcategory,
          title: meta.title,
          message,
          filePath,
          lineNumber: match.line,
          column: match.column,
          snippet,
          cwe: meta.cwe,
          owasp: meta.owasp,
          fix: meta.fix,
          tags: meta.tags,
        }),
      );
    }
  }

  return findings;
}
