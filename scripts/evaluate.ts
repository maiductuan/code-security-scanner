import { writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { resolve, relative } from 'node:path';
import { execSync } from 'node:child_process';

interface ExpectedVulnerability {
  id: string;
  language: string;
  file: string; // relative to examples/
  line: number;
  category: string; // 'injection', 'xss', 'secrets', 'auth', 'crypto', 'file-ops', 'api-security', 'cve'
  description: string;
}

// Ground Truth: All expected vulnerabilities in our benchmark files
const EXPECTED_VULNERABILITIES: ExpectedVulnerability[] = [
  // ─── Node.js Backend ──────────────────────────────────────────────────────
  {
    id: "node-secrets-db",
    language: "javascript",
    file: "node-backend/config/db.js",
    line: 6,
    category: "secrets",
    description: "Hardcoded database password in config"
  },
  {
    id: "node-auth-password",
    language: "javascript",
    file: "node-backend/controllers/authController.js",
    line: 7,
    category: "auth",
    description: "Direct password string comparison (missing hashing)"
  },
  {
    id: "node-auth-jwt",
    language: "javascript",
    file: "node-backend/controllers/authController.js",
    line: 9,
    category: "auth",
    description: "Weak JWT signing algorithm (none or weak secret)"
  },
  {
    id: "node-auth-cookie",
    language: "javascript",
    file: "node-backend/controllers/authController.js",
    line: 12,
    category: "auth",
    description: "Insecure cookie configuration (httpOnly false)"
  },
  {
    id: "node-sqli-user",
    language: "javascript",
    file: "node-backend/controllers/userController.js",
    line: 7,
    category: "injection",
    description: "SQL Injection via string concatenation"
  },
  {
    id: "node-xss-user",
    language: "javascript",
    file: "node-backend/controllers/userController.js",
    line: 10,
    category: 'xss',
    description: "Reflected XSS via raw innerHTML write"
  },
  {
    id: "node-cmdi-ping",
    language: "javascript",
    file: "node-backend/controllers/userController.js",
    line: 17,
    category: "injection",
    description: "Command Injection in subprocess execution"
  },
  {
    id: "node-crypto-hash",
    language: "javascript",
    file: "node-backend/utils/crypto.js",
    line: 5,
    category: "crypto",
    description: "Weak cryptographic hashing algorithm (MD5)"
  },
  {
    id: "node-crypto-rand",
    language: "javascript",
    file: "node-backend/utils/crypto.js",
    line: 10,
    category: "crypto",
    description: "Insecure random number generator (Math.random)"
  },
  {
    id: "node-cve-axios",
    language: "javascript",
    file: "node-backend/package.json",
    line: 10,
    category: "cve",
    description: "Vulnerable axios dependency (< 0.21.2)"
  },
  {
    id: "node-cve-jwt",
    language: "javascript",
    file: "node-backend/package.json",
    line: 9,
    category: "cve",
    description: "Vulnerable jsonwebtoken dependency"
  },

  // ─── Python Application ───────────────────────────────────────────────────
  {
    id: "py-sqli-user",
    language: "python",
    file: "python-app/app.py",
    line: 13,
    category: "injection",
    description: "SQL Injection via python string formatting"
  },
  {
    id: "py-xss-user",
    language: "python",
    file: "python-app/app.py",
    line: 16,
    category: 'xss',
    description: "XSS in Flask raw string return"
  },
  {
    id: "py-cmdi-ping",
    language: "python",
    file: "python-app/app.py",
    line: 22,
    category: "injection",
    description: "Command Injection in os.system call"
  },
  {
    id: "py-cve-flask",
    language: "python",
    file: "python-app/requirements.txt",
    line: 1,
    category: "cve",
    description: "Vulnerable Flask package version"
  },
  {
    id: "py-cve-requests",
    language: "python",
    file: "python-app/requirements.txt",
    line: 2,
    category: "cve",
    description: "Vulnerable requests package version"
  },

  // ─── Go Service ───────────────────────────────────────────────────────────
  {
    id: "go-secrets-aws",
    language: "go",
    file: "go-service/main.go",
    line: 11,
    category: "secrets",
    description: "Hardcoded AWS Access Key ID"
  },
  {
    id: "go-path-traversal",
    language: "go",
    file: "go-service/main.go",
    line: 18,
    category: "file-ops",
    description: "Path Traversal in ReadFile call"
  },
  {
    id: "go-cve-gin",
    language: "go",
    file: "go-service/go.mod",
    line: 6,
    category: "cve",
    description: "Vulnerable gin-gonic dependency version"
  },

  // ─── Java Application ─────────────────────────────────────────────────────
  {
    id: "java-sqli",
    language: "java",
    file: "java-app/App.java",
    line: 14,
    category: "injection",
    description: "SQL Injection in execute statement"
  },
  {
    id: "java-xxe",
    language: "java",
    file: "java-app/App.java",
    line: 20,
    category: "api-security",
    description: "XML External Entity (XXE) vulnerability"
  },
  {
    id: "java-cve-log4j",
    language: "java",
    file: "java-app/pom.xml",
    line: 10,
    category: "cve",
    description: "Vulnerable log4j-core dependency (Log4Shell)"
  },
  {
    id: "py-django-sqli",
    language: "python",
    file: "python-app/django_views.py",
    line: 9,
    category: "injection",
    description: "SQL Injection via format string in raw SQL execute"
  },
  {
    id: "py-django-xss",
    language: "python",
    file: "python-app/django_views.py",
    line: 13,
    category: 'xss',
    description: "Reflected XSS via mark_safe on unescaped input"
  },
  {
    id: "node-nest-sqli",
    language: "javascript",
    file: "node-backend/controllers/nestUserController.ts",
    line: 13,
    category: "injection",
    description: "SQL Injection in TypeORM raw query"
  },
  {
    id: "node-nest-ssrf",
    language: "javascript",
    file: "node-backend/controllers/nestUserController.ts",
    line: 19,
    category: "api-security",
    description: "SSRF in axios call with user URL"
  },
  {
    id: "php-laravel-sqli",
    language: "php",
    file: "php-app/app/Http/Controllers/UserController.php",
    line: 14,
    category: "injection",
    description: "SQL Injection in DB::select string concatenation"
  },
  {
    id: "php-laravel-xss",
    language: "php",
    file: "php-app/resources/views/user.blade.php",
    line: 3,
    category: 'xss',
    description: "Reflected XSS in Blade template"
  },
  {
    id: "php-cve-laravel",
    language: "php",
    file: "php-app/composer.json",
    line: 4,
    category: "cve",
    description: "Vulnerable laravel/framework dependency version"
  },

  // ─── Operational & OOM-Kill Reliability ───────────────────────────────────
  {
    id: "node-ops-unbounded-query",
    language: "javascript",
    file: "node-backend/controllers/orderController.js",
    line: 6,
    category: "oom-memory",
    description: "Unbounded Prisma findMany() query without pagination"
  },
  {
    id: "node-ops-unbounded-limit",
    language: "javascript",
    file: "node-backend/controllers/orderController.js",
    line: 13,
    category: "oom-memory",
    description: "Unbounded client-controlled pagination limit"
  },
  {
    id: "node-ops-n-plus-one",
    language: "javascript",
    file: "node-backend/controllers/orderController.js",
    line: 21,
    category: "ops-performance",
    description: "N+1 database query inside loop"
  },
  {
    id: "node-ops-blocking-sync-io",
    language: "javascript",
    file: "node-backend/controllers/orderController.js",
    line: 29,
    category: "ops-performance",
    description: "Blocking fs.readFileSync inside async route handler"
  },
  {
    id: "py-ops-unbounded-select",
    language: "python",
    file: "python-app/ops_views.py",
    line: 11,
    category: "oom-memory",
    description: "Unbounded SQL SELECT without LIMIT"
  },
  {
    id: "py-ops-missing-timeout",
    language: "python",
    file: "python-app/ops_views.py",
    line: 18,
    category: "timeout-resilience",
    description: "Outbound requests.get() without timeout"
  },
  {
    id: "php-ops-eloquent-all",
    language: "php",
    file: "php-app/app/Http/Controllers/OrderController.php",
    line: 11,
    category: "oom-memory",
    description: "Unbounded Laravel Order::all() query without pagination"
  },
  {
    id: "go-ops-missing-timeout",
    language: "go",
    file: "go-service/ops.go",
    line: 10,
    category: "timeout-resilience",
    description: "Go http.Client initialized without Timeout"
  },
  {
    id: "go-ops-unclosed-response",
    language: "go",
    file: "go-service/ops.go",
    line: 12,
    category: "resource-leaks",
    description: "HTTP response body not closed with defer resp.Body.Close()"
  },
  {
    id: "go-ops-unbounded-readall",
    language: "go",
    file: "go-service/ops.go",
    line: 18,
    category: "oom-memory",
    description: "Unbounded io.ReadAll(resp.Body) without LimitReader"
  },
  {
    id: "java-ops-findall",
    language: "java",
    file: "java-app/OrderController.java",
    line: 10,
    category: "oom-memory",
    description: "Unbounded Spring Data repository.findAll() without Pageable"
  },
  {
    id: "node-db-io-in-transaction",
    language: "javascript",
    file: "node-backend/controllers/paymentController.js",
    line: 8,
    category: "db-operations",
    description: "External fetch() HTTP I/O executed inside prisma.$transaction"
  },
  {
    id: "node-db-missing-rollback",
    language: "javascript",
    file: "node-backend/controllers/paymentController.js",
    line: 36,
    category: "db-operations",
    message: "Manual BEGIN transaction missing ROLLBACK handler"
  },

  // ─── Extended Node.js / TypeScript (Core Arch v2, XSS, API Sec, Ops) ─────
  {
    id: "node-ast-nosqli",
    language: "javascript",
    file: "node-backend/controllers/nosqlController.ts",
    line: 6,
    category: "injection",
    description: "Multi-line MongoDB NoSQL operator injection (SEC-INJ-007)"
  },
  {
    id: "node-ast-sqli",
    language: "javascript",
    file: "node-backend/controllers/nosqlController.ts",
    line: 16,
    category: "injection",
    description: "Multi-line dynamic SQL template literal injection (SEC-INJ-001)"
  },
  {
    id: "node-nosql-where",
    language: "javascript",
    file: "node-backend/controllers/nosqlController.ts",
    line: 24,
    category: "injection",
    description: "MongoDB $where operator JavaScript injection"
  },
  {
    id: "node-cross-file-ssrf",
    language: "javascript",
    file: "node-backend/controllers/taintFlowController.ts",
    line: 8,
    category: "api-security",
    description: "Cross-file tainted URL passed into fetchRemoteReport SSRF sink"
  },
  {
    id: "node-destructured-redirect",
    language: "javascript",
    file: "node-backend/controllers/taintFlowController.ts",
    line: 16,
    category: "api-security",
    description: "Open Redirect via destructured req.query.next"
  },
  {
    id: "node-path-sendfile",
    language: "javascript",
    file: "node-backend/controllers/taintFlowController.ts",
    line: 22,
    category: "file-ops",
    description: "Path Traversal via res.sendFile(path.resolve(...))"
  },
  {
    id: "node-vm-rce",
    language: "javascript",
    file: "node-backend/controllers/taintFlowController.ts",
    line: 29,
    category: "injection",
    description: "Code Injection via vm.runInContext with request body"
  },
  {
    id: "node-angular-bypass-xss",
    language: "javascript",
    file: "node-backend/controllers/frontendXssComponent.ts",
    line: 8,
    category: "xss",
    description: "Angular DomSanitizer.bypassSecurityTrustHtml on dynamic input"
  },
  {
    id: "node-dom-docwrite",
    language: "javascript",
    file: "node-backend/controllers/frontendXssComponent.ts",
    line: 14,
    category: "xss",
    description: "DOM XSS via direct document.write call"
  },
  {
    id: "node-dom-outerhtml",
    language: "javascript",
    file: "node-backend/controllers/frontendXssComponent.ts",
    line: 20,
    category: "xss",
    description: "DOM XSS via raw outerHTML assignment"
  },
  {
    id: "node-api-cors-wildcard",
    language: "javascript",
    file: "node-backend/controllers/apiSecurityController.js",
    line: 7,
    category: "api-security",
    description: "Permissive Access-Control-Allow-Origin wildcard header"
  },
  {
    id: "node-secret-env-fallback",
    language: "javascript",
    file: "node-backend/controllers/apiSecurityController.js",
    line: 14,
    category: "secrets",
    description: "Hardcoded DB_PASSWORD fallback secret in process.env expression"
  },
  {
    id: "node-deser-unserialize",
    language: "javascript",
    file: "node-backend/controllers/apiSecurityController.js",
    line: 21,
    category: "injection",
    description: "Insecure object deserialization via node-serialize"
  },
  {
    id: "node-eval-new-function",
    language: "javascript",
    file: "node-backend/controllers/apiSecurityController.js",
    line: 28,
    category: "injection",
    description: "Dynamic code execution via new Function()"
  },
  {
    id: "node-crypto-des-ecb",
    language: "javascript",
    file: "node-backend/controllers/apiSecurityController.js",
    line: 35,
    category: "crypto",
    description: "Weak encryption cipher algorithm (des-ecb)"
  },
  {
    id: "node-crypto-tls-disabled",
    language: "javascript",
    file: "node-backend/controllers/apiSecurityController.js",
    line: 42,
    category: "crypto",
    description: "TLS certificate validation disabled (rejectUnauthorized: false)"
  },
  {
    id: "node-ops-promise-all",
    language: "javascript",
    file: "node-backend/controllers/opsResilienceController.js",
    line: 6,
    category: "ops-performance",
    description: "Unbounded Promise.all fan-out over dynamic collection"
  },
  {
    id: "node-ops-redos",
    language: "javascript",
    file: "node-backend/controllers/opsResilienceController.js",
    line: 12,
    category: "ops-performance",
    description: "Catastrophic backtracking ReDoS regular expression"
  },
  {
    id: "node-ops-axios-timeout",
    language: "javascript",
    file: "node-backend/controllers/opsResilienceController.js",
    line: 19,
    category: "timeout-resilience",
    description: "Axios client instance created via axios.create() without timeout"
  },
  {
    id: "node-ops-interval-leak",
    language: "javascript",
    file: "node-backend/controllers/opsResilienceController.js",
    line: 25,
    category: "resource-leaks",
    description: "Uncleaned setInterval timer leak without clearInterval"
  },
  {
    id: "node-ops-prisma-leak",
    language: "javascript",
    file: "node-backend/controllers/opsResilienceController.js",
    line: 32,
    category: "resource-leaks",
    description: "Per-request PrismaClient instantiation inside handler"
  },
  {
    id: "node-ops-pool-config",
    language: "javascript",
    file: "node-backend/controllers/opsResilienceController.js",
    line: 40,
    category: "db-operations",
    description: "Database Pool configured without max pool size or connection timeout"
  },

  // ─── Extended Python (Security + Ops) ─────────────────────────────────────
  {
    id: "py-cmdi-subprocess",
    language: "python",
    file: "python-app/security_extended.py",
    line: 12,
    category: "injection",
    description: "Command Injection via subprocess.Popen(shell=True)"
  },
  {
    id: "py-ssti-jinja",
    language: "python",
    file: "python-app/security_extended.py",
    line: 18,
    category: "injection",
    description: "Server-Side Template Injection via render_template_string"
  },
  {
    id: "py-deser-pickle",
    language: "python",
    file: "python-app/security_extended.py",
    line: 23,
    category: "injection",
    description: "Insecure deserialization via pickle.loads()"
  },
  {
    id: "py-deser-yaml",
    language: "python",
    file: "python-app/security_extended.py",
    line: 28,
    category: "injection",
    description: "Insecure YAML deserialization via yaml.unsafe_load()"
  },
  {
    id: "py-ssrf-requests",
    language: "python",
    file: "python-app/security_extended.py",
    line: 34,
    category: "api-security",
    description: "SSRF in requests.get() with user-controlled URL"
  },
  {
    id: "py-path-open",
    language: "python",
    file: "python-app/security_extended.py",
    line: 39,
    category: "file-ops",
    description: "Path Traversal in open() with request argument"
  },
  {
    id: "py-crypto-md5",
    language: "python",
    file: "python-app/security_extended.py",
    line: 45,
    category: "crypto",
    description: "Weak cryptographic hash via hashlib.md5()"
  },
  {
    id: "py-crypto-tls",
    language: "python",
    file: "python-app/security_extended.py",
    line: 50,
    category: "crypto",
    description: "Disabled TLS certificate verification (verify=False)"
  },
  {
    id: "py-secret-getenv",
    language: "python",
    file: "python-app/security_extended.py",
    line: 55,
    category: "secrets",
    description: "Hardcoded secret fallback in os.getenv()"
  },
  {
    id: "py-ops-io-in-tx",
    language: "python",
    file: "python-app/ops_extended.py",
    line: 8,
    category: "db-operations",
    description: "External HTTP I/O inside Django transaction.atomic()"
  },
  {
    id: "py-ops-django-all",
    language: "python",
    file: "python-app/ops_extended.py",
    line: 13,
    category: "oom-memory",
    description: "Unbounded Django ORM Order.objects.all() query"
  },
  {
    id: "py-ops-n-plus-one",
    language: "python",
    file: "python-app/ops_extended.py",
    line: 20,
    category: "ops-performance",
    description: "N+1 ORM query inside Python loop"
  },

  // ─── Extended Go ──────────────────────────────────────────────────────────
  {
    id: "go-sqli-sprintf",
    language: "go",
    file: "go-service/handlers_vuln.go",
    line: 12,
    category: "injection",
    description: "SQL Injection via fmt.Sprintf in Go query"
  },
  {
    id: "go-cmdi-sh",
    language: "go",
    file: "go-service/handlers_vuln.go",
    line: 19,
    category: "injection",
    description: "Command Injection via exec.Command(\"sh\", \"-c\", ...)"
  },
  {
    id: "go-open-redirect",
    language: "go",
    file: "go-service/handlers_vuln.go",
    line: 26,
    category: "api-security",
    description: "Open Redirect in Go http.Redirect with query parameter"
  },
  {
    id: "go-secret-db-pass",
    language: "go",
    file: "go-service/handlers_vuln.go",
    line: 32,
    category: "secrets",
    description: "Hardcoded database password in Go source"
  },

  // ─── Extended Java ────────────────────────────────────────────────────────
  {
    id: "java-cmdi-exec",
    language: "java",
    file: "java-app/SecurityService.java",
    line: 10,
    category: "injection",
    description: "Command Injection via Runtime.getRuntime().exec()"
  },
  {
    id: "java-deser-readobject",
    language: "java",
    file: "java-app/SecurityService.java",
    line: 17,
    category: "injection",
    description: "Insecure Java deserialization via ObjectInputStream.readObject()"
  },
  {
    id: "java-crypto-des-ecb",
    language: "java",
    file: "java-app/SecurityService.java",
    line: 23,
    category: "crypto",
    description: "Weak Cipher.getInstance DES/ECB mode"
  },
  {
    id: "java-crypto-md5",
    language: "java",
    file: "java-app/SecurityService.java",
    line: 29,
    category: "crypto",
    description: "Weak cryptographic hash via DigestUtils.md5Hex()"
  },
  {
    id: "java-secret-db-pass",
    language: "java",
    file: "java-app/SecurityService.java",
    line: 35,
    category: "secrets",
    description: "Hardcoded database password in Java source"
  },

  // ─── Extended PHP (Core + Cross-File Include) ─────────────────────────────
  {
    id: "php-cmdi-shellexec",
    language: "php",
    file: "php-app/app/Http/Controllers/SecurityController.php",
    line: 10,
    category: "injection",
    description: "Command Injection via shell_exec() with $_GET input"
  },
  {
    id: "php-deser-unserialize",
    language: "php",
    file: "php-app/app/Http/Controllers/SecurityController.php",
    line: 17,
    category: "injection",
    description: "PHP Object Injection via unserialize($_POST)"
  },
  {
    id: "php-crypto-magic-hash",
    language: "php",
    file: "php-app/app/Http/Controllers/SecurityController.php",
    line: 24,
    category: "crypto",
    description: "PHP md5() loose comparison (==) magic hash vulnerability"
  },
  {
    id: "php-xss-echo",
    language: "php",
    file: "php-app/app/Http/Controllers/SecurityController.php",
    line: 31,
    category: "xss",
    description: "Reflected XSS via unescaped echo $_GET"
  },
  {
    id: "php-cross-file-include",
    language: "php",
    file: "php-app/app/Legacy/include_entry.php",
    line: 6,
    category: "file-ops",
    description: "Cross-file PHP Local/Remote File Inclusion via included variable"
  },

  // ─── Ruby / Rails Application ─────────────────────────────────────────────
  {
    id: "ruby-rails-sqli",
    language: "ruby",
    file: "ruby-app/app/controllers/users_controller.rb",
    line: 6,
    category: "injection",
    description: "Rails ActiveRecord User.where() SQL interpolation"
  },
  {
    id: "ruby-marshal-load",
    language: "ruby",
    file: "ruby-app/app/controllers/users_controller.rb",
    line: 12,
    category: "injection",
    description: "Insecure Ruby deserialization via Marshal.load()"
  },
  {
    id: "ruby-mass-assignment",
    language: "ruby",
    file: "ruby-app/app/controllers/users_controller.rb",
    line: 18,
    category: "injection",
    description: "Rails mass assignment bypass via params.permit!"
  },
  {
    id: "ruby-path-sendfile",
    language: "ruby",
    file: "ruby-app/app/controllers/users_controller.rb",
    line: 25,
    category: "file-ops",
    description: "Path Traversal in Rails send_file with dynamic variable"
  },
  {
    id: "ruby-crypto-md5",
    language: "ruby",
    file: "ruby-app/app/controllers/users_controller.rb",
    line: 31,
    category: "crypto",
    description: "Weak Digest::MD5 hashing in Ruby"
  },
  {
    id: "ruby-secret-api",
    language: "ruby",
    file: "ruby-app/app/controllers/users_controller.rb",
    line: 37,
    category: "secrets",
    description: "Hardcoded API secret in Ruby controller"
  },

  // ─── C# / .NET Application ────────────────────────────────────────────────
  {
    id: "csharp-ef-sqli",
    language: "csharp",
    file: "csharp-app/Controllers/AccountController.cs",
    line: 12,
    category: "injection",
    description: "Entity Framework FromSqlRaw SQL interpolation"
  },
  {
    id: "csharp-binary-formatter",
    language: "csharp",
    file: "csharp-app/Controllers/AccountController.cs",
    line: 19,
    category: "injection",
    description: "Insecure .NET deserialization via BinaryFormatter.Deserialize()"
  },
  {
    id: "csharp-crypto-md5",
    language: "csharp",
    file: "csharp-app/Controllers/AccountController.cs",
    line: 26,
    category: "crypto",
    description: "Weak MD5 hash used on password in C#"
  },
  {
    id: "csharp-secret-db-pass",
    language: "csharp",
    file: "csharp-app/Controllers/AccountController.cs",
    line: 33,
    category: "secrets",
    description: "Hardcoded database password in C# controller"
  },

  // ─── Docker / IaC Manifests ───────────────────────────────────────────────
  {
    id: "iac-docker-root-user",
    language: "iac",
    file: "iac-docker/Dockerfile",
    line: 1,
    category: "auth",
    description: "Container executes runtime CMD without non-root USER"
  },
  {
    id: "iac-docker-env-secret",
    language: "iac",
    file: "iac-docker/Dockerfile",
    line: 6,
    category: "secrets",
    description: "Hardcoded API_SECRET baked into Dockerfile ENV layer"
  },
  {
    id: "iac-docker-remote-add",
    language: "iac",
    file: "iac-docker/Dockerfile",
    line: 9,
    category: "api-security",
    description: "Unverified remote tarball fetched with Dockerfile ADD"
  },
  {
    id: "iac-docker-curl-sh",
    language: "iac",
    file: "iac-docker/Dockerfile",
    line: 12,
    category: "injection",
    description: "Untrusted remote script piped into bash in Dockerfile RUN"
  },
  {
    id: "iac-compose-privileged",
    language: "iac",
    file: "iac-docker/docker-compose.yml",
    line: 7,
    category: "auth",
    description: "Docker Compose service runs with privileged: true"
  },
  {
    id: "iac-compose-docker-sock",
    language: "iac",
    file: "iac-docker/docker-compose.yml",
    line: 10,
    category: "auth",
    description: "Docker socket (/var/run/docker.sock) mounted into container"
  }
];

interface ScannedFinding {
  ruleId: string;
  scanner: string;
  category: string;
  severity: string;
  file: string;
  line: number;
  message: string;
}

interface EvaluationResult {
  expected: ExpectedVulnerability;
  detected: boolean;
  findingDetails?: ScannedFinding;
}

interface FalsePositiveResult {
  file: string;
  line: number;
  ruleId: string;
  category: string;
  message: string;
}

async function run() {
  console.log('Starting SastOps Accuracy and Benchmark Evaluation...');

  const rawJsonPath = resolve(process.cwd(), 'evaluation-raw.json');
  const examplesDir = resolve(process.cwd(), 'examples');

  // Clear stale .sastops / .deepscan cache so evaluate always reflects the current scanner build
  rmSync(resolve(examplesDir, '.sastops'), { recursive: true, force: true });
  rmSync(resolve(examplesDir, '.deepscan'), { recursive: true, force: true });

  // 1. Run the scanner
  console.log('Running scan on examples directory...');
  try {
    execSync(`npx tsx src/bin/sastops.ts scan "${examplesDir}" --format json --output "${rawJsonPath}"`, { stdio: 'inherit' });
  } catch (err) {
    // CLI exits with code 1 if findings are found, which is expected
  }

  if (!existsSync(rawJsonPath)) {
    console.error('Scan failed to output evaluation-raw.json');
    process.exit(1);
  }

  // 2. Parse findings
  const scanData = JSON.parse(readFileSync(rawJsonPath, 'utf-8'));
  const rawFindings = scanData.findings || [];

  const findings: ScannedFinding[] = rawFindings.map((f: any) => ({
    ruleId: f.ruleId,
    scanner: f.scanner,
    category: f.category,
    severity: f.severity,
    file: relative(examplesDir, f.location.file).replace(/\\/g, '/'),
    line: f.location.startLine,
    message: f.message
  }));

  console.log(`Scan completed. Found ${findings.length} total findings.`);

  // 3. Map TPs, FNs, and FPs
  const evaluatedResults: EvaluationResult[] = [];
  const falsePositives: FalsePositiveResult[] = [];
  const matchedFindingIndices = new Set<number>();

  // Helper matching function
  const findMatchingFindingIndex = (exp: ExpectedVulnerability): number => {
    return findings.findIndex((f, idx) => {
      if (matchedFindingIndices.has(idx)) return false;

      const fileMatch = f.file === exp.file;
      // For CVE scanner, the line number in package manifests doesn't need to match exactly
      const lineMatch = exp.category === 'cve' || Math.abs(f.line - exp.line) <= 5;
      const catMatch = 
        f.category === exp.category || 
        f.ruleId.includes(exp.category) ||
        (exp.category === 'secrets' && f.ruleId.includes('secret')) ||
        (exp.category === 'xss' && f.ruleId.includes('xss')) ||
        (exp.category === 'cve' && f.scanner === 'cve');

      return fileMatch && lineMatch && catMatch;
    });
  };

  // Evaluate Expected TPs
  for (const exp of EXPECTED_VULNERABILITIES) {
    const fIdx = findMatchingFindingIndex(exp);
    if (fIdx !== -1) {
      matchedFindingIndices.add(fIdx);
      evaluatedResults.push({
        expected: exp,
        detected: true,
        findingDetails: findings[fIdx]
      });
    } else {
      evaluatedResults.push({
        expected: exp,
        detected: false
      });
    }
  }

  // Identify False Positives (FPs)
  findings.forEach((f, idx) => {
    // Quality scanner alerts (style/complexity smells) are expected and are not considered security false positives
    if (f.scanner === 'quality') return;

    const isSafeFile = f.file.includes('safe') || f.file.includes('Safe');
    
    // Check if there is an expected vulnerability on this file and category (regardless of exact line)
    const hasExpectedVuln = EXPECTED_VULNERABILITIES.some(exp => {
      const fileMatch = exp.file === f.file;
      const catMatch = 
        f.category === exp.category || 
        f.ruleId.includes(exp.category) ||
        (exp.category === 'secrets' && f.ruleId.includes('secret')) ||
        (exp.category === 'xss' && f.ruleId.includes('xss')) ||
        (exp.category === 'cve' && f.scanner === 'cve');
      return fileMatch && catMatch;
    });

    // It is a False Positive if it occurs in a safe file, or is on a file without this expected vulnerability
    if (isSafeFile || !hasExpectedVuln) {
      falsePositives.push({
        file: f.file,
        line: f.line,
        ruleId: f.ruleId,
        category: f.category,
        message: f.message
      });
    }
  });

  // 4. Calculate Stats
  const totalExpected = EXPECTED_VULNERABILITIES.length;
  const tpCount = evaluatedResults.filter(r => r.detected).length;
  const fnCount = totalExpected - tpCount;
  const fpCount = falsePositives.length;

  const recall = totalExpected > 0 ? (tpCount / totalExpected) * 100 : 0;
  const precision = (tpCount + fpCount) > 0 ? (tpCount / (tpCount + fpCount)) * 100 : 0;
  const f1 = (precision + recall) > 0 ? (2 * precision * recall) / (precision + recall) : 0;

  // Language stats
  const languages = ['javascript', 'python', 'go', 'java', 'php', 'ruby', 'csharp', 'iac'];
  const langStats: Record<string, { expected: number; tp: number; fn: number; fp: number; recall: number }> = {};

  languages.forEach(lang => {
    const expectedForLang = EXPECTED_VULNERABILITIES.filter(v => v.language === lang);
    const tpForLang = evaluatedResults.filter(r => r.expected.language === lang && r.detected).length;
    const fnForLang = expectedForLang.length - tpForLang;
    
    // FPs belong to a language if the filepath contains it
    const fpForLang = falsePositives.filter(fp => {
      if (lang === 'javascript') return fp.file.includes('node-backend');
      if (lang === 'python') return fp.file.includes('python-app');
      if (lang === 'go') return fp.file.includes('go-service');
      if (lang === 'java') return fp.file.includes('java-app');
      if (lang === 'php') return fp.file.includes('php-app');
      if (lang === 'ruby') return fp.file.includes('ruby-app');
      if (lang === 'csharp') return fp.file.includes('csharp-app');
      if (lang === 'iac') return fp.file.includes('iac-docker');
      return false;
    }).length;

    langStats[lang] = {
      expected: expectedForLang.length,
      tp: tpForLang,
      fn: fnForLang,
      fp: fpForLang,
      recall: expectedForLang.length > 0 ? (tpForLang / expectedForLang.length) * 100 : 0
    };
  });

  // Print results
  let summaryText = '--- EVALUATION SUMMARY ---\n';
  summaryText += `Expected Vulnerabilities: ${totalExpected}\n`;
  summaryText += `Successfully Caught (TP): ${tpCount}\n`;
  summaryText += `Missed (FN):              ${fnCount}\n`;
  summaryText += `False Positives (FP):     ${fpCount}\n`;
  summaryText += `Recall (Detection Rate):  ${recall.toFixed(1)}%\n`;
  summaryText += `Precision:                ${precision.toFixed(1)}%\n`;
  summaryText += `F1 Score:                 ${f1.toFixed(1)}%\n`;

  summaryText += '\n--- PER-ECOSYSTEM BREAKDOWN ---\n';
  languages.forEach(lang => {
    const stat = langStats[lang];
    summaryText += `${lang.padEnd(10)} Expected=${String(stat.expected).padStart(3)} | TP=${String(stat.tp).padStart(3)} | FN=${stat.fn} | FP=${stat.fp} | Recall=${stat.recall.toFixed(1)}%\n`;
  });

  if (fnCount > 0) {
    summaryText += '\n--- MISSED VULNERABILITIES (FN) ---\n';
    evaluatedResults.filter(r => !r.detected).forEach(r => {
      summaryText += `- [${r.expected.language.toUpperCase()}] ${r.expected.file}:${r.expected.line} - ${r.expected.description} (${r.expected.category})\n`;
    });
  }

  if (fpCount > 0) {
    summaryText += '\n--- FALSE POSITIVES (FP) ---\n';
    falsePositives.forEach(fp => {
      summaryText += `- [${fp.category.toUpperCase()}] ${fp.file}:${fp.line} - ${fp.message}\n`;
    });
  }

  writeFileSync(resolve(process.cwd(), 'evaluation-summary.txt'), summaryText, 'utf-8');

  console.log(summaryText);

  // 5. Generate HTML Report
  const reportPath = resolve(process.cwd(), 'evaluation-report.html');
  const html = generateHtmlReport(
    totalExpected, tpCount, fnCount, fpCount, recall, precision, f1,
    langStats, evaluatedResults, falsePositives
  );

  writeFileSync(reportPath, html, 'utf-8');
  console.log(`\nEvaluation report successfully generated: ${reportPath}`);

  // Cleanup
  rmSync(rawJsonPath, { force: true });

  if (fnCount > 0 || fpCount > 0) {
    process.exit(1);
  }
}

function generateHtmlReport(
  expected: number, tp: number, fn: number, fp: number, recall: number, precision: number, f1: number,
  langStats: any, results: EvaluationResult[], falsePositives: FalsePositiveResult[]
): string {
  const formatPercentage = (val: number) => val.toFixed(1) + '%';
  const getLanguageLabel = (lang: string) => {
    if (lang === 'javascript') return 'Node.js / JavaScript / TS';
    if (lang === 'python') return 'Python';
    if (lang === 'go') return 'Go';
    if (lang === 'java') return 'Java';
    if (lang === 'php') return 'PHP';
    if (lang === 'ruby') return 'Ruby';
    if (lang === 'csharp') return 'C# / .NET';
    if (lang === 'iac') return 'Docker / IaC';
    return lang;
  };

  const resultsRows = results.map(r => `
    <tr class="${r.detected ? 'row-detected' : 'row-missed'}">
      <td><span class="badge lang-${r.expected.language}">${getLanguageLabel(r.expected.language)}</span></td>
      <td><strong>${r.expected.category.toUpperCase()}</strong></td>
      <td class="file-path">${r.expected.file}:${r.expected.line}</td>
      <td>${r.expected.description}</td>
      <td>
        ${r.detected 
          ? `<span class="status status-tp">Caught (TP)</span>` 
          : `<span class="status status-fn">Missed (FN)</span>`}
      </td>
    </tr>
  `).join('');

  const fpRows = falsePositives.length === 0 
    ? `<tr><td colspan="4" class="text-center text-muted">No False Positives detected! Great precision.</td></tr>`
    : falsePositives.map(f => `
      <tr class="row-fp">
        <td><strong>${f.category.toUpperCase()}</strong></td>
        <td class="file-path">${f.file}:${f.line}</td>
        <td>${f.message}</td>
        <td><span class="status status-fp">False Alarm (FP)</span></td>
      </tr>
    `).join('');

  const langRows = Object.entries(langStats).map(([lang, stat]: any) => `
    <tr>
      <td><strong>${getLanguageLabel(lang)}</strong></td>
      <td class="text-center">${stat.expected}</td>
      <td class="text-center text-success"><strong>${stat.tp}</strong></td>
      <td class="text-center text-danger">${stat.fn}</td>
      <td class="text-center text-warning">${stat.fp}</td>
      <td class="text-right">
        <div class="progress-container">
          <span class="progress-label">${formatPercentage(stat.recall)}</span>
          <div class="progress-bar-bg">
            <div class="progress-bar" style="width: ${stat.recall}%"></div>
          </div>
        </div>
      </td>
    </tr>
  `).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>SastOps Accuracy & Benchmark Report</title>
  <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600;700&family=Plus+Jakarta+Sans:wght@300;400;600;700&family=JetBrains+Mono:wght@400;700&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg-dark: #090a0f;
      --panel-dark: rgba(17, 19, 31, 0.7);
      --border-color: rgba(255, 255, 255, 0.08);
      --text-main: #f3f4f6;
      --text-muted: #9ca3af;
      --primary: #6366f1;
      --primary-glow: rgba(99, 102, 241, 0.15);
      --success: #10b981;
      --danger: #ef4444;
      --warning: #f59e0b;
    }

    * {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }

    body {
      background-color: var(--bg-dark);
      color: var(--text-main);
      font-family: 'Plus Jakarta Sans', sans-serif;
      padding: 3rem 2rem;
      line-height: 1.5;
    }

    .container {
      max-width: 1200px;
      margin: 0 auto;
    }

    header {
      margin-bottom: 3rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }

    h1 {
      font-family: 'Outfit', sans-serif;
      font-size: 2.2rem;
      font-weight: 700;
      letter-spacing: -0.02em;
      background: linear-gradient(135deg, #fff 30%, #a5b4fc 100%);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      margin-bottom: 0.5rem;
    }

    header p {
      color: var(--text-muted);
      font-size: 1rem;
    }

    .badge-scan {
      background: var(--primary-glow);
      border: 1px solid var(--primary);
      color: #a5b4fc;
      padding: 0.5rem 1rem;
      border-radius: 50px;
      font-size: 0.85rem;
      font-weight: 600;
    }

    /* Cards Grid */
    .metrics-grid {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 1.5rem;
      margin-bottom: 3rem;
    }

    .card {
      background: var(--panel-dark);
      border: 1px solid var(--border-color);
      border-radius: 16px;
      padding: 1.8rem;
      backdrop-filter: blur(10px);
      box-shadow: 0 4px 30px rgba(0, 0, 0, 0.2);
    }

    .card-title {
      font-size: 0.85rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-muted);
      margin-bottom: 0.8rem;
    }

    .card-value {
      font-family: 'Outfit', sans-serif;
      font-size: 2.5rem;
      font-weight: 700;
      color: #fff;
    }

    .card-value.highlight-success {
      color: var(--success);
      text-shadow: 0 0 15px rgba(16, 185, 129, 0.2);
    }

    .card-value.highlight-warning {
      color: ${fp > 0 ? 'var(--warning)' : 'var(--success)'};
    }

    /* Table styles */
    .section-title {
      font-family: 'Outfit', sans-serif;
      font-size: 1.5rem;
      font-weight: 600;
      margin-bottom: 1.5rem;
      color: #fff;
    }

    .table-container {
      background: var(--panel-dark);
      border: 1px solid var(--border-color);
      border-radius: 16px;
      overflow: hidden;
      margin-bottom: 3rem;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      text-align: left;
    }

    th, td {
      padding: 1rem 1.5rem;
      border-bottom: 1px solid var(--border-color);
      font-size: 0.9rem;
    }

    th {
      background: rgba(255, 255, 255, 0.02);
      color: var(--text-muted);
      font-weight: 600;
      text-transform: uppercase;
      font-size: 0.75rem;
      letter-spacing: 0.05em;
    }

    tr:last-child td {
      border-bottom: none;
    }

    .text-center { text-align: center; }
    .text-right { text-align: right; }

    /* Badges & Statuses */
    .badge {
      padding: 0.25rem 0.6rem;
      border-radius: 4px;
      font-size: 0.75rem;
      font-weight: 600;
    }

    .lang-javascript { background: rgba(245, 158, 11, 0.15); color: #fbbf24; }
    .lang-python { background: rgba(59, 130, 246, 0.15); color: #60a5fa; }
    .lang-go { background: rgba(6, 182, 212, 0.15); color: #22d3ee; }
    .lang-java { background: rgba(239, 68, 68, 0.15); color: #f87171; }
    .lang-php { background: rgba(139, 92, 246, 0.15); color: #a78bfa; }
    .lang-ruby { background: rgba(244, 63, 94, 0.15); color: #fb7185; }
    .lang-csharp { background: rgba(16, 185, 129, 0.15); color: #34d399; }
    .lang-iac { background: rgba(56, 189, 248, 0.15); color: #38bdf8; }

    .status {
      display: inline-flex;
      align-items: center;
      padding: 0.35rem 0.8rem;
      border-radius: 50px;
      font-size: 0.8rem;
      font-weight: 600;
    }

    .status-tp { background: rgba(16, 185, 129, 0.1); color: var(--success); border: 1px solid rgba(16, 185, 129, 0.2); }
    .status-fn { background: rgba(239, 68, 68, 0.1); color: var(--danger); border: 1px solid rgba(239, 68, 68, 0.2); }
    .status-fp { background: rgba(245, 158, 11, 0.1); color: var(--warning); border: 1px solid rgba(245, 158, 11, 0.2); }

    .file-path {
      font-family: 'JetBrains Mono', monospace;
      color: #a5b4fc;
      font-size: 0.85rem;
    }

    /* Progress bar */
    .progress-container {
      display: inline-flex;
      align-items: center;
      gap: 0.8rem;
      width: 100%;
      justify-content: flex-end;
    }

    .progress-label {
      font-family: 'Outfit', sans-serif;
      font-weight: 600;
      color: #fff;
      min-width: 45px;
    }

    .progress-bar-bg {
      width: 100px;
      height: 6px;
      background: rgba(255, 255, 255, 0.05);
      border-radius: 10px;
      overflow: hidden;
    }

    .progress-bar {
      height: 100%;
      background: linear-gradient(90deg, var(--primary) 0%, var(--success) 100%);
      border-radius: 10px;
    }

    /* Row classes */
    .row-detected { background: rgba(16, 185, 129, 0.01); }
    .row-missed { background: rgba(239, 68, 68, 0.01); }
    .row-fp { background: rgba(245, 158, 11, 0.01); }

    @media (max-width: 1024px) {
      .metrics-grid {
        grid-template-columns: repeat(2, 1fr);
      }
    }

    @media (max-width: 640px) {
      .metrics-grid {
        grid-template-columns: 1fr;
      }
      body {
        padding: 1.5rem 1rem;
      }
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>SastOps Accuracy & Benchmark</h1>
        <p>Calculated F1-Score and scanner verification analysis report</p>
      </div>
      <div class="badge-scan">
        Monorepo Benchmark v2.0
      </div>
    </header>

    <!-- Metrics -->
    <div class="metrics-grid">
      <div class="card">
        <div class="card-title">Detection Rate (Recall)</div>
        <div class="card-value highlight-success">${formatPercentage(recall)}</div>
      </div>
      <div class="card">
        <div class="card-title">Precision Rate</div>
        <div class="card-value">${formatPercentage(precision)}</div>
      </div>
      <div class="card">
        <div class="card-title">False Positives (FP)</div>
        <div class="card-value highlight-warning">${fp}</div>
      </div>
      <div class="card">
        <div class="card-title">Total Bugs Expected</div>
        <div class="card-value">${expected}</div>
      </div>
    </div>

    <!-- Language Breakdown -->
    <h2 class="section-title">Breakdown by Language / Environment</h2>
    <div class="table-container">
      <table>
        <thead>
          <tr>
            <th>Language</th>
            <th class="text-center">Expected Bugs</th>
            <th class="text-center">Caught (TP)</th>
            <th class="text-center">Missed (FN)</th>
            <th class="text-center">False Alarms (FP)</th>
            <th class="text-right" style="width: 200px;">Recall / Accuracy</th>
          </tr>
        </thead>
        <tbody>
          ${langRows}
        </tbody>
      </table>
    </div>

    <!-- Expected Vulnerabilities Detail -->
    <h2 class="section-title">Expected Vulnerabilities Ground Truth Analysis</h2>
    <div class="table-container">
      <table>
        <thead>
          <tr>
            <th>Language</th>
            <th>Category</th>
            <th>Location</th>
            <th>Vulnerability Description</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          ${resultsRows}
        </tbody>
      </table>
    </div>

    <!-- False Positives Detail -->
    <h2 class="section-title">False Positive Registry (False Alarms)</h2>
    <div class="table-container">
      <table>
        <thead>
          <tr>
            <th>Category</th>
            <th>Location</th>
            <th>Message</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          ${fpRows}
        </tbody>
      </table>
    </div>
  </div>
</body>
</html>
`;
}

run();
