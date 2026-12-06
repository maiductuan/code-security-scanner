import { describe, it, expect, vi } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { analyzeComplexity } from '../../src/scanners/quality/analyzers/complexity.js';
import { analyzeCodeSmells } from '../../src/scanners/quality/analyzers/code-smells.js';
import { analyzeSecrets } from '../../src/scanners/security/analyzers/secrets.js';
import { analyzeXSS } from '../../src/scanners/security/analyzers/xss.js';
import { analyzeInjection } from '../../src/scanners/security/analyzers/injection.js';
import { analyzeCrypto } from '../../src/scanners/security/analyzers/crypto.js';
import { analyzeFileOps } from '../../src/scanners/security/analyzers/file-ops.js';
import { analyzeAuth } from '../../src/scanners/security/analyzers/auth.js';
import { analyzeAPISec } from '../../src/scanners/security/analyzers/api-sec.js';
import { analyzeIaC } from '../../src/scanners/security/analyzers/iac.js';
import { analyzeOomMemory } from '../../src/scanners/ops/analyzers/oom-memory.js';
import { analyzeDbOps } from '../../src/scanners/ops/analyzers/db-ops.js';
import { analyzeOpsPerformance } from '../../src/scanners/ops/analyzers/performance-ops.js';
import { analyzeMetrics, calculateMetrics } from '../../src/scanners/quality/analyzers/metrics.js';
import { analyzeDuplication } from '../../src/scanners/quality/analyzers/duplication.js';
import { SecurityScanner } from '../../src/scanners/security/index.js';
import { CVEScanner } from '../../src/scanners/cve/index.js';
import { RuleEngine } from '../../src/rules/rule-engine.js';
import { ScanPipeline } from '../../src/core/pipeline.js';
import { DEFAULT_CONFIG } from '../../src/config/defaults.js';
import { DeepScanConfigSchema } from '../../src/config/schema.js';
import { analyzeTaintFlow } from '../../src/core/taint-tracker.js';
import { applyBaseline, loadBaseline, saveBaseline } from '../../src/core/baseline.js';
import { AIValidator } from '../../src/core/ai-validator.js';
import { DEEPSCAN_VERSION } from '../../src/version.js';
import { parseDependencies, isValidResolvedVersion } from '../../src/scanners/cve/parsers/package-parser.js';

describe('Improved Analyzers Verification Round 2', () => {
  describe('XSS Sanitizer Awareness', () => {
    it('should not flag innerHTML when input is sanitized by sanitizeHtml() in preceding lines', () => {
      const code = `
export function RichTextEditor({ content, value }) {
  useEffect(() => {
    const safeHtml = sanitizeHtml(content);
    if (editorRef.current.innerHTML !== safeHtml) {
      editorRef.current.innerHTML = safeHtml;
    }
  }, [value]);
}
`;
      const findings = analyzeXSS({
        content: code,
        filePath: 'src/components/RichTextEditor.tsx',
        language: 'typescript',
        rules: [],
      });
      expect(findings.length).toBe(0);
    });

    it('should not flag dangerouslySetInnerHTML when variable is produced by useMemo(() => buildHtmlAndToc(...))', () => {
      const code = `
import { buildHtmlAndToc } from '../utils/contentParser';
export function ArticleDetailPage({ post }) {
  const { htmlWithIds, headings } = useMemo(
    () => buildHtmlAndToc(post?.content || ''),
    [post?.content]
  );
  return <div dangerouslySetInnerHTML={{ __html: htmlWithIds }} />;
}
`;
      const findings = analyzeXSS({
        content: code,
        filePath: 'resources/js/pages/ArticleDetailPage.jsx',
        language: 'javascript',
        rules: [],
      });
      expect(findings.length).toBe(0);
    });

    it('should still flag unsanitized innerHTML assignments with user input', () => {
      const vulnerableCode = `
function renderUserBio(userInput) {
  document.getElementById('bio').innerHTML = userInput;
}
`;
      const findings = analyzeXSS({
        content: vulnerableCode,
        filePath: 'src/components/UserBio.tsx',
        language: 'typescript',
        rules: [],
      });
      expect(findings.length).toBeGreaterThan(0);
    });
  });

  describe('Laravel Raw SQL Injection Detection', () => {
    it('should detect SQL injection in Laravel orderByRaw with variable interpolation', () => {
      const phpCode = `<?php
namespace App\\Http\\Controllers\\Api\\V1;

class PostController {
    public function getTrending($quotedList) {
        $query = Post::query();
        $query->orderByRaw("CASE WHEN posts.id IN ($quotedList) THEN 1 ELSE 0 END ASC");
        return $query->get();
    }
}
`;
      const findings = analyzeInjection({
        content: phpCode,
        filePath: 'app/Http/Controllers/Api/V1/PostController.php',
        language: 'php',
        rules: [],
      });
      expect(findings.length).toBeGreaterThan(0);
      expect(findings[0].ruleId).toBe('SEC-INJ-002');
    });

    it('should not flag parameterized Laravel raw queries', () => {
      const safeCode = `<?php
class SafeController {
    public function index($id) {
        return DB::select("SELECT * FROM users WHERE id = ?", [$id]);
    }
}
`;
      const findings = analyzeInjection({
        content: safeCode,
        filePath: 'app/Http/Controllers/SafeController.php',
        language: 'php',
        rules: [],
      });
      expect(findings.length).toBe(0);
    });
  });

  describe('Metrics Analyzer', () => {
    it('should not emit QUA-METRICS-001 info issues into findings list', () => {
      const code = `
function hello() {
  return 'world';
}
`;
      const findings = analyzeMetrics({
        content: code,
        filePath: 'src/index.ts',
        language: 'typescript',
        rules: [],
      });
      const metricFindings = findings.filter(f => f.ruleId === 'QUA-METRICS-001');
      expect(metricFindings.length).toBe(0);
    });
  });

  describe('Path Traversal Ellipsis Escape False Positive Prevention', () => {
    it('should not flag ellipsis followed by newline escape (...\\n) in string literals', () => {
      const seederCode = `<?php
$post = [
    'prompt_template' => "Scene 1 (00:00-00:15): Medium shot at modern white studio desk...\\nScene 2: Close-up shot...",
];
`;
      const findings = analyzeFileOps({
        content: seederCode,
        filePath: 'database/seeders/DatabaseSeeder.php',
        language: 'php',
        rules: [],
      });
      expect(findings.length).toBe(0);
    });
  });

  describe('Crypto Math.random() UI & Canvas Context Awareness', () => {
    it('should not flag Math.random() in Canvas particle animation', () => {
      const canvasCode = `
export function NeuralCanvas({ width, height }) {
  const node = {
    x: Math.random() * width,
    y: Math.random() * height,
    vx: (Math.random() - 0.5) * 0.48,
    pulsePhase: Math.random() * Math.PI * 2,
  };
  return node;
}
`;
      const findings = analyzeCrypto({
        content: canvasCode,
        filePath: 'resources/js/components/NeuralCanvas.jsx',
        language: 'javascript',
        rules: [],
      });
      expect(findings.length).toBe(0);
    });

    it('should still flag Math.random() when generating tokens or secrets', () => {
      const badCryptoCode = `
function generateResetToken() {
  const token = Math.random().toString(36).substring(2);
  return token;
}
`;
      const findings = analyzeCrypto({
        content: badCryptoCode,
        filePath: 'src/auth/token.ts',
        language: 'typescript',
        rules: [],
      });
      expect(findings.length).toBeGreaterThan(0);
    });
  });

  describe('Complexity Control-Flow Keyword Exclusion', () => {
    it('should not treat if() or foreach() statements as function declarations', () => {
      const phpCode = `<?php
class SyncController {
    public function handle($items) {
        if ($items && count($items) > 0) {
            foreach ($items as $item) {
                if ($item->a || $item->b || $item->c || $item->d || $item->e) {
                    if ($item->f && $item->g && $item->h && $item->i && $item->j) {
                        if ($item->k || $item->l || $item->m || $item->n || $item->o) {
                            echo $item->name;
                        }
                    }
                }
            }
        }
    }
}
`;
      const findings = analyzeComplexity({
        content: phpCode,
        filePath: 'app/Http/Controllers/SyncController.php',
        language: 'php',
        rules: [],
      });
      const bogusFuncFindings = findings.filter(
        f => f.message.includes("Function 'if'") || f.message.includes("Function 'foreach'")
      );
      expect(bogusFuncFindings.length).toBe(0);
    });
  });

  describe('Round 3 Real-World Corpus Improvements', () => {
    it('should detect hardcoded fallback secrets in process.env expressions and Google GOCSPX secrets', () => {
      const dummyGoogleSecret = ['GOCSPX', '1234567890abcdefghijklmnopqr'].join('-');
      const code = `
const ADMIN_SECRET = process.env.ADMIN_SECRET_KEY || 'bungbung_master_secret_2026';
const JWT_SECRET = process.env.JWT_SECRET || 'veil_jwt_secret_token_key_safe_2026';
const GOOGLE_SECRET = process.env.GOOGLE_CLIENT_SECRET || '${dummyGoogleSecret}';
`;
      const secretFindings = analyzeSecrets({
        content: code,
        filePath: 'src/config/security.ts',
        language: 'typescript',
        rules: [],
      });
      const authFindings = analyzeAuth({
        content: code,
        filePath: 'src/config/security.ts',
        language: 'typescript',
        rules: [],
      });
      expect(secretFindings.some(f => f.ruleId === 'SEC-SEC-001')).toBe(true);
      expect(secretFindings.some(f => f.ruleId === 'SEC-SEC-014')).toBe(true);
      expect(authFindings.some(f => f.ruleId === 'SEC-AUTH-004')).toBe(true);
    });

    it('should not flag character set lookup tables as high-entropy secrets', () => {
      const code = `
const chars = '0123456789ABCDEFGHJKLMNPQRSTUVWXYZ';
const base62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
`;
      const findings = analyzeSecrets({
        content: code,
        filePath: 'src/utils/id.ts',
        language: 'typescript',
        rules: [],
      });
      expect(findings.length).toBe(0);
    });

    it('should not flag app.disable("x-powered-by") in auth analyzer', () => {
      const code = `
import express from 'express';
const app = express();
app.disable('x-powered-by');
`;
      const findings = analyzeAuth({
        content: code,
        filePath: 'src/server.ts',
        language: 'typescript',
        rules: [],
      });
      expect(findings.length).toBe(0);
    });

    it('should not flag multi-line static or escapeHtml-sanitized innerHTML assignments', () => {
      const code = `
function renderEmpty(el, items) {
  el.innerHTML = \`
    <div class="empty-state">
      <p>No items available</p>
    </div>
  \`;
  el.innerHTML = items.map(v => \`
    <div class="card">
      <h3>\${escapeHtml(v.title)}</h3>
      <span>\${Number(v.count)}</span>
    </div>
  \`).join('');
}
`;
      const findings = analyzeXSS({
        content: code,
        filePath: 'src/ui/render.js',
        language: 'javascript',
        rules: [],
      });
      expect(findings.length).toBe(0);
    });

    it('should not flag RegExp.exec() or redisClient.eval() as command/code injection in taint tracker', () => {
      const code = `
function handleUpload(req) {
  const dataUrl = req.body.image;
  const match = /^data:image\\/png;base64,(.+)$/.exec(dataUrl);
  const res = redisClient.eval(luaScript, 1, dataUrl);
  return { match, res };
}
`;
      const taintResults = analyzeTaintFlow(code, 'src/upload.js', 'javascript', null);
      expect(taintResults.length).toBe(0);
    });

    it('should clean multi-range Composer/npm version constraints properly', () => {
      const composerJson = JSON.stringify({
        require: {
          'laravel/Sanctum': '10.24|^11.0|^12.0|^13.0',
        },
      });
      const deps = parseDependencies(composerJson, 'composer.json');
      expect(deps.length).toBe(1);
      expect(deps[0].version).toBe('13.0');
    });
  });

  describe('Round 4 Precision & True Positive Expansion', () => {
    it('should detect non-constant-time secret comparison (SEC-AUTH-006)', () => {
      const code = `
function verifyAdmin(req, res, next) {
  const masterKey = req.headers['x-admin-key'];
  if (!masterKey || masterKey !== ADMIN_SECRET_KEY) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  if (internalSecret === process.env.INTERNAL_SECRET) {
    return next();
  }
}
`;
      const findings = analyzeAuth({
        content: code,
        filePath: 'server/middleware/adminAuth.js',
        language: 'javascript',
        rules: [],
      });
      expect(findings.some(f => f.ruleId === 'SEC-AUTH-006')).toBe(true);
    });

    it('should detect postMessage wildcard targetOrigin (SEC-API-001) and Puppeteer --no-sandbox (SEC-API-002)', () => {
      const code = `
window.parent.postMessage({ type: 'AUTH_TOKEN', token }, '*');
const browser = await puppeteer.launch({
  args: ['--no-sandbox', '--disable-setuid-sandbox'],
});
`;
      const findings = analyzeAPISec({
        content: code,
        filePath: 'src/services/exportService.js',
        language: 'javascript',
        rules: [],
      });
      expect(findings.some(f => f.ruleId === 'SEC-API-001')).toBe(true);
      expect(findings.some(f => f.ruleId === 'SEC-API-002')).toBe(true);
    });

    it('should detect PHP env() fallback secrets in seeders and DB_PASS fallbacks, while ignoring public Google Client IDs', () => {
      const seederCode = `<?php
User::create([
    'password' => Hash::make(env('ADMIN_INITIAL_PASSWORD', 'maiductuan1')),
]);
`;
      const seederFindings = analyzeSecrets({
        content: seederCode,
        filePath: 'database/seeders/DatabaseSeeder.php',
        language: 'php',
        rules: [],
      });
      expect(seederFindings.some(f => f.ruleId === 'SEC-SEC-001')).toBe(true);

      const dummyGoogleClientId = ['123456789012', 'example0000000000000000000000000'].join('-') + '.apps.googleusercontent.com';
      const pgCode = `
const pool = new Pool({
  password: process.env.PGPASSWORD || process.env.DB_PASS || 'ChangeMeStrongPassword123!',
});
const GOOGLE_CLIENT_ID = '${dummyGoogleClientId}';
`;
      const pgFindings = analyzeSecrets({
        content: pgCode,
        filePath: 'server/store-pg.js',
        language: 'javascript',
        rules: [],
      });
      expect(pgFindings.some(f => f.ruleId === 'SEC-SEC-001')).toBe(true);
      expect(pgFindings.some(f => f.ruleId === 'SEC-SEC-014')).toBe(false);
    });

    it('should not flag Math.random() when nearby words merely contain substrings like "iv" (active/div) or in probability checks', () => {
      const gameCode = `
function updateActiveBattle(canBotPow) {
  // active div element and assign block
  const botWillPow = canBotPow && (Math.random() < 0.85);
  const goldReward = Math.floor(Math.random() * 5000) + 12000;
  return { botWillPow, goldReward };
}
`;
      const findings = analyzeCrypto({
        content: gameCode,
        filePath: 'server/rooms/BattleRoom.ts',
        language: 'typescript',
        rules: [],
      });
      expect(findings.length).toBe(0);
    });

    it('should not flag nested template literals in innerHTML when interpolating internal UI/numeric state, but flag untrusted message/name', () => {
      const safeUiCode = `
function renderStars(starsRow, stars, piqIcon) {
  starsRow.innerHTML = [1, 2, 3].map(s => {
    const earned = s <= stars;
    return \`<span class="star-\${earned ? 'on' : 'off'}">\${piqIcon('check', 12)}</span>\`;
  }).join('');
}
`;
      const safeFindings = analyzeXSS({
        content: safeUiCode,
        filePath: 'client/js/app.js',
        language: 'javascript',
        rules: [],
      });
      expect(safeFindings.length).toBe(0);

      const unsafeToastCode = `
function showNotification(toast, iconName, message) {
  toast.innerHTML = \`<i data-lucide="\${iconName}"></i><span>\${message}</span>\`;
}
`;
      const unsafeFindings = analyzeXSS({
        content: unsafeToastCode,
        filePath: 'client/js/notification.js',
        language: 'javascript',
        rules: [],
      });
      expect(unsafeFindings.length).toBeGreaterThan(0);
    });
  });

  describe('Round 5 Multi-Language Benchmark & Inter-Procedural Upgrades', () => {
    it('should detect Go exec.Command with dynamic binary and fmt.Sprintf SQLi, while ignoring safe exec.Command("echo", in)', () => {
      const goCode = `package cmdi
import (
  "fmt"
  "os/exec"
)
func handle(in string) {
  safeCmd := exec.Command("echo", in)
  args := shellArgs(in)
  unsafeCmd := exec.Command(args[0], args[1:]...)
  query := fmt.Sprintf("SELECT '%s' as 'test'", in)
  _ = safeCmd
  _ = unsafeCmd
  _ = query
}
`;
      const findings = analyzeInjection({
        content: goCode,
        filePath: 'internal/injection/cmd-injection.go',
        language: 'go',
        rules: [],
      });
      const cmdiFindings = findings.filter(f => f.ruleId === 'SEC-INJ-003');
      const sqliFindings = findings.filter(f => f.ruleId === 'SEC-INJ-001');
      expect(cmdiFindings.length).toBe(1);
      expect(cmdiFindings[0].location.startLine).toBe(9);
      expect(sqliFindings.length).toBe(1);
      expect(sqliFindings[0].location.startLine).toBe(10);
    });

    it('should detect Ruby on Rails SQLi, Marshal.load, constantize, permit!, .html_safe, and Digest::MD5', () => {
      const railsCode = `class UsersController < ApplicationController
  def update
    user = User.where("id = '#{params[:user][:id]}'")[0]
    obj = Marshal.load(Base64.decode64(params[:user]))
    clazz = params[:class].classify.constantize
    flash[:error] = "Failed for #{params[:email]}".html_safe
    hash = Digest::MD5.hexdigest(params[:email])
  end
  def user_params
    params.require(:user).permit!
  end
end
`;
      const injFindings = analyzeInjection({
        content: railsCode,
        filePath: 'app/controllers/users_controller.rb',
        language: 'ruby',
        rules: [],
      });
      expect(injFindings.some(f => f.ruleId === 'SEC-INJ-002')).toBe(true);
      expect(injFindings.filter(f => f.ruleId === 'SEC-INJ-006').length).toBe(3);

      const xssFindings = analyzeXSS({
        content: railsCode,
        filePath: 'app/controllers/users_controller.rb',
        language: 'ruby',
        rules: [],
      });
      expect(xssFindings.some(f => f.ruleId === 'SEC-XSS-001')).toBe(true);

      const cryptoFindings = analyzeCrypto({
        content: railsCode,
        filePath: 'app/controllers/users_controller.rb',
        language: 'ruby',
        rules: [],
      });
      expect(cryptoFindings.some(f => f.ruleId === 'SEC-CRYPTO-001')).toBe(true);
    });

    it('should detect PHP SQL interpolation, shell_exec concatenation, file_get_contents traversal, and permissive CORS header', () => {
      const phpCode = `<?php
header("Access-Control-Allow-Origin: *");
$id = $_REQUEST['id'];
$target = $_REQUEST['ip'];
$query = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
$cmd = shell_exec('ping -c 4 ' . $target);
$src = file_get_contents("vulnerabilities/{$id}/source/low.php");
`;
      const injFindings = analyzeInjection({
        content: phpCode,
        filePath: 'vulnerabilities/low.php',
        language: 'php',
        rules: [],
      });
      expect(injFindings.some(f => f.ruleId === 'SEC-INJ-001')).toBe(true);
      expect(injFindings.some(f => f.ruleId === 'SEC-INJ-003')).toBe(true);

      const fileFindings = analyzeFileOps({
        content: phpCode,
        filePath: 'vulnerabilities/low.php',
        language: 'php',
        rules: [],
      });
      expect(fileFindings.some(f => f.ruleId === 'SEC-FILE-001')).toBe(true);

      const apiFindings = analyzeAPISec({
        content: phpCode,
        filePath: 'vulnerabilities/low.php',
        language: 'php',
        rules: [],
      });
      expect(apiFindings.some(f => f.ruleId === 'SEC-COR-001')).toBe(true);
    });

    it('should track inter-procedural taint flow through passthrough helper functions and sink wrappers', () => {
      const goTaintCode = `package main
func handle(r *Request) {
  in := r.FormValue("cmd")
  args := shellArgs(in)
  runSink(args)
}
func shellArgs(in string) string {
  return strings.TrimSpace(in)
}
func runSink(cmdStr string) {
  exec.Command(cmdStr)
}
`;
      const flows = analyzeTaintFlow(goTaintCode, 'cmd/app.go', 'go', null);
      expect(flows.length).toBeGreaterThan(0);
      expect(flows[0].sinkType).toBe('command_injection');
      expect(flows[0].flow.some(step => step.label.includes('shellArgs'))).toBe(true);
    });

    it('should parse NuGet Directory.Packages.props with MSBuild property substitution, yarn.lock, and Cargo.lock', () => {
      const nugetProps = `<Project>
  <PropertyGroup>
    <AspNetVersion>8.0.2</AspNetVersion>
  </PropertyGroup>
  <ItemGroup>
    <PackageVersion Include="System.IdentityModel.Tokens.Jwt" Version="7.3.1" />
    <PackageVersion Include="Microsoft.AspNetCore.Authentication.JwtBearer" Version="$(AspNetVersion)" />
  </ItemGroup>
</Project>`;
      const nugetDeps = parseDependencies(nugetProps, 'Directory.Packages.props');
      expect(nugetDeps.length).toBe(2);
      expect(nugetDeps[0]).toMatchObject({ name: 'System.IdentityModel.Tokens.Jwt', version: '7.3.1', ecosystem: 'NuGet' });
      expect(nugetDeps[1]).toMatchObject({ name: 'Microsoft.AspNetCore.Authentication.JwtBearer', version: '8.0.2', ecosystem: 'NuGet' });

      const cargoLock = `[[package]]
name = "actix-web"
version = "4.5.1"
`;
      const cargoDeps = parseDependencies(cargoLock, 'Cargo.lock');
      expect(cargoDeps.length).toBe(1);
      expect(cargoDeps[0]).toMatchObject({ name: 'actix-web', version: '4.5.1', ecosystem: 'crates.io' });
    });
  });

  describe('Round 6 Bug-by-Bug Precision & Recall Upgrades', () => {
    it('should not flag C printf with a static format string literal as format-string injection, nor PHP intval($_GET) or string literal "system_error"', () => {
      const cSafeCode = `void test_ping(int fd) {
  char buf[128];
  recv(fd, buf, sizeof(buf), 0);
  printf("PONG: %s\\n", buf);
}
`;
      const cFlows = analyzeTaintFlow(cSafeCode, 'examples/client.c', 'c', null);
      expect(cFlows.filter(f => f.sinkType === 'format_string').length).toBe(0);

      const phpSafeCode = `<?php
$id = intval($_GET['user_id']);
$result = ['status' => 'error', 'type' => 'system_error', 'id' => $id];
`;
      const phpFlows = analyzeTaintFlow(phpSafeCode, 'vulnerabilities/impossible.php', 'php', null);
      expect(phpFlows.length).toBe(0);
    });

    it('should detect Java @RequestParam taint flow, String.format SQLi, ProcessBuilder command injection, and ObjectInputStream.readObject deserialization', () => {
      const javaCode = `public class LessonController {
  public void handle(@RequestParam String userInput, Connection conn, InputStream rawStream) throws Exception {
    String sql = String.format("SELECT * FROM user_data WHERE first_name = '%s'", userInput);
    conn.createStatement().executeQuery(sql);
    ProcessBuilder pb = new ProcessBuilder("sh", "-c", userInput);
    ObjectInputStream ois = new ObjectInputStream(rawStream);
    Object obj = ois.readObject();
  }
}
`;
      const injFindings = analyzeInjection({
        content: javaCode,
        filePath: 'src/main/java/org/owasp/webgoat/LessonController.java',
        language: 'java',
        rules: [],
      });
      expect(injFindings.some(f => f.ruleId === 'SEC-INJ-001')).toBe(true);
      expect(injFindings.some(f => f.ruleId === 'SEC-INJ-003')).toBe(true);
      expect(injFindings.some(f => f.ruleId === 'SEC-INJ-006')).toBe(true);

      const flows = analyzeTaintFlow(javaCode, 'src/main/java/org/owasp/webgoat/LessonController.java', 'java', null);
      expect(flows.length).toBeGreaterThan(0);
    });

    it('should not flag public X.509 certificates (BEGIN CERTIFICATE) while still flagging private keys', () => {
      const certAndKey = `-----BEGIN CERTIFICATE-----
MIIDXTCCAkWgAwIBAgIJALa8f9f+
-----END CERTIFICATE-----
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB
-----END RSA PRIVATE KEY-----`;
      const findings = analyzeSecrets({
        content: certAndKey,
        filePath: 'tls/keys/cert.pem',
        language: 'config',
        rules: [],
      });
      expect(findings.length).toBe(1);
      expect(['SEC-SEC-012', 'SEC-SEC-040']).toContain(findings[0].ruleId);
    });
  });

  describe('Round 8 Global 39-Repository Benchmark Upgrades', () => {
    it('should parse Gradle Version Catalog (libs.versions.toml) with version.ref resolution', () => {
      const libsToml = `[versions]
okhttp = "4.12.0"
netty = "4.1.100.Final"

[libraries]
okhttp-core = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }
netty-handler = { group = "io.netty", name = "netty-handler", version.ref = "netty" }
junit = "junit:junit:4.13.2"
`;
      const deps = parseDependencies(libsToml, 'gradle/libs.versions.toml');
      expect(deps.length).toBe(3);
      expect(deps[0]).toMatchObject({ name: 'com.squareup.okhttp3:okhttp', version: '4.12.0', ecosystem: 'Maven' });
      expect(deps[1]).toMatchObject({ name: 'io.netty:netty-handler', version: '4.1.100.Final', ecosystem: 'Maven' });
      expect(deps[2]).toMatchObject({ name: 'junit:junit', version: '4.13.2', ecosystem: 'Maven' });
    });

    it('should detect C# and Python .format() SQLi while ignoring UPPER_SNAKE_CASE constant table names', () => {
      const csharpCode = `public class DataProvider {
  private const string USER_TB_NAME = "aspnet_Users";
  public void SafeQuery(SQLiteCommand cmd) {
    cmd.CommandText = "SELECT UserId FROM " + USER_TB_NAME + " WHERE LoweredUserName = @UserName";
  }
  public void UnsafeQuery(string email) {
    string sql = "SELECT * FROM Customers WHERE Email = '" + email + "'";
  }
}`;
      const csFindings = analyzeInjection({
        content: csharpCode,
        filePath: 'WebGoat/App_Code/DataProvider.cs',
        language: 'csharp',
        rules: [],
      });
      expect(csFindings.length).toBe(1);
      expect(csFindings[0].ruleId).toBe('SEC-INJ-001');
      expect(csFindings[0].location.startLine).toBe(7);

      const pyCode = `def get_posts(cur, username):
    cur.execute("SELECT * FROM posts WHERE username = '{}' ORDER BY date DESC".format(username))
`;
      const pyFindings = analyzeInjection({
        content: pyCode,
        filePath: 'bad/db_posts.py',
        language: 'python',
        rules: [],
      });
      expect(pyFindings.some(f => f.ruleId === 'SEC-INJ-001')).toBe(true);
    });

    it('should detect node-serialize RCE and libxmljs XXE with noent: true', () => {
      const nodeCode = `const serialize = require('node-serialize');
const libxmljs = require('libxmljs');
function handle(req) {
  const obj = serialize.unserialize(req.cookies.profile);
  const doc = libxmljs.parseXmlString(req.files.products.data, { noent: true, noblanks: true });
  return { obj, doc };
}`;
      const injFindings = analyzeInjection({
        content: nodeCode,
        filePath: 'core/appHandler.js',
        language: 'javascript',
        rules: [],
      });
      const apiFindings = analyzeAPISec({
        content: nodeCode,
        filePath: 'core/appHandler.js',
        language: 'javascript',
        rules: [],
      });
      expect(injFindings.some(f => f.ruleId === 'SEC-INJ-006')).toBe(true);
      expect(apiFindings.some(f => f.ruleId === 'SEC-XXE-002')).toBe(true);
    });
  });

  describe('Round 9 Real-World Chat bot agent FP Elimination', () => {
    it('should not flag safe Python SQL f-strings (constants, literal-derived types, Alembic migrations) while still catching user input f-strings', async () => {
      const engine = new RuleEngine(DEFAULT_CONFIG);
      await engine.initialize();
      const scanner = new SecurityScanner();
      await scanner.initialize(DEFAULT_CONFIG);
      const secRules = engine.getRulesForScanner('security');

      const vectorCode = `EMBED_DIM = 768
def ensure_schema(conn):
    conn.execute(sa.text(f"ALTER TABLE document_chunks ADD COLUMN IF NOT EXISTS embedding vector({EMBED_DIM})"))
`;
      const migrationCode = `TENANT_SCOPED_TABLES = ("agents", "conversations")
def upgrade():
    for table in TENANT_SCOPED_TABLES:
        op.execute(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY;')
`;
      const dbCode = `def ensure_runtime_columns(conn, pg):
    json_type = "JSONB" if pg else "JSON"
    conn.execute(text(f"ALTER TABLE conversations ADD COLUMN pending_action_json {json_type}"))
`;
      const unsafeCode = `def get_user(conn, username):
    conn.execute(text(f"SELECT * FROM users WHERE username = '{username}'"))
`;

      for (const [code, path] of [
        [vectorCode, 'backend/libs/shared/src/saas_shared/db/vector.py'],
        [migrationCode, 'backend/services/core-service/alembic/versions/20261202_0001_initial_schema.py'],
        [dbCode, 'backend/services/core-service/src/core_service/db.py'],
      ] as const) {
        const res = await scanner.scanFile({
          content: code,
          filePath: path,
          language: 'python',
          rules: secRules,
          config: DEFAULT_CONFIG,
        });
        expect(res.filter(f => f.category === 'injection')).toHaveLength(0);
      }

      const unsafeRes = await scanner.scanFile({
        content: unsafeCode,
        filePath: 'backend/apps/api/users.py',
        language: 'python',
        rules: secRules,
        config: DEFAULT_CONFIG,
      });
      expect(unsafeRes.some(f => f.ruleId === 'SEC-INJ-001' || f.ruleId === 'security/sql-injection')).toBe(true);
    });

    it('should not flag localStorage key constants as hardcoded secrets while still flagging fallback secrets', async () => {
      const engine = new RuleEngine(DEFAULT_CONFIG);
      await engine.initialize();
      const scanner = new SecurityScanner();
      await scanner.initialize(DEFAULT_CONFIG);
      const secRules = engine.getRulesForScanner('security');

      const safeClient = `const ACCESS_KEY = "saas_access_token";
const REFRESH_KEY = "saas_refresh_token";
export function getAccessToken() {
  return window.localStorage.getItem(ACCESS_KEY);
}
`;
      const safeRes = await scanner.scanFile({
        content: safeClient,
        filePath: 'frontend/apps/web-studio/src/lib/api.ts',
        language: 'typescript',
        rules: secRules,
        config: DEFAULT_CONFIG,
      });
      expect(safeRes.filter(f => f.category === 'secrets')).toHaveLength(0);

      const unsafeServer = `const JWT_SECRET = process.env.JWT_SECRET || 'super_secret_fallback_key_2026';`;
      const unsafeRes = await scanner.scanFile({
        content: unsafeServer,
        filePath: 'server/config.ts',
        language: 'typescript',
        rules: secRules,
        config: DEFAULT_CONFIG,
      });
      expect(unsafeRes.some(f => f.category === 'secrets')).toBe(true);
    });

    it('should ignore nginx.conf pid /tmp/nginx.pid and vite.config.ts dev widget CORS wildcard', () => {
      const nginxFindings = analyzeFileOps({
        content: 'worker_processes auto;\npid /tmp/nginx.pid;\n',
        filePath: 'infra/gateway/nginx.conf',
        language: 'nginx',
        rules: [],
      });
      expect(nginxFindings).toHaveLength(0);

      const viteFindings = analyzeAPISec({
        content: 'res.setHeader("Access-Control-Allow-Origin", "*");\n',
        filePath: 'frontend/apps/web-studio/vite.config.ts',
        language: 'typescript',
        rules: [],
      });
      expect(viteFindings).toHaveLength(0);
    });

    it('should accurately parse modern Python/TS imports and filter non-magic literals in code-smells', () => {
      const pyCode = `"""Module docstring.
Create Date: 2026-12-02 23:00:00
"""
from __future__ import annotations

import sqlalchemy as sa
import unused_mod
import core_service.models  # noqa: F401
from pkg.sub import (
    UsedA,
    UsedB,
)

MAX_SOURCE_CHARS = 1800  # vector(768)

def query(timeout_seconds: float = 15.0):
    col = sa.Column(sa.String(255))
    return UsedA(), UsedB(), col
`;
      const pySmells = analyzeCodeSmells({
        content: pyCode,
        filePath: 'backend/services/core-service/src/service.py',
        language: 'python',
        rules: [],
      });
      const unusedMsgs = pySmells.filter(f => f.ruleId === 'QUA-SMELL-002').map(f => f.message);
      expect(unusedMsgs).toEqual(["Import 'unused_mod' appears to be unused"]);
      expect(pySmells.filter(f => f.ruleId === 'QUA-SMELL-003')).toHaveLength(0);

      const tsCode = `import { UsedComp, type MyProp } from './comp';
export function Box(props: MyProp) {
  return <UsedComp style={{ fontSize: 13 }} />;
}
`;
      const tsSmells = analyzeCodeSmells({
        content: tsCode,
        filePath: 'frontend/src/Box.tsx',
        language: 'typescript',
        rules: [],
      });
      expect(tsSmells.filter(f => f.ruleId === 'QUA-SMELL-002')).toHaveLength(0);
      expect(tsSmells.filter(f => f.ruleId === 'QUA-SMELL-003')).toHaveLength(0);
    });

    it('should measure Python function lengths via indentation without brace corruption', () => {
      const bodyLines = Array.from({ length: 58 }, (_, i) => `    x_${i} = ${i} + 1`).join('\n');
      const pyCode = `def short_fn(template, variables):
    def _replace(match):
        path = match.group(1)
        return str(variables.get(path, ""))
    return TEMPLATE_RE.sub(_replace, template)

DICT_DATA = {
    "a": 1,
    "b": 2,
}

def actually_long():
${bodyLines}
    return x_0
`;
      const findings = analyzeComplexity({
        content: pyCode,
        filePath: 'backend/engine/executor.py',
        language: 'python',
        rules: [],
      });
      const longFns = findings.filter(f => f.ruleId === 'QUA-CMPLX-002');
      expect(longFns).toHaveLength(1);
      expect(longFns[0].message).toContain("Function 'actually_long'");
    });

    it('should coalesce adjacent duplicate sliding-window blocks into a single QUA-DUP-001 finding', () => {
      const block = Array.from({ length: 12 }, (_, i) => `  const val${i} = computeValue(input, ${i + 1}, "prefix");`).join('\n');
      const code = `function first() {\n${block}\n}\n\nfunction second() {\n${block}\n}\n`;
      const dupFindings = analyzeDuplication({
        content: code,
        filePath: 'src/utils/calc.ts',
        language: 'typescript',
        rules: [],
      });
      expect(dupFindings).toHaveLength(1);
    });

    it('should accurately count Python multi-line docstrings in calculateMetrics()', () => {
      const pyCode = `"""
Line 1 of docstring.
Line 2 of docstring.
Line 3 of docstring.
"""

def greet(name: str) -> str:
    return f"Hello {name}"
`;
      const metrics = calculateMetrics(pyCode, 'python');
      expect(metrics.commentLines).toBe(5);
      expect(metrics.codeLines).toBe(2);
    });
  });

  describe('Round 10 Default Scanner Policy & Lockfile-First CVE Resolution', () => {
    it('should enable security and ops by default, with quality and cve disabled by default', () => {
      const schemaDefaults = DeepScanConfigSchema.parse({});
      expect(schemaDefaults.scanners.security.enabled).toBe(true);
      expect(schemaDefaults.scanners.ops.enabled).toBe(true);
      expect(schemaDefaults.scanners.quality.enabled).toBe(false);
      expect(schemaDefaults.scanners.cve.enabled).toBe(false);

      expect(DEFAULT_CONFIG.scanners.security.enabled).toBe(true);
      expect(DEFAULT_CONFIG.scanners.ops?.enabled).toBe(true);
      expect(DEFAULT_CONFIG.scanners.quality.enabled).toBe(false);
      expect(DEFAULT_CONFIG.scanners.cve.enabled).toBe(false);
    });

    it('should parse pnpm-lock.yaml, uv.lock, and poetry.lock cleanly while skipping workspace links', () => {
      const pnpmLock = `lockfileVersion: '9.0'
importers:
  apps/web:
    dependencies:
      '@app/ui':
        specifier: workspace:*
        version: link:../../packages/ui
      react:
        specifier: ^19.0.0
        version: 19.3.1(react-dom@19.3.1)
packages:
  'axios@1.7.9':
    resolution: {integrity: sha512-abc==}
`;
      const pnpmDeps = parseDependencies(pnpmLock, 'pnpm-lock.yaml');
      expect(pnpmDeps.some(d => d.name === 'react' && d.version === '19.3.1')).toBe(true);
      expect(pnpmDeps.some(d => d.name === 'axios' && d.version === '1.7.9')).toBe(true);
      expect(pnpmDeps.some(d => d.name === '@app/ui')).toBe(false);

      const uvLock = `version = 1
[[package]]
name = "saas-api"
version = "0.1.0"
source = { editable = "apps/api" }

[[package]]
name = "fastapi"
version = "0.115.12"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pyjwt"
version = "2.15.1"
source = { registry = "https://pypi.org/simple" }
`;
      const uvDeps = parseDependencies(uvLock, 'uv.lock');
      expect(uvDeps.some(d => d.name === 'saas-api')).toBe(false);
      expect(uvDeps.find(d => d.name === 'fastapi')?.version).toBe('0.115.12');
      expect(uvDeps.find(d => d.name === 'pyjwt')?.version).toBe('2.15.1');

      const poetryLock = `[[package]]
name = "urllib3"
version = "2.2.3"
category = "main"
`;
      const poetryDeps = parseDependencies(poetryLock, 'poetry.lock');
      expect(poetryDeps).toEqual([{ name: 'urllib3', version: '2.2.3', ecosystem: 'PyPI', isDev: false }]);
    });

    it('should strictly resolve locked versions over manifest minimum semver ranges (sibling & monorepo parents)', () => {
      const root = mkdtempSync(join(tmpdir(), 'deepscan-locktest-'));
      try {
        // 1. npm sibling package-lock.json overrides package.json ^0.21.0 with 1.7.9
        const npmDir = join(root, 'npm-proj');
        mkdirSync(npmDir, { recursive: true });
        const pkgJsonContent = JSON.stringify({
          dependencies: { axios: '^0.21.0', '@app/ui': 'workspace:*' },
        });
        const npmLockContent = JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': { name: 'npm-proj' },
            'node_modules/axios': { version: '1.7.9' },
          },
        });
        writeFileSync(join(npmDir, 'package.json'), pkgJsonContent);
        writeFileSync(join(npmDir, 'package-lock.json'), npmLockContent);
        const npmDeps = parseDependencies(pkgJsonContent, join(npmDir, 'package.json'));
        expect(npmDeps.filter(d => d.name === 'axios').map(d => d.version)).toEqual(['1.7.9']);
        expect(npmDeps.some(d => d.name === '@app/ui')).toBe(false);

        // 2. pnpm monorepo parent pnpm-lock.yaml overrides apps/web/package.json ^19.0.0 with 19.3.1
        const feDir = join(root, 'frontend');
        const webDir = join(feDir, 'apps', 'web');
        mkdirSync(webDir, { recursive: true });
        const webPkgJson = JSON.stringify({ dependencies: { react: '^19.0.0' } });
        writeFileSync(join(webDir, 'package.json'), webPkgJson);
        writeFileSync(
          join(feDir, 'pnpm-lock.yaml'),
          "lockfileVersion: '9.0'\npackages:\n  'react@19.3.1':\n    resolution: {integrity: sha512-x}\n",
        );
        const webDeps = parseDependencies(webPkgJson, join(webDir, 'package.json'));
        expect(webDeps.filter(d => d.name === 'react').map(d => d.version)).toEqual(['19.3.1']);

        // 3. Python monorepo parent uv.lock overrides services/api/pyproject.toml minimum ranges
        const beDir = join(root, 'backend');
        const apiDir = join(beDir, 'services', 'api');
        mkdirSync(apiDir, { recursive: true });
        const pyproj = `[project]
dependencies = [
    "fastapi>=0.100.0",
    "sqlalchemy[asyncio]>=2.0.0,<3.0.0",
]
`;
        writeFileSync(join(apiDir, 'pyproject.toml'), pyproj);
        writeFileSync(
          join(beDir, 'uv.lock'),
          '[[package]]\nname = "fastapi"\nversion = "0.115.12"\n\n[[package]]\nname = "SQLAlchemy"\nversion = "2.0.38"\n',
        );
        const pyDeps = parseDependencies(pyproj, join(apiDir, 'pyproject.toml'));
        expect(pyDeps.find(d => d.name === 'fastapi')?.version).toBe('0.115.12');
        expect(pyDeps.some(d => d.version === '0.100.0')).toBe(false);
        expect(pyDeps.find(d => d.name.toLowerCase() === 'sqlalchemy')?.version).toBe('2.0.38');

        // 4. Rust Cargo.lock overrides Cargo.toml 4.0 strictly (never emit both 4.0 and 4.9.0)
        const rustDir = join(root, 'rust-proj');
        mkdirSync(rustDir, { recursive: true });
        const cargoToml = '[dependencies]\nactix-web = "4.0"\n';
        writeFileSync(join(rustDir, 'Cargo.toml'), cargoToml);
        writeFileSync(join(rustDir, 'Cargo.lock'), '[[package]]\nname = "actix-web"\nversion = "4.9.0"\n');
        const rustDeps = parseDependencies(cargoToml, join(rustDir, 'Cargo.toml'));
        expect(rustDeps.map(d => d.version)).toEqual(['4.9.0']);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    it('should skip manifest scanning in CVEScanner when covering lockfile is in discoveredLockFiles and clean PEP508 bounds', async () => {
      const root = mkdtempSync(join(tmpdir(), 'deepscan-cveskip-'));
      try {
        const pkgPath = join(root, 'package.json');
        const lockPath = join(root, 'package-lock.json');
        const pkgContent = JSON.stringify({ dependencies: { 'nonexistent-pkg-xyz-test': '^0.1.0' } });
        writeFileSync(pkgPath, pkgContent);
        writeFileSync(lockPath, JSON.stringify({ lockfileVersion: 3, packages: { '': {} } }));

        const scanner = new CVEScanner();
        await scanner.initialize(DEFAULT_CONFIG);
        const res = await scanner.scanFile({
          filePath: pkgPath,
          content: pkgContent,
          language: 'json',
          tree: null,
          parser: null,
          config: DEFAULT_CONFIG,
          rules: [],
          discoveredLockFiles: new Set([resolve(lockPath).toLowerCase()]),
        });
        expect(res).toEqual([]);

        const reqDeps = parseDependencies('uvicorn[standard]>=0.30.0,<0.35.0\nfastapi\n', 'requirements.txt');
        expect(reqDeps[0]).toMatchObject({ name: 'uvicorn', version: '0.30.0' });
        expect(reqDeps[1]).toMatchObject({ name: 'fastapi', version: '*' });
        expect(isValidResolvedVersion(reqDeps[1].version)).toBe(false);
        expect(isValidResolvedVersion('workspace:*')).toBe(false);
        expect(isValidResolvedVersion('1.2.3')).toBe(true);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    it('should not let an unrelated non-workspace parent lockfile override independent nested package.json manifests', () => {
      const root = mkdtempSync(join(tmpdir(), 'deepscan-nonws-'));
      try {
        const exampleAppDir = join(root, 'examples', 'app');
        mkdirSync(exampleAppDir, { recursive: true });
        writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'root-tool', version: '1.0.0' }));
        writeFileSync(
          join(root, 'package-lock.json'),
          JSON.stringify({
            lockfileVersion: 3,
            packages: {
              '': { name: 'root-tool' },
              'node_modules/chalk': { version: '5.3.0' },
            },
          }),
        );

        const appPkgContent = JSON.stringify({
          name: 'example-app',
          dependencies: { axios: '^0.21.1' },
        });
        const appPkgPath = join(exampleAppDir, 'package.json');
        writeFileSync(appPkgPath, appPkgContent);

        const appDeps = parseDependencies(appPkgContent, appPkgPath);
        expect(appDeps.some(d => d.name === 'axios' && d.version === '0.21.1')).toBe(true);
        expect(appDeps.some(d => d.name === 'chalk')).toBe(false);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });
  });

  describe('Round 11 P0-P2 Upgrades: Version, Baseline, Extra Lockfiles, IaC & Parallel AIValidator', () => {
    it('should read DEEPSCAN_VERSION matching package.json', () => {
      const pkg = JSON.parse(readFileSync(resolve(process.cwd(), 'package.json'), 'utf-8')) as { version: string };
      expect(DEEPSCAN_VERSION).toBe(pkg.version);
    });

    it('should save, load, and apply baselines (both baseline JSON and ScanResult JSON) and recalculate summaries', () => {
      const root = mkdtempSync(join(tmpdir(), 'deepscan-baseline-'));
      try {
        const baselinePath = join(root, 'baseline.json');
        const reportPath = join(root, 'prior-report.json');

        const fOld = {
          id: 'security-11111111',
          ruleId: 'SEC-INJ-001',
          scanner: 'security' as const,
          severity: 'critical' as const,
          confidence: 'high' as const,
          category: 'injection',
          title: 'Old SQLi',
          message: 'Old issue',
          location: { file: 'a.ts', startLine: 1, startColumn: 1, endLine: 1, endColumn: 1, snippet: 'sql' },
          metadata: { fingerprint: 'fp-old-001', tags: [] },
        };
        const fNew = {
          id: 'security-22222222',
          ruleId: 'SEC-XSS-001',
          scanner: 'security' as const,
          severity: 'high' as const,
          confidence: 'high' as const,
          category: 'xss',
          title: 'New XSS',
          message: 'New issue',
          location: { file: 'b.ts', startLine: 5, startColumn: 1, endLine: 5, endColumn: 1, snippet: 'xss' },
          metadata: { fingerprint: 'fp-new-002', tags: [] },
        };

        saveBaseline(baselinePath, [fOld]);
        const loadedFromBaseline = loadBaseline(baselinePath);
        expect(loadedFromBaseline.has('fp-old-001')).toBe(true);

        writeFileSync(reportPath, JSON.stringify({ findings: [fOld] }), 'utf-8');
        const loadedFromReport = loadBaseline(reportPath);
        expect(loadedFromReport.has('fp-old-001')).toBe(true);

        const mockResult = {
          version: DEEPSCAN_VERSION,
          target: root,
          findings: [fOld, fNew],
          summary: {
            totalFindings: 2,
            bySeverity: { critical: 1, high: 1, medium: 0, low: 0 },
            byScanner: { security: 2, quality: 0, cve: 0, ops: 0 },
            byCategory: { injection: 1, xss: 1 },
            filesScanned: 2,
            filesWithFindings: 2,
            scanDuration: 10,
            timestamp: new Date().toISOString(),
          },
          config: DEFAULT_CONFIG,
          generatedAt: new Date().toISOString(),
        };

        const { result: filtered, suppressedCount } = applyBaseline(mockResult, loadedFromBaseline);
        expect(suppressedCount).toBe(1);
        expect(filtered.findings).toHaveLength(1);
        expect(filtered.findings[0].metadata.fingerprint).toBe('fp-new-002');
        expect(filtered.summary.totalFindings).toBe(1);
        expect(filtered.summary.bySeverity).toEqual({ critical: 0, high: 1, medium: 0, low: 0 });
        expect(filtered.summary.byCategory).toEqual({ xss: 1 });
        expect(filtered.summary.filesWithFindings).toBe(1);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    it('should parse bun.lock, go.sum, and gradle.lockfile cleanly', () => {
      const bunLock = `{
  // Bun lockfile comment
  "lockfileVersion": 1,
  "packages": {
    "axios": ["axios@1.7.9", "", {}, "sha512-abc",],
    "@scope/pkg": ["@scope/pkg@2.1.0", "", {},],
  },
}`;
      const bunDeps = parseDependencies(bunLock, 'bun.lock');
      expect(bunDeps).toEqual([
        { name: 'axios', version: '1.7.9', ecosystem: 'npm' },
        { name: '@scope/pkg', version: '2.1.0', ecosystem: 'npm' },
      ]);

      const goSum = `github.com/gin-gonic/gin v1.9.1 h1:abc=
github.com/gin-gonic/gin v1.9.1/go.mod h1:def=
golang.org/x/net v0.25.0 h1:xyz=
`;
      const goDeps = parseDependencies(goSum, 'go.sum');
      expect(goDeps.map(d => `${d.name}@${d.version}`)).toEqual([
        'github.com/gin-gonic/gin@v1.9.1',
        'golang.org/x/net@v0.25.0',
      ]);

      const gradleLock = `# Gradle lockfile
com.squareup.okhttp3:okhttp:4.12.0=compileClasspath,runtimeClasspath
empty=annotationProcessor
`;
      const gradleDeps = parseDependencies(gradleLock, 'gradle.lockfile');
      expect(gradleDeps).toEqual([
        { name: 'com.squareup.okhttp3:okhttp', version: '4.12.0', ecosystem: 'Maven', lineNumber: 2 },
      ]);
    });

    it('should detect Dockerfile and Compose security issues while passing hardened manifests', () => {
      const badDockerfile = `FROM node:22-alpine
ENV DB_PASSWORD=myRealProdSecret99
ADD https://example.com/install.sh /tmp/install.sh
RUN curl -fsSL https://example.com/setup.sh | sh
CMD ["node", "server.js"]
`;
      const badDfFindings = analyzeIaC({
        content: badDockerfile,
        filePath: 'Dockerfile',
        language: 'dockerfile',
        rules: [],
      });
      const rulesFound = badDfFindings.map(f => f.ruleId);
      expect(rulesFound).toContain('SEC-IAC-001');
      expect(rulesFound).toContain('SEC-IAC-002');
      expect(rulesFound).toContain('SEC-IAC-003');
      expect(rulesFound).toContain('SEC-IAC-005');

      const goodDockerfile = `FROM node:22-alpine
WORKDIR /app
COPY dist ./dist
USER node
CMD ["node", "dist/index.js"]
`;
      const goodDfFindings = analyzeIaC({
        content: goodDockerfile,
        filePath: 'Dockerfile',
        language: 'dockerfile',
        rules: [],
      });
      expect(goodDfFindings).toHaveLength(0);

      const badCompose = `services:
  runner:
    image: alpine
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
`;
      const badComposeFindings = analyzeIaC({
        content: badCompose,
        filePath: 'docker-compose.yml',
        language: 'yaml',
        rules: [],
      });
      expect(badComposeFindings.filter(f => f.ruleId === 'SEC-IAC-004')).toHaveLength(2);

      const safeCompose = `services:
  api:
    image: nginx:alpine
    ports:
      - "8080:80"
`;
      expect(analyzeIaC({ content: safeCompose, filePath: 'docker-compose.yml', language: 'yaml', rules: [] })).toHaveLength(0);
    });

    it('should validate findings concurrently in AIValidator preserving order', async () => {
      const origFetch = globalThis.fetch;
      globalThis.fetch = vi.fn().mockImplementation(async () => ({
        ok: true,
        json: async () => ({
          choices: [{ message: { content: JSON.stringify({ isValid: true, explanation: 'Verified TP', confidence: 0.9 }) } }],
        }),
      })) as unknown as typeof fetch;

      try {
        const validator = new AIValidator({
          enabled: true,
          provider: 'openai',
          apiKey: 'test-key-123',
          maxFindings: 10,
          temperature: 0.1,
        });
        expect(validator.isAvailable()).toBe(true);

        const items = [1, 2, 3, 4, 5].map(n => ({
          id: `f-${n}`,
          ruleId: 'SEC-INJ-001',
          scanner: 'security' as const,
          severity: 'high' as const,
          confidence: 'high' as const,
          category: 'injection',
          title: `Finding ${n}`,
          message: `Msg ${n}`,
          location: { file: 'a.ts', startLine: n, startColumn: 1, endLine: n, endColumn: 1, snippet: 'x' },
          metadata: { fingerprint: `fp-${n}`, tags: [] },
        }));

        const validated = await validator.validateFindings(items);
        expect(validated.map(v => v.id)).toEqual(['f-1', 'f-2', 'f-3', 'f-4', 'f-5']);
        expect(validated.every(v => v.aiValidation?.isValid === true)).toBe(true);
      } finally {
        globalThis.fetch = origFetch;
      }
    });
  });

  describe('Round 9 Real-World VibeOwl False Positive Elimination', () => {
    it('should not flag typeof password === "string" validation checks (SEC-AUTH-001) while flagging hardcoded password comparisons', () => {
      const safeRoute = `
export async function POST(req: Request) {
  const body = await req.json();
  const password = typeof body.password === "string" ? body.password : "";
  const inputType = field.type === "password";
  return { ok: Boolean(password), inputType };
}
`;
      const safeFindings = analyzeAuth({
        content: safeRoute,
        filePath: 'app/api/auth/login/route.ts',
        language: 'typescript',
        rules: [],
      });
      expect(safeFindings.filter(f => f.ruleId === 'SEC-AUTH-001')).toHaveLength(0);

      const unsafeRoute = `
function verifyAdmin(password: string) {
  if (password === "admin123") return true;
  return false;
}
`;
      const unsafeFindings = analyzeAuth({
        content: unsafeRoute,
        filePath: 'app/api/auth/login/route.ts',
        language: 'typescript',
        rules: [],
      });
      expect(unsafeFindings.some(f => f.ruleId === 'SEC-AUTH-001')).toBe(true);
    });

    it('should not flag /tmp/ paths in Dockerfiles (SEC-FILE-003) while still flagging runtime /tmp writes in app code', () => {
      const dockerfile = `FROM python:3.11-slim
RUN mkdir -p /tmp/gl-raw && chmod 755 /tmp/gl-raw
WORKDIR /app
`;
      const dockerFindings = analyzeFileOps({
        content: dockerfile,
        filePath: 'services/scanner-worker/Dockerfile',
        language: 'dockerfile',
        rules: [],
      });
      expect(dockerFindings.filter(f => f.ruleId === 'SEC-FILE-003')).toHaveLength(0);

      const runtimeCode = `import fs from 'node:fs';
export function dump(data: string) {
  fs.writeFileSync('/tmp/dump.json', data);
}
`;
      const runtimeFindings = analyzeFileOps({
        content: runtimeCode,
        filePath: 'src/app.ts',
        language: 'typescript',
        rules: [],
      });
      expect(runtimeFindings.some(f => f.ruleId === 'SEC-FILE-003')).toBe(true);
    });

    it('should not flag dev-only demo login credentials gated by ENABLE_DEV_LOGIN while still flagging real DB passwords', () => {
      const devView = `
export function LoginView() {
  const showDevLogin = import.meta.env.VITE_ENABLE_DEV_LOGIN === 'true';
  return showDevLogin ? <button onClick={() => fillDemo('admin@local', 'Password123!')}>Demo</button> : null;
}
`;
      const devAuth = `
export function getDevCredentials() {
  if (process.env.ENABLE_DEV_LOGIN !== 'true') return null;
  const password = "Password123!";
  return { email: 'dev@example.com', password };
}
`;
      expect(analyzeSecrets({ content: devView, filePath: 'src/views/LoginView.tsx', language: 'typescript', rules: [] })).toHaveLength(0);
      expect(analyzeSecrets({ content: devAuth, filePath: 'src/lib/auth.ts', language: 'typescript', rules: [] })).toHaveLength(0);

      const realDb = `const dbConfig = { host: 'db.prod', user: 'app', password: 'SuperSecretPassword123!' };`;
      const realFindings = analyzeSecrets({ content: realDb, filePath: 'src/config/db.ts', language: 'typescript', rules: [] });
      expect(realFindings.some(f => f.ruleId === 'SEC-SEC-001')).toBe(true);
    });

    it('should skip code unit test files (shared.test.ts, test_scanner.py) in ScanPipeline while scanning production source files', async () => {
      const tmpDir = mkdtempSync(join(tmpdir(), 'deepscan-test-skip-'));
      try {
        mkdirSync(join(tmpDir, 'src'), { recursive: true });
        mkdirSync(join(tmpDir, 'tests'), { recursive: true });

        writeFileSync(
          join(tmpDir, 'tests', 'shared.test.ts'),
          `const mockKey = "sk_live_test1234567890abcdef";\nconst p = typeof body.password === "string" ? body.password : "";\n`,
          'utf-8',
        );
        writeFileSync(
          join(tmpDir, 'tests', 'test_scanner.py'),
          `import requests\ndef test_ssrf():\n    url = request.args.get("url")\n    return requests.get(url)\n`,
          'utf-8',
        );
        writeFileSync(
          join(tmpDir, 'src', 'app.ts'),
          `import { exec } from 'node:child_process';\nexport function ping(req: any) { return exec('ping -c 1 ' + req.query.host); }\n`,
          'utf-8',
        );

        const cfg = DeepScanConfigSchema.parse({
          cache: false,
          scanners: {
            security: { enabled: true, severity: ['critical', 'high', 'medium', 'low'] },
            ops: { enabled: true, severity: ['critical', 'high', 'medium', 'low'] },
            quality: { enabled: false },
            cve: { enabled: false },
          },
        });

        const pipeline = new ScanPipeline(cfg);
        pipeline.addScanner(new SecurityScanner());
        const result = await pipeline.run({ config: cfg, targetPath: tmpDir });

        expect(result.findings.some(f => f.location.file.includes('shared.test.ts'))).toBe(false);
        expect(result.findings.some(f => f.location.file.includes('test_scanner.py'))).toBe(false);
        expect(result.findings.some(f => f.location.file.includes('app.ts'))).toBe(true);
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  describe('Round 12 Corpus Audit Systemic FP Elimination', () => {
    it('should skip Qt XML .ts translation files in ScanPipeline', async () => {
      const tmpDir = mkdtempSync(join(tmpdir(), 'deepscan-qt-ts-'));
      try {
        mkdirSync(join(tmpDir, 'translations'), { recursive: true });
        writeFileSync(
          join(tmpDir, 'translations', 'subsurface_bg_BG.ts'),
          `<?xml version="1.0" encoding="utf-8"?>\n<!DOCTYPE TS>\n<TS version="2.1">\n<context>\n  <location filename="../profile-widget/diveeventitem.cpp" line="144"/>\n</context>\n</TS>\n`,
          'utf-8',
        );

        const cfg = DeepScanConfigSchema.parse({
          cache: false,
          scanners: {
            security: { enabled: true, severity: ['critical', 'high', 'medium', 'low'] },
            ops: { enabled: true, severity: ['critical', 'high', 'medium', 'low'] },
            quality: { enabled: false },
            cve: { enabled: false },
          },
        });
        const pipeline = new ScanPipeline(cfg);
        pipeline.addScanner(new SecurityScanner());
        const result = await pipeline.run({ config: cfg, targetPath: tmpDir });
        expect(result.findings).toHaveLength(0);
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    it('should not flag XML location ../ paths in SEC-FILE-001', () => {
      const xmlLine = `<location filename="../profile-widget/diveeventitem.cpp" line="144"/>`;
      expect(analyzeFileOps({ content: xmlLine, filePath: 'subsurface_bg_BG.ts', language: 'typescript', rules: [] })).toHaveLength(0);
    });

    it('should skip Handlebars triple-stash rule on Python f-strings while flagging real Handlebars HTML', () => {
      const pyFstring = `description = f"Swap path placeholder {{{obj}}} with another id."`;
      expect(analyzeXSS({ content: pyFstring, filePath: 'planner/deterministic.py', language: 'python', rules: [] })).toHaveLength(0);

      const hbs = `<div class="bio">{{{ userInput }}}</div>`;
      expect(analyzeXSS({ content: hbs, filePath: 'views/profile.hbs', language: 'html', rules: [] }).some(f => f.ruleId === 'SEC-XSS-001')).toBe(true);
    });

    it('should not run duplicate built-in security/* YAML regexes on string literals and still flag res.cookie httpOnly: false via SEC-AUTH-003', async () => {
      const engine = new RuleEngine();
      engine.loadBuiltInRules();
      const scanner = new SecurityScanner();
      await scanner.initialize(DEFAULT_CONFIG);

      const trackerSnippet = `
export function checkSink(sinkCall: string, line: string) {
  if (sinkCall === 'eval' || sinkCall.startsWith('eval(')) {
    return /\\beval\\s*\\(/.test(line);
  }
  return false;
}
`;
      const trackerFindings = await scanner.scanFile({
        filePath: 'src/core/taint-tracker.ts',
        content: trackerSnippet,
        language: 'typescript',
        rules: engine.getRulesForLanguage('typescript'),
      });
      expect(trackerFindings.some(f => f.ruleId === 'security/code-injection')).toBe(false);

      const cookieCode = `res.cookie('auth_token', token, { httpOnly: false });`;
      const cookieFindings = analyzeAuth({
        filePath: 'controllers/authController.js',
        content: cookieCode,
        language: 'javascript',
        rules: [],
      });
      expect(cookieFindings.some(f => f.ruleId === 'SEC-AUTH-003')).toBe(true);
    });
  });

  describe('Round 12: 30-Large-Repo Benchmark FP Elimination & Missed-Issue Coverage', () => {
    it('should eliminate production False Positives across XSS, SSRF, OOM, DB-Ops, Perf, Secrets, FileOps, and Injection', () => {
      // 1. Python __repr__ '<LazySettings ...>' & Django mark_safe safe helpers
      const djangoCode = `
class LazySettings:
    def __repr__(self):
        return '<LazySettings "%(settings_module)s">' % {"settings_module": self._wrapped}
def render_errors(field):
    return mark_safe(field.errors.as_ul())
`;
      expect(analyzeXSS({ content: djangoCode, filePath: 'django/conf/__init__.py', language: 'python', rules: [] })).toHaveLength(0);

      // 2. React <style dangerouslySetInnerHTML> without request input & location.href inside new URL()
      const tsxSafe = `
import React from 'react';
export function ChartStyle() {
  return <style dangerouslySetInnerHTML={{ __html: '.a { color: red; }' }} />;
}
export function checkLink(a) {
  const url = new URL(a.getAttribute('href'), window.location.href);
  return url.pathname;
}
`;
      expect(analyzeXSS({ content: tsxSafe, filePath: 'components/chart.tsx', language: 'typescript', rules: [] })).toHaveLength(0);

      // 3. Bun.serve / Worker fetch(request) method declarations & notification proxy axios helper
      const ssrSafe = `
export default {
  async fetch(request: Request) {
    return new Response('ok');
  }
};
async function sendNotice(notification) {
  const url = new URL(notification.endpoint);
  await axios.post(url, { text: 'hello' }, this.getAxiosConfigWithProxy({}));
}
`;
      expect(analyzeAPISec({ content: ssrSafe, filePath: 'server/worker.ts', language: 'typescript', rules: [] })).toHaveLength(0);

      // 4. OPS-OOM-001: destructured Array.find, system catalogs, bounded per-user Prisma models
      const oomSafe = `
const found = GROUPED_DOMAINS.find(({ domain }) => domain === label);
const teams = await prisma.client.teamUser.findMany({ where: { userId } });
const tables = await db.query('SELECT * FROM information_schema.tables');
`;
      expect(analyzeOomMemory({ content: oomSafe, filePath: 'src/lib/auth.ts', language: 'typescript', rules: [] })).toHaveLength(0);

      // 5. OPS-DB-003: Laravel standalone SQL grammar return & OPS-PERF-001 retry loop
      const laravelGrammar = `<?php
class Grammar {
  public function compileLock($value) {
    return $value ? 'for update' : 'lock in share mode';
  }
}`;
      expect(analyzeDbOps({ content: laravelGrammar, filePath: 'src/Grammar.php', language: 'php', rules: [] })).toHaveLength(0);

      const retryLoop = `
for (let attempt = 0; attempt < 3; attempt++) {
  await fetch('https://example.com/health');
}`;
      expect(analyzeOpsPerformance({ content: retryLoop, filePath: 'src/tracker.ts', language: 'typescript', rules: [] })).toHaveLength(0);

      // 6. Secrets: i18n keys & schema type enums & test certs
      const i18nAndConstants = `
export const messages = { password: 'label.password', newPassword: 'label.new-password' };
const FieldTypePassword = "password";
const MFAMethodPassword = "password";
`;
      expect(analyzeSecrets({ content: i18nAndConstants, filePath: 'src/messages.ts', language: 'typescript', rules: [] })).toHaveLength(0);

      const testPem = [
        '-----BEGIN PRIVATE KEY-----',
        'MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCtestfixturekey12345',
        '-----END PRIVATE KEY-----',
      ].join('\n');
      expect(analyzeSecrets({ content: testPem, filePath: 'integration/tls/privkey.pem', language: 'config', rules: [] })).toHaveLength(0);

      // 7. PHP Redis eval(), Java ObjectInputFilter readObject(), ./tmp/ and tempnam()+chmod()
      const phpRedis = `<?php
class RedisConn {
  public function release($key, $id) {
    return $this->redis->eval($this->script(), 1, $key, $id);
  }
}`;
      expect(analyzeInjection({ content: phpRedis, filePath: 'src/RedisConn.php', language: 'php', rules: [] })).toHaveLength(0);

      const javaFiltered = `
import java.io.*;
class CacheLoader {
  Object load(ObjectInputStream ois) throws Exception {
    ois.setObjectInputFilter(info -> ObjectInputFilter.Status.ALLOWED);
    return ois.readObject();
  }
}`;
      expect(analyzeInjection({ content: javaFiltered, filePath: 'src/CacheLoader.java', language: 'java', rules: [] })).toHaveLength(0);

      const tempSafe = `<?php
$tmp = tempnam(dirname($path), basename($path));
@chmod($tmp, 0644);
`;
      expect(analyzeFileOps({ content: tempSafe, filePath: 'src/Filesystem.php', language: 'php', rules: [] })).toHaveLength(0);
      expect(analyzeFileOps({ content: `const dist = "./tmp/dist.tar.gz";`, filePath: 'extra/release.mjs', language: 'javascript', rules: [] })).toHaveLength(0);
    });

    it('should detect newly added Missed-Issue patterns while keeping their safe equivalents clean', () => {
      // 1. Node.js vm.runInContext RCE (Juice Shop b2bOrder.ts)
      const vulnVm = `
export function b2b(req, res) {
  const orderLinesData = req.body.orderLinesData;
  vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 });
}`;
      expect(analyzeInjection({ content: vulnVm, filePath: 'routes/b2bOrder.ts', language: 'typescript', rules: [] }).some(f => f.ruleId === 'SEC-INJ-003')).toBe(true);

      // 2. MongoDB NoSQL Injection (Juice Shop updateProductReviews.ts)
      const vulnNoSql = `
db.reviewsCollection.update({ _id: req.body.id }, { $set: { message: req.body.message } });
`;
      expect(analyzeInjection({ content: vulnNoSql, filePath: 'routes/updateReviews.ts', language: 'typescript', rules: [] }).some(f => f.ruleId === 'SEC-INJ-007')).toBe(true);
      const safeNoSql = `
db.reviewsCollection.update({ _id: String(req.body.id) }, { $set: { message: String(req.body.message) } });
`;
      expect(analyzeInjection({ content: safeNoSql, filePath: 'routes/updateReviewsSafe.ts', language: 'typescript', rules: [] }).some(f => f.ruleId === 'SEC-INJ-007')).toBe(false);

      // 3. Open Redirect (PHP header & Express local alias)
      const phpRedir = `<?php header("location: " . $_GET['redirect']); ?>`;
      expect(analyzeAPISec({ content: phpRedir, filePath: 'redirect.php', language: 'php', rules: [] }).some(f => f.ruleId === 'SEC-API-003')).toBe(true);

      const expressRedirVuln = `
export function go(req, res) {
  const toUrl = req.query.to;
  res.redirect(toUrl);
}`;
      expect(analyzeAPISec({ content: expressRedirVuln, filePath: 'routes/redirect.ts', language: 'typescript', rules: [] }).some(f => f.ruleId === 'SEC-API-003')).toBe(true);
      const expressRedirSafe = `
export function go(req, res) {
  const toUrl = req.query.to;
  if (toUrl.startsWith('/')) {
    res.redirect(toUrl);
  }
}`;
      expect(analyzeAPISec({ content: expressRedirSafe, filePath: 'routes/redirectSafe.ts', language: 'typescript', rules: [] }).some(f => f.ruleId === 'SEC-API-003')).toBe(false);

      // 4. PHP LFI without parens, Express res.sendFile(path.resolve), Go Path Traversal
      const phpLfi = `<?php
$file = $_GET['page'];
include $file;
?>`;
      expect(analyzeFileOps({ content: phpLfi, filePath: 'vulnerabilities/fi/low.php', language: 'php', rules: [] }).some(f => f.ruleId === 'SEC-FILE-001')).toBe(true);
      const phpLfiSafe = `<?php
$file = basename($_GET['page']);
include $file;
?>`;
      expect(analyzeFileOps({ content: phpLfiSafe, filePath: 'vulnerabilities/fi/safe.php', language: 'php', rules: [] }).some(f => f.ruleId === 'SEC-FILE-001')).toBe(false);

      const sendFileVuln = `
export function servePublic(req, res) {
  const file = req.params.file;
  res.sendFile(path.resolve('ftp/', file));
}`;
      expect(analyzeFileOps({ content: sendFileVuln, filePath: 'routes/fileServer.ts', language: 'typescript', rules: [] }).some(f => f.ruleId === 'SEC-FILE-001')).toBe(true);
      const sendFileSafe = `
export function servePublic(req, res) {
  const safePath = path.resolve('ftp/', req.params.file);
  if (safePath.startsWith(BASE_DIR)) res.sendFile(safePath);
}`;
      expect(analyzeFileOps({ content: sendFileSafe, filePath: 'routes/fileServerSafe.ts', language: 'typescript', rules: [] }).some(f => f.ruleId === 'SEC-FILE-001')).toBe(false);

      const goPathVuln = `package main
import ("net/http"; "os")
func read(payload string) { os.ReadFile(payload) }`;
      expect(analyzeFileOps({ content: goPathVuln, filePath: 'internal/pathtraversal.go', language: 'go', rules: [] }).some(f => f.ruleId === 'SEC-FILE-001')).toBe(true);

      // 5. PHP reflected XSS concatenated into $html
      const phpXssVuln = `<?php $html .= '<pre>Hello ' . $_GET['name'] . '</pre>'; ?>`;
      expect(analyzeXSS({ content: phpXssVuln, filePath: 'xss.php', language: 'php', rules: [] }).some(f => f.ruleId === 'SEC-XSS-001')).toBe(true);
      const phpXssSafe = `<?php $html .= '<pre>Hello ' . htmlspecialchars($_GET['name']) . '</pre>'; ?>`;
      expect(analyzeXSS({ content: phpXssSafe, filePath: 'xssSafe.php', language: 'php', rules: [] })).toHaveLength(0);
    });
  });
});
