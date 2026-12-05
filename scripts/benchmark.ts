import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { execSync } from 'node:child_process';
import { loadConfig } from '../src/config/loader.js';
import { ScanPipeline } from '../src/core/pipeline.js';
import { SecurityScanner } from '../src/scanners/security/index.js';
import { QualityScanner } from '../src/scanners/quality/index.js';
import { CVEScanner } from '../src/scanners/cve/index.js';

export interface BenchmarkRepoSpec {
  id: string;
  language: string;
  repo: string;
  url: string;
  tier?: 'Vulnerable Benchmark' | 'Real-World App' | 'Production Framework/Lib';
}

export const BENCHMARK_REPOS: BenchmarkRepoSpec[] = [
  // 1. JavaScript (3 repos)
  { id: 'js-nodegoat', language: 'JavaScript', repo: 'OWASP/NodeGoat', url: 'https://github.com/OWASP/NodeGoat.git', tier: 'Vulnerable Benchmark' },
  { id: 'js-dvna', language: 'JavaScript', repo: 'appsecco/dvna', url: 'https://github.com/appsecco/dvna.git', tier: 'Vulnerable Benchmark' },
  { id: 'js-express', language: 'JavaScript', repo: 'expressjs/express', url: 'https://github.com/expressjs/express.git', tier: 'Production Framework/Lib' },

  // 2. TypeScript (3 repos)
  { id: 'ts-bulletproof', language: 'TypeScript', repo: 'alan2207/bulletproof-react', url: 'https://github.com/alan2207/bulletproof-react.git', tier: 'Real-World App' },
  { id: 'ts-nestjs-realworld', language: 'TypeScript', repo: 'lujakob/nestjs-realworld-example-app', url: 'https://github.com/lujakob/nestjs-realworld-example-app.git', tier: 'Real-World App' },
  { id: 'ts-zod', language: 'TypeScript', repo: 'colinhacks/zod', url: 'https://github.com/colinhacks/zod.git', tier: 'Production Framework/Lib' },

  // 3. Python (3 repos)
  { id: 'py-pygoat', language: 'Python', repo: 'adeyosemanputra/pygoat', url: 'https://github.com/adeyosemanputra/pygoat.git', tier: 'Vulnerable Benchmark' },
  { id: 'py-vulpy', language: 'Python', repo: 'fportantier/vulpy', url: 'https://github.com/fportantier/vulpy.git', tier: 'Vulnerable Benchmark' },
  { id: 'py-flask', language: 'Python', repo: 'pallets/flask', url: 'https://github.com/pallets/flask.git', tier: 'Production Framework/Lib' },

  // 4. Java (3 repos)
  { id: 'java-webgoat', language: 'Java', repo: 'WebGoat/WebGoat', url: 'https://github.com/WebGoat/WebGoat.git', tier: 'Vulnerable Benchmark' },
  { id: 'java-vulnerableapp', language: 'Java', repo: 'SasanLabs/VulnerableApp', url: 'https://github.com/SasanLabs/VulnerableApp.git', tier: 'Vulnerable Benchmark' },
  { id: 'java-petclinic', language: 'Java', repo: 'spring-projects/spring-petclinic', url: 'https://github.com/spring-projects/spring-petclinic.git', tier: 'Real-World App' },

  // 5. Go (3 repos)
  { id: 'go-testbench', language: 'Go', repo: 'Contrast-Security-OSS/go-test-bench', url: 'https://github.com/Contrast-Security-OSS/go-test-bench.git', tier: 'Vulnerable Benchmark' },
  { id: 'go-gin', language: 'Go', repo: 'gin-gonic/gin', url: 'https://github.com/gin-gonic/gin.git', tier: 'Production Framework/Lib' },
  { id: 'go-echo', language: 'Go', repo: 'labstack/echo', url: 'https://github.com/labstack/echo.git', tier: 'Production Framework/Lib' },

  // 6. PHP (3 repos)
  { id: 'php-dvwa', language: 'PHP', repo: 'digininja/DVWA', url: 'https://github.com/digininja/DVWA.git', tier: 'Vulnerable Benchmark' },
  { id: 'php-xvwa', language: 'PHP', repo: 's4n7h0/xvwa', url: 'https://github.com/s4n7h0/xvwa.git', tier: 'Vulnerable Benchmark' },
  { id: 'php-slim', language: 'PHP', repo: 'slimphp/Slim', url: 'https://github.com/slimphp/Slim.git', tier: 'Production Framework/Lib' },

  // 7. Ruby (3 repos)
  { id: 'rb-railsgoat', language: 'Ruby', repo: 'OWASP/railsgoat', url: 'https://github.com/OWASP/railsgoat.git', tier: 'Vulnerable Benchmark' },
  { id: 'rb-sinatra', language: 'Ruby', repo: 'sinatra/sinatra', url: 'https://github.com/sinatra/sinatra.git', tier: 'Production Framework/Lib' },
  { id: 'rb-clearance', language: 'Ruby', repo: 'thoughtbot/clearance', url: 'https://github.com/thoughtbot/clearance.git', tier: 'Production Framework/Lib' },

  // 8. Rust (3 repos)
  { id: 'rs-actix', language: 'Rust', repo: 'actix/examples', url: 'https://github.com/actix/examples.git', tier: 'Real-World App' },
  { id: 'rs-axum', language: 'Rust', repo: 'tokio-rs/axum', url: 'https://github.com/tokio-rs/axum.git', tier: 'Production Framework/Lib' },
  { id: 'rs-ripgrep', language: 'Rust', repo: 'BurntSushi/ripgrep', url: 'https://github.com/BurntSushi/ripgrep.git', tier: 'Production Framework/Lib' },

  // 9. C (3 repos)
  { id: 'c-hiredis', language: 'C', repo: 'redis/hiredis', url: 'https://github.com/redis/hiredis.git', tier: 'Production Framework/Lib' },
  { id: 'c-libyaml', language: 'C', repo: 'yaml/libyaml', url: 'https://github.com/yaml/libyaml.git', tier: 'Production Framework/Lib' },
  { id: 'c-mongoose', language: 'C', repo: 'cesanta/mongoose', url: 'https://github.com/cesanta/mongoose.git', tier: 'Production Framework/Lib' },

  // 10. C++ (3 repos)
  { id: 'cpp-fmt', language: 'C++', repo: 'fmtlib/fmt', url: 'https://github.com/fmtlib/fmt.git', tier: 'Production Framework/Lib' },
  { id: 'cpp-spdlog', language: 'C++', repo: 'gabime/spdlog', url: 'https://github.com/gabime/spdlog.git', tier: 'Production Framework/Lib' },
  { id: 'cpp-httplib', language: 'C++', repo: 'yhirose/cpp-httplib', url: 'https://github.com/yhirose/cpp-httplib.git', tier: 'Production Framework/Lib' },

  // 11. C# (3 repos)
  { id: 'cs-eshop', language: 'C#', repo: 'dotnet-architecture/eShopOnWeb', url: 'https://github.com/dotnet-architecture/eShopOnWeb.git', tier: 'Real-World App' },
  { id: 'cs-webgoat-net', language: 'C#', repo: 'jerryhoff/WebGoat.NET', url: 'https://github.com/jerryhoff/WebGoat.NET.git', tier: 'Vulnerable Benchmark' },
  { id: 'cs-dapper', language: 'C#', repo: 'DapperLib/Dapper', url: 'https://github.com/DapperLib/Dapper.git', tier: 'Production Framework/Lib' },

  // 12. Kotlin (3 repos)
  { id: 'kt-ktor', language: 'Kotlin', repo: 'ktorio/ktor-samples', url: 'https://github.com/ktorio/ktor-samples.git', tier: 'Real-World App' },
  { id: 'kt-koin', language: 'Kotlin', repo: 'InsertKoinIO/koin', url: 'https://github.com/InsertKoinIO/koin.git', tier: 'Production Framework/Lib' },
  { id: 'kt-okhttp', language: 'Kotlin', repo: 'square/okhttp', url: 'https://github.com/square/okhttp.git', tier: 'Production Framework/Lib' },

  // 13. Swift (3 repos)
  { id: 'swift-vapor', language: 'Swift', repo: 'vapor/vapor', url: 'https://github.com/vapor/vapor.git', tier: 'Production Framework/Lib' },
  { id: 'swift-alamofire', language: 'Swift', repo: 'Alamofire/Alamofire', url: 'https://github.com/Alamofire/Alamofire.git', tier: 'Production Framework/Lib' },
  { id: 'swift-crypto', language: 'Swift', repo: 'apple/swift-crypto', url: 'https://github.com/apple/swift-crypto.git', tier: 'Production Framework/Lib' },
];

interface DeepScanMetrics {
  filesScanned: number;
  timeMs: number;
  sast: number;
  secrets: number;
  cve: number;
  quality: number;
  byRule: Record<string, number>;
}

interface ExternalBaseline {
  semgrepSast: number;
  semgrepSecrets: number;
  trivyCve: number;
  trivySecrets: number;
  gitleaksSecrets: number;
  sonarStatus: string;
}

/** Reference baselines from Docker multi-tool benchmark across the 39 repositories (3 per language) */
const DOCKER_TOOL_BASELINES: Record<string, ExternalBaseline> = {
  'js-nodegoat': { semgrepSast: 28, semgrepSecrets: 4, trivyCve: 93, trivySecrets: 1, gitleaksSecrets: 3, sonarStatus: '17 Vuln / 13 Hotspots' },
  'js-dvna': { semgrepSast: 20, semgrepSecrets: 0, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: 'Scanned' },
  'js-express': { semgrepSast: 43, semgrepSecrets: 0, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: 'Scanned' },
  'ts-bulletproof': { semgrepSast: 5, semgrepSecrets: 0, trivyCve: 312, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: '0 Vuln / 2 Hotspots' },
  'ts-nestjs-realworld': { semgrepSast: 0, semgrepSecrets: 0, trivyCve: 354, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: 'Scanned' },
  'ts-zod': { semgrepSast: 40, semgrepSecrets: 1, trivyCve: 32, trivySecrets: 1, gitleaksSecrets: 3, sonarStatus: 'Scanned' },
  'py-pygoat': { semgrepSast: 164, semgrepSecrets: 2, trivyCve: 568, trivySecrets: 4, gitleaksSecrets: 10, sonarStatus: '59 Vuln / 151 Hotspots' },
  'py-vulpy': { semgrepSast: 45, semgrepSecrets: 0, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 1, sonarStatus: 'Scanned' },
  'py-flask': { semgrepSast: 16, semgrepSecrets: 0, trivyCve: 15, trivySecrets: 0, gitleaksSecrets: 6, sonarStatus: 'Scanned' },
  'java-webgoat': { semgrepSast: 196, semgrepSecrets: 13, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 24, sonarStatus: 'FAILED (Needs .class)' },
  'java-vulnerableapp': { semgrepSast: 48, semgrepSecrets: 16, trivyCve: 0, trivySecrets: 13, gitleaksSecrets: 16, sonarStatus: 'FAILED (Needs .class)' },
  'java-petclinic': { semgrepSast: 4, semgrepSecrets: 0, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: 'FAILED (Needs .class)' },
  'go-testbench': { semgrepSast: 21, semgrepSecrets: 0, trivyCve: 64, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: '11 Vuln / 1 Hotspot' },
  'go-gin': { semgrepSast: 20, semgrepSecrets: 1, trivyCve: 8, trivySecrets: 0, gitleaksSecrets: 4, sonarStatus: 'Scanned' },
  'go-echo': { semgrepSast: 3, semgrepSecrets: 1, trivyCve: 8, trivySecrets: 1, gitleaksSecrets: 2, sonarStatus: 'Scanned' },
  'php-dvwa': { semgrepSast: 71, semgrepSecrets: 0, trivyCve: 1, trivySecrets: 0, gitleaksSecrets: 1, sonarStatus: '78 Vuln / 85 Hotspots' },
  'php-xvwa': { semgrepSast: 19, semgrepSecrets: 0, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: 'Scanned' },
  'php-slim': { semgrepSast: 0, semgrepSecrets: 0, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: 'Scanned' },
  'rb-railsgoat': { semgrepSast: 41, semgrepSecrets: 1, trivyCve: 116, trivySecrets: 0, gitleaksSecrets: 1, sonarStatus: '9 Vuln / 25 Hotspots' },
  'rb-sinatra': { semgrepSast: 5, semgrepSecrets: 1, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 1, sonarStatus: 'Scanned' },
  'rb-clearance': { semgrepSast: 14, semgrepSecrets: 0, trivyCve: 72, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: 'Scanned' },
  'rs-actix': { semgrepSast: 10, semgrepSecrets: 6, trivyCve: 6, trivySecrets: 7, gitleaksSecrets: 7, sonarStatus: 'UNSUPPORTED' },
  'rs-axum': { semgrepSast: 2, semgrepSecrets: 7, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 9, sonarStatus: 'UNSUPPORTED' },
  'rs-ripgrep': { semgrepSast: 2, semgrepSecrets: 0, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: 'UNSUPPORTED' },
  'c-hiredis': { semgrepSast: 0, semgrepSecrets: 0, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: 'PAYWALL (Dev Edition)' },
  'c-libyaml': { semgrepSast: 0, semgrepSecrets: 0, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: 'PAYWALL (Dev Edition)' },
  'c-mongoose': { semgrepSast: 29, semgrepSecrets: 2, trivyCve: 0, trivySecrets: 2, gitleaksSecrets: 44, sonarStatus: 'PAYWALL (Dev Edition)' },
  'cpp-fmt': { semgrepSast: 5, semgrepSecrets: 0, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: 'PAYWALL (Dev Edition)' },
  'cpp-spdlog': { semgrepSast: 0, semgrepSecrets: 0, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: 'PAYWALL (Dev Edition)' },
  'cpp-httplib': { semgrepSast: 14, semgrepSecrets: 0, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 11, sonarStatus: 'PAYWALL (Dev Edition)' },
  'cs-eshop': { semgrepSast: 1, semgrepSecrets: 0, trivyCve: 4, trivySecrets: 0, gitleaksSecrets: 1, sonarStatus: 'FAILED (Needs MSBuild)' },
  'cs-webgoat-net': { semgrepSast: 70, semgrepSecrets: 0, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: 'FAILED (Needs MSBuild)' },
  'cs-dapper': { semgrepSast: 11, semgrepSecrets: 0, trivyCve: 9, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: 'FAILED (Needs MSBuild)' },
  'kt-ktor': { semgrepSast: 3, semgrepSecrets: 0, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 1, sonarStatus: '0 Vuln / 4 Hotspots' },
  'kt-koin': { semgrepSast: 3, semgrepSecrets: 0, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: 'Scanned' },
  'kt-okhttp': { semgrepSast: 20, semgrepSecrets: 1, trivyCve: 78, trivySecrets: 1, gitleaksSecrets: 21, sonarStatus: 'Scanned' },
  'swift-vapor': { semgrepSast: 0, semgrepSecrets: 8, trivyCve: 0, trivySecrets: 1, gitleaksSecrets: 5, sonarStatus: 'PAYWALL (Dev Edition)' },
  'swift-alamofire': { semgrepSast: 346, semgrepSecrets: 0, trivyCve: 9, trivySecrets: 0, gitleaksSecrets: 0, sonarStatus: 'PAYWALL (Dev Edition)' },
  'swift-crypto': { semgrepSast: 1, semgrepSecrets: 37, trivyCve: 0, trivySecrets: 0, gitleaksSecrets: 2203, sonarStatus: 'PAYWALL (Dev Edition)' },
};

function parseArgs(): {
  reposDir: string;
  withDocker: boolean;
  noCve: boolean;
  outputJson: string;
  filterLangs?: string[];
} {
  const args = process.argv.slice(2);
  let reposDir = resolve(process.cwd(), '.benchmark-repos');
  let withDocker = false;
  let noCve = false;
  let outputJson = resolve(process.cwd(), 'benchmark-summary.json');
  let filterLangs: string[] | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--repos-dir' && args[i + 1]) {
      reposDir = resolve(args[++i]);
    } else if (arg.startsWith('--repos-dir=')) {
      reposDir = resolve(arg.slice('--repos-dir='.length));
    } else if (arg === '--with-docker') {
      withDocker = true;
    } else if (arg === '--no-cve') {
      noCve = true;
    } else if (arg === '--output' && args[i + 1]) {
      outputJson = resolve(args[++i]);
    } else if (arg === '--lang' && args[i + 1]) {
      filterLangs = args[++i].toLowerCase().split(',').map(s => s.trim()).filter(Boolean);
    } else if (arg.startsWith('--lang=')) {
      filterLangs = arg.slice('--lang='.length).toLowerCase().split(',').map(s => s.trim()).filter(Boolean);
    }
  }

  return { reposDir, withDocker, noCve, outputJson, filterLangs };
}

function ensureRepoCloned(spec: BenchmarkRepoSpec, reposDir: string): string {
  mkdirSync(reposDir, { recursive: true });
  const targetDir = join(reposDir, spec.id);
  if (existsSync(targetDir)) {
    return targetDir;
  }
  console.log(`[Clone] Cloning ${spec.repo} (${spec.language}) into ${targetDir}...`);
  execSync(`git clone --depth 1 "${spec.url}" "${targetDir}"`, { stdio: 'inherit' });
  return targetDir;
}

async function runDeepScanOnRepo(repoPath: string, noCve = false): Promise<DeepScanMetrics> {
  const config = await loadConfig({
    targetPath: repoPath,
    cliOverrides: {
      cache: false,
      deep: true,
      scanners: {
        security: { enabled: true, severity: ['critical', 'high', 'medium', 'low'] },
        quality: {
          enabled: true,
          thresholds: {
            maxComplexity: 15,
            maxCognitiveComplexity: 20,
            maxFileLength: 500,
            maxFunctionLength: 50,
            maxNestingDepth: 4,
            minCommentRatio: 0.1,
          },
        },
        cve: { enabled: !noCve, sources: ['osv'], failOnSeverity: 'critical' },
      },
    },
  });

  const pipeline = new ScanPipeline(config);
  pipeline.addScanner(new SecurityScanner());
  pipeline.addScanner(new QualityScanner());
  if (!noCve) {
    pipeline.addScanner(new CVEScanner());
  }

  const start = Date.now();
  const result = await pipeline.run({ targetPath: repoPath });
  const timeMs = Date.now() - start;

  let sast = 0;
  let secrets = 0;
  let cve = 0;
  let quality = 0;
  const byRule: Record<string, number> = {};

  for (const f of result.findings) {
    byRule[f.ruleId] = (byRule[f.ruleId] || 0) + 1;
    if (f.scanner === 'cve') {
      cve++;
    } else if (f.scanner === 'quality') {
      quality++;
    } else if (f.category === 'secrets' || f.ruleId.startsWith('SEC-SEC-')) {
      secrets++;
    } else {
      sast++;
    }
  }

  return {
    filesScanned: result.summary.filesScanned,
    timeMs,
    sast,
    secrets,
    cve,
    quality,
    byRule,
  };
}

function runDockerToolsIfRequested(repoPath: string, repoId: string, resultsDir: string): Partial<ExternalBaseline> {
  mkdirSync(resultsDir, { recursive: true });
  const dockerMount = repoPath.replace(/\\/g, '/');
  const outMount = resultsDir.replace(/\\/g, '/');
  const baseline: Partial<ExternalBaseline> = {};

  try {
    execSync(
      `docker run --rm --cpus="1.0" --memory="512m" -v "${dockerMount}:/src:ro" -v "${outMount}:/out" zricethezav/gitleaks:latest detect --source=/src --no-git --report-format=json --report-path=/out/gitleaks-${repoId}.json --exit-code=0`,
      { stdio: 'ignore' },
    );
    const gl = JSON.parse(readFileSync(join(resultsDir, `gitleaks-${repoId}.json`), 'utf-8'));
    baseline.gitleaksSecrets = Array.isArray(gl) ? gl.length : 0;
  } catch {
    // Ignore docker error
  }

  try {
    execSync(
      `docker run --rm --cpus="1.0" --memory="1g" -v "${dockerMount}:/src:ro" -v "${outMount}:/out" aquasec/trivy:latest fs /src --scanners vuln,secret --format json --output /out/trivy-${repoId}.json --quiet`,
      { stdio: 'ignore' },
    );
    const tv = JSON.parse(readFileSync(join(resultsDir, `trivy-${repoId}.json`), 'utf-8'));
    let vulns = 0;
    let secs = 0;
    for (const r of tv.Results || []) {
      vulns += (r.Vulnerabilities || []).length;
      secs += (r.Secrets || []).length;
    }
    baseline.trivyCve = vulns;
    baseline.trivySecrets = secs;
  } catch {
    // Ignore docker error
  }

  try {
    execSync(
      `docker run --rm --cpus="1.0" --memory="1g" -v "${dockerMount}:/src:ro" -v "${outMount}:/out" semgrep/semgrep:latest semgrep scan --config p/default /src --jobs 1 --max-target-bytes 500000 --timeout 5 --json --output /out/semgrep-${repoId}.json --quiet`,
      { stdio: 'ignore' },
    );
    const sg = JSON.parse(readFileSync(join(resultsDir, `semgrep-${repoId}.json`), 'utf-8'));
    let sast = 0;
    let secs = 0;
    for (const r of sg.results || []) {
      const id = String(r.check_id || '');
      if (id.includes('secrets')) secs++;
      else if (!id.includes('yaml') && !id.includes('dockerfile') && !id.includes('dependabot')) sast++;
    }
    baseline.semgrepSast = sast;
    baseline.semgrepSecrets = secs;
  } catch {
    // Ignore docker error
  }

  return baseline;
}

async function main() {
  const { reposDir, withDocker, noCve, outputJson, filterLangs } = parseArgs();
  const reposToRun = filterLangs && filterLangs.length > 0
    ? BENCHMARK_REPOS.filter(r =>
        filterLangs.some(fl => r.language.toLowerCase() === fl || r.id.toLowerCase().includes(fl)),
      )
    : BENCHMARK_REPOS;

  console.log(`\n================================================================================`);
  console.log(`  DeepScan 13-Language Benchmark Suite (${reposToRun.length} repositories)`);
  console.log(`  Repos Directory: ${reposDir}`);
  console.log(`  Docker Live Run: ${withDocker ? 'ENABLED' : 'CACHED BASELINES (use --with-docker for live Docker run)'}`);
  console.log(`================================================================================\n`);

  const summaryRows: Array<{
    id: string;
    language: string;
    repo: string;
    deepscan: DeepScanMetrics;
    baseline: ExternalBaseline;
  }> = [];

  for (const spec of reposToRun) {
    const repoPath = ensureRepoCloned(spec, reposDir);
    const deepscan = await runDeepScanOnRepo(repoPath, noCve);

    let baseline = { ...DOCKER_TOOL_BASELINES[spec.id] };
    if (withDocker) {
      const live = runDockerToolsIfRequested(repoPath, spec.id, resolve(reposDir, '../results'));
      baseline = { ...baseline, ...live };
    }

    summaryRows.push({
      id: spec.id,
      language: spec.language,
      repo: spec.repo,
      deepscan,
      baseline,
    });
  }

  // Print formatted Markdown comparison table
  console.log(`\n### 13-Language Benchmark Results (DeepScan vs Semgrep vs Trivy vs Gitleaks vs SonarQube)\n`);
  console.log(
    `| Language | Repository | Files | DeepScan Time | DeepScan (SAST / Sec / CVE / Qual) | Semgrep (SAST / Sec) | Trivy (CVE / Sec) | Gitleaks (Sec) | SonarQube |`,
  );
  console.log(`|---|---|---:|---:|---|---|---|---|---|`);

  const totals = {
    files: 0,
    timeMs: 0,
    dsSast: 0,
    dsSec: 0,
    dsCve: 0,
    dsQual: 0,
    sgSast: 0,
    sgSec: 0,
    tvCve: 0,
    tvSec: 0,
    glSec: 0,
  };

  for (const row of summaryRows) {
    const { deepscan: ds, baseline: bl } = row;
    totals.files += ds.filesScanned;
    totals.timeMs += ds.timeMs;
    totals.dsSast += ds.sast;
    totals.dsSec += ds.secrets;
    totals.dsCve += ds.cve;
    totals.dsQual += ds.quality;
    totals.sgSast += bl.semgrepSast;
    totals.sgSec += bl.semgrepSecrets;
    totals.tvCve += bl.trivyCve;
    totals.tvSec += bl.trivySecrets;
    totals.glSec += bl.gitleaksSecrets;

    console.log(
      `| **${row.language}** | \`${row.repo}\` | ${ds.filesScanned} | ${(ds.timeMs / 1000).toFixed(2)}s | **${ds.sast}** / **${ds.secrets}** / **${ds.cve}** / ${ds.quality} | ${bl.semgrepSast} / ${bl.semgrepSecrets} | ${bl.trivyCve} / ${bl.trivySecrets} | ${bl.gitleaksSecrets} | ${bl.sonarStatus} |`,
    );
  }

  console.log(
    `| **TOTAL** | **${summaryRows.length} Repos** | **${totals.files}** | **${(totals.timeMs / 1000).toFixed(1)}s** | **${totals.dsSast} SAST / ${totals.dsSec} Sec / ${totals.dsCve} CVE / ${totals.dsQual} Qual** | **${totals.sgSast} SAST / ${totals.sgSec} Sec** | **${totals.tvCve} CVE / ${totals.tvSec} Sec** | **${totals.glSec} Sec** | **7/13 Supported** |\n`,
  );

  writeFileSync(
    outputJson,
    JSON.stringify(
      {
        timestamp: new Date().toISOString(),
        totals,
        repositories: summaryRows,
      },
      null,
      2,
    ),
    'utf-8',
  );
  console.log(`Benchmark summary saved to: ${outputJson}`);
}

if (process.argv[1]?.replace(/\\/g, '/').endsWith('scripts/benchmark.ts')) {
  main().catch(err => {
    console.error('Benchmark failed:', err);
    process.exit(1);
  });
}
