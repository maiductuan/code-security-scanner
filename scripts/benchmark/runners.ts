import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import { join, relative, resolve } from 'node:path';
import { loadConfig } from '../../src/config/loader.js';
import { ScanPipeline } from '../../src/core/pipeline.js';
import { SarifReporter } from '../../src/reporters/sarif-reporter.js';
import { CVEScanner } from '../../src/scanners/cve/index.js';
import { OperationsScanner } from '../../src/scanners/ops/index.js';
import { QualityScanner } from '../../src/scanners/quality/index.js';
import { SecurityScanner } from '../../src/scanners/security/index.js';
import type {
  FindingBreakdown,
  HostEnvironment,
  RepoPin,
  ToolRunMetrics,
} from './types.js';

interface PackageJsonMeta {
  name?: string;
  version?: string;
}

interface SarifCountSummary {
  total: number;
  sast: number;
  secrets: number;
  cve: number;
}

function emptyBreakdown(): FindingBreakdown {
  return { total: 0, sast: 0, secrets: 0, cve: 0, ops: 0, quality: 0 };
}

/**
 * Read local package metadata dynamically so renaming does not break benchmark code.
 */
export function getLocalPackageMeta(packageJsonPath = resolve(process.cwd(), 'package.json')): {
  name: string;
  version: string;
} {
  try {
    const pkg = JSON.parse(readFileSync(packageJsonPath, 'utf-8')) as PackageJsonMeta;
    return {
      name: pkg.name ?? 'scanner',
      version: pkg.version ?? '0.0.0',
    };
  } catch {
    return { name: 'scanner', version: '0.0.0' };
  }
}

/**
 * Collect host hardware, OS, and scanner metadata for benchmark reproducibility.
 */
export function collectHostEnvironment(): HostEnvironment {
  const pkg = getLocalPackageMeta();
  const cpus = os.cpus();
  let scannerCommit = 'unknown';
  try {
    scannerCommit = execFileSync('git', ['rev-parse', '--short', 'HEAD'], {
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
  } catch {
    scannerCommit = 'unknown';
  }

  return {
    os: `${os.platform()} ${os.release()}`,
    arch: os.arch(),
    cpuModel: cpus[0]?.model?.trim() ?? 'unknown',
    cpuCores: cpus.length,
    totalMemoryGb: Math.round((os.totalmem() / 1024 ** 3) * 10) / 10,
    nodeVersion: process.version,
    scannerName: pkg.name,
    scannerVersion: pkg.version,
    scannerCommit,
  };
}

/**
 * Check whether an external CLI executable is available and responds without failing.
 */
export function isCommandAvailable(cmd: string, args: string[] = ['--version']): boolean {
  try {
    execFileSync(cmd, args, { stdio: 'ignore', timeout: 10_000 });
    return true;
  } catch {
    return false;
  }
}

function countSarifResults(sarifJson: string, tool: 'semgrep' | 'codeql' | 'trivy' | 'gitleaks'): SarifCountSummary {
  const parsed = JSON.parse(sarifJson) as {
    runs?: Array<{
      results?: Array<{
        ruleId?: string;
        properties?: Record<string, unknown>;
      }>;
    }>;
  };

  let total = 0;
  let sast = 0;
  let secrets = 0;
  let cve = 0;

  for (const run of parsed.runs ?? []) {
    for (const r of run.results ?? []) {
      total++;
      const ruleId = String(r.ruleId ?? '').toLowerCase();
      if (tool === 'gitleaks') {
        secrets++;
      } else if (tool === 'trivy') {
        if (ruleId.startsWith('cve-') || ruleId.startsWith('ghsa-') || r.properties?.['security-severity']) {
          // Trivy puts CVE/GHSA in ruleId for vuln findings and secret rule IDs for secrets
          if (ruleId.includes('secret') || ruleId.includes('key') || ruleId.includes('token') || ruleId.includes('password')) {
            secrets++;
          } else {
            cve++;
          }
        } else {
          secrets++;
        }
      } else if (tool === 'semgrep') {
        if (ruleId.includes('secrets')) {
          secrets++;
        } else {
          sast++;
        }
      } else {
        sast++;
      }
    }
  }

  return { total, sast, secrets, cve };
}

function toRelativeArtifactPath(outputRoot: string, targetPath: string): string {
  return relative(outputRoot, targetPath).replace(/\\/g, '/');
}

/**
 * Run the local scanner pipeline on a repository and write raw SARIF + JSON outputs.
 */
export async function runLocalScanner(options: {
  repoPath: string;
  repoId: string;
  outputRoot: string;
  includeOps: boolean;
  includeQuality: boolean;
  includeCve: boolean;
  deep?: boolean;
}): Promise<{ metrics: ToolRunMetrics; filesScanned: number }> {
  const {
    repoPath,
    repoId,
    outputRoot,
    includeOps,
    includeQuality,
    includeCve,
    deep = true,
  } = options;

  const pkg = getLocalPackageMeta();
  const rawRepoDir = join(outputRoot, 'raw', repoId);
  mkdirSync(rawRepoDir, { recursive: true });

  const sarifPath = join(rawRepoDir, 'scanner.sarif');
  const jsonPath = join(rawRepoDir, 'scanner.json');

  const config = await loadConfig({
    targetPath: repoPath,
    cliOverrides: {
      cache: false,
      deep,
      scanners: {
        security: { enabled: true, severity: ['critical', 'high', 'medium', 'low'] },
        ops: { enabled: includeOps, severity: ['critical', 'high', 'medium', 'low'] },
        quality: {
          enabled: includeQuality,
          thresholds: {
            maxComplexity: 15,
            maxCognitiveComplexity: 20,
            maxFileLength: 500,
            maxFunctionLength: 50,
            maxNestingDepth: 4,
            minCommentRatio: 0.1,
          },
        },
        cve: { enabled: includeCve, sources: ['osv'], failOnSeverity: 'critical' },
      },
    },
  });

  const pipeline = new ScanPipeline(config);
  pipeline.addScanner(new SecurityScanner());
  if (includeOps) {
    pipeline.addScanner(new OperationsScanner());
  }
  if (includeQuality) {
    pipeline.addScanner(new QualityScanner());
  }
  if (includeCve) {
    pipeline.addScanner(new CVEScanner());
  }

  const start = Date.now();
  const result = await pipeline.run({ targetPath: repoPath, config });
  const durationMs = Date.now() - start;

  const sarifContent = await new SarifReporter().generate(result);
  writeFileSync(sarifPath, sarifContent, 'utf-8');

  const breakdown = emptyBreakdown();
  const byRule: Record<string, number> = {};

  for (const f of result.findings) {
    breakdown.total++;
    byRule[f.ruleId] = (byRule[f.ruleId] ?? 0) + 1;
    if (f.scanner === 'cve') {
      breakdown.cve++;
    } else if (f.scanner === 'quality') {
      breakdown.quality++;
    } else if (f.scanner === 'ops') {
      breakdown.ops++;
    } else if (f.category === 'secrets' || f.ruleId.startsWith('SEC-SEC-')) {
      breakdown.secrets++;
    } else {
      breakdown.sast++;
    }
  }

  writeFileSync(
    jsonPath,
    JSON.stringify(
      {
        tool: pkg.name,
        version: pkg.version,
        filesScanned: result.summary.filesScanned,
        durationMs,
        breakdown,
        byRule,
      },
      null,
      2,
    ),
    'utf-8',
  );

  const scannersList = ['security'];
  if (includeOps) scannersList.push('ops');
  if (includeQuality) scannersList.push('quality');
  if (includeCve) scannersList.push('cve');

  return {
    filesScanned: result.summary.filesScanned,
    metrics: {
      tool: 'scanner',
      version: pkg.version,
      status: 'ok',
      command: `${pkg.name} scan ${repoId} --scanners ${scannersList.join(',')} --deep=${String(deep)} --format sarif`,
      durationMs,
      findings: breakdown,
      rawArtifactPath: toRelativeArtifactPath(outputRoot, sarifPath),
    },
  };
}

/**
 * Run version-pinned Semgrep inside Docker and store raw SARIF output.
 */
export function runSemgrepDocker(options: {
  repoPath: string;
  repoId: string;
  outputRoot: string;
  image: string;
  version: string;
  config: string;
}): ToolRunMetrics {
  const { repoPath, repoId, outputRoot, image, version, config } = options;
  const rawRepoDir = join(outputRoot, 'raw', repoId);
  mkdirSync(rawRepoDir, { recursive: true });
  const sarifPath = join(rawRepoDir, 'semgrep.sarif');

  const dockerArgs = [
    'run',
    '--rm',
    '--cpus=1.0',
    '--memory=2g',
    '-v',
    `${repoPath.replace(/\\/g, '/')}:/src:ro`,
    '-v',
    `${rawRepoDir.replace(/\\/g, '/')}:/out`,
    image,
    'semgrep',
    'scan',
    '--config',
    config,
    '/src',
    '--jobs',
    '1',
    '--max-target-bytes',
    '500000',
    '--timeout',
    '10',
    '--sarif',
    '--output',
    '/out/semgrep.sarif',
    '--quiet',
  ];
  const command = `docker ${dockerArgs.join(' ')}`;

  if (!isCommandAvailable('docker')) {
    return {
      tool: 'semgrep',
      version,
      status: 'skipped',
      statusReason: 'Docker CLI not available',
      command,
      durationMs: 0,
      findings: emptyBreakdown(),
    };
  }

  const start = Date.now();
  try {
    execFileSync('docker', dockerArgs, { stdio: 'ignore', timeout: 600_000 });
    const durationMs = Date.now() - start;
    const rawSarif = readFileSync(sarifPath, 'utf-8');
    const counts = countSarifResults(rawSarif, 'semgrep');
    return {
      tool: 'semgrep',
      version,
      status: 'ok',
      command,
      durationMs,
      findings: {
        total: counts.total,
        sast: counts.sast,
        secrets: counts.secrets,
        cve: 0,
        ops: 0,
        quality: 0,
      },
      rawArtifactPath: toRelativeArtifactPath(outputRoot, sarifPath),
    };
  } catch (err) {
    return {
      tool: 'semgrep',
      version,
      status: 'error',
      statusReason: err instanceof Error ? err.message : String(err),
      command,
      durationMs: Date.now() - start,
      findings: emptyBreakdown(),
    };
  }
}

/**
 * Run version-pinned Trivy inside Docker and store raw SARIF output.
 */
export function runTrivyDocker(options: {
  repoPath: string;
  repoId: string;
  outputRoot: string;
  image: string;
  version: string;
  scanners: string;
}): ToolRunMetrics {
  const { repoPath, repoId, outputRoot, image, version, scanners } = options;
  const rawRepoDir = join(outputRoot, 'raw', repoId);
  mkdirSync(rawRepoDir, { recursive: true });
  const sarifPath = join(rawRepoDir, 'trivy.sarif');

  const dockerArgs = [
    'run',
    '--rm',
    '--cpus=1.0',
    '--memory=1g',
    '-v',
    `${repoPath.replace(/\\/g, '/')}:/src:ro`,
    '-v',
    `${rawRepoDir.replace(/\\/g, '/')}:/out`,
    image,
    'fs',
    '/src',
    '--scanners',
    scanners,
    '--format',
    'sarif',
    '--output',
    '/out/trivy.sarif',
    '--quiet',
  ];
  const command = `docker ${dockerArgs.join(' ')}`;

  if (!isCommandAvailable('docker')) {
    return {
      tool: 'trivy',
      version,
      status: 'skipped',
      statusReason: 'Docker CLI not available',
      command,
      durationMs: 0,
      findings: emptyBreakdown(),
    };
  }

  const start = Date.now();
  try {
    execFileSync('docker', dockerArgs, { stdio: 'ignore', timeout: 300_000 });
    const durationMs = Date.now() - start;
    const rawSarif = readFileSync(sarifPath, 'utf-8');
    const counts = countSarifResults(rawSarif, 'trivy');
    return {
      tool: 'trivy',
      version,
      status: 'ok',
      command,
      durationMs,
      findings: {
        total: counts.total,
        sast: 0,
        secrets: counts.secrets,
        cve: counts.cve,
        ops: 0,
        quality: 0,
      },
      rawArtifactPath: toRelativeArtifactPath(outputRoot, sarifPath),
    };
  } catch (err) {
    return {
      tool: 'trivy',
      version,
      status: 'error',
      statusReason: err instanceof Error ? err.message : String(err),
      command,
      durationMs: Date.now() - start,
      findings: emptyBreakdown(),
    };
  }
}

/**
 * Run version-pinned Gitleaks inside Docker and store raw SARIF output.
 */
export function runGitleaksDocker(options: {
  repoPath: string;
  repoId: string;
  outputRoot: string;
  image: string;
  version: string;
}): ToolRunMetrics {
  const { repoPath, repoId, outputRoot, image, version } = options;
  const rawRepoDir = join(outputRoot, 'raw', repoId);
  mkdirSync(rawRepoDir, { recursive: true });
  const sarifPath = join(rawRepoDir, 'gitleaks.sarif');

  const dockerArgs = [
    'run',
    '--rm',
    '--cpus=1.0',
    '--memory=512m',
    '-v',
    `${repoPath.replace(/\\/g, '/')}:/src:ro`,
    '-v',
    `${rawRepoDir.replace(/\\/g, '/')}:/out`,
    image,
    'detect',
    '--source=/src',
    '--no-git',
    '--report-format=sarif',
    '--report-path=/out/gitleaks.sarif',
    '--exit-code=0',
  ];
  const command = `docker ${dockerArgs.join(' ')}`;

  if (!isCommandAvailable('docker')) {
    return {
      tool: 'gitleaks',
      version,
      status: 'skipped',
      statusReason: 'Docker CLI not available',
      command,
      durationMs: 0,
      findings: emptyBreakdown(),
    };
  }

  const start = Date.now();
  try {
    execFileSync('docker', dockerArgs, { stdio: 'ignore', timeout: 300_000 });
    const durationMs = Date.now() - start;
    const rawSarif = readFileSync(sarifPath, 'utf-8');
    const counts = countSarifResults(rawSarif, 'gitleaks');
    return {
      tool: 'gitleaks',
      version,
      status: 'ok',
      command,
      durationMs,
      findings: {
        total: counts.total,
        sast: 0,
        secrets: counts.secrets,
        cve: 0,
        ops: 0,
        quality: 0,
      },
      rawArtifactPath: toRelativeArtifactPath(outputRoot, sarifPath),
    };
  } catch (err) {
    return {
      tool: 'gitleaks',
      version,
      status: 'error',
      statusReason: err instanceof Error ? err.message : String(err),
      command,
      durationMs: Date.now() - start,
      findings: emptyBreakdown(),
    };
  }
}

function mapCodeqlQueryPack(codeqlLanguage: string, querySuite: string): string {
  const packPrefixMap: Record<string, string> = {
    'javascript-typescript': 'javascript',
    'java-kotlin': 'java',
    python: 'python',
    go: 'go',
    ruby: 'ruby',
    cpp: 'cpp',
    csharp: 'csharp',
    swift: 'swift',
  };
  const packLang = packPrefixMap[codeqlLanguage] ?? codeqlLanguage;
  return `codeql/${packLang}-queries:codeql-suites/${packLang}-${querySuite}.qls`;
}

function getCodeqlVersion(binary: string): string {
  try {
    const raw = execFileSync(binary, ['version', '--format=json'], {
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 10_000,
    });
    const parsed = JSON.parse(raw) as { version?: string };
    return parsed.version ?? 'unknown';
  } catch {
    return 'unknown';
  }
}

/**
 * Run CodeQL CLI database create + analyze and store raw SARIF output.
 */
export function runCodeQL(options: {
  repoPath: string;
  repoId: string;
  outputRoot: string;
  binary: string;
  language: string | null;
  buildMode: 'none' | 'autobuild' | null;
  querySuite: string;
}): ToolRunMetrics {
  const { repoPath, repoId, outputRoot, binary, language, buildMode, querySuite } = options;

  if (!language) {
    return {
      tool: 'codeql',
      version: 'n/a',
      status: 'unsupported_language',
      statusReason: 'Language is not officially supported by CodeQL',
      command: 'n/a',
      durationMs: 0,
      findings: emptyBreakdown(),
    };
  }

  const queryPack = mapCodeqlQueryPack(language, querySuite);
  const rawRepoDir = join(outputRoot, 'raw', repoId);
  mkdirSync(rawRepoDir, { recursive: true });
  const sarifPath = join(rawRepoDir, 'codeql.sarif');
  const dbDir = join(os.tmpdir(), `codeql-db-${repoId}-${Date.now()}`);

  const createArgs = [
    'database',
    'create',
    dbDir,
    `--language=${language}`,
    `--source-root=${repoPath}`,
    '--overwrite',
  ];
  if (buildMode === 'none') {
    createArgs.push('--build-mode=none');
  }
  const analyzeArgs = [
    'database',
    'analyze',
    dbDir,
    '--format=sarif-latest',
    `--output=${sarifPath}`,
    '--download',
    queryPack,
  ];
  const command = `${binary} ${createArgs.join(' ')} && ${binary} ${analyzeArgs.join(' ')}`;

  if (!isCommandAvailable(binary, ['version'])) {
    return {
      tool: 'codeql',
      version: 'not-installed',
      status: 'skipped',
      statusReason:
        'codeql CLI not installed in PATH (run via .github/workflows/benchmark.yml or install CodeQL bundle)',
      command,
      durationMs: 0,
      findings: emptyBreakdown(),
    };
  }

  const version = getCodeqlVersion(binary);
  let dbCreateMs = 0;
  let analyzeMs = 0;

  try {
    const t0 = Date.now();
    execFileSync(binary, createArgs, { stdio: 'ignore', timeout: 600_000 });
    dbCreateMs = Date.now() - t0;

    const t1 = Date.now();
    execFileSync(binary, analyzeArgs, { stdio: 'ignore', timeout: 600_000 });
    analyzeMs = Date.now() - t1;

    const rawSarif = readFileSync(sarifPath, 'utf-8');
    const counts = countSarifResults(rawSarif, 'codeql');
    return {
      tool: 'codeql',
      version,
      status: 'ok',
      command,
      durationMs: dbCreateMs + analyzeMs,
      dbCreateMs,
      analyzeMs,
      findings: {
        total: counts.total,
        sast: counts.sast,
        secrets: 0,
        cve: 0,
        ops: 0,
        quality: 0,
      },
      rawArtifactPath: toRelativeArtifactPath(outputRoot, sarifPath),
    };
  } catch (err) {
    return {
      tool: 'codeql',
      version,
      status: 'error',
      statusReason: err instanceof Error ? err.message : String(err),
      command,
      durationMs: dbCreateMs + analyzeMs,
      dbCreateMs,
      analyzeMs,
      findings: emptyBreakdown(),
    };
  } finally {
    if (existsSync(dbDir)) {
      rmSync(dbDir, { recursive: true, force: true });
    }
  }
}

/**
 * Evaluate SonarQube Community support status neutrally (without misleading "FAILED" labels).
 */
export function evaluateSonarStatus(spec: RepoPin, version: string): ToolRunMetrics {
  const statusReasonMap: Record<RepoPin['sonarSupport'], string> = {
    supported: 'SonarQube server not configured locally (run sonar-scanner against an active SonarQube Community instance)',
    build_required: 'Requires compiled bytecode/MSBuild artifacts before sonar-scanner execution',
    commercial_edition_only: 'Language requires SonarQube Developer/Enterprise Edition (paywalled in Community)',
    unsupported_language: 'Language not supported in SonarQube Community',
  };

  return {
    tool: 'sonarqube',
    version: `${version} (Community)`,
    status: spec.sonarSupport === 'supported' ? 'skipped' : spec.sonarSupport,
    statusReason: statusReasonMap[spec.sonarSupport],
    command: 'sonar-scanner (requires running SonarQube server)',
    durationMs: 0,
    findings: emptyBreakdown(),
  };
}
