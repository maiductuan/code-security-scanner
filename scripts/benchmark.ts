import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  ensurePinnedRepo,
  loadManifest,
  pinManifestCommits,
} from './benchmark/manifest.js';
import {
  formatOwaspScorecardMarkdown,
  parseOwaspExpectedCsv,
  scoreSarifAgainstOwasp,
} from './benchmark/owasp-scorer.js';
import { generateBenchmarkMarkdown } from './benchmark/report.js';
import {
  collectHostEnvironment,
  evaluateSonarStatus,
  getLocalPackageMeta,
  runCodeQL,
  runGitleaksDocker,
  runLocalScanner,
  runSemgrepDocker,
  runTrivyDocker,
} from './benchmark/runners.js';
import type {
  BenchmarkRunArtifact,
  GroundTruthSuitePin,
  OwaspScorecard,
  RepoBenchmarkResult,
  RepoPin,
  ToolName,
  ToolRunMetrics,
} from './benchmark/types.js';

export type BenchmarkSuiteOption = 'repos' | 'owasp-python' | 'owasp-java' | 'all';

export interface BenchmarkCliOptions {
  suite: BenchmarkSuiteOption;
  tools: Set<ToolName>;
  filterLangs: string[];
  filterRepos: string[];
  includeOps: boolean;
  includeCve: boolean;
  includeQuality: boolean;
  reposDir: string;
  outputDir: string;
  manifestPath: string;
  pinCommits: boolean;
  scoreOwasp?: {
    expectedCsvPath: string;
    sarifPath: string;
    tool: string;
    toolVersion: string;
    suiteName: string;
  };
}

const VALID_TOOLS: ReadonlySet<ToolName> = new Set([
  'scanner',
  'semgrep',
  'codeql',
  'trivy',
  'gitleaks',
  'sonarqube',
]);

function readFlagValue(args: string[], index: number, flag: string): { value: string; nextIndex: number } {
  const arg = args[index];
  if (arg.startsWith(`${flag}=`)) {
    return { value: arg.slice(flag.length + 1), nextIndex: index };
  }
  const next = args[index + 1];
  if (!next) {
    throw new Error(`Missing value for flag ${flag}`);
  }
  return { value: next, nextIndex: index + 1 };
}

/**
 * Parse CLI arguments for the reproducible Benchmark v2 runner.
 */
export function parseBenchmarkArgs(argv: string[]): BenchmarkCliOptions {
  let suite: BenchmarkSuiteOption = 'repos';
  const tools = new Set<ToolName>(['scanner']);
  let explicitTools = false;
  let filterLangs: string[] = [];
  let filterRepos: string[] = [];
  let includeOps = true;
  let includeCve = true;
  let includeQuality = false;
  let reposDir = resolve(process.cwd(), '.benchmark-repos');
  let outputDir = resolve(process.cwd(), 'benchmarks/results/latest');
  let manifestPath = resolve(process.cwd(), 'benchmarks/manifest.json');
  let pinCommits = false;

  let scoreExpectedCsv: string | undefined;
  let scoreSarif: string | undefined;
  let scoreTool = 'external';
  let scoreToolVersion = 'unknown';
  let scoreSuiteName = 'OWASP Benchmark';

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--pin-commits') {
      pinCommits = true;
    } else if (arg === '--no-ops') {
      includeOps = false;
    } else if (arg === '--no-cve') {
      includeCve = false;
    } else if (arg === '--with-quality') {
      includeQuality = true;
    } else if (arg === '--no-quality') {
      includeQuality = false;
    } else if (arg === '--with-docker') {
      tools.add('semgrep');
      tools.add('trivy');
      tools.add('gitleaks');
    } else if (arg === '--suite' || arg.startsWith('--suite=')) {
      const { value, nextIndex } = readFlagValue(argv, i, '--suite');
      i = nextIndex;
      if (value === 'repos' || value === 'owasp-python' || value === 'owasp-java' || value === 'all') {
        suite = value;
      } else {
        throw new Error(`Invalid --suite value "${value}". Expected repos, owasp-python, owasp-java, or all.`);
      }
    } else if (arg === '--tools' || arg.startsWith('--tools=')) {
      const { value, nextIndex } = readFlagValue(argv, i, '--tools');
      i = nextIndex;
      if (!explicitTools) {
        tools.clear();
        explicitTools = true;
      }
      for (const rawTool of value.split(',').map((t) => t.trim().toLowerCase()).filter(Boolean)) {
        if (!VALID_TOOLS.has(rawTool as ToolName)) {
          throw new Error(`Unsupported tool "${rawTool}" in --tools`);
        }
        tools.add(rawTool as ToolName);
      }
    } else if (arg === '--lang' || arg.startsWith('--lang=')) {
      const { value, nextIndex } = readFlagValue(argv, i, '--lang');
      i = nextIndex;
      filterLangs = value.toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);
    } else if (arg === '--repo' || arg.startsWith('--repo=')) {
      const { value, nextIndex } = readFlagValue(argv, i, '--repo');
      i = nextIndex;
      filterRepos = value.toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);
    } else if (arg === '--repos-dir' || arg.startsWith('--repos-dir=')) {
      const { value, nextIndex } = readFlagValue(argv, i, '--repos-dir');
      i = nextIndex;
      reposDir = resolve(value);
    } else if (arg === '--output-dir' || arg.startsWith('--output-dir=')) {
      const { value, nextIndex } = readFlagValue(argv, i, '--output-dir');
      i = nextIndex;
      outputDir = resolve(value);
    } else if (arg === '--manifest' || arg.startsWith('--manifest=')) {
      const { value, nextIndex } = readFlagValue(argv, i, '--manifest');
      i = nextIndex;
      manifestPath = resolve(value);
    } else if (arg === '--score-owasp') {
      const csv = argv[i + 1];
      const sarif = argv[i + 2];
      if (!csv || !sarif) {
        throw new Error('Usage: --score-owasp <expectedCsv> <sarifFile>');
      }
      scoreExpectedCsv = resolve(csv);
      scoreSarif = resolve(sarif);
      i += 2;
    } else if (arg === '--tool' || arg.startsWith('--tool=')) {
      const { value, nextIndex } = readFlagValue(argv, i, '--tool');
      i = nextIndex;
      scoreTool = value;
    } else if (arg === '--tool-version' || arg.startsWith('--tool-version=')) {
      const { value, nextIndex } = readFlagValue(argv, i, '--tool-version');
      i = nextIndex;
      scoreToolVersion = value;
    } else if (arg === '--suite-name' || arg.startsWith('--suite-name=')) {
      const { value, nextIndex } = readFlagValue(argv, i, '--suite-name');
      i = nextIndex;
      scoreSuiteName = value;
    }
  }

  return {
    suite,
    tools,
    filterLangs,
    filterRepos,
    includeOps,
    includeCve,
    includeQuality,
    reposDir,
    outputDir,
    manifestPath,
    pinCommits,
    ...(scoreExpectedCsv && scoreSarif
      ? {
          scoreOwasp: {
            expectedCsvPath: scoreExpectedCsv,
            sarifPath: scoreSarif,
            tool: scoreTool,
            toolVersion: scoreToolVersion,
            suiteName: scoreSuiteName,
          },
        }
      : {}),
  };
}

function selectRepos(
  repos: RepoPin[],
  filterLangs: string[],
  filterRepos: string[],
): RepoPin[] {
  return repos.filter((r) => {
    const langOk =
      filterLangs.length === 0 ||
      filterLangs.some((fl) => r.language.toLowerCase() === fl);
    const repoOk =
      filterRepos.length === 0 ||
      filterRepos.some(
        (fr) => r.id.toLowerCase() === fr || r.repo.toLowerCase() === fr,
      );
    return langOk && repoOk;
  });
}

function selectGroundTruthSuites(
  suites: GroundTruthSuitePin[],
  suiteOption: BenchmarkSuiteOption,
): GroundTruthSuitePin[] {
  if (suiteOption === 'repos') return [];
  if (suiteOption === 'all') return suites;
  return suites.filter((s) => s.id === suiteOption);
}

async function runToolsForTarget(options: {
  targetId: string;
  repoPath: string;
  codeqlLanguage: string | null;
  codeqlBuildMode: 'none' | 'autobuild' | null;
  repoPin?: RepoPin;
  cli: BenchmarkCliOptions;
  manifest: ReturnType<typeof loadManifest>;
}): Promise<{ filesScanned: number; tools: Partial<Record<ToolName, ToolRunMetrics>> }> {
  const { targetId, repoPath, codeqlLanguage, codeqlBuildMode, repoPin, cli, manifest } = options;
  const tools: Partial<Record<ToolName, ToolRunMetrics>> = {};
  let filesScanned = 0;

  if (cli.tools.has('scanner')) {
    const res = await runLocalScanner({
      repoPath,
      repoId: targetId,
      outputRoot: cli.outputDir,
      includeOps: cli.includeOps,
      includeQuality: cli.includeQuality,
      includeCve: cli.includeCve,
      deep: manifest.tools.scanner.deep,
    });
    filesScanned = res.filesScanned;
    tools.scanner = res.metrics;
  }

  if (cli.tools.has('semgrep')) {
    tools.semgrep = runSemgrepDocker({
      repoPath,
      repoId: targetId,
      outputRoot: cli.outputDir,
      image: manifest.tools.semgrep.image,
      version: manifest.tools.semgrep.version,
      config: manifest.tools.semgrep.config ?? 'p/default',
    });
  }

  if (cli.tools.has('codeql')) {
    tools.codeql = runCodeQL({
      repoPath,
      repoId: targetId,
      outputRoot: cli.outputDir,
      binary: manifest.tools.codeql.binary,
      language: codeqlLanguage,
      buildMode: codeqlBuildMode,
      querySuite: manifest.tools.codeql.querySuite,
    });
  }

  if (cli.tools.has('trivy')) {
    tools.trivy = runTrivyDocker({
      repoPath,
      repoId: targetId,
      outputRoot: cli.outputDir,
      image: manifest.tools.trivy.image,
      version: manifest.tools.trivy.version,
      scanners: manifest.tools.trivy.scanners ?? 'vuln,secret',
    });
  }

  if (cli.tools.has('gitleaks')) {
    tools.gitleaks = runGitleaksDocker({
      repoPath,
      repoId: targetId,
      outputRoot: cli.outputDir,
      image: manifest.tools.gitleaks.image,
      version: manifest.tools.gitleaks.version,
    });
  }

  if (cli.tools.has('sonarqube') && repoPin) {
    tools.sonarqube = evaluateSonarStatus(repoPin, manifest.tools.sonarqube.version);
  }

  return { filesScanned, tools };
}

async function main(): Promise<void> {
  const cli = parseBenchmarkArgs(process.argv.slice(2));

  if (cli.scoreOwasp) {
    const csvContent = readFileSync(cli.scoreOwasp.expectedCsvPath, 'utf-8');
    const sarifContent = readFileSync(cli.scoreOwasp.sarifPath, 'utf-8');
    const expectedCases = parseOwaspExpectedCsv(csvContent);
    const scorecard = scoreSarifAgainstOwasp({
      suiteId: 'offline-owasp',
      suiteName: cli.scoreOwasp.suiteName,
      commit: 'local',
      tool: cli.scoreOwasp.tool,
      toolVersion: cli.scoreOwasp.toolVersion,
      expectedCases,
      sarifJson: sarifContent,
    });
    console.log(formatOwaspScorecardMarkdown([scorecard]));
    return;
  }

  if (cli.pinCommits) {
    console.log(`Pinning remote HEAD commit SHAs into ${cli.manifestPath}...`);
    const result = pinManifestCommits(cli.manifestPath);
    console.log(`Pinned ${result.pinned} targets.`);
    if (result.failed.length > 0) {
      console.warn(`Failed to resolve commits for: ${result.failed.join(', ')}`);
      process.exitCode = 1;
    }
    return;
  }

  const manifest = loadManifest(cli.manifestPath);
  const env = collectHostEnvironment();
  mkdirSync(cli.outputDir, { recursive: true });

  const reposToRun =
    cli.suite === 'repos' || cli.suite === 'all'
      ? selectRepos(manifest.repositories, cli.filterLangs, cli.filterRepos)
      : [];
  const suitesToRun = selectGroundTruthSuites(manifest.groundTruthSuites, cli.suite);

  console.log(`\n================================================================================`);
  console.log(`  ${env.scannerName}@${env.scannerVersion} — Reproducible Benchmark v2`);
  console.log(`  Suite: ${cli.suite} | Repos: ${reposToRun.length} | OWASP Suites: ${suitesToRun.length}`);
  console.log(`  Tools: ${Array.from(cli.tools).join(', ')}`);
  console.log(`  Output: ${cli.outputDir}`);
  console.log(`================================================================================\n`);

  const repoResults: RepoBenchmarkResult[] = [];
  for (const repoSpec of reposToRun) {
    const { repoPath, resolvedCommit } = ensurePinnedRepo(repoSpec, cli.reposDir);
    const { filesScanned, tools } = await runToolsForTarget({
      targetId: repoSpec.id,
      repoPath,
      codeqlLanguage: repoSpec.codeqlLanguage,
      codeqlBuildMode: repoSpec.codeqlBuildMode,
      repoPin: repoSpec,
      cli,
      manifest,
    });

    repoResults.push({
      id: repoSpec.id,
      language: repoSpec.language,
      repo: repoSpec.repo,
      tier: repoSpec.tier,
      analysisMode: repoSpec.analysisMode,
      pinnedCommit: repoSpec.commit,
      resolvedCommit,
      filesScanned,
      tools,
    });
  }

  const owaspScorecards: OwaspScorecard[] = [];
  const pkg = getLocalPackageMeta();

  for (const suite of suitesToRun) {
    const { repoPath, resolvedCommit } = ensurePinnedRepo(suite, cli.reposDir);
    const expectedCsvPath = join(repoPath, suite.expectedResultsFile);
    if (!existsSync(expectedCsvPath)) {
      console.warn(`[OWASP] Expected results file missing: ${expectedCsvPath}`);
      continue;
    }
    const expectedCases = parseOwaspExpectedCsv(readFileSync(expectedCsvPath, 'utf-8'));

    const { tools } = await runToolsForTarget({
      targetId: suite.id,
      repoPath,
      codeqlLanguage: suite.codeqlLanguage,
      codeqlBuildMode: suite.codeqlBuildMode,
      cli,
      manifest,
    });

    for (const [toolName, metrics] of Object.entries(tools)) {
      if (!metrics || metrics.status !== 'ok' || !metrics.rawArtifactPath) continue;
      const sarifFullPath = join(cli.outputDir, metrics.rawArtifactPath);
      if (!existsSync(sarifFullPath)) continue;

      const scorecard = scoreSarifAgainstOwasp({
        suiteId: suite.id,
        suiteName: suite.name,
        commit: resolvedCommit,
        tool: toolName === 'scanner' ? pkg.name : toolName,
        toolVersion: metrics.version,
        expectedCases,
        sarifJson: readFileSync(sarifFullPath, 'utf-8'),
      });
      owaspScorecards.push(scorecard);
    }
  }

  const artifact: BenchmarkRunArtifact = {
    schemaVersion: '2.0.0',
    runId: `run-${Date.now()}`,
    timestamp: new Date().toISOString(),
    environment: env,
    manifestPath: 'benchmarks/manifest.json',
    repos: repoResults,
    owaspScorecards,
  };

  const summaryPath = join(cli.outputDir, 'summary.json');
  const reportPath = join(cli.outputDir, 'REPORT.md');
  const reportMd = generateBenchmarkMarkdown(artifact);

  writeFileSync(summaryPath, `${JSON.stringify(artifact, null, 2)}\n`, 'utf-8');
  writeFileSync(reportPath, reportMd, 'utf-8');

  if (owaspScorecards.length > 0) {
    const scorecardPath = join(cli.outputDir, 'SCORECARD.md');
    writeFileSync(scorecardPath, formatOwaspScorecardMarkdown(owaspScorecards), 'utf-8');
  }

  console.log(reportMd);
  console.log(`Artifacts written to: ${cli.outputDir}`);
}

if (process.argv[1]?.replace(/\\/g, '/').endsWith('scripts/benchmark.ts')) {
  main().catch((err) => {
    console.error('Benchmark failed:', err);
    process.exit(1);
  });
}
