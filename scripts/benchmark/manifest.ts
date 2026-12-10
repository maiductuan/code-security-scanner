import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, resolve } from 'node:path';
import { z } from 'zod';
import type { BenchmarkManifest, GroundTruthSuitePin, RepoPin } from './types.js';

const DEFAULT_MANIFEST_PATH = resolve(process.cwd(), 'benchmarks/manifest.json');

const PinnedDockerImageSchema = z
  .string()
  .min(1)
  .refine((img) => !img.endsWith(':latest') && img.includes(':'), {
    message: 'Docker image must be pinned to an explicit version tag (not :latest)',
  });

const DockerToolConfigSchema = z.object({
  kind: z.literal('docker'),
  image: PinnedDockerImageSchema,
  version: z.string().min(1),
  config: z.string().optional(),
  scanners: z.string().optional(),
  edition: z.string().optional(),
  format: z.string().optional(),
});

const LocalScannerToolConfigSchema = z.object({
  kind: z.literal('local'),
  packageJsonPath: z.string().min(1),
  scanners: z.array(z.string().min(1)),
  deep: z.boolean(),
});

const CliToolConfigSchema = z.object({
  kind: z.literal('cli'),
  binary: z.string().min(1),
  minVersion: z.string().min(1),
  querySuite: z.string().min(1),
  format: z.string().min(1),
});

const CommitShaSchema = z
  .string()
  .regex(/^[0-9a-f]{40}$/i, 'Commit must be a full 40-char git SHA')
  .nullable();

const AnalysisModeSchema = z.enum(['tree-sitter-ast', 'pattern-heuristic']);

const GroundTruthSuitePinSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  language: z.string().min(1),
  url: z.string().url(),
  commit: CommitShaSchema,
  pinnedAt: z.string().nullable(),
  expectedResultsFile: z.string().min(1),
  codeqlLanguage: z.string().nullable(),
  codeqlBuildMode: z.enum(['none', 'autobuild']).nullable(),
  analysisMode: AnalysisModeSchema,
});

const RepoPinSchema = z.object({
  id: z.string().min(1),
  language: z.string().min(1),
  repo: z.string().min(1),
  url: z.string().url(),
  tier: z.enum(['Vulnerable Benchmark', 'Real-World App', 'Production Framework/Lib']),
  commit: CommitShaSchema,
  pinnedAt: z.string().nullable(),
  analysisMode: AnalysisModeSchema,
  codeqlLanguage: z.string().nullable(),
  codeqlBuildMode: z.enum(['none', 'autobuild']).nullable(),
  sonarSupport: z.enum([
    'supported',
    'build_required',
    'commercial_edition_only',
    'unsupported_language',
  ]),
});

export const BenchmarkManifestSchema = z.object({
  schemaVersion: z.string().min(1),
  tools: z.object({
    scanner: LocalScannerToolConfigSchema,
    semgrep: DockerToolConfigSchema,
    codeql: CliToolConfigSchema,
    trivy: DockerToolConfigSchema,
    gitleaks: DockerToolConfigSchema,
    sonarqube: DockerToolConfigSchema,
  }),
  groundTruthSuites: z.array(GroundTruthSuitePinSchema),
  repositories: z.array(RepoPinSchema),
});

/**
 * Load and validate the declarative pinned benchmark manifest.
 */
export function loadManifest(manifestPath = DEFAULT_MANIFEST_PATH): BenchmarkManifest {
  const raw = readFileSync(manifestPath, 'utf-8');
  const parsed: unknown = JSON.parse(raw);
  return BenchmarkManifestSchema.parse(parsed);
}

/**
 * Persist a validated benchmark manifest to disk.
 */
export function saveManifest(
  manifest: BenchmarkManifest,
  manifestPath = DEFAULT_MANIFEST_PATH,
): void {
  BenchmarkManifestSchema.parse(manifest);
  writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf-8');
}

/**
 * Resolve remote HEAD commit SHA via `git ls-remote` without cloning.
 */
export function resolveRemoteHeadCommit(url: string): string | null {
  try {
    const out = execFileSync('git', ['ls-remote', url, 'HEAD'], {
      encoding: 'utf-8',
      timeout: 30_000,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const firstLine = out.trim().split(/\r?\n/)[0] ?? '';
    const match = /^([0-9a-f]{40})\s+/i.exec(firstLine);
    return match ? match[1].toLowerCase() : null;
  } catch {
    return null;
  }
}

/**
 * Pin remote HEAD commit SHAs into benchmarks/manifest.json for reproducibility.
 */
export function pinManifestCommits(
  manifestPath = DEFAULT_MANIFEST_PATH,
  filterIds?: string[],
): { pinned: number; failed: string[] } {
  const manifest = loadManifest(manifestPath);
  const now = new Date().toISOString();
  const filterSet = filterIds && filterIds.length > 0 ? new Set(filterIds) : null;

  let pinned = 0;
  const failed: string[] = [];

  const updateTarget = (item: Pick<RepoPin | GroundTruthSuitePin, 'id' | 'url' | 'commit' | 'pinnedAt'>) => {
    if (filterSet && !filterSet.has(item.id)) return;
    const sha = resolveRemoteHeadCommit(item.url);
    if (sha) {
      item.commit = sha;
      item.pinnedAt = now;
      pinned++;
    } else {
      failed.push(item.id);
    }
  };

  for (const suite of manifest.groundTruthSuites) {
    updateTarget(suite);
  }
  for (const repo of manifest.repositories) {
    updateTarget(repo);
  }

  saveManifest(manifest, manifestPath);
  return { pinned, failed };
}

function getCurrentGitHead(repoPath: string): string {
  try {
    return execFileSync('git', ['-C', repoPath, 'rev-parse', 'HEAD'], {
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
  } catch {
    return 'unknown';
  }
}

/**
 * Clone or check out a repository at its pinned commit SHA (falling back cleanly when unpinned).
 */
export function ensurePinnedRepo(
  spec: { id: string; repo?: string; name?: string; url: string; commit: string | null },
  reposDir: string,
): { repoPath: string; resolvedCommit: string } {
  mkdirSync(reposDir, { recursive: true });
  const targetDir = join(reposDir, spec.id);
  const label = spec.repo ?? spec.name ?? spec.id;

  if (!existsSync(targetDir)) {
    if (spec.commit) {
      console.log(`[Clone] Fetching ${label} @ ${spec.commit.slice(0, 8)}...`);
      mkdirSync(targetDir, { recursive: true });
      try {
        execFileSync('git', ['-C', targetDir, 'init', '--quiet'], { stdio: 'inherit' });
        execFileSync('git', ['-C', targetDir, 'remote', 'add', 'origin', spec.url], { stdio: 'inherit' });
        execFileSync(
          'git',
          ['-C', targetDir, 'fetch', '--depth', '1', 'origin', spec.commit],
          { stdio: 'inherit', timeout: 180_000 },
        );
        execFileSync('git', ['-C', targetDir, 'checkout', '--quiet', 'FETCH_HEAD'], { stdio: 'inherit' });
      } catch {
        // Fallback when git server disallows unadvertised SHA fetch
        rmSync(targetDir, { recursive: true, force: true });
        execFileSync('git', ['clone', '--quiet', spec.url, targetDir], {
          stdio: 'inherit',
          timeout: 300_000,
        });
        execFileSync('git', ['-C', targetDir, 'checkout', '--quiet', spec.commit], { stdio: 'inherit' });
      }
    } else {
      console.log(`[Clone] Shallow cloning ${label} (unpinned)...`);
      execFileSync('git', ['clone', '--depth', '1', '--quiet', spec.url, targetDir], {
        stdio: 'inherit',
        timeout: 180_000,
      });
    }
    return { repoPath: targetDir, resolvedCommit: getCurrentGitHead(targetDir) };
  }

  let currentHead = getCurrentGitHead(targetDir);
  if (spec.commit && currentHead !== spec.commit) {
    try {
      execFileSync(
        'git',
        ['-C', targetDir, 'fetch', '--depth', '1', 'origin', spec.commit],
        { stdio: 'ignore', timeout: 120_000 },
      );
      execFileSync('git', ['-C', targetDir, 'checkout', '--quiet', spec.commit], { stdio: 'ignore' });
      currentHead = getCurrentGitHead(targetDir);
    } catch {
      // Keep current checkout if offline or pinned commit unavailable in shallow clone
    }
  }

  return { repoPath: targetDir, resolvedCommit: currentHead };
}
