import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { BenchmarkManifestSchema, loadManifest } from '../../scripts/benchmark/manifest.js';
import {
  extractTestNameFromUri,
  parseOwaspExpectedCsv,
  scoreSarifAgainstOwasp,
} from '../../scripts/benchmark/owasp-scorer.js';
import { generateBenchmarkMarkdown } from '../../scripts/benchmark/report.js';
import { parseBenchmarkArgs } from '../../scripts/benchmark.js';
import type { BenchmarkRunArtifact } from '../../scripts/benchmark/types.js';

describe('Benchmark v2 Manifest & Reproducibility', () => {
  it('validates benchmarks/manifest.json with 39 repos, 13 languages, 2 OWASP suites, and zero :latest tags', () => {
    const manifest = loadManifest();
    expect(manifest.schemaVersion).toBe('2.0.0');
    expect(manifest.repositories).toHaveLength(39);
    expect(manifest.groundTruthSuites).toHaveLength(2);

    const languages = new Set(manifest.repositories.map((r) => r.language));
    expect(languages.size).toBe(13);

    // Every Docker tool must have an explicit pinned version tag (never :latest)
    expect(manifest.tools.semgrep.image).not.toMatch(/:latest$/);
    expect(manifest.tools.trivy.image).not.toMatch(/:latest$/);
    expect(manifest.tools.gitleaks.image).not.toMatch(/:latest$/);
    expect(manifest.tools.sonarqube.image).not.toMatch(/:latest$/);

    // Verify AST vs pattern-heuristic assignment matches bundled tree-sitter grammars in package.json
    const pkg = JSON.parse(readFileSync(resolve(process.cwd(), 'package.json'), 'utf-8')) as {
      dependencies: Record<string, string>;
    };
    expect(pkg.dependencies['tree-sitter-javascript']).toBeDefined();
    expect(pkg.dependencies['tree-sitter-typescript']).toBeDefined();
    expect(pkg.dependencies['tree-sitter-python']).toBeDefined();
    expect(pkg.dependencies['tree-sitter-go']).toBeDefined();
    expect(pkg.dependencies['tree-sitter-java']).toBeDefined();

    const astLanguages = new Set(['JavaScript', 'TypeScript', 'Python', 'Go', 'Java']);
    for (const repo of manifest.repositories) {
      const expectedMode = astLanguages.has(repo.language) ? 'tree-sitter-ast' : 'pattern-heuristic';
      expect(repo.analysisMode).toBe(expectedMode);
    }
  });

  it('rejects Docker :latest image tags in manifest schema validation', () => {
    const manifest = loadManifest();
    const mutated = structuredClone(manifest);
    mutated.tools.semgrep.image = 'semgrep/semgrep:latest';
    expect(() => BenchmarkManifestSchema.parse(mutated)).toThrow();
  });
});

describe('OWASP Ground-Truth Scorer', () => {
  it('parses expectedresults CSV ignoring comments and header lines', () => {
    const csv = [
      '# test name, category, real vulnerability, cwe',
      'BenchmarkTest00001,sqli,true,89',
      'BenchmarkTest00002,sqli,false,89',
      'BenchmarkTest00003,hash,true,328',
      'BenchmarkTest00004,xss,false,79',
    ].join('\n');

    const cases = parseOwaspExpectedCsv(csv);
    expect(cases).toEqual([
      { testName: 'BenchmarkTest00001', category: 'sqli', isRealVulnerability: true, cwe: 89 },
      { testName: 'BenchmarkTest00002', category: 'sqli', isRealVulnerability: false, cwe: 89 },
      { testName: 'BenchmarkTest00003', category: 'hash', isRealVulnerability: true, cwe: 328 },
      { testName: 'BenchmarkTest00004', category: 'xss', isRealVulnerability: false, cwe: 79 },
    ]);
  });

  it('extracts normalized test names from Windows and POSIX SARIF URIs', () => {
    expect(extractTestNameFromUri('testcode/BenchmarkTest00001.py')).toBe('BenchmarkTest00001');
    expect(
      extractTestNameFromUri('src\\main\\java\\org\\owasp\\benchmark\\testcode\\BenchmarkTest00420.java'),
    ).toBe('BenchmarkTest00420');
  });

  it('scores SastOps, CodeQL, and Semgrep SARIF formats accurately against OWASP ground truth', () => {
    const expectedCases = parseOwaspExpectedCsv([
      'BenchmarkTest00001,sqli,true,89',
      'BenchmarkTest00002,sqli,false,89',
      'BenchmarkTest00003,xss,true,79',
      'BenchmarkTest00004,xss,false,79',
    ].join('\n'));

    // Synthetic SARIF mixing SastOps relationships, CodeQL external/cwe tags, and Semgrep CWE tags
    const sarifJson = JSON.stringify({
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'mixed-sarif',
              rules: [
                {
                  id: 'SEC-INJ-001',
                  relationships: [{ target: { id: '89', toolComponent: { name: 'CWE' } }, kinds: ['superset'] }],
                },
                {
                  id: 'py/sql-injection',
                  properties: { tags: ['security', 'external/cwe/cwe-089'] },
                },
                {
                  id: 'python.flask.security.audit.xss',
                  properties: { cwe: ['CWE-79: Cross-site Scripting'] },
                },
              ],
            },
          },
          results: [
            // TP for Test00001 (sqli, CWE-89)
            {
              ruleId: 'SEC-INJ-001',
              ruleIndex: 0,
              locations: [{ physicalLocation: { artifactLocation: { uri: 'testcode/BenchmarkTest00001.py' } } }],
            },
            // FP for Test00002 (sqli, realVulnerability=false, flagged with CWE-89 via CodeQL tag)
            {
              ruleId: 'py/sql-injection',
              ruleIndex: 1,
              locations: [{ physicalLocation: { artifactLocation: { uri: 'testcode/BenchmarkTest00002.py' } } }],
            },
            // Unrelated CWE on Test00004 (sqli CWE-89 flagged on an xss test -> must NOT count as xss FP)
            {
              ruleId: 'SEC-INJ-001',
              ruleIndex: 0,
              locations: [{ physicalLocation: { artifactLocation: { uri: 'testcode/BenchmarkTest00004.py' } } }],
            },
            // Test00003 (xss, realVulnerability=true) intentionally NOT flagged -> FN = 1
          ],
        },
      ],
    });

    const scorecard = scoreSarifAgainstOwasp({
      suiteId: 'owasp-benchmark-python',
      suiteName: 'OWASP BenchmarkPython',
      commit: 'abc12345',
      tool: 'test-tool',
      toolVersion: '1.0.0',
      expectedCases,
      sarifJson,
    });

    // Overall: TP=1 (Test00001), FN=1 (Test00003), FP=1 (Test00002), TN=1 (Test00004)
    expect(scorecard.totalCases).toBe(4);
    expect(scorecard.tp).toBe(1);
    expect(scorecard.fn).toBe(1);
    expect(scorecard.fp).toBe(1);
    expect(scorecard.tn).toBe(1);
    expect(scorecard.tpr).toBe(50);
    expect(scorecard.fpr).toBe(50);
    expect(scorecard.precision).toBe(50);
    expect(scorecard.recall).toBe(50);
    expect(scorecard.f1).toBe(50);
    expect(scorecard.youdenIndex).toBe(0);

    const sqli = scorecard.byCategory.find((c) => c.category === 'sqli');
    expect(sqli).toMatchObject({ tp: 1, fn: 0, fp: 1, tn: 0, tpr: 100, fpr: 100 });

    const xss = scorecard.byCategory.find((c) => c.category === 'xss');
    expect(xss).toMatchObject({ tp: 0, fn: 1, fp: 0, tn: 1, tpr: 0, fpr: 0 });
  });
});

describe('Benchmark CLI Arg Parser & Report Generator', () => {
  it('parses suite, tools, --with-docker alias, filters, and --pin-commits flags', () => {
    const opts = parseBenchmarkArgs([
      '--suite=all',
      '--tools=scanner,codeql',
      '--with-docker',
      '--lang=python,go',
      '--repo=py-pygoat',
      '--no-cve',
      '--with-quality',
    ]);

    expect(opts.suite).toBe('all');
    expect(Array.from(opts.tools).sort()).toEqual([
      'codeql',
      'gitleaks',
      'scanner',
      'semgrep',
      'trivy',
    ]);
    expect(opts.filterLangs).toEqual(['python', 'go']);
    expect(opts.filterRepos).toEqual(['py-pygoat']);
    expect(opts.includeCve).toBe(false);
    expect(opts.includeOps).toBe(true);
    expect(opts.includeQuality).toBe(true);

    const pinOpts = parseBenchmarkArgs(['--pin-commits']);
    expect(pinOpts.pinCommits).toBe(true);
  });

  it('generates neutral markdown report with hardware metadata, AST disclosure, and artifact links', () => {
    const artifact: BenchmarkRunArtifact = {
      schemaVersion: '2.0.0',
      runId: 'run-test',
      timestamp: '2026-12-10T00:00:00.000Z',
      manifestPath: 'benchmarks/manifest.json',
      environment: {
        os: 'linux 6.8',
        arch: 'x64',
        cpuModel: 'AMD EPYC',
        cpuCores: 4,
        totalMemoryGb: 16,
        nodeVersion: 'v22.0.0',
        scannerName: 'sastops',
        scannerVersion: '1.3.0',
        scannerCommit: '1234abcd',
      },
      owaspScorecards: [],
      repos: [
        {
          id: 'java-webgoat',
          language: 'Java',
          repo: 'WebGoat/WebGoat',
          tier: 'Vulnerable Benchmark',
          analysisMode: 'tree-sitter-ast',
          pinnedCommit: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
          resolvedCommit: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
          filesScanned: 724,
          tools: {
            scanner: {
              tool: 'scanner',
              version: '1.3.0',
              status: 'ok',
              command: 'sastops scan java-webgoat',
              durationMs: 2500,
              findings: { total: 70, sast: 50, secrets: 10, cve: 5, ops: 5, quality: 0 },
              rawArtifactPath: 'raw/java-webgoat/scanner.sarif',
            },
            sonarqube: {
              tool: 'sonarqube',
              version: '11.2 (Community)',
              status: 'build_required',
              command: 'sonar-scanner',
              durationMs: 0,
              findings: { total: 0, sast: 0, secrets: 0, cve: 0, ops: 0, quality: 0 },
            },
          },
        },
      ],
    };

    const md = generateBenchmarkMarkdown(artifact);
    expect(md).toContain('AMD EPYC');
    expect(md).toContain('Tree-sitter AST parsing');
    expect(md).toContain('pattern/heuristic analysis');
    expect(md).toContain('build_required');
    expect(md).toContain('raw/java-webgoat/scanner.sarif');
    expect(md).not.toContain('FAILED');
  });
});
