import { createHash } from 'node:crypto';
import { existsSync, readdirSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { consola } from 'consola';
import type { Finding, ScanResult, ScanSummary, Severity } from '../types/finding.js';
import type { DeepScanConfig } from '../types/config.js';
import type { IScanner, DiscoveredFile, PipelineOptions, ProgressCallback, ScanFileContext } from '../types/scanner.js';
import { discoverFiles, readFileContent } from './file-discovery.js';
import { RuleEngine } from '../rules/rule-engine.js';
import { getLanguageConfig } from '../languages/registry.js';
import { AIValidator } from './ai-validator.js';
import { ASTParser } from './ast-parser.js';
import { buildFileCodeModel } from './code-model.js';
import { buildProjectGraph, type ProjectSymbolGraph } from './project-graph.js';
import { filterSuppressedFindings } from './suppression.js';
import { ScanCache } from './cache.js';
import { DEEPSCAN_VERSION } from '../version.js';

/** DeepScan version */
const VERSION = DEEPSCAN_VERSION;

/**
 * Main scanning pipeline orchestrator
 */
export class ScanPipeline {
  private config: DeepScanConfig;
  private scanners: IScanner[] = [];
  private ruleEngine: RuleEngine;
  private astParser: ASTParser;
  private cache: ScanCache | null = null;
  private findings: Finding[] = [];
  private seenLargeFileHashes = new Set<string>();
  private discoveredLockFiles = new Set<string>();
  private projectGraph: ProjectSymbolGraph | null = null;
  private projectProperties: Map<string, Map<string, string>> = new Map();

  constructor(config: DeepScanConfig) {
    this.config = config;
    this.ruleEngine = new RuleEngine(config);
    this.astParser = new ASTParser();
  }

  /**
   * Register a scanner engine
   */
  addScanner(scanner: IScanner): void {
    this.scanners.push(scanner);
  }

  /**
   * Run the full scanning pipeline
   */
  async run(options: PipelineOptions): Promise<ScanResult> {
    const startTime = Date.now();
    const { targetPath, onProgress } = options;

    consola.start('DeepScan v' + VERSION);
    consola.info(`Target: ${targetPath}`);

    // Step 1: Initialize rule engine
    await this.ruleEngine.initialize();

    // Step 1.2: Initialize local scan cache (include active scanners & scanner config in hash)
    const cacheConfigHash = ScanCache.hashContent(
      JSON.stringify({
        version: VERSION,
        rulesHash: this.ruleEngine.getRulesHash(),
        scanners: this.scanners.map(s => s.type).sort(),
        scannerConfig: this.config.scanners,
        deep: this.config.deep,
      }),
    );
    this.cache = new ScanCache(
      targetPath,
      this.config.cache !== false,
      this.config.cacheLocation,
      cacheConfigHash,
    );
    this.cache.load();

    // Step 1.5: Initialize AST parser (non-blocking, degrades gracefully)
    await this.astParser.initialize();

    // Step 2: Initialize all scanners
    for (const scanner of this.scanners) {
      await scanner.initialize(this.config);
    }

    // Step 3: Discover files
    const files = await discoverFiles(
      targetPath,
      this.config.paths,
      this.config.languages,
      this.config.incremental,
    );

    if (files.length === 0) {
      consola.warn('No files found to scan');
      return this.buildResult(targetPath, startTime, files.length);
    }

    this.discoveredLockFiles = new Set(
      files.filter(f => f.isLockFile).map(f => resolve(f.path).toLowerCase()),
    );

    // Step 3.5: Build lightweight cross-file symbol graph & load .properties config maps when security scanner is enabled
    this.projectGraph =
      this.config.scanners.security.enabled && this.scanners.some(s => s.type === 'security')
        ? buildProjectGraph(files)
        : null;

    this.projectProperties = new Map();
    if (this.config.scanners.security.enabled && this.scanners.some(s => s.type === 'security')) {
      const loadPropsFromPath = (propPath: string) => {
        const propContent = readFileContent(propPath);
        if (!propContent || propContent.length > 256_000) return;
        const propName = basename(propPath);
        let propMap = this.projectProperties.get(propName);
        if (!propMap) {
          propMap = new Map();
          this.projectProperties.set(propName, propMap);
        }
        for (const rawLine of propContent.split('\n')) {
          const line = rawLine.trim();
          if (!line || line.startsWith('#') || line.startsWith('!')) continue;
          const eqIdx = line.search(/[=:]/);
          if (eqIdx <= 0) continue;
          const k = line.slice(0, eqIdx).trim();
          const v = line.slice(eqIdx + 1).trim();
          if (k) propMap.set(k, v);
        }
      };

      for (const f of files) {
        if (f.path.toLowerCase().endsWith('.properties') && f.size <= 256_000) {
          loadPropsFromPath(f.path);
        }
      }

      // Also check standard Java/Maven/Gradle classpath resource directories (even if a .properties file is gitignored)
      const resourceDir = resolve(targetPath, 'src', 'main', 'resources');
      if (existsSync(resourceDir)) {
        try {
          for (const entry of readdirSync(resourceDir)) {
            if (entry.toLowerCase().endsWith('.properties') && !this.projectProperties.has(entry)) {
              loadPropsFromPath(join(resourceDir, entry));
            }
          }
        } catch {
          // ignore unreadable resource dir
        }
      }
    }

    // Step 4: Scan files concurrently with configured worker limit
    let processed = 0;
    const totalFiles = files.length;
    const concurrency = Math.max(1, Math.min(32, this.config.parallel || 4));
    let nextIndex = 0;

    const workers = Array.from({ length: Math.min(concurrency, files.length) }, async () => {
      while (nextIndex < files.length) {
        const currentIndex = nextIndex++;
        const file = files[currentIndex];
        try {
          await this.scanFile(file);
        } catch (error) {
          consola.debug(`Error scanning ${file.relativePath}:`, error);
        }

        processed++;
        if (onProgress) {
          onProgress(processed, totalFiles, file.relativePath);
        }
      }
    });

    await Promise.all(workers);

    // Step 4.5: AI Validation (if enabled)
    if (this.config.ai?.enabled) {
      try {
        const aiValidator = new AIValidator(this.config.ai);
        if (aiValidator.isAvailable()) {
          this.findings = await aiValidator.validateFindings(this.findings);
          // Filter out findings evaluated as false positives
          this.findings = this.findings.filter(f => !f.aiValidation || f.aiValidation.isValid !== false);
        }
      } catch (error) {
        consola.error('AI Validation failed:', error);
      }
    }

    // Step 5: Save cache & Cleanup
    this.cache.save();

    for (const scanner of this.scanners) {
      await scanner.destroy();
    }
    await this.astParser.destroy();

    // Step 6: Build and return result
    const result = this.buildResult(targetPath, startTime, files.length);

    consola.success(
      `Scan complete: ${result.summary.totalFindings} findings in ${result.summary.filesScanned} files (${result.summary.scanDuration}ms)`
    );

    return result;
  }

  /**
   * Scan a single file with all registered scanners
   */
  private async scanFile(file: DiscoveredFile): Promise<void> {
    const content = readFileContent(file.path);
    if (!content) return;

    // Qt Linguist translation files use the .ts extension but are XML, not TypeScript
    if (
      file.language === 'typescript' &&
      /^\s*(?:<\?xml\b|<!DOCTYPE\s+TS\b|<TS\b)/i.test(content.slice(0, 256))
    ) {
      return;
    }

    // Check cache hit
    const contentHash = ScanCache.hashContent(content);
    const cached = this.cache?.get(file.relativePath, contentHash);
    if (cached) {
      for (const f of cached) this.findings.push(f);
      return;
    }

    // Deduplicate byte-identical large files (>32KB) within the same scan run (e.g. amalgamated files copied across tutorial folders)
    if (content.length > 32_768) {
      if (this.seenLargeFileHashes.has(contentHash)) {
        return;
      }
      this.seenLargeFileHashes.add(contentHash);
    }

    // Get language-specific rules
    const rules = this.ruleEngine.getRulesForLanguage(file.language);

    // Build scan context
    // Parse AST tree for context-aware analysis (skip WASM AST parse on lockfiles, IaC/config files, & huge >250KB amalgamated files)
    const skipAst = file.isLockFile || file.language === 'dockerfile' || file.language === 'yaml' || file.language === 'config' || content.length > 250_000;
    const tree = skipAst ? null : await this.astParser.parse(content, file.language, file.path);

    const buildModel =
      !skipAst &&
      !file.isVendorFile &&
      !file.isMinified &&
      !file.isTestFile &&
      file.language !== 'unknown' &&
      (this.config.scanners.security.enabled || Boolean(this.config.scanners.ops?.enabled));

    const codeModel = buildModel
      ? buildFileCodeModel(content, file.path, file.language, tree)
      : undefined;

    const context: ScanFileContext = {
      filePath: file.path,
      relativePath: file.relativePath,
      content,
      language: file.language,
      tree,
      parser: this.astParser.getParser(),
      config: this.config,
      rules,
      discoveredLockFiles: this.discoveredLockFiles,
      codeModel,
      projectGraph: this.projectGraph,
      projectProperties: this.projectProperties,
    };

    const fileFindings: Finding[] = [];

    // Run each scanner
    for (const scanner of this.scanners) {
      try {
        // Skip disabled scanners
        if (scanner.type === 'security' && !this.config.scanners.security.enabled) continue;
        if (scanner.type === 'ops' && !this.config.scanners.ops?.enabled) continue;
        if (scanner.type === 'quality' && !this.config.scanners.quality.enabled) continue;
        if (scanner.type === 'cve' && !this.config.scanners.cve.enabled) continue;

        // CVE scanner only processes non-vendor dependency files
        if (scanner.type === 'cve') {
          if (!file.isDependencyFile || file.isVendorFile) continue;
        }

        // Security, Ops, and Quality scanners skip lock files, vendor/bundle files, minified files, and code unit test files
        // (standalone cert/config files like .pem/.key/.env inside test dirs are still scanned)
        if (scanner.type === 'security' || scanner.type === 'ops' || scanner.type === 'quality') {
          if (file.isLockFile || file.isVendorFile || file.isMinified || file.language === 'unknown') continue;
          if (file.isTestFile && file.language !== 'config') continue;
        }

        // Ops and Quality scanners only run on source code languages (not standalone cert/config/IaC files, HTML templates, or >250KB amalgamated files)
        if (scanner.type === 'ops' || scanner.type === 'quality') {
          const lowerPath = file.path.toLowerCase();
          if (
            file.language === 'config' ||
            file.language === 'dockerfile' ||
            file.language === 'yaml' ||
            lowerPath.endsWith('.erb') ||
            lowerPath.endsWith('.ejs') ||
            lowerPath.endsWith('.html') ||
            content.length > 250_000
          ) {
            continue;
          }
        }

        const findings = await scanner.scanFile(context);

        // Filter by configured severity
        const filteredFindings = findings.filter(f => {
          if (scanner.type === 'security') {
            return this.config.scanners.security.severity.includes(f.severity);
          }
          if (scanner.type === 'ops' && this.config.scanners.ops?.severity?.length) {
            return this.config.scanners.ops.severity.includes(f.severity);
          }
          return true;
        });

        for (const f of filteredFindings) fileFindings.push(f);
      } catch (error) {
        consola.debug(`Scanner ${scanner.name} failed on ${file.relativePath}:`, error);
      }
    }

    // Filter inline suppressions
    const unsuppressed = filterSuppressedFindings(fileFindings, content);
    for (const f of unsuppressed) this.findings.push(f);

    // Cache the result for this file
    this.cache?.set(file.relativePath, contentHash, unsuppressed);
  }

  /**
   * Build the final scan result
   */
  private buildResult(targetPath: string, startTime: number, filesScanned: number): ScanResult {
    const duration = Date.now() - startTime;

    // Deduplicate findings by fingerprint AND smart line+category grouping for security scanner
    const seenFingerprints = new Set<string>();
    const groupedSecurityFindings = new Map<string, Finding[]>();
    const deduped: Finding[] = [];

    for (const finding of this.findings) {
      if (seenFingerprints.has(finding.metadata.fingerprint)) {
        continue;
      }
      seenFingerprints.add(finding.metadata.fingerprint);

      if (finding.scanner === 'security' || finding.scanner === 'ops') {
        // Group by scanner, file, line, and category to catch rules that overlap
        const key = `${finding.scanner}:${finding.location.file}:${finding.location.startLine}:${finding.category}`;
        if (!groupedSecurityFindings.has(key)) {
          groupedSecurityFindings.set(key, []);
        }
        groupedSecurityFindings.get(key)!.push(finding);
      } else {
        deduped.push(finding);
      }
    }

    for (const [_, group] of groupedSecurityFindings.entries()) {
      if (group.length === 1) {
        deduped.push(group[0]);
      } else {
        // Sort to find the best finding to keep:
        // 1. Prefer specific rules (e.g. starting with SEC- or OPS-) over generic ones (starting with security/ or ops/)
        // 2. Prefer higher severity (critical > high > medium > low)
        // 3. Prefer longer/more descriptive message
        group.sort((a, b) => {
          const isGenericA = a.ruleId.startsWith('security/') || a.ruleId.startsWith('ops/');
          const isGenericB = b.ruleId.startsWith('security/') || b.ruleId.startsWith('ops/');

          if (isGenericA && !isGenericB) return 1;
          if (!isGenericA && isGenericB) return -1;

          const isTaintA = a.ruleId.startsWith('SEC-TAINT-');
          const isTaintB = b.ruleId.startsWith('SEC-TAINT-');
          if (isTaintA && !isTaintB) return 1;
          if (!isTaintA && isTaintB) return -1;

          const severityOrder: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
          const aSev = severityOrder[a.severity] ?? 4;
          const bSev = severityOrder[b.severity] ?? 4;
          const sevDiff = aSev - bSev;
          if (sevDiff !== 0) return sevDiff;

          return b.message.length - a.message.length;
        });

        const winner = group[0];
        if (!winner.taintFlow) {
          const withFlow = group.find(g => g.taintFlow && g.taintFlow.length > 0);
          if (withFlow) winner.taintFlow = withFlow.taintFlow;
        }
        deduped.push(winner);
      }
    }

    // Sort findings: critical first, then by file
    deduped.sort((a, b) => {
      const severityOrder: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
      const sevDiff = severityOrder[a.severity] - severityOrder[b.severity];
      if (sevDiff !== 0) return sevDiff;
      return a.location.file.localeCompare(b.location.file);
    });

    // Build summary
    const filesWithFindings = new Set(deduped.map(f => f.location.file)).size;
    const summary: ScanSummary = {
      totalFindings: deduped.length,
      bySeverity: {
        critical: deduped.filter(f => f.severity === 'critical').length,
        high: deduped.filter(f => f.severity === 'high').length,
        medium: deduped.filter(f => f.severity === 'medium').length,
        low: deduped.filter(f => f.severity === 'low').length,
      },
      byScanner: {
        security: deduped.filter(f => f.scanner === 'security').length,
        quality: deduped.filter(f => f.scanner === 'quality').length,
        cve: deduped.filter(f => f.scanner === 'cve').length,
        ops: deduped.filter(f => f.scanner === 'ops').length,
      },
      byCategory: {},
      filesScanned,
      filesWithFindings,
      scanDuration: duration,
      timestamp: new Date().toISOString(),
    };

    // Count by category
    for (const finding of deduped) {
      summary.byCategory[finding.category] = (summary.byCategory[finding.category] || 0) + 1;
    }

    return {
      version: VERSION,
      tool: { name: 'DeepScan', version: VERSION },
      target: targetPath,
      config: this.config.version,
      summary,
      findings: deduped,
    };
  }
}

/**
 * Generate a unique fingerprint for a finding (for deduplication across scans)
 */
export function generateFingerprint(
  ruleId: string,
  filePath: string,
  line: number,
  snippet: string,
): string {
  const hash = createHash('sha256');
  hash.update(`${ruleId}:${filePath}:${line}:${snippet.trim().slice(0, 100)}`);
  return hash.digest('hex').slice(0, 16);
}
