import { resolve } from 'node:path';
import type { Finding, Severity } from '../../types/finding.js';
import type { ScanFileContext, IScanner } from '../../types/scanner.js';
import type { DeepScanConfig } from '../../types/config.js';
import { parseDependencies, findCoveringLockfile, type DependencyInfo } from './parsers/package-parser.js';
import { queryVulnerabilities, type VulnerabilityMatch } from './vulnerability-db.js';
import { createHash } from 'node:crypto';

/**
 * CVE/SCA Scanner - Software Composition Analysis
 *
 * Parses dependency manifests and checks for known vulnerabilities
 * using the OSV (Open Source Vulnerabilities) database.
 */
export class CVEScanner implements IScanner {
  name = 'CVEScanner';
  type = 'cve' as const;
  private config!: DeepScanConfig;

  async initialize(config: DeepScanConfig): Promise<void> {
    this.config = config;
  }

  async scanFile(context: ScanFileContext): Promise<Finding[]> {
    const { content, filePath } = context;
    const findings: Finding[] = [];

    if (!content) return findings;

    try {
      // Skip manifests covered by a lockfile that is already scanned in this run
      const coveringLock = findCoveringLockfile(filePath);
      if (coveringLock && context.discoveredLockFiles?.has(resolve(coveringLock.lockPath).toLowerCase())) {
        return findings;
      }

      // Parse dependencies from manifest file
      const dependencies = parseDependencies(content, filePath);

      if (dependencies.length === 0) return findings;

      // Query for vulnerabilities
      const vulnerabilities = await queryVulnerabilities(dependencies);

      // Convert to findings
      for (const vuln of vulnerabilities) {
        const severity = mapSeverity(vuln.severity);
        const fingerprint = createHash('sha256')
          .update(`cve:${vuln.id}:${vuln.package}:${filePath}`)
          .digest('hex')
          .slice(0, 16);

        const refs = [...(vuln.references || [])];
        if (vuln.id.startsWith('GHSA-')) {
          const ghsaUrl = `https://github.com/advisories/${vuln.id}`;
          if (!refs.includes(ghsaUrl)) {
            refs.unshift(ghsaUrl);
          }
        } else if (vuln.id.startsWith('CVE-')) {
          const cveUrl = `https://nvd.nist.gov/vuln/detail/${vuln.id}`;
          if (!refs.includes(cveUrl)) {
            refs.unshift(cveUrl);
          }
        }

        findings.push({
          id: `cve-${fingerprint.slice(0, 8)}`,
          ruleId: 'cve/known-vulnerability',
          scanner: 'cve',
          severity,
          confidence: 'high',
          category: 'vulnerability',
          title: `${vuln.id}: ${vuln.summary.slice(0, 100)}`,
          message: `Package "${vuln.package}@${vuln.version}" has a known vulnerability: ${vuln.summary}`,
          location: {
            file: filePath,
            startLine: vuln.lineNumber || 1,
            startColumn: 0,
            endLine: vuln.lineNumber || 1,
            endColumn: 0,
            snippet: `${vuln.package}: ${vuln.version}`,
          },
          cwe: vuln.cwe || [],
          fix: {
            description: vuln.fixedVersion
              ? `Upgrade ${vuln.package} to version ${vuln.fixedVersion}`
              : `No fix available yet. Consider finding an alternative package.`,
            references: refs,
          },
          references: refs,
          metadata: {
            fingerprint,
            tags: [
              'cve',
              'dependency',
              vuln.ecosystem,
              ...(vuln.isDirect === true ? ['direct'] : vuln.isDirect === false ? ['transitive'] : []),
            ],
          },
        });
      }
    } catch (error) {
      // Skip on error - network issues, etc.
    }

    return findings;
  }

  async destroy(): Promise<void> {
    // No cleanup needed
  }
}

/**
 * Map vulnerability severity string to our Severity type
 */
function mapSeverity(severity: string): Severity {
  const lower = severity.toLowerCase();
  if (lower === 'critical') return 'critical';
  if (lower === 'high') return 'high';
  if (lower === 'medium' || lower === 'moderate') return 'medium';
  return 'low';
}
