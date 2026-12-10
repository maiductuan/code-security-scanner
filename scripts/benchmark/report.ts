import { formatOwaspScorecardMarkdown } from './owasp-scorer.js';
import type { BenchmarkRunArtifact, ToolRunMetrics } from './types.js';

function formatDuration(ms: number): string {
  if (ms <= 0) return '-';
  return `${(ms / 1000).toFixed(2)}s`;
}

function formatToolCell(metrics?: ToolRunMetrics): string {
  if (!metrics) return '—';
  switch (metrics.status) {
    case 'ok': {
      const f = metrics.findings;
      if (metrics.tool === 'scanner') {
        return `${f.sast} SAST / ${f.secrets} Sec / ${f.cve} CVE / ${f.ops} Ops (${formatDuration(metrics.durationMs)})`;
      }
      if (metrics.tool === 'semgrep') {
        return `${f.sast} SAST / ${f.secrets} Sec (${formatDuration(metrics.durationMs)})`;
      }
      if (metrics.tool === 'codeql') {
        return `${f.sast} SAST (${formatDuration(metrics.durationMs)})`;
      }
      if (metrics.tool === 'trivy') {
        return `${f.cve} CVE / ${f.secrets} Sec (${formatDuration(metrics.durationMs)})`;
      }
      if (metrics.tool === 'gitleaks') {
        return `${f.secrets} Sec (${formatDuration(metrics.durationMs)})`;
      }
      return `${f.total} (${formatDuration(metrics.durationMs)})`;
    }
    case 'build_required':
      return 'build_required';
    case 'commercial_edition_only':
      return 'commercial_edition_only';
    case 'unsupported_language':
      return 'unsupported_language';
    case 'skipped':
      return 'skipped';
    case 'error':
      return `error (${metrics.statusReason ? metrics.statusReason.slice(0, 40) : 'execution error'})`;
  }
}

/**
 * Generate a reproducible, neutral, engineering-grade Markdown benchmark report.
 */
export function generateBenchmarkMarkdown(artifact: BenchmarkRunArtifact): string {
  const { environment: env, repos, owaspScorecards } = artifact;
  const lines: string[] = [];

  lines.push(`# ${env.scannerName} Benchmark Report`);
  lines.push('');
  lines.push('## Run Metadata & Environment');
  lines.push('');
  lines.push(`- **Run ID**: \`${artifact.runId}\``);
  lines.push(`- **Timestamp (UTC)**: \`${artifact.timestamp}\``);
  lines.push(
    `- **Local Scanner**: \`${env.scannerName}@${env.scannerVersion}\` (commit \`${env.scannerCommit}\`)`,
  );
  lines.push(`- **Manifest**: \`${artifact.manifestPath}\``);
  lines.push(
    `- **Host Hardware**: \`${env.cpuModel}\` (${env.cpuCores} cores, ${env.totalMemoryGb} GB RAM) | OS: \`${env.os}\` (\`${env.arch}\`) | Node: \`${env.nodeVersion}\``,
  );
  lines.push('');
  lines.push('## Methodology & Architectural Disclosure');
  lines.push('');
  lines.push(
    '- **Analysis Engine Coverage**: Local scanner uses **Tree-sitter AST parsing** on 5 languages (`JavaScript`, `TypeScript`, `Python`, `Go`, `Java`) and **pattern/heuristic analysis** on the remaining 8 languages (`PHP`, `Ruby`, `Rust`, `C`, `C++`, `C#`, `Kotlin`, `Swift`).',
  );
  lines.push(
    '- **Zero-Build vs Compiled Trade-offs**: Local scanner and Semgrep run zero-build directly on source repositories. CodeQL and SonarQube perform deeper inter-procedural dataflow / type analysis on compiled languages, which requires a clean build (`build_required`) or commercial editions (`commercial_edition_only`) for C/C++/Swift in SonarQube Community.',
  );
  lines.push(
    '- **Raw Verification**: Every executed tool writes unmodified SARIF v2.1.0 output under `raw/<repo-id>/<tool>.sarif`.',
  );
  lines.push('');

  if (owaspScorecards.length > 0) {
    lines.push(formatOwaspScorecardMarkdown(owaspScorecards));
  }

  if (repos.length > 0) {
    lines.push('## Multi-Repository Corpus Results');
    lines.push('');
    lines.push(
      '| Language | Analysis Mode | Repository | Pinned Commit | Files | Local Scanner | Semgrep | CodeQL | Trivy | Gitleaks | SonarQube |',
    );
    lines.push('|---|---|---|---|---:|---|---|---|---|---|---|');

    for (const r of repos) {
      const shortCommit = r.resolvedCommit && r.resolvedCommit !== 'unknown'
        ? `\`${r.resolvedCommit.slice(0, 8)}\``
        : '`unpinned`';

      lines.push(
        `| ${r.language} | \`${r.analysisMode}\` | \`${r.repo}\` | ${shortCommit} | ${r.filesScanned} | ${formatToolCell(r.tools.scanner)} | ${formatToolCell(r.tools.semgrep)} | ${formatToolCell(r.tools.codeql)} | ${formatToolCell(r.tools.trivy)} | ${formatToolCell(r.tools.gitleaks)} | ${formatToolCell(r.tools.sonarqube)} |`,
      );
    }

    lines.push('');
    lines.push('## Raw SARIF & JSON Artifacts');
    lines.push('');
    for (const r of repos) {
      const links = Object.values(r.tools)
        .filter((t): t is ToolRunMetrics => Boolean(t?.rawArtifactPath))
        .map((t) => `[${t.tool}](./${t.rawArtifactPath})`);
      if (links.length > 0) {
        lines.push(`- \`${r.id}\` (\`${r.repo}\`): ${links.join(' • ')}`);
      }
    }
    lines.push('');
  }

  return lines.join('\n');
}
