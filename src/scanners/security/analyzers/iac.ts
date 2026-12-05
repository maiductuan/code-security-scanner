// ─── Infrastructure-as-Code (IaC) Analyzer ─────────────────────────────────
// Phát hiện lỗi bảo mật trong Dockerfile và Docker Compose
// Detects root container execution, hardcoded ENV/ARG secrets, unsafe ADD URL, privileged compose, docker.sock mounts

import type { Finding } from '../../../types/finding.js';
import type { ScanFileContext } from '../../../types/scanner.js';
import { createFinding, extractSnippet } from '../../base-scanner.js';

const DOCKERFILE_RE = /(?:^|[\\/])(?:dockerfile(?:\.[^\\/]+)?|[^\\/]+\.dockerfile)$/i;
const COMPOSE_RE = /(?:^|[\\/])(?:docker-)?compose(?:\.[^\\/]+)?\.ya?ml$/i;

const SAFE_PLACEHOLDER_RE = /(?:example|placeholder|your[_-]|\bchangeme\b|change[_-]me|dummy|test|dev[_-]?only|xxx)/i;

/**
 * Analyze Dockerfile and Docker Compose manifests for container & IaC security misconfigurations.
 */
export function analyzeIaC(context: ScanFileContext): Finding[] {
  const { content, filePath } = context;
  if (!content || content.length < 10) return [];

  if (DOCKERFILE_RE.test(filePath)) {
    return analyzeDockerfile(content, filePath);
  }
  if (COMPOSE_RE.test(filePath)) {
    return analyzeComposeFile(content, filePath);
  }

  return [];
}

function analyzeDockerfile(content: string, filePath: string): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split('\n');

  let currentFromImage = '';
  let lastFromLine = 0;
  let finalUser = '';
  let finalUserLine = 0;
  let hasRuntimeEntrypoint = false;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const fromMatch = trimmed.match(/^FROM\s+(\S+)/i);
    if (fromMatch) {
      currentFromImage = fromMatch[1];
      lastFromLine = i + 1;
      // Reset stage USER/runtime tracking per final stage
      finalUser = '';
      finalUserLine = 0;
      hasRuntimeEntrypoint = false;
      continue;
    }

    const userMatch = trimmed.match(/^USER\s+([^\s#]+)/i);
    if (userMatch) {
      finalUser = userMatch[1];
      finalUserLine = i + 1;
      continue;
    }

    if (/^(?:CMD|ENTRYPOINT)\b/i.test(trimmed)) {
      hasRuntimeEntrypoint = true;
    }

    // SEC-IAC-002: Hardcoded secrets in Dockerfile ENV / ARG
    const envArgMatch = trimmed.match(/^(?:ENV|ARG)\s+([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|ACCESS_KEY|AUTH_TOKEN|PRIVATE_KEY|TOKEN)[A-Z0-9_]*)\s*(?:=|\s+)\s*(.+)$/i);
    if (envArgMatch) {
      const val = envArgMatch[2].replace(/^["']|["']$/g, '').trim();
      if (
        val.length >= 6 &&
        !val.startsWith('$') &&
        !val.includes('${') &&
        !SAFE_PLACEHOLDER_RE.test(val)
      ) {
        findings.push(
          createFinding({
            ruleId: 'SEC-IAC-002',
            scanner: 'security',
            severity: 'critical',
            confidence: 'high',
            category: 'secrets',
            subcategory: 'container-secret',
            title: 'Hardcoded Secret in Dockerfile',
            message: `Dockerfile ${envArgMatch[1]} embeds a hardcoded secret into the image layer – pass runtime secrets via mounts or environment injection`,
            filePath,
            lineNumber: i + 1,
            column: 1,
            snippet: extractSnippet(content, i + 1),
            cwe: ['CWE-798'],
            owasp: ['A07:2021'],
            fix: {
              description: 'Do not bake secrets into ENV/ARG directives; pass them at runtime or use Docker BuildKit secrets.',
              references: ['https://docs.docker.com/build/building/secrets/'],
            },
            tags: ['iac', 'docker', 'secrets'],
          }),
        );
      }
    }

    // SEC-IAC-003: ADD with remote HTTP(S) URL
    if (/^ADD\s+(?:--[a-z-]+\S*\s+)*https?:\/\//i.test(trimmed)) {
      findings.push(
        createFinding({
          ruleId: 'SEC-IAC-003',
          scanner: 'security',
          severity: 'high',
          confidence: 'high',
          category: 'api-security',
          subcategory: 'supply-chain',
          title: 'Insecure Remote ADD in Dockerfile',
          message: 'Dockerfile ADD fetches a remote HTTP/HTTPS resource without integrity verification – prefer curl/wget with checksum verification + COPY',
          filePath,
          lineNumber: i + 1,
          column: 1,
          snippet: extractSnippet(content, i + 1),
          cwe: ['CWE-829'],
          owasp: ['A08:2021'],
          fix: {
            description: 'Use curl/wget verified against a SHA-256 checksum inside a RUN instruction, or COPY local verified artifacts.',
            references: ['https://docs.docker.com/develop/develop-images/dockerfile_best-practices/#add-or-copy'],
          },
          tags: ['iac', 'docker', 'supply-chain'],
        }),
      );
    }

    // SEC-IAC-005: Pipe remote script directly into shell in RUN
    if (/^RUN\b/i.test(trimmed) && /\b(?:curl|wget)\b[^|\n]+\|\s*(?:sh|bash|zsh|dash)\b/i.test(trimmed)) {
      findings.push(
        createFinding({
          ruleId: 'SEC-IAC-005',
          scanner: 'security',
          severity: 'high',
          confidence: 'high',
          category: 'injection',
          subcategory: 'remote-code-execution',
          title: 'Untrusted Remote Script Piped to Shell in Dockerfile',
          message: 'Dockerfile pipes a remote script directly into a shell (`curl | sh`) without integrity verification',
          filePath,
          lineNumber: i + 1,
          column: 1,
          snippet: extractSnippet(content, i + 1),
          cwe: ['CWE-829'],
          owasp: ['A08:2021'],
          fix: {
            description: 'Download the installer script first, verify its SHA-256 checksum or GPG signature, then execute it.',
            references: ['https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/'],
          },
          tags: ['iac', 'docker', 'supply-chain'],
        }),
      );
    }
  }

  // SEC-IAC-001: Running final container stage as root
  const isNonRootBase = /(?:distroless\/.+:nonroot|-unprivileged\b)/i.test(currentFromImage);
  const isScratchBase = /^scratch(?:$|[:@])/i.test(currentFromImage);
  if (lastFromLine > 0 && !isNonRootBase && !isScratchBase) {
    const isExplicitRoot = /^(?:root|0(?::0)?)$/i.test(finalUser);
    const isMissingUserWithRuntime = finalUser === '' && hasRuntimeEntrypoint;

    if (isExplicitRoot || isMissingUserWithRuntime) {
      const targetLine = isExplicitRoot ? finalUserLine : lastFromLine;
      findings.push(
        createFinding({
          ruleId: 'SEC-IAC-001',
          scanner: 'security',
          severity: 'high',
          confidence: 'high',
          category: 'auth',
          subcategory: 'least-privilege',
          title: 'Container Runs as Root User',
          message: isExplicitRoot
            ? `Dockerfile explicitly switches to root user (${finalUser}) in final stage`
            : 'Dockerfile defines a runtime CMD/ENTRYPOINT without a non-root USER directive – container runs as root',
          filePath,
          lineNumber: targetLine,
          column: 1,
          snippet: extractSnippet(content, targetLine),
          cwe: ['CWE-250'],
          owasp: ['A05:2021'],
          fix: {
            description: 'Create and switch to a dedicated non-root user before CMD/ENTRYPOINT (e.g., `USER node` or `USER appuser`).',
            references: ['https://cwe.mitre.org/data/definitions/250.html'],
          },
          tags: ['iac', 'docker', 'least-privilege'],
        }),
      );
    }
  }

  return findings;
}

function analyzeComposeFile(content: string, filePath: string): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    // SEC-IAC-004: privileged: true
    if (/^privileged\s*:\s*true\b/i.test(trimmed)) {
      findings.push(
        createFinding({
          ruleId: 'SEC-IAC-004',
          scanner: 'security',
          severity: 'critical',
          confidence: 'high',
          category: 'auth',
          subcategory: 'container-privilege',
          title: 'Privileged Container Mode Enabled',
          message: 'Docker Compose service runs with `privileged: true` – grants full host kernel capabilities and breaks container isolation',
          filePath,
          lineNumber: i + 1,
          column: 1,
          snippet: extractSnippet(content, i + 1),
          cwe: ['CWE-250'],
          owasp: ['A05:2021'],
          fix: {
            description: 'Remove `privileged: true` and grant only the minimal required Linux capabilities with `cap_add`.',
            references: ['https://cwe.mitre.org/data/definitions/250.html'],
          },
          tags: ['iac', 'docker-compose', 'privilege-escalation'],
        }),
      );
    }

    // SEC-IAC-004: docker.sock mount
    if (/\/var\/run\/docker\.sock\b/.test(trimmed)) {
      findings.push(
        createFinding({
          ruleId: 'SEC-IAC-004',
          scanner: 'security',
          severity: 'critical',
          confidence: 'high',
          category: 'auth',
          subcategory: 'container-escape',
          title: 'Docker Socket Mounted into Container',
          message: 'Docker Compose mounts `/var/run/docker.sock` – allows container compromise to escalate directly to host root',
          filePath,
          lineNumber: i + 1,
          column: 1,
          snippet: extractSnippet(content, i + 1),
          cwe: ['CWE-250'],
          owasp: ['A05:2021'],
          fix: {
            description: 'Avoid mounting `/var/run/docker.sock` into application containers, or isolate access behind a restricted Docker socket proxy.',
            references: ['https://cwe.mitre.org/data/definitions/250.html'],
          },
          tags: ['iac', 'docker-compose', 'container-escape'],
        }),
      );
    }
  }

  return findings;
}
