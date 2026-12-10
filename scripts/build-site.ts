import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import yaml from 'js-yaml';

export interface SiteRulePattern {
  regex?: string;
  pattern?: string;
  message?: string;
}

export interface SiteRule {
  id: string;
  name: string;
  description: string;
  category: string;
  subcategory?: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  confidence: string;
  cwe?: string[];
  owasp?: string[];
  languages: string[];
  patterns: SiteRulePattern[];
  fix?: {
    description: string;
    replacement?: string;
  };
  tags?: string[];
  references?: string[];
  suite: 'security' | 'operations' | 'quality';
}

export interface BuildSiteOptions {
  outDir?: string;
  baseUrl?: string;
  rootDir?: string;
}

export interface BuildSiteSummary {
  outDir: string;
  baseUrl: string;
  htmlPages: number;
  markdownTwins: number;
  rulePages: number;
  totalFiles: number;
}

const DEFAULT_BASE_URL = 'https://maiductuan.github.io/sastops';
const REPO_URL = 'https://github.com/maiductuan/sastops';
const NPM_URL = 'https://www.npmjs.com/package/sastops';
const AUTHOR_NAME = 'Mai Đức Tuấn';

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeJsonLd(data: unknown): string {
  return JSON.stringify(data, null, 2).replace(/</g, '\\u003c');
}

export function ruleIdToSlug(ruleId: string): string {
  return ruleId.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
}

function readPackageVersion(rootDir: string): string {
  try {
    const pkg = JSON.parse(readFileSync(join(rootDir, 'package.json'), 'utf-8')) as {
      version?: string;
    };
    return pkg.version ?? '2.0.1';
  } catch {
    return '2.0.1';
  }
}

function loadBuiltInRules(rootDir: string): SiteRule[] {
  const sources: Array<{ file: string; suite: SiteRule['suite'] }> = [
    { file: 'rules/built-in/security.yml', suite: 'security' },
    { file: 'rules/built-in/operations.yml', suite: 'operations' },
    { file: 'rules/built-in/quality.yml', suite: 'quality' },
  ];

  const all: SiteRule[] = [];
  for (const src of sources) {
    const raw = readFileSync(join(rootDir, src.file), 'utf-8');
    const parsed = yaml.load(raw) as { rules?: Array<Omit<SiteRule, 'suite'>> } | null;
    for (const r of parsed?.rules ?? []) {
      all.push({
        ...r,
        patterns: Array.isArray(r.patterns) ? r.patterns : [],
        languages: Array.isArray(r.languages) ? r.languages : ['*'],
        suite: src.suite,
      });
    }
  }
  return all;
}

const SITE_CSS = `
:root {
  --bg: #0b1020;
  --surface: #121a2e;
  --surface-alt: #18233d;
  --border: #283659;
  --text: #e6ecf7;
  --muted: #9fb0d0;
  --accent: #5eead4;
  --accent-strong: #2dd4bf;
  --link: #7dd3fc;
  --crit: #f87171;
  --high: #fb923c;
  --med: #facc15;
  --low: #60a5fa;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
* { box-sizing: border-box; }
html { background: var(--bg); color: var(--text); font-family: var(--sans); line-height: 1.65; }
body { margin: 0; }
a { color: var(--link); text-decoration: none; }
a:hover, a:focus-visible { text-decoration: underline; }
.wrap { max-width: 1020px; margin: 0 auto; padding: 0 20px; }
header.site-header { background: var(--surface); border-bottom: 1px solid var(--border); padding: 14px 0; }
.header-inner { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; }
.brand { font-weight: 700; font-size: 1.15rem; color: var(--accent); letter-spacing: -0.01em; }
nav.main-nav { display: flex; flex-wrap: wrap; gap: 16px; font-size: 0.95rem; }
nav.main-nav a { color: var(--text); font-weight: 500; }
main { padding: 32px 0 56px; }
h1 { font-size: clamp(1.75rem, 3.2vw, 2.4rem); line-height: 1.2; margin: 0 0 14px; letter-spacing: -0.02em; }
h2 { font-size: 1.4rem; margin: 34px 0 12px; border-bottom: 1px solid var(--border); padding-bottom: 6px; }
h3 { font-size: 1.12rem; margin: 22px 0 8px; }
p { margin: 0 0 14px; }
ul, ol { margin: 0 0 16px; padding-left: 22px; }
li { margin-bottom: 6px; }
.tldr { background: var(--surface); border-left: 4px solid var(--accent-strong); padding: 14px 18px; border-radius: 6px; margin: 16px 0 24px; }
.tldr strong { color: var(--accent); }
.meta-bar { color: var(--muted); font-size: 0.9rem; margin-bottom: 18px; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin: 20px 0 28px; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 16px; }
.card-val { font-size: 1.55rem; font-weight: 700; color: var(--accent); line-height: 1.2; }
.card-lbl { color: var(--muted); font-size: 0.88rem; margin-top: 4px; }
pre { background: #070b16; border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; overflow-x: auto; font-family: var(--mono); font-size: 0.9rem; margin: 0 0 18px; }
code { font-family: var(--mono); font-size: 0.9em; background: var(--surface-alt); padding: 2px 5px; border-radius: 4px; }
pre code { background: transparent; padding: 0; }
table { width: 100%; border-collapse: collapse; margin: 14px 0 24px; font-size: 0.94rem; }
th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { background: var(--surface); color: var(--muted); font-weight: 600; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.03em; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; text-transform: uppercase; }
.sev-critical { background: rgba(248,113,113,0.16); color: var(--crit); }
.sev-high { background: rgba(251,146,60,0.16); color: var(--high); }
.sev-medium { background: rgba(250,204,21,0.16); color: var(--med); }
.sev-low { background: rgba(96,165,250,0.16); color: var(--low); }
.breadcrumbs { font-size: 0.88rem; color: var(--muted); margin-bottom: 16px; }
details { background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 12px 16px; margin-bottom: 10px; }
summary { cursor: pointer; font-weight: 600; }
footer.site-footer { border-top: 1px solid var(--border); background: var(--surface); padding: 24px 0; color: var(--muted); font-size: 0.9rem; }
.footer-links { display: flex; flex-wrap: wrap; gap: 16px; margin-top: 8px; }
`;

interface RenderPageOptions {
  title: string;
  description: string;
  canonicalPath: string;
  baseUrl: string;
  version: string;
  dateIso: string;
  markdownTwinPath?: string;
  jsonLd: unknown[];
  bodyHtml: string;
}

function normalizeUrl(baseUrl: string, path: string): string {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const cleanPath = path.startsWith('/') ? path : `/${path}`;
  return `${cleanBase}${cleanPath}`;
}

function renderHtmlPage(opts: RenderPageOptions): string {
  const canonicalUrl = normalizeUrl(opts.baseUrl, opts.canonicalPath);
  const ogImageUrl = normalizeUrl(opts.baseUrl, '/og-image.svg');
  const mdLinkTag = opts.markdownTwinPath
    ? `\n  <link rel="alternate" type="text/markdown" href="${escapeHtml(normalizeUrl(opts.baseUrl, opts.markdownTwinPath))}">`
    : '';
  const ldScripts = opts.jsonLd
    .map((obj) => `  <script type="application/ld+json">\n${escapeJsonLd(obj)}\n  </script>`)
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeHtml(opts.title)}</title>
  <meta name="description" content="${escapeHtml(opts.description)}">
  <meta name="author" content="${escapeHtml(AUTHOR_NAME)}">
  <meta name="robots" content="index, follow, max-snippet:-1, max-image-preview:large">
  <link rel="canonical" href="${escapeHtml(canonicalUrl)}">${mdLinkTag}
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="SastOps">
  <meta property="og:title" content="${escapeHtml(opts.title)}">
  <meta property="og:description" content="${escapeHtml(opts.description)}">
  <meta property="og:url" content="${escapeHtml(canonicalUrl)}">
  <meta property="og:image" content="${escapeHtml(ogImageUrl)}">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="${escapeHtml(opts.title)}">
  <meta name="twitter:description" content="${escapeHtml(opts.description)}">
  <meta name="twitter:image" content="${escapeHtml(ogImageUrl)}">
  <style>${SITE_CSS}</style>
${ldScripts}
</head>
<body>
  <header class="site-header">
    <div class="wrap header-inner">
      <a class="brand" href="${escapeHtml(normalizeUrl(opts.baseUrl, '/'))}">SastOps v${escapeHtml(opts.version)}</a>
      <nav class="main-nav" aria-label="Primary Navigation">
        <a href="${escapeHtml(normalizeUrl(opts.baseUrl, '/'))}">Home</a>
        <a href="${escapeHtml(normalizeUrl(opts.baseUrl, '/rules/'))}">Rules</a>
        <a href="${escapeHtml(normalizeUrl(opts.baseUrl, '/compare/'))}">Compare</a>
        <a href="${escapeHtml(normalizeUrl(opts.baseUrl, '/benchmarks/'))}">Benchmarks</a>
        <a href="${escapeHtml(normalizeUrl(opts.baseUrl, '/ai-agents/'))}">AI Agents</a>
        <a href="${escapeHtml(REPO_URL)}">GitHub</a>
        <a href="${escapeHtml(NPM_URL)}">npm</a>
      </nav>
    </div>
  </header>
  <main class="wrap">
    <article>
${opts.bodyHtml}
    </article>
  </main>
  <footer class="site-footer">
    <div class="wrap">
      <div><strong>SastOps</strong> — Open-source zero-build SAST, Secrets, Lockfile CVE &amp; OOM/Operations scanner (Apache-2.0). Last updated: <time datetime="${escapeHtml(opts.dateIso)}">${escapeHtml(opts.dateIso.slice(0, 10))}</time>.</div>
      <div class="footer-links">
        <a href="${escapeHtml(REPO_URL)}">GitHub Repository</a>
        <a href="${escapeHtml(NPM_URL)}">npm Package</a>
        <a href="${escapeHtml(normalizeUrl(opts.baseUrl, '/llms.txt'))}">llms.txt</a>
        <a href="${escapeHtml(normalizeUrl(opts.baseUrl, '/llms-full.txt'))}">llms-full.txt</a>
        <a href="${escapeHtml(normalizeUrl(opts.baseUrl, '/.well-known/ai-catalog.json'))}">ai-catalog.json</a>
        <a href="${escapeHtml(normalizeUrl(opts.baseUrl, '/sitemap.xml'))}">sitemap.xml</a>
      </div>
    </div>
  </footer>
</body>
</html>
`;
}

function writeOut(outDir: string, relPath: string, content: string): void {
  const target = join(outDir, relPath);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, content, 'utf-8');
}

function buildComparisonDocs(baseUrl: string, version: string, dateIso: string) {
  const pages = [
    {
      slug: 'sastops-vs-semgrep',
      title: 'SastOps vs Semgrep: Zero-Build SAST, OOM Detection & Lockfile CVE Comparison',
      description:
        'Technical comparison of SastOps and Semgrep OSS covering zero-build SAST, AST vs pattern coverage, OOM-kill operational checks, lockfile CVE scanning, and SARIF workflows.',
      h1: 'SastOps vs Semgrep (OSS & Pro)',
      verdict:
        'SastOps and Semgrep both run zero-build from a CLI and emit SARIF v2.1.0. Semgrep has a larger community rule registry and broader AST coverage across 30+ languages, while SastOps bundles SAST, lockfile-first CVE scanning, and OOM-kill/timeout reliability checks (--ops) in one Apache-2.0 package.',
      competitorName: 'Semgrep',
      rows: [
        ['Execution Model', 'Zero-build CLI (Node.js 20+)', 'Zero-build CLI (Python/OCaml)'],
        ['AST Coverage', 'Tree-sitter AST (5 langs: JS, TS, Python, Go, Java); Pattern/heuristic (8 langs)', 'Generic AST across 30+ languages'],
        ['OOM-Kill & Reliability (--ops)', 'Built-in (unbounded ORM/SQL queries, missing timeouts, leaks, N+1)', 'Not built-in (requires custom rules)'],
        ['Lockfile-First SCA / CVE', 'Built-in (--cve via OSV.dev)', 'Separate product (Semgrep Supply Chain)'],
        ['Cross-File Taint', 'Built-in Apache-2.0 (JS/TS, Python, Java, Go)', 'OSS is intra-file; cross-file requires Pro'],
        ['License', 'Apache-2.0 (100% open source)', 'LGPL-2.1 (OSS) + commercial Pro engine'],
      ],
      whenToChooseCompetitor:
        'Choose Semgrep when you need 2,000+ pre-built community rules across niche languages (Terraform, Rust AST, Ruby AST) or already standardize on Semgrep AppSec Platform.',
      whenToChooseSastops:
        'Choose SastOps when you want SAST + OOM/timeout reliability + lockfile CVE scanning in a single Apache-2.0 CLI (`npx sastops scan`) with cross-file taint tracking included free.',
    },
    {
      slug: 'sastops-vs-codeql',
      title: 'SastOps vs CodeQL: Fast Zero-Build CI Scanning vs Deep Compiled Dataflow',
      description:
        'Fact-based comparison between SastOps and GitHub CodeQL: zero-build speed, compiled language dataflow depth, OWASP Benchmark trade-offs, and running both in GitHub Code Scanning.',
      h1: 'SastOps vs GitHub CodeQL',
      verdict:
        'CodeQL builds a full relational AST/CFG/DFG database and provides deeper inter-procedural taint analysis on compiled languages like Java, C/C++, and C#. SastOps runs zero-build in seconds via npx, covers PHP and Rust (unsupported by CodeQL), and adds OOM-kill & lockfile CVE checks.',
      competitorName: 'GitHub CodeQL',
      rows: [
        ['Build Requirement', 'Zero-build directly on source files', 'Requires clean build / autobuild for Java, Go, C/C++, C#, Swift'],
        ['Analysis Depth', 'Flow-sensitive taint v3 + AST constant folding', 'Full relational semantic database & deep inter-procedural dataflow'],
        ['PHP & Rust Support', 'Supported (pattern/heuristic SAST + Cargo/Composer CVE)', 'Not officially supported'],
        ['OOM-Kill & Ops Checks', 'Built-in (--ops default ON)', 'Security-focused queries only'],
        ['GitHub Code Scanning', 'Native SARIF v2.1.0 upload via Action', 'Native GitHub Security integration'],
        ['Licensing', 'Apache-2.0 for public & private repos', 'Free for public repos; GHAS license required for private org repos'],
      ],
      whenToChooseCompetitor:
        'Choose CodeQL for deep whole-program security audits on compiled Java/C++/C# monorepos where build time and GitHub Advanced Security licensing are already covered.',
      whenToChooseSastops:
        'Choose SastOps for fast PR checks on Node.js/Python/Go/PHP/Rust, private repos without GHAS licensing, or to catch OOM-kills and missing HTTP timeouts alongside CodeQL.',
    },
    {
      slug: 'sastops-vs-sonarqube',
      title: 'SastOps vs SonarQube Community: Lightweight CLI vs Server-Backed Quality Gates',
      description:
        'Compare SastOps and SonarQube Community Edition: zero-infrastructure CLI vs PostgreSQL/JVM server, C/C++/Swift coverage, OOM detection, and lockfile CVE scanning.',
      h1: 'SastOps vs SonarQube Community',
      verdict:
        'SonarQube Community requires hosting a JVM server plus PostgreSQL and compiled artifacts for Java/C#, while gating C, C++, Swift, and deep taint tracking behind paid editions. SastOps runs ephemerally with zero server state via `npx sastops scan` and adds OOM-kill and lockfile CVE scanning.',
      competitorName: 'SonarQube Community',
      rows: [
        ['Infrastructure', 'Single ephemeral CLI (`npx sastops scan`)', 'Requires SonarQube Server + PostgreSQL database'],
        ['Compiled Languages', 'Zero-build source scanning', 'Java/C# require `.class`/MSBuild; C/C++/Swift paywalled in Developer Edition'],
        ['Taint Analysis', 'Flow-sensitive taint v3 included free', 'Cross-file security taint restricted to Developer+ paid editions'],
        ['OOM-Kill & Timeout Ops', 'Built-in (`--ops`)', 'Basic code smells; no dedicated OOM pagination/timeout suite'],
        ['Lockfile CVE Scanning', 'Built-in (`--cve` via OSV.dev)', 'Not built-in (requires third-party plugins)'],
        ['Governance Dashboard', 'HTML, JSON, CSV, SARIF reports in CI', 'Centralized web dashboard, historical trends, enterprise RBAC'],
      ],
      whenToChooseCompetitor:
        'Choose SonarQube when your organization needs a centralized multi-team web portal for long-term technical debt metrics and enterprise quality gate governance.',
      whenToChooseSastops:
        'Choose SastOps when you want an open-source zero-infrastructure scanner that runs locally or in any CI runner in seconds without maintaining servers or databases.',
    },
  ];

  return pages.map((p) => {
    const pagePath = `/compare/${p.slug}/`;
    const mdPath = `/compare/${p.slug}.md`;
    const rowsHtml = p.rows
      .map(
        ([dim, a, b]) =>
          `<tr><td><strong>${escapeHtml(dim)}</strong></td><td>${escapeHtml(a)}</td><td>${escapeHtml(b)}</td></tr>`,
      )
      .join('\n');

    const bodyHtml = `
      <div class="breadcrumbs"><a href="${escapeHtml(normalizeUrl(baseUrl, '/'))}">Home</a> / <a href="${escapeHtml(normalizeUrl(baseUrl, '/compare/'))}">Compare</a> / ${escapeHtml(p.h1)}</div>
      <h1>${escapeHtml(p.h1)}</h1>
      <div class="meta-bar">By ${escapeHtml(AUTHOR_NAME)} · Updated <time datetime="${escapeHtml(dateIso)}">${escapeHtml(dateIso.slice(0, 10))}</time> · <a href="${escapeHtml(normalizeUrl(baseUrl, mdPath))}">View Markdown</a></div>
      <div class="tldr"><strong>Summary:</strong> ${escapeHtml(p.verdict)}</div>

      <h2>Feature &amp; Architecture Comparison</h2>
      <table>
        <thead>
          <tr><th>Dimension</th><th>SastOps v${escapeHtml(version)}</th><th>${escapeHtml(p.competitorName)}</th></tr>
        </thead>
        <tbody>
          ${rowsHtml}
        </tbody>
      </table>

      <h2>When to Choose ${escapeHtml(p.competitorName)}</h2>
      <p>${escapeHtml(p.whenToChooseCompetitor)}</p>

      <h2>When to Choose SastOps</h2>
      <p>${escapeHtml(p.whenToChooseSastops)}</p>

      <h2>Quick Try in CI or Local Terminal</h2>
      <pre><code>npx sastops scan . --scanners security,ops,cve --format sarif --output sastops-results.sarif</code></pre>
    `;

    const jsonLd = [
      {
        '@context': 'https://schema.org',
        '@type': 'TechArticle',
        headline: p.title,
        description: p.description,
        datePublished: '2026-12-10',
        dateModified: dateIso.slice(0, 10),
        author: { '@type': 'Person', name: AUTHOR_NAME },
        publisher: { '@type': 'Organization', name: 'SastOps', url: baseUrl },
        mainEntityOfPage: normalizeUrl(baseUrl, pagePath),
      },
      {
        '@context': 'https://schema.org',
        '@type': 'BreadcrumbList',
        itemListElement: [
          { '@type': 'ListItem', position: 1, name: 'Home', item: normalizeUrl(baseUrl, '/') },
          { '@type': 'ListItem', position: 2, name: 'Compare', item: normalizeUrl(baseUrl, '/compare/') },
          { '@type': 'ListItem', position: 3, name: p.h1, item: normalizeUrl(baseUrl, pagePath) },
        ],
      },
    ];

    const markdown = [
      `# ${p.h1}`,
      '',
      `> ${p.verdict}`,
      '',
      '| Dimension | SastOps | ' + p.competitorName + ' |',
      '|---|---|---|',
      ...p.rows.map(([d, a, b]) => `| ${d} | ${a} | ${b} |`),
      '',
      `## When to Choose ${p.competitorName}`,
      p.whenToChooseCompetitor,
      '',
      '## When to Choose SastOps',
      p.whenToChooseSastops,
      '',
      '```bash',
      'npx sastops scan . --scanners security,ops,cve --format sarif --output sastops-results.sarif',
      '```',
      '',
    ].join('\n');

    return { ...p, pagePath, mdPath, bodyHtml, jsonLd, markdown };
  });
}

function buildRulePages(
  rules: SiteRule[],
  baseUrl: string,
  version: string,
  dateIso: string,
) {
  return rules.map((rule) => {
    const slug = ruleIdToSlug(rule.id);
    const pagePath = `/rules/${slug}/`;
    const cweList = rule.cwe ?? [];
    const owaspList = rule.owasp ?? [];
    const cweLinks =
      cweList.length > 0
        ? cweList
            .map((c) => {
              const num = c.replace(/[^0-9]/g, '');
              return num
                ? `<a href="https://cwe.mitre.org/data/definitions/${escapeHtml(num)}.html">${escapeHtml(c)}</a>`
                : escapeHtml(c);
            })
            .join(', ')
        : 'N/A';

    const patternsHtml =
      rule.patterns.length > 0
        ? `<ul>${rule.patterns
            .map((p) => {
              const label = p.message ?? p.regex ?? p.pattern ?? 'AST/heuristic rule check';
              return `<li>${escapeHtml(label)}</li>`;
            })
            .join('')}</ul>`
        : '<p>Evaluated directly by the built-in AST / complexity analyzer engine.</p>';

    const fixHtml = rule.fix
      ? `<p>${escapeHtml(rule.fix.description)}</p>${
          rule.fix.replacement
            ? `<pre><code>${escapeHtml(rule.fix.replacement)}</code></pre>`
            : ''
        }`
      : '<p>Refactor the flagged block to reduce complexity or eliminate the anti-pattern.</p>';

    const related = rules
      .filter((other) => other.category === rule.category && other.id !== rule.id)
      .slice(0, 5);
    const relatedHtml =
      related.length > 0
        ? `<h2>Related Rules in <code>${escapeHtml(rule.category)}</code></h2><ul>${related
            .map(
              (r) =>
                `<li><a href="${escapeHtml(normalizeUrl(baseUrl, `/rules/${ruleIdToSlug(r.id)}/`))}">${escapeHtml(r.id)}</a> — ${escapeHtml(r.name)}</li>`,
            )
            .join('')}</ul>`
        : '';

    const refsHtml =
      rule.references && rule.references.length > 0
        ? `<h2>References</h2><ul>${rule.references
            .map((u) => `<li><a href="${escapeHtml(u)}">${escapeHtml(u)}</a></li>`)
            .join('')}</ul>`
        : '';

    const summary = `${rule.id} (${rule.severity} severity ${rule.suite} rule): ${rule.description}`;
    const title = `${rule.id}: ${rule.name} — SastOps Rule Documentation`;

    const bodyHtml = `
      <div class="breadcrumbs"><a href="${escapeHtml(normalizeUrl(baseUrl, '/'))}">Home</a> / <a href="${escapeHtml(normalizeUrl(baseUrl, '/rules/'))}">Rules</a> / ${escapeHtml(rule.id)}</div>
      <h1><code>${escapeHtml(rule.id)}</code> — ${escapeHtml(rule.name)}</h1>
      <div class="meta-bar"><span class="badge sev-${escapeHtml(rule.severity)}">${escapeHtml(rule.severity)}</span> · Suite: <code>${escapeHtml(rule.suite)}</code> · Category: <code>${escapeHtml(rule.category)}</code></div>
      <div class="tldr"><strong>What this rule catches:</strong> ${escapeHtml(rule.description)}</div>

      <h2>Rule Metadata</h2>
      <table>
        <tbody>
          <tr><th>Rule ID</th><td><code>${escapeHtml(rule.id)}</code></td></tr>
          <tr><th>Severity / Confidence</th><td><code>${escapeHtml(rule.severity)}</code> / <code>${escapeHtml(rule.confidence)}</code></td></tr>
          <tr><th>CWE</th><td>${cweLinks}</td></tr>
          <tr><th>OWASP</th><td>${owaspList.length > 0 ? owaspList.map((o) => `<code>${escapeHtml(o)}</code>`).join(', ') : 'N/A'}</td></tr>
          <tr><th>Languages</th><td>${rule.languages.map((l) => `<code>${escapeHtml(l)}</code>`).join(', ')}</td></tr>
        </tbody>
      </table>

      <h2>Detected Conditions</h2>
      ${patternsHtml}

      <h2>How to Remediate</h2>
      ${fixHtml}

      <h2>Run or Suppress This Rule</h2>
      <pre><code># Scan with ${escapeHtml(rule.suite)} checks enabled
npx sastops scan . --scanners ${escapeHtml(rule.suite === 'operations' ? 'ops' : rule.suite)}

# Suppress a verified false positive inline
// sastops-disable-next-line ${escapeHtml(rule.id)}</code></pre>

      ${relatedHtml}
      ${refsHtml}
    `;

    const jsonLd = [
      {
        '@context': 'https://schema.org',
        '@type': 'TechArticle',
        headline: title,
        description: summary,
        datePublished: '2026-12-10',
        dateModified: dateIso.slice(0, 10),
        author: { '@type': 'Person', name: AUTHOR_NAME },
        publisher: { '@type': 'Organization', name: 'SastOps', url: baseUrl },
        about: { '@type': 'SoftwareApplication', name: 'SastOps', softwareVersion: version },
        mainEntityOfPage: normalizeUrl(baseUrl, pagePath),
      },
      {
        '@context': 'https://schema.org',
        '@type': 'BreadcrumbList',
        itemListElement: [
          { '@type': 'ListItem', position: 1, name: 'Home', item: normalizeUrl(baseUrl, '/') },
          { '@type': 'ListItem', position: 2, name: 'Rules', item: normalizeUrl(baseUrl, '/rules/') },
          { '@type': 'ListItem', position: 3, name: rule.id, item: normalizeUrl(baseUrl, pagePath) },
        ],
      },
    ];

    return { rule, slug, pagePath, title, description: summary, bodyHtml, jsonLd };
  });
}

/**
 * Generate the complete static SEO + GEO + Agentic documentation hub into `outDir`.
 */
export function buildSite(options: BuildSiteOptions = {}): BuildSiteSummary {
  const rootDir = resolve(options.rootDir ?? process.cwd());
  const outDir = resolve(options.outDir ?? join(rootDir, 'site-dist'));
  const baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, '');
  const version = readPackageVersion(rootDir);
  const dateIso = new Date().toISOString();
  const rules = loadBuiltInRules(rootDir);

  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });

  const htmlUrls: string[] = [];
  let markdownTwins = 0;

  const emitHtml = (relFile: string, canonicalPath: string, opts: Omit<RenderPageOptions, 'baseUrl' | 'version' | 'dateIso' | 'canonicalPath'>) => {
    const html = renderHtmlPage({
      ...opts,
      canonicalPath,
      baseUrl,
      version,
      dateIso,
    });
    writeOut(outDir, relFile, html);
    htmlUrls.push(normalizeUrl(baseUrl, canonicalPath));
  };

  const emitMd = (relFile: string, content: string) => {
    writeOut(outDir, relFile, content);
    markdownTwins++;
  };

  // 1. Homepage (/index.html + /index.md)
  const faqItems = [
    {
      q: 'What is SastOps and how is it different from traditional SAST tools?',
      a: 'SastOps is an open-source Apache-2.0 CLI that combines static security analysis (SAST), secrets detection, lockfile-first CVE scanning, and operational reliability checks (--ops) such as OOM-kill unbounded queries, missing HTTP timeouts, and N+1 loops in a single zero-build command.',
    },
    {
      q: 'Does SastOps require a database server or project build step?',
      a: 'No. Unlike SonarQube Server or compiled CodeQL workflows, SastOps runs ephemerally via `npx sastops scan` directly on source files and lockfiles without PostgreSQL, JVM servers, or build steps.',
    },
    {
      q: 'Which languages use Tree-sitter AST vs pattern matching?',
      a: 'JavaScript, TypeScript, Python, Go, and Java use Tree-sitter AST parsing (`web-tree-sitter`), flow-sensitive taint v3, and constant folding. PHP, Ruby, Rust, C, C++, C#, Kotlin, and Swift use pattern and context-heuristic analyzers.',
    },
    {
      q: 'How accurate is SastOps on independent OWASP Benchmarks?',
      a: 'On unmodified OWASP BenchmarkJava v1.2 (2,740 cases), SastOps achieves an +86.82% Youden Score (86.82% TPR at 0.00% FPR). On OWASP BenchmarkPython v0.1 (1,230 cases), it achieves a +71.10% score (71.93% TPR at 0.83% FPR).',
    },
    {
      q: 'How can AI coding agents like Claude Code, Cursor, or Copilot use SastOps?',
      a: 'Agents and CI pipelines can run `npx sastops scan . --scanners security,ops --format json` after code generation to catch SQLi, XSS, hardcoded secrets, unbounded ORM queries, and missing outbound timeouts before committing.',
    },
  ];

  const faqHtml = faqItems
    .map(
      (f) =>
        `<details open><summary>${escapeHtml(f.q)}</summary><p>${escapeHtml(f.a)}</p></details>`,
    )
    .join('\n');

  const homeDescription =
    'SastOps is a zero-build open-source CLI combining SAST, secrets detection, lockfile-first CVE scanning, and OOM-kill/timeout reliability checks (--ops) with Tree-sitter AST and SARIF v2.1.0.';
  const homeBody = `
      <h1>SastOps: Zero-Build SAST, Secrets, Lockfile CVE &amp; OOM-Kill Scanner</h1>
      <div class="meta-bar">Version <code>${escapeHtml(version)}</code> · Apache-2.0 · Node.js 20+ · <a href="${escapeHtml(normalizeUrl(baseUrl, '/index.md'))}">Markdown Version</a></div>
      <div class="tldr">
        <strong>TL;DR:</strong> <strong>SastOps</strong> (formerly <code>deepscan-cli</code>) is an open-source, zero-build security and operational reliability scanner for modern and AI-assisted codebases. Run <code>npx sastops scan</code> to detect injection vulnerabilities, leaked secrets, lockfile CVEs, and production OOM-kill risks in one pass—emitting GitHub Code Scanning SARIF v2.1.0 without servers or build steps.
      </div>

      <pre><code># Zero-install run on any repository (security + ops enabled by default)
npx sastops scan .

# Full security, OOM/timeout ops, and lockfile CVE scan with SARIF output
npx sastops scan . --scanners security,ops,cve --deep --format sarif --output sastops-results.sarif</code></pre>

      <div class="grid">
        <div class="card"><div class="card-val">86.82%</div><div class="card-lbl">OWASP BenchmarkJava v1.2 Score (0.00% FPR)</div></div>
        <div class="card"><div class="card-val">71.10%</div><div class="card-lbl">OWASP BenchmarkPython v0.1 Score (0.83% FPR)</div></div>
        <div class="card"><div class="card-val">${rules.length} Rules</div><div class="card-lbl">Built-in Security, Operations &amp; Quality Rules</div></div>
        <div class="card"><div class="card-val">0 Servers</div><div class="card-lbl">Runs locally or in CI via npx / GitHub Action</div></div>
      </div>

      <h2>Why SastOps Fits the AI Coding Era</h2>
      <p>AI coding assistants accelerate feature delivery, yet frequently generate subtle production hazards: unbounded <code>findMany()</code> or <code>SELECT *</code> queries without pagination, outbound <code>fetch</code>/<code>axios</code> calls missing timeouts, N+1 loops, and classic injection sinks. SastOps acts as a deterministic verification gate for both human and AI-generated code.</p>

      <h2>Quick Comparison vs. Traditional Tools</h2>
      <table>
        <thead>
          <tr><th>Capability</th><th>SastOps</th><th>Semgrep OSS</th><th>CodeQL</th><th>SonarQube Community</th></tr>
        </thead>
        <tbody>
          <tr><td>Zero-Build Execution</td><td>Yes</td><td>Yes</td><td>Compiled DB required (Java/Go/C++)</td><td>Build required (Java/C#); needs server</td></tr>
          <tr><td>OOM-Kill &amp; Timeout Ops (<code>--ops</code>)</td><td>Built-in</td><td>No</td><td>No</td><td>No</td></tr>
          <tr><td>Lockfile-First CVE (<code>--cve</code>)</td><td>Built-in (OSV.dev)</td><td>Paid add-on</td><td>Dependabot separate</td><td>Plugin required</td></tr>
          <tr><td>Cross-File Taint</td><td>Built-in (Apache-2.0)</td><td>Pro / Paid</td><td>Deepest (compiled DB)</td><td>Developer+ Paid</td></tr>
        </tbody>
      </table>
      <p>Explore detailed trade-offs on the <a href="${escapeHtml(normalizeUrl(baseUrl, '/compare/'))}">Comparison Hub</a> or inspect raw benchmark methodology on <a href="${escapeHtml(normalizeUrl(baseUrl, '/benchmarks/'))}">Benchmarks</a>.</p>

      <h2>Frequently Asked Questions</h2>
      ${faqHtml}
  `;

  emitHtml('index.html', '/', {
    title: 'SastOps — Open-Source Zero-Build SAST, Secrets, CVE & OOM-Kill Scanner',
    description: homeDescription,
    markdownTwinPath: '/index.md',
    bodyHtml: homeBody,
    jsonLd: [
      {
        '@context': 'https://schema.org',
        '@type': 'SoftwareApplication',
        name: 'SastOps',
        alternateName: 'deepscan-cli',
        applicationCategory: 'DeveloperApplication',
        applicationSubCategory: 'Static Application Security Testing (SAST)',
        operatingSystem: 'Linux, macOS, Windows',
        softwareVersion: version,
        license: 'https://opensource.org/licenses/Apache-2.0',
        url: normalizeUrl(baseUrl, '/'),
        downloadUrl: NPM_URL,
        codeRepository: REPO_URL,
        description: homeDescription,
        author: { '@type': 'Person', name: AUTHOR_NAME },
        offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
      },
      {
        '@context': 'https://schema.org',
        '@type': 'WebSite',
        name: 'SastOps Documentation',
        url: normalizeUrl(baseUrl, '/'),
      },
      {
        '@context': 'https://schema.org',
        '@type': 'Organization',
        name: 'SastOps',
        url: normalizeUrl(baseUrl, '/'),
        sameAs: [REPO_URL, NPM_URL],
      },
      {
        '@context': 'https://schema.org',
        '@type': 'FAQPage',
        mainEntity: faqItems.map((f) => ({
          '@type': 'Question',
          name: f.q,
          acceptedAnswer: { '@type': 'Answer', text: f.a },
        })),
      },
    ],
  });

  emitMd(
    'index.md',
    [
      `# SastOps v${version}`,
      '',
      homeDescription,
      '',
      '- Quickstart: `npx sastops scan .`',
      '- OWASP BenchmarkJava v1.2: 86.82% Score (0.00% FPR across 2,740 cases)',
      '- OWASP BenchmarkPython v0.1: 71.10% Score (0.83% FPR across 1,230 cases)',
      `- GitHub: ${REPO_URL}`,
      `- npm: ${NPM_URL}`,
      '',
    ].join('\n'),
  );

  // 2. Compare Hub + 3 Comparison Pages
  const compPages = buildComparisonDocs(baseUrl, version, dateIso);
  const compHubBody = `
    <div class="breadcrumbs"><a href="${escapeHtml(normalizeUrl(baseUrl, '/'))}">Home</a> / Compare</div>
    <h1>Compare SastOps Against Traditional Static Analysis Tools</h1>
    <div class="tldr"><strong>Overview:</strong> SastOps is designed for teams and AI-assisted workflows that want fast zero-build SAST, OOM-kill operational reliability checks, and lockfile-first CVE detection in one Apache-2.0 CLI without maintaining SonarQube servers or CodeQL build pipelines.</div>
    <ul>
      ${compPages
        .map(
          (p) =>
            `<li><a href="${escapeHtml(normalizeUrl(baseUrl, p.pagePath))}"><strong>${escapeHtml(p.h1)}</strong></a> — ${escapeHtml(p.description)}</li>`,
        )
        .join('\n')}
    </ul>
  `;

  emitHtml('compare/index.html', '/compare/', {
    title: 'Compare SastOps vs Semgrep, CodeQL & SonarQube',
    description: 'Neutral technical comparisons of SastOps against Semgrep OSS, GitHub CodeQL, and SonarQube Community.',
    markdownTwinPath: '/compare/index.md',
    bodyHtml: compHubBody,
    jsonLd: [
      {
        '@context': 'https://schema.org',
        '@type': 'CollectionPage',
        name: 'SastOps Tool Comparisons',
        url: normalizeUrl(baseUrl, '/compare/'),
      },
    ],
  });
  emitMd(
    'compare/index.md',
    [
      '# SastOps Comparisons',
      '',
      ...compPages.map((p) => `- [${p.h1}](${normalizeUrl(baseUrl, p.mdPath)}): ${p.verdict}`),
      '',
    ].join('\n'),
  );

  for (const cp of compPages) {
    emitHtml(`compare/${cp.slug}/index.html`, cp.pagePath, {
      title: cp.title,
      description: cp.description,
      markdownTwinPath: cp.mdPath,
      bodyHtml: cp.bodyHtml,
      jsonLd: cp.jsonLd,
    });
    emitMd(`compare/${cp.slug}.md`, cp.markdown);
  }

  // 3. Benchmarks Page (/benchmarks/index.html + /benchmarks/index.md)
  const benchDesc =
    'Reproducible SastOps benchmark methodology and OWASP BenchmarkJava (86.82%, 0% FPR) & BenchmarkPython (71.10%, 0.83% FPR) scorecards with pinned commit SHAs and SARIF artifacts.';
  const benchBody = `
    <div class="breadcrumbs"><a href="${escapeHtml(normalizeUrl(baseUrl, '/'))}">Home</a> / Benchmarks</div>
    <h1>Reproducible Benchmarks &amp; OWASP Ground-Truth Evaluation</h1>
    <div class="meta-bar">By ${escapeHtml(AUTHOR_NAME)} · Updated <time datetime="${escapeHtml(dateIso)}">${escapeHtml(dateIso.slice(0, 10))}</time> · <a href="${escapeHtml(normalizeUrl(baseUrl, '/benchmarks/index.md'))}">View Markdown</a></div>
    <div class="tldr"><strong>Methodology:</strong> Every baseline tool image and all 41 target repositories (39 OSS repos + 2 OWASP Benchmark suites) are commit-pinned in <a href="${escapeHtml(REPO_URL)}/blob/main/benchmarks/manifest.json">benchmarks/manifest.json</a>. Runs output unmodified SARIF v2.1.0 files scored strictly by CWE.</div>

    <h2>Tier 1: Official OWASP Benchmark Scorecards</h2>
    <table>
      <thead><tr><th>Suite</th><th>Cases (Pos / Neg)</th><th>Scan Time</th><th>TPR (Recall)</th><th>FPR</th><th>Youden Score (TPR − FPR)</th><th>Micro F1</th></tr></thead>
      <tbody>
        <tr><td>OWASP BenchmarkJava v1.2</td><td>2,740 (1,415 / 1,325)</td><td>26.8s</td><td>86.82%</td><td>0.00%</td><td>+86.82%</td><td>93.93%</td></tr>
        <tr><td>OWASP BenchmarkPython v0.1</td><td>1,230 (452 / 778)</td><td>6.3s</td><td>71.93%</td><td>0.83%</td><td>+71.10%</td><td>85.75%</td></tr>
      </tbody>
    </table>

    <h2>Engine Coverage Disclosure</h2>
    <table>
      <thead><tr><th>Language Group</th><th>Analysis Engine</th><th>Notes</th></tr></thead>
      <tbody>
        <tr><td>JavaScript, TypeScript, Python, Go, Java</td><td><code>tree-sitter-ast</code></td><td>Tree-sitter WASM grammars, AST constant folding, and flow-sensitive taint v3.</td></tr>
        <tr><td>PHP, Ruby, Rust, C, C++, C#, Kotlin, Swift</td><td><code>pattern-heuristic</code></td><td>Pattern matching paired with context heuristics without a full Tree-sitter grammar yet.</td></tr>
      </tbody>
    </table>

    <h2>Run Benchmarks Locally</h2>
    <pre><code>npm run benchmark:pin
npm run benchmark:owasp
npx tsx scripts/benchmark.ts --suite=repos --lang=javascript,python,go --tools=scanner,semgrep,codeql,trivy,gitleaks</code></pre>
  `;

  emitHtml('benchmarks/index.html', '/benchmarks/', {
    title: 'SastOps Benchmarks — OWASP BenchmarkJava & BenchmarkPython Scorecards',
    description: benchDesc,
    markdownTwinPath: '/benchmarks/index.md',
    bodyHtml: benchBody,
    jsonLd: [
      {
        '@context': 'https://schema.org',
        '@type': 'TechArticle',
        headline: 'SastOps Reproducible Benchmarks & OWASP Ground-Truth Evaluation',
        description: benchDesc,
        datePublished: '2026-12-10',
        dateModified: dateIso.slice(0, 10),
        author: { '@type': 'Person', name: AUTHOR_NAME },
        publisher: { '@type': 'Organization', name: 'SastOps', url: baseUrl },
        mainEntityOfPage: normalizeUrl(baseUrl, '/benchmarks/'),
      },
    ],
  });
  emitMd(
    'benchmarks/index.md',
    [
      '# SastOps Benchmarks & Evaluation',
      '',
      benchDesc,
      '',
      '- OWASP BenchmarkJava v1.2 (2,740 cases): 86.82% TPR, 0.00% FPR, +86.82% Score, 93.93% F1',
      '- OWASP BenchmarkPython v0.1 (1,230 cases): 71.93% TPR, 0.83% FPR, +71.10% Score, 85.75% F1',
      '- Tree-sitter AST languages: JavaScript, TypeScript, Python, Go, Java',
      '- Pattern-heuristic languages: PHP, Ruby, Rust, C, C++, C#, Kotlin, Swift',
      '',
    ].join('\n'),
  );

  // 4. AI Coding Agents Page (/ai-agents/index.html + /ai-agents/index.md)
  const aiDesc =
    'How to use SastOps as a fast zero-build verification guardrail for AI coding agents (Claude Code, Cursor, GitHub Copilot, Codex) to catch SAST flaws and OOM-kill bugs.';
  const aiBody = `
    <div class="breadcrumbs"><a href="${escapeHtml(normalizeUrl(baseUrl, '/'))}">Home</a> / AI Coding Agents</div>
    <h1>SastOps as a Guardrail for AI Coding Agents</h1>
    <div class="meta-bar">By ${escapeHtml(AUTHOR_NAME)} · Updated <time datetime="${escapeHtml(dateIso)}">${escapeHtml(dateIso.slice(0, 10))}</time> · <a href="${escapeHtml(normalizeUrl(baseUrl, '/ai-agents/index.md'))}">View Markdown</a></div>
    <div class="tldr"><strong>Why AI agents need SastOps:</strong> Coding agents frequently generate code that compiles and passes unit tests yet ships subtle production hazards—unbounded database queries (<code>findMany()</code> without <code>take</code>), missing HTTP request timeouts, per-request client leaks, or unsafe SQL/command interpolation. SastOps gives agents structured JSON/SARIF feedback in one fast CLI call.</div>

    <h2>Agent Verification Command (JSON Output)</h2>
    <pre><code>npx sastops scan . --scanners security,ops,cve --format json --fail-on critical,high</code></pre>

    <h2>Common AI-Generated Bugs Caught by <code>--ops</code> &amp; <code>--security</code></h2>
    <ul>
      <li><strong>OOM-Kill Unbounded Queries (<code>ops/unbounded-query</code>):</strong> ORM calls loading entire tables into memory without pagination.</li>
      <li><strong>Missing Outbound Timeouts (<code>ops/missing-http-timeout</code>):</strong> Hanging <code>fetch</code>, <code>axios</code>, or Python <code>requests</code> calls exhausting worker pools.</li>
      <li><strong>SQL / Command Injection (<code>security/sql-injection</code>, <code>security/command-injection</code>):</strong> String interpolation in dynamically generated routes.</li>
      <li><strong>Hallucinated or Vulnerable Packages (<code>--cve</code>):</strong> Lockfile-first resolution verified against OSV.dev.</li>
    </ul>

    <h2>GitHub Code Scanning CI Workflow</h2>
    <pre><code>- name: Run SastOps (SAST + Ops/OOM-Kill)
  uses: maiductuan/sastops@v2.0.0
  with:
    path: '.'
    scanners: 'security,ops'
    fail-on: 'critical,high'
    upload-sarif: 'true'</code></pre>
  `;

  emitHtml('ai-agents/index.html', '/ai-agents/', {
    title: 'SastOps for AI Coding Agents — Security & OOM Guardrails',
    description: aiDesc,
    markdownTwinPath: '/ai-agents/index.md',
    bodyHtml: aiBody,
    jsonLd: [
      {
        '@context': 'https://schema.org',
        '@type': 'TechArticle',
        headline: 'SastOps as a Guardrail for AI Coding Agents',
        description: aiDesc,
        datePublished: '2026-12-10',
        dateModified: dateIso.slice(0, 10),
        author: { '@type': 'Person', name: AUTHOR_NAME },
        publisher: { '@type': 'Organization', name: 'SastOps', url: baseUrl },
        mainEntityOfPage: normalizeUrl(baseUrl, '/ai-agents/'),
      },
    ],
  });
  emitMd(
    'ai-agents/index.md',
    [
      '# SastOps for AI Coding Agents',
      '',
      aiDesc,
      '',
      '```bash',
      'npx sastops scan . --scanners security,ops,cve --format json --fail-on critical,high',
      '```',
      '',
    ].join('\n'),
  );

  // 5. Rules Catalog (/rules/index.html + /rules/index.md + 44 individual rule pages)
  const rulePages = buildRulePages(rules, baseUrl, version, dateIso);
  const rulesTableRows = rulePages
    .map(
      ({ rule, pagePath }) =>
        `<tr><td><a href="${escapeHtml(normalizeUrl(baseUrl, pagePath))}"><code>${escapeHtml(rule.id)}</code></a></td><td><span class="badge sev-${escapeHtml(rule.severity)}">${escapeHtml(rule.severity)}</span></td><td><code>${escapeHtml(rule.suite)}</code></td><td>${escapeHtml(rule.name)}</td><td>${escapeHtml(rule.cwe?.join(', ') ?? '-')}</td></tr>`,
    )
    .join('\n');

  const rulesIndexDesc = `Complete catalog of all ${rules.length} built-in SastOps security, OOM-kill operational reliability, and code quality rules with CWE mappings and fixes.`;
  const rulesIndexBody = `
    <div class="breadcrumbs"><a href="${escapeHtml(normalizeUrl(baseUrl, '/'))}">Home</a> / Rules</div>
    <h1>SastOps Built-In Rules Catalog (${rules.length} Rules)</h1>
    <div class="meta-bar">Updated <time datetime="${escapeHtml(dateIso)}">${escapeHtml(dateIso.slice(0, 10))}</time> · <a href="${escapeHtml(normalizeUrl(baseUrl, '/rules/index.md'))}">View Markdown</a></div>
    <div class="tldr"><strong>Catalog Overview:</strong> SastOps ships ${rules.length} built-in rules across Security (<code>--security</code>), Operations &amp; OOM-Kill Reliability (<code>--ops</code>), and Code Quality (<code>--quality</code>). Each rule page documents affected languages, CWE links, and concrete remediation steps.</div>
    <table>
      <thead><tr><th>Rule ID</th><th>Severity</th><th>Suite</th><th>Name</th><th>CWE</th></tr></thead>
      <tbody>
        ${rulesTableRows}
      </tbody>
    </table>
  `;

  emitHtml('rules/index.html', '/rules/', {
    title: `SastOps Built-In Rules Catalog (${rules.length} Security & Ops Rules)`,
    description: rulesIndexDesc,
    markdownTwinPath: '/rules/index.md',
    bodyHtml: rulesIndexBody,
    jsonLd: [
      {
        '@context': 'https://schema.org',
        '@type': 'CollectionPage',
        name: 'SastOps Built-In Rules Catalog',
        description: rulesIndexDesc,
        url: normalizeUrl(baseUrl, '/rules/'),
      },
    ],
  });
  emitMd(
    'rules/index.md',
    [
      `# SastOps Built-In Rules (${rules.length} Rules)`,
      '',
      ...rulePages.map(
        ({ rule, pagePath }) =>
          `- **${rule.id}** (${rule.severity}, ${rule.suite}): ${rule.description} — [Docs](${normalizeUrl(baseUrl, pagePath)})`,
      ),
      '',
    ].join('\n'),
  );

  for (const rp of rulePages) {
    emitHtml(`rules/${rp.slug}/index.html`, rp.pagePath, {
      title: rp.title,
      description: rp.description,
      bodyHtml: rp.bodyHtml,
      jsonLd: rp.jsonLd,
    });
  }

  // 6. Agentic & Search Discovery Files (robots.txt, sitemap.xml, llms.txt, llms-full.txt, ai-catalog.json, og-image.svg, 404.html)
  const robotsTxt = [
    '# SastOps Search & AI Search Crawler Policy',
    '# Search and AI citation indexing permitted',
    '',
    'User-agent: *',
    'Allow: /',
    'Content-Signal: search=yes, ai-input=yes, ai-train=yes',
    '',
    'User-agent: Googlebot',
    'Allow: /',
    'Content-Signal: search=yes, ai-input=yes, ai-train=yes',
    '',
    'User-agent: OAI-SearchBot',
    'Allow: /',
    'Content-Signal: search=yes, ai-input=yes, ai-train=yes',
    '',
    'User-agent: GPTBot',
    'Allow: /',
    'Content-Signal: search=yes, ai-input=yes, ai-train=yes',
    '',
    'User-agent: ChatGPT-User',
    'Allow: /',
    'Content-Signal: search=yes, ai-input=yes, ai-train=yes',
    '',
    'User-agent: PerplexityBot',
    'Allow: /',
    'Content-Signal: search=yes, ai-input=yes, ai-train=yes',
    '',
    'User-agent: Claude-SearchBot',
    'Allow: /',
    'Content-Signal: search=yes, ai-input=yes, ai-train=yes',
    '',
    'User-agent: ClaudeBot',
    'Allow: /',
    'Content-Signal: search=yes, ai-input=yes, ai-train=yes',
    '',
    'User-agent: Bingbot',
    'Allow: /',
    'Content-Signal: search=yes, ai-input=yes, ai-train=yes',
    '',
    `Sitemap: ${normalizeUrl(baseUrl, '/sitemap.xml')}`,
    '',
  ].join('\n');
  writeOut(outDir, 'robots.txt', robotsTxt);

  const sitemapXml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...htmlUrls.map(
      (u) => `  <url><loc>${escapeHtml(u)}</loc><lastmod>${dateIso.slice(0, 10)}</lastmod></url>`,
    ),
    '</urlset>',
    '',
  ].join('\n');
  writeOut(outDir, 'sitemap.xml', sitemapXml);

  const llmsTxt = [
    '# SastOps',
    '',
    `> Open-source, zero-build SAST, Secrets, Lockfile-First CVE & OOM-Kill Operations scanner CLI (v${version}, Apache-2.0).`,
    '',
    'SastOps runs via `npx sastops scan` with Tree-sitter AST parsing on 5 languages (JavaScript, TypeScript, Python, Go, Java) and pattern/heuristic analysis on 8 additional languages (PHP, Ruby, Rust, C, C++, C#, Kotlin, Swift).',
    '',
    '## Core Documentation',
    `- [Overview & Quickstart](${normalizeUrl(baseUrl, '/index.md')}): CLI quickstart, OWASP summary, and FAQ`,
    `- [Benchmarks & OWASP Scorecards](${normalizeUrl(baseUrl, '/benchmarks/index.md')}): BenchmarkJava v1.2 (86.82% Score, 0% FPR) & BenchmarkPython v0.1 (71.10% Score, 0.83% FPR)`,
    `- [Guardrails for AI Coding Agents](${normalizeUrl(baseUrl, '/ai-agents/index.md')}): JSON/SARIF verification for Cursor, Claude Code, Copilot, and CI`,
    `- [Built-in Rules Catalog (${rules.length} Rules)](${normalizeUrl(baseUrl, '/rules/index.md')}): Security, Operations/OOM-Kill, and Quality rule definitions`,
    '',
    '## Tool Comparisons',
    ...compPages.map(
      (p) => `- [${p.h1}](${normalizeUrl(baseUrl, p.mdPath)}): ${p.verdict}`,
    ),
    '',
    '## Full Reference',
    `- [Complete Single-File Reference (llms-full.txt)](${normalizeUrl(baseUrl, '/llms-full.txt')})`,
    `- [GitHub Repository](${REPO_URL})`,
    `- [npm Package](${NPM_URL})`,
    '',
  ].join('\n');
  writeOut(outDir, 'llms.txt', llmsTxt);

  const llmsFullTxt = [
    llmsTxt,
    '---',
    '',
    '## Built-In Rules Reference',
    '',
    ...rules.map((r) => {
      const fixText = r.fix ? `Fix: ${r.fix.description}` : '';
      return `### ${r.id} — ${r.name}\n- Suite: ${r.suite} | Severity: ${r.severity} | Category: ${r.category}\n- Languages: ${r.languages.join(', ')}\n- CWE: ${r.cwe?.join(', ') ?? 'N/A'}\n- Description: ${r.description}\n${fixText ? `- ${fixText}\n` : ''}`;
    }),
  ].join('\n');
  writeOut(outDir, 'llms-full.txt', llmsFullTxt);

  const aiCatalog = {
    version: '1.0',
    publisher: 'SastOps',
    repository: REPO_URL,
    entries: [
      {
        name: 'SastOps Overview (Markdown)',
        mediaType: 'text/markdown',
        url: normalizeUrl(baseUrl, '/index.md'),
      },
      {
        name: 'SastOps Full Reference (llms-full.txt)',
        mediaType: 'text/plain',
        url: normalizeUrl(baseUrl, '/llms-full.txt'),
      },
      {
        name: 'SastOps vs Semgrep Comparison',
        mediaType: 'text/markdown',
        url: normalizeUrl(baseUrl, '/compare/sastops-vs-semgrep.md'),
      },
      {
        name: 'SastOps vs CodeQL Comparison',
        mediaType: 'text/markdown',
        url: normalizeUrl(baseUrl, '/compare/sastops-vs-codeql.md'),
      },
      {
        name: 'SastOps vs SonarQube Comparison',
        mediaType: 'text/markdown',
        url: normalizeUrl(baseUrl, '/compare/sastops-vs-sonarqube.md'),
      },
      {
        name: 'SastOps Benchmarks & OWASP Scorecards',
        mediaType: 'text/markdown',
        url: normalizeUrl(baseUrl, '/benchmarks/index.md'),
      },
      {
        name: 'SastOps for AI Coding Agents',
        mediaType: 'text/markdown',
        url: normalizeUrl(baseUrl, '/ai-agents/index.md'),
      },
      {
        name: 'SastOps Built-In Rules Catalog',
        mediaType: 'text/markdown',
        url: normalizeUrl(baseUrl, '/rules/index.md'),
      },
    ],
  };
  writeOut(outDir, '.well-known/ai-catalog.json', `${JSON.stringify(aiCatalog, null, 2)}\n`);

  const ogSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
  <rect width="1200" height="630" fill="#0b1020"/>
  <rect x="48" y="48" width="1104" height="534" rx="18" fill="#121a2e" stroke="#283659" stroke-width="2"/>
  <text x="96" y="155" fill="#5eead4" font-family="system-ui,sans-serif" font-size="64" font-weight="800">SastOps v${escapeHtml(version)}</text>
  <text x="96" y="220" fill="#e6ecf7" font-family="system-ui,sans-serif" font-size="34" font-weight="600">Zero-Build SAST, Secrets, Lockfile CVE &amp; OOM-Kill CLI</text>
  <rect x="96" y="275" width="430" height="64" rx="10" fill="#070b16" stroke="#2dd4bf" stroke-width="2"/>
  <text x="122" y="317" fill="#5eead4" font-family="monospace" font-size="28" font-weight="700">$ npx sastops scan .</text>
  <text x="96" y="425" fill="#9fb0d0" font-family="system-ui,sans-serif" font-size="26">OWASP BenchmarkJava v1.2: 86.82% Score (0.00% FPR)</text>
  <text x="96" y="470" fill="#9fb0d0" font-family="system-ui,sans-serif" font-size="26">OWASP BenchmarkPython v0.1: 71.10% Score (0.83% FPR)</text>
  <text x="96" y="535" fill="#7dd3fc" font-family="system-ui,sans-serif" font-size="24">Apache-2.0 · github.com/maiductuan/sastops · npmjs.com/package/sastops</text>
</svg>
`;
  writeOut(outDir, 'og-image.svg', ogSvg);

  const notFoundHtml = renderHtmlPage({
    title: 'Page Not Found — SastOps',
    description: 'The requested SastOps documentation page was not found.',
    canonicalPath: '/404.html',
    baseUrl,
    version,
    dateIso,
    jsonLd: [],
    bodyHtml: `
      <h1>404 — Page Not Found</h1>
      <p>The requested SastOps documentation page does not exist. Start from the <a href="${escapeHtml(normalizeUrl(baseUrl, '/'))}">Home page</a> or browse the <a href="${escapeHtml(normalizeUrl(baseUrl, '/rules/'))}">Built-in Rules Catalog</a>.</p>
    `,
  });
  writeOut(outDir, '404.html', notFoundHtml);

  return {
    outDir,
    baseUrl,
    htmlPages: htmlUrls.length,
    markdownTwins,
    rulePages: rulePages.length,
    totalFiles: htmlUrls.length + markdownTwins + 6, // robots, sitemap, llms, llms-full, ai-catalog, og-image (+ 404.html)
  };
}

if (process.argv[1]?.replace(/\\/g, '/').endsWith('scripts/build-site.ts')) {
  const summary = buildSite();
  console.log(
    `Built SastOps SEO+GEO site in ${summary.outDir}: ${summary.htmlPages} HTML pages (${summary.rulePages} rule pages), ${summary.markdownTwins} Markdown twins.`,
  );
}
