# SastOps

<div align="center">

**Zero-Build SAST, Secrets, Lockfile-First CVE & OOM/Operations Scanner in a Single CLI**  
*Tree-sitter AST Context (5 Languages) • Pattern & Heuristic Rules (13 Languages) • SARIF v2.1.0*

[![npm version](https://img.shields.io/npm/v/sastops.svg)](https://www.npmjs.com/package/sastops)
[![Docs & AI-SEO Hub](https://img.shields.io/badge/Docs-sastops.github.io-teal)](https://maiductuan.github.io/sastops/)
[![OWASP BenchmarkJava](https://img.shields.io/badge/OWASP%20BenchmarkJava-86.8%25%20Score%20(0%25%20FPR)-brightgreen)](https://owasp.org/www-project-benchmark/)
[![OWASP BenchmarkPython](https://img.shields.io/badge/OWASP%20BenchmarkPython-71.1%25%20Score%20(0.8%25%20FPR)-brightgreen)](https://owasp.org/www-project-benchmark/)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-SastOps%20Action-blue?logo=githubactions&logoColor=white)](https://github.com/marketplace/actions/deepscan-sast-secrets-cve-oom-scanner)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Node.js](https://img.shields.io/badge/Node.js-20+-green.svg)](https://nodejs.org)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](http://makeapullrequest.com)
[![DevSecOps](https://img.shields.io/badge/Security-Shift--Left-blue)](https://github.com/topics/devsecops)

</div>

---

**SastOps** *(formerly `deepscan-cli`)* is an open-source security and operational reliability CLI built for CI/CD pipelines. It combines **SAST**, **Secrets Detection**, **Lockfile-First SCA/CVE**, and **Production Reliability Checks (`--ops`)**—catching OOM-kill risks, missing outbound timeouts, N+1 queries, and connection leaks—without requiring project builds or external database servers.

---

## ✨ What SastOps Scans

### 🛡️ Security & Container IaC (`--security`, default ON)
- **Injection Detection** — SQLi, Command Injection, Code Injection, and SSRF.
- **XSS & Frontend Security** — DOM sinks (`innerHTML`, `document.write`, React/Vue unsafe rendering).
- **Secrets Detection** — Hardcoded passwords, cloud/API keys, and PEM private keys with test-fixture filtering.
- **Crypto & Auth** — Weak hashing (MD5/SHA1), insecure JWT settings, and cookie misconfigurations.
- **Dockerfile & Compose IaC** — Root final stages, hardcoded `ENV`/`ARG` secrets, remote `ADD`/`curl | sh`, `privileged: true`, and `docker.sock` mounts.

### ⚙️ Operations & OOM-Kill Reliability (`--ops`, default ON)
- **OOM & Unbounded Memory** — API/DB queries loading entire tables without pagination (`findMany()`, `::all()`, `SELECT *` without `LIMIT`), uncapped client `limit` parameters, unbounded body/file buffering, and unbounded in-memory caches.
- **Timeouts & Resilience** — Outbound HTTP calls without timeouts, unbounded retry loops, and unlimited connection pools.
- **Resource & Connection Leaks** — Unclosed HTTP responses/DB handles, uncleaned timers/listeners, and per-request DB/cache client instantiation.
- **Operational Bottlenecks** — N+1 queries inside loops, blocking synchronous I/O/crypto in async handlers, unbounded `Promise.all` fan-out, and ReDoS patterns.

### 🔗 Lockfile-First SCA & Dependency Scanning (`--cve`, opt-in)
- **Lockfile & Manifest Support** — `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `uv.lock`, `poetry.lock`, `Pipfile.lock`, `go.sum`/`go.mod`, `gradle.lockfile`/`libs.versions.toml`/`pom.xml`, `Cargo.lock`, `composer.lock`, `Gemfile.lock`, NuGet.
- **Exact Version Resolution** — Prioritizes resolved lockfile versions over manifest minimum ranges (e.g., `^1.0.0`) and caches OSV.dev queries locally.

### 📊 Code Quality (`--quality`, opt-in)
- **Complexity & Smells** — Cyclomatic & Cognitive complexity limits, semantic duplicate block detection, unused imports, empty catch blocks, and tech debt markers.

### 🧠 Analysis & Taint Capabilities
- **AST Constant Folding & Dead-Branch Pruning** — Statically evaluates compile-time constants, ternaries, `if/else`, `switch`, and Python `match/case` branches so unreachable dead-code paths do not trigger false alarms.
- **Flow-Sensitive, Collection-Aware Taint Engine v3** — Tracks taint in statement order with unconditional kill-sets (un-tainting overwritten constants), key-aware `Map`/`Properties`/`ConfigParser`/`dict` modeling, index-aware `List`/`ArrayList` tracking, inter-procedural helper summaries, and cross-file symbol graphs.
- **Proven-Clean Static Gating & Config Resolution** — Cross-checks static rules against taint cleanliness, recognizes input sanitizers/guards (`ESAPI`, `StringEscapeUtils`, early-return checks), and resolves Java `.properties` files to verify real deployed cipher/hash algorithms.
- **AI-Assisted Validation (Optional)** — Local (Ollama) or Cloud (OpenAI/Anthropic) LLM integration to review edge-case findings and suggest fixes.

---

## 🌍 Language Coverage & Analysis Engine Disclosure

SastOps runs in **zero-build mode** directly on source trees. Internally, analysis depth depends on whether a Tree-sitter WASM grammar is bundled:

| Language Group | Engine Mode | Capabilities |
| :--- | :--- | :--- |
| **JavaScript, TypeScript, Python, Go, Java** | `tree-sitter-ast` | Tree-sitter AST parsing (`web-tree-sitter`), scope/context model, intra- and cross-file taint flow tracking, and rule matching. |
| **PHP, Ruby, Rust, C, C++, C#, Kotlin, Swift** | `pattern-heuristic` | YAML/regex pattern matching paired with context heuristics (`context-analyzer`), without a full Tree-sitter AST grammar yet. |

---

## 🚀 Quick Start

Run directly with `npx` (zero install) or install globally:

```bash
# Zero-install run on current directory (defaults to: security + ops)
npx sastops scan

# Or install globally
npm install -g sastops

# Initialize configuration (.sastops.yml)
sastops init

# Run all scanners including quality & lockfile-first CVE checks
sastops scan ./src --scanners security,ops,quality,cve

# Save a baseline on legacy repos and fail CI only on newly introduced findings
sastops scan ./src --save-baseline .sastops-baseline.json
sastops scan ./src --baseline .sastops-baseline.json --fail-on critical,high
```

### Output Formats

```bash
sastops scan ./src                                # Console (default)
sastops scan ./src --format json --output out.json
sastops scan ./src --format csv --output out.csv
sastops scan ./src --format html --output report.html
sastops scan ./src --format sarif --output sastops-results.sarif
```

---

## ⚙️ Configuration

Create `.sastops.yml` in your project root (or run `sastops init`).  
*Backward compatibility: existing `.deepscan.yml`, `.deepscanignore`, and `// deepscan-disable-next-line` comments continue to work automatically.*

```yaml
version: "1.0"

scanners:
  security:
    enabled: true
    severity: [critical, high, medium]
  ops:
    enabled: true
    severity: [critical, high, medium, low]
  quality:
    enabled: false  # opt-in via --quality or enabled: true
    thresholds:
      maxComplexity: 15
      maxFileLength: 500
      maxFunctionLength: 50
  cve:
    enabled: false  # opt-in via --cve or enabled: true
    sources: [osv]
    failOnSeverity: critical

rules:
  include: ["*"]
  exclude:
    - quality/console-log
  custom:
    - ./my-rules/*.yml

paths:
  exclude:
    - node_modules/**
    - dist/**
    - "**/*.test.ts"

output:
  format: json
  file: sastops-results.json

# AI Validation (optional, OFF by default)
ai:
  enabled: false
  provider: openai  # openai, anthropic, ollama
```

### Presets

```bash
sastops scan --preset node-api
sastops scan --preset python-web
sastops scan --preset java-spring
sastops scan --preset minimal
```

### Inline Suppression

```js
// sastops-disable-next-line SEC-SQL-01
const query = "SELECT * FROM users WHERE id = " + id;
```

---

## 📝 Custom Rules

Create custom rules in YAML format:

```yaml
# my-rules/no-eval.yml
rules:
  - id: custom/no-eval
    name: "Prohibit eval() usage"
    description: "eval() is dangerous and should never be used"
    category: security
    severity: high
    confidence: high
    cwe: [CWE-95]
    languages: [javascript, typescript]
    patterns:
      - regex: "\\beval\\s*\\("
        message: "eval() usage detected"
    fix:
      description: "Use JSON.parse() or a safe parser"
    tags: [injection]
    references:
      - https://cwe.mitre.org/data/definitions/95.html
```

```bash
sastops scan --rules ./my-rules/
```

---

## 🔧 CLI Reference

### Scan Command Options (`sastops scan`)

| Option | Shortcut | Description | Default | Example |
| :--- | :--- | :--- | :--- | :--- |
| `--scanners <names>` | `-s` | Scanners to run (`security`, `ops`, `quality`, `cve`) | `security,ops` | `sastops scan -s security,ops,cve` |
| `--security` | N/A | Run security scanner only | N/A | `sastops scan --security` |
| `--ops` | N/A | Run operational & OOM reliability scanner only | N/A | `sastops scan --ops` |
| `--quality` | N/A | Run quality scanner only | N/A | `sastops scan --quality` |
| `--cve` | N/A | Run CVE/dependency scanner only | N/A | `sastops scan --cve` |
| `--format <format>` | `-f` | Output format: `json`, `csv`, `html`, `sarif`, `console` | `console` | `sastops scan -f html` |
| `--output <file>` | `-o` | Output file path | Stdout / console | `sastops scan -o report.html` |
| `--severity <levels>`| N/A | Filter by severity (`critical`, `high`, `medium`, `low`) | All | `sastops scan --severity critical,high` |
| `--include <patterns>`| N/A | Include file patterns (comma-separated globs) | All files | `sastops scan --include "src/**/*.ts"` |
| `--exclude <patterns>`| N/A | Exclude file patterns (comma-separated globs) | Config defaults | `sastops scan --exclude "tests/**"` |
| `--rules <path>` | N/A | Path to custom rules directory | N/A | `sastops scan --rules ./custom-rules` |
| `--deep` | N/A | Enable deep analysis (taint tracking, semantic analysis) | `false` | `sastops scan --deep` |
| `--ai` | N/A | Enable AI-assisted validation (requires API key) | `false` | `sastops scan --ai` |
| `--ai-provider <p>` | N/A | AI provider: `openai`, `anthropic`, `ollama` | `openai` | `sastops scan --ai --ai-provider ollama` |
| `--parallel <n>` | N/A | Number of parallel execution workers | `4` | `sastops scan --parallel 8` |
| `--incremental` | N/A | Only scan changed files (git-based) | `false` | `sastops scan --incremental` |
| `--preset <name>` | N/A | Use preset config (`node-api`, `python-web`, `java-spring`, `minimal`) | N/A | `sastops scan --preset node-api` |
| `--config <path>` | N/A | Path to configuration file | `.sastops.yml` | `sastops scan --config ./sastops-ci.yml` |

### CLI Subcommands

```bash
sastops rules list
sastops rules list --category injection
sastops rules info security/sql-injection
sastops init --preset node-api
sastops report convert results.json --to html --output report.html
```

---

## 🤖 GitHub Actions (CI/CD & Code Scanning)

Run SastOps on every push and pull request and upload SARIF v2.1.0 results directly to **GitHub Security → Code Scanning**:

```yaml
name: SastOps Security & Ops Check

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  sastops:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run SastOps (SAST + Ops/OOM-Kill)
        uses: maiductuan/sastops@v2.0.0
        with:
          path: '.'
          scanners: 'security,ops'
          fail-on: 'critical,high'
          upload-sarif: 'true'
```

### Action Inputs

| Input | Description | Default |
| :--- | :--- | :--- |
| `path` | Target path to scan | `.` |
| `scanners` | Comma-separated scanners (`security,ops,quality,cve`) | `security,ops` |
| `severity` | Severities to report (`critical,high,medium,low`) | `critical,high,medium,low` |
| `fail-on` | Severities that fail the job (`none` to never fail) | `critical,high` |
| `format` | Output format (`sarif`, `json`, `html`, `csv`, `console`) | `sarif` |
| `output` | Output report file path | `sastops-results.sarif` |
| `upload-sarif` | Upload SARIF report to GitHub Code Scanning | `true` |
| `baseline` | Optional baseline JSON file path to ignore existing findings | `""` |
| `deep` | Enable taint flow & semantic analysis | `false` |

---

## 🤖 AI-Assisted Validation (Optional)

```bash
export OPENAI_API_KEY=sk-...
sastops scan --ai --ai-provider openai

# Or use local Ollama
sastops scan --ai --ai-provider ollama
```

---

## 🏗️ Architecture

```
CLI → Pipeline → File Discovery → Language Detection
                ↓
        Scanner Engines (parallel)
        ├── Security Scanner (AST/patterns, taint, context)
        ├── Operations Scanner (OOM-kill, timeouts, leaks, N+1)
        ├── Quality Scanner (complexity, duplication, metrics)
        └── CVE Scanner (lockfile-first parsing, OSV query)
                ↓
        Rule Engine (built-in + custom YAML rules)
                ↓
        [Optional] AI Validator
                ↓
        Reporter (JSON / CSV / HTML / SARIF / Console)
```

---

## 📊 Reproducible Benchmark & Evaluation Suite

SastOps uses a **three-tier reproducible evaluation framework** documented in [benchmarks/METHODOLOGY.md](./benchmarks/METHODOLOGY.md) with all repositories, OWASP suites, and comparison tools pinned in [benchmarks/manifest.json](./benchmarks/manifest.json):

1. **Tier 1 — Independent Ground-Truth Benchmarks (`npm run benchmark:owasp`)**: Evaluates raw SARIF output from SastOps, **CodeQL (`security-extended`)**, and **Semgrep (`p/default`)** against **OWASP BenchmarkPython** and **OWASP BenchmarkJava** using official TPR, FPR, Precision, Recall, F1, and Youden Index metrics.
2. **Tier 2 — Pinned 39-Repository Corpus (`npm run benchmark`)**: Benchmarks zero-build runtime, SAST/Secrets/CVE/Ops counts, and raw SARIF artifacts across 39 pinned GitHub repositories (13 languages × 3 tiers) against pinned versions of Semgrep (`1.106.0`), CodeQL (`>=2.20.0`), Trivy (`0.59.1`), Gitleaks (`v8.23.3`), and SonarQube Community (`11.2`). Automated execution on `ubuntu-latest` is available via [`.github/workflows/benchmark.yml`](./.github/workflows/benchmark.yml).
3. **Tier 3 — Internal Paired Regression Suite (`npm run evaluate`)**: Runs against `examples/` (paired vulnerable vs. remediated snippets across 8 ecosystems — 106 ground-truth test cases) as a fast CI regression gate. *Note: `examples/` is self-authored for regression testing, not an independent accuracy claim.*

### Official OWASP Benchmark Results (Java v1.2 & Python v0.1)

Executed directly on the repository roots with `sastops scan <repo> --security --deep --no-cache -f json`, scored strictly against OWASP's official `expectedresults-*.csv` ground truth (matching exact CWE per test case):

| Benchmark Suite | Test Cases (Pos / Neg) | Scan Time | Avg TPR (Recall) | **Avg FPR** | **OWASP Score (TPR − FPR)** | Micro Precision | Micro F1 |
| :--- | :---: | ---: | :---: | :---: | :---: | :---: | :---: |
| **[OWASP BenchmarkJava v1.2](https://github.com/OWASP-Benchmark/BenchmarkJava)** | 2,740 (1,415 / 1,325) | **26.8s** | **86.82%** | **0.00%** *(0 / 1,325 FP)* | **+86.82%** | **100.00%** | **93.93%** |
| **[OWASP BenchmarkPython v0.1](https://github.com/OWASP-Benchmark/BenchmarkPython)** | 1,230 (452 / 778) | **6.3s** | **71.93%** | **0.83%** *(13 / 778 FP)* | **+71.10%** | **96.41%** | **85.75%** |

<details>
<summary><b>Click to expand OWASP BenchmarkJava v1.2 & BenchmarkPython v0.1 Per-Category Scorecards</b></summary>

#### OWASP BenchmarkJava v1.2 (0.0% FPR across all 11 CWEs)

| Category | CWE | Pos | Neg | TP | FN | FP | TN | TPR (Recall) | **FPR** | **OWASP Score** |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: |
| **Weak Encryption (`crypto`)** | CWE-327 | 130 | 116 | 130 | 0 | 0 | 116 | **100.0%** | **0.0%** | **+100.0%** |
| **Weak Hash (`hash`)** | CWE-328 | 129 | 107 | 129 | 0 | 0 | 107 | **100.0%** | **0.0%** | **+100.0%** |
| **Insecure Cookie (`securecookie`)** | CWE-614 | 36 | 31 | 36 | 0 | 0 | 31 | **100.0%** | **0.0%** | **+100.0%** |
| **Weak Randomness (`weakrand`)** | CWE-330 | 218 | 275 | 218 | 0 | 0 | 275 | **100.0%** | **0.0%** | **+100.0%** |
| **Cross-Site Scripting (`xss`)** | CWE-79 | 246 | 209 | 220 | 26 | 0 | 209 | **89.4%** | **0.0%** | **+89.4%** |
| **Command Injection (`cmdi`)** | CWE-78 | 126 | 125 | 104 | 22 | 0 | 125 | **82.5%** | **0.0%** | **+82.5%** |
| **SQL Injection (`sqli`)** | CWE-89 | 272 | 232 | 224 | 48 | 0 | 232 | **82.4%** | **0.0%** | **+82.4%** |
| **XPath Injection (`xpathi`)** | CWE-643 | 15 | 20 | 12 | 3 | 0 | 20 | **80.0%** | **0.0%** | **+80.0%** |
| **Path Traversal (`pathtraver`)** | CWE-22 | 133 | 135 | 102 | 31 | 0 | 135 | **76.7%** | **0.0%** | **+76.7%** |
| **LDAP Injection (`ldapi`)** | CWE-90 | 27 | 32 | 20 | 7 | 0 | 32 | **74.1%** | **0.0%** | **+74.1%** |
| **Trust Boundary (`trustbound`)** | CWE-501 | 83 | 43 | 58 | 25 | 0 | 43 | **69.9%** | **0.0%** | **+69.9%** |
| **OVERALL (Macro / Official)** | **11 CWEs** | **1,415** | **1,325** | **1,253** | **162** | **0** | **1,325** | **86.82%** | **0.00%** | **+86.82%** |

#### OWASP BenchmarkPython v0.1 (12/14 categories at 0.0% FPR)

| Category | CWE | Pos | Neg | TP | FN | FP | TN | TPR (Recall) | **FPR** | **OWASP Score** |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: |
| **Weak Hash (`hash`)** | CWE-328 | 71 | 80 | 71 | 0 | 0 | 80 | **100.0%** | **0.0%** | **+100.0%** |
| **Insecure Cookie (`securecookie`)** | CWE-614 | 24 | 15 | 24 | 0 | 0 | 15 | **100.0%** | **0.0%** | **+100.0%** |
| **Weak Randomness (`weakrand`)** | CWE-330 | 99 | 227 | 99 | 0 | 0 | 227 | **100.0%** | **0.0%** | **+100.0%** |
| **XML External Entity (`xxe`)** | CWE-611 | 8 | 20 | 7 | 1 | 0 | 20 | **87.5%** | **0.0%** | **+87.5%** |
| **Open Redirect (`redirect`)** | CWE-601 | 13 | 21 | 10 | 3 | 0 | 21 | **76.9%** | **0.0%** | **+76.9%** |
| **Command Injection (`cmdi`)** | CWE-78 | 13 | 7 | 9 | 4 | 0 | 7 | **69.2%** | **0.0%** | **+69.2%** |
| **Code Injection (`codeinj`)** | CWE-94 | 20 | 33 | 13 | 7 | 0 | 33 | **65.0%** | **0.0%** | **+65.0%** |
| **LDAP Injection (`ldapi`)** | CWE-90 | 16 | 13 | 10 | 6 | 0 | 13 | **62.5%** | **0.0%** | **+62.5%** |
| **Trust Boundary (`trustbound`)** | CWE-501 | 18 | 19 | 11 | 7 | 0 | 19 | **61.1%** | **0.0%** | **+61.1%** |
| **SQL Injection (`sqli`)** | CWE-89 | 5 | 11 | 3 | 2 | 0 | 11 | **60.0%** | **0.0%** | **+60.0%** |
| **Deserialization (`deserialization`)** | CWE-502 | 18 | 36 | 10 | 8 | 0 | 36 | **55.6%** | **0.0%** | **+55.6%** |
| **Path Traversal (`pathtraver`)** | CWE-22 | 65 | 103 | 34 | 31 | 0 | 103 | **52.3%** | **0.0%** | **+52.3%** |
| **Cross-Site Scripting (`xss`)** | CWE-79 | 31 | 58 | 18 | 13 | 2 | 56 | **58.1%** | **3.4%** | **+54.6%** |
| **XPath Injection (`xpathi`)** | CWE-643 | 51 | 135 | 30 | 21 | 11 | 124 | **58.8%** | **8.1%** | **+50.7%** |
| **OVERALL (Macro / Official)** | **14 CWEs** | **452** | **778** | **349** | **103** | **13** | **765** | **71.93%** | **0.83%** | **+71.10%** |

</details>

### Running Benchmarks Locally

```bash
# Refresh/pin remote HEAD commit SHAs into benchmarks/manifest.json
npm run benchmark:pin

# Run Tier 1 OWASP BenchmarkPython ground-truth scoring
npm run benchmark:owasp

# Run Tier 2 corpus on specific languages with Docker/CodeQL baselines
npx tsx scripts/benchmark.ts --suite=repos --lang=javascript,python,go --tools=scanner,semgrep,codeql,trivy,gitleaks

# Run Tier 3 internal CI regression evaluation
npm run evaluate
```

---

## 🛠️ Developer & Source Guide

### Prerequisites
- Node.js >= 20.0.0
- npm

### Setup & Development

```bash
git clone https://github.com/maiductuan/sastops.git
cd sastops
npm install

# Run from source without building (pass -- before CLI flags)
npm run dev -- scan ./src --security --format json
npx tsx src/bin/sastops.ts scan ./src --security

# Validate built-in rulesets
npm run rules:update

# Typecheck, lint, test, evaluate, build
npm run typecheck
npm run lint
npm run test
npm run evaluate
npm run build

# Run compiled CLI
node dist/bin/sastops.js scan ./src
```

---

## 🤖 Guardrail for AI Coding Agents

Coding agents (**Claude Code**, **Cursor**, **GitHub Copilot**, **Codex**) frequently ship code that compiles and passes tests while introducing unpaginated `findMany()` OOM risks, missing HTTP timeouts, or injection sinks. Run SastOps as a deterministic verification gate before committing:

```bash
# Machine-readable JSON output for coding agents and CI gates
npx sastops scan . --scanners security,ops,cve --format json --fail-on critical,high
```

See [SastOps for AI Coding Agents](https://maiductuan.github.io/sastops/ai-agents/) and [`llms.txt`](https://maiductuan.github.io/sastops/llms.txt) for agent integration templates.

---

## 📚 Documentation

- **[Documentation, Rule Catalog & Comparisons](https://maiductuan.github.io/sastops/)** — Interactive docs hub, all 44 rule pages, Semgrep/CodeQL/SonarQube comparisons, and `llms.txt`.
- [Administrator Guide](./docs/admin-guide.md) — System configuration, ruleset validation, and CI/CD CLI options.
- [Benchmark Methodology](./benchmarks/METHODOLOGY.md) — Pinned versions, OWASP scoring methodology, and architectural trade-offs.
- [Launch & Distribution Kit](./docs/launch-kit.md) — Ready-to-post technical launch templates for Show HN, Reddit, Dev.to, and Awesome lists.

---

## 📄 License

Licensed under the [Apache License 2.0](./LICENSE) — Copyright © 2026 SastOps Contributors.
