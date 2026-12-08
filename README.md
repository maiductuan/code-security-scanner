# 🚀 DeepScan: The Ultimate Open-Source SAST & DevSecOps Scanner

<div align="center">

**The 100% Free, Lightning-Fast Alternative to Commercial SAST Tools.**  
*Zero False Positives Architecture • AST-Powered Context • AI Auto-Remediation*

[![npm version](https://img.shields.io/npm/v/deepscan-cli.svg)](https://www.npmjs.com/package/deepscan-cli)
[![OWASP BenchmarkJava](https://img.shields.io/badge/OWASP%20BenchmarkJava-86.8%25%20Score%20(0%25%20FPR)-brightgreen)](https://owasp.org/www-project-benchmark/)
[![OWASP BenchmarkPython](https://img.shields.io/badge/OWASP%20BenchmarkPython-71.1%25%20Score%20(0.8%25%20FPR)-brightgreen)](https://owasp.org/www-project-benchmark/)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-DeepScan%20Action-blue?logo=githubactions&logoColor=white)](https://github.com/marketplace/actions/deepscan-sast-secrets-cve-oom-scanner)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Node.js](https://img.shields.io/badge/Node.js-20+-green.svg)](https://nodejs.org)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](http://makeapullrequest.com)
[![DevSecOps](https://img.shields.io/badge/Security-Shift--Left-blue)](https://github.com/topics/devsecops)

</div>

---

**DeepScan** is a next-generation open-source security & code quality scanner built for modern DevSecOps pipelines. It combines **Static Application Security Testing (SAST)**, **Software Composition Analysis (SCA)**, and **Secrets Detection** into a single, blazing-fast CLI tool.

Tired of commercial tools like SonarQube, Checkmarx, or Semgrep drowning your CI/CD in false positives? DeepScan uses **Tree-sitter AST parsing** and **Semantic Context Analysis** to reduce false alerts by over 80% compared to traditional regex-based scanners.

## ✨ Why Choose DeepScan? (Features)

### 🛡️ Enterprise-Grade SAST & Container IaC
- **Injection Detection** — Catch SQLi, Command Injection, Code Injection, and SSRF.
- **XSS & Frontend Security** — Deep DOM analysis (`innerHTML`, `document.write`, React/Vue sinks).
- **Advanced Secrets Detection** — Flag hardcoded passwords, API keys, and high-entropy tokens with zero test-file noise.
- **Crypto & Auth** — Prevent weak hashing (MD5/SHA1), insecure JWTs, and session misconfigurations.
- **Dockerfile & Compose IaC** — Flag root final stages, hardcoded `ENV`/`ARG` secrets, remote `ADD`/`curl | sh`, `privileged: true`, and `docker.sock` mounts.

### ⚙️ Operations & OOM-Kill Reliability (`--ops`)
- **OOM & Unbounded Memory** — Detect API/DB queries loading entire tables without pagination (`findMany()`, `::all()`, `SELECT *` without `LIMIT`), uncapped client `limit` parameters, unbounded body/file buffering, and unbounded in-memory caches.
- **Timeouts & Resilience** — Flag outbound HTTP calls without timeouts, infinite retry loops without max attempts, and unlimited connection pool settings.
- **Resource & Connection Leaks** — Catch unclosed HTTP responses/DB handles, uncleaned timers/listeners, and DB/cache clients instantiated per request.
- **Operational Bottlenecks** — Identify N+1 queries inside loops, blocking synchronous I/O/crypto in async route handlers, unbounded `Promise.all` fan-out, and ReDoS patterns.

### 📊 Code Quality & Clean Code (opt-in via `--quality`)
- **Complexity Analysis** — Enforce Cyclomatic & Cognitive complexity limits.
- **Code Duplication** — Semantic duplicate block detection with coalesced reporting.
- **Code Smells** — Catch unused imports, magic numbers, empty catch blocks, and tech debt (TODO/FIXME).

### 🔗 Lockfile-First SCA & Dependency Scanning (`--cve`)
- **Universal Package & Lockfile Support** — `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `uv.lock`, `poetry.lock`, `Pipfile.lock`, `go.sum`/`go.mod`, `gradle.lockfile`/`libs.versions.toml`/`pom.xml`, `Cargo.lock`, `composer.lock`, `Gemfile.lock`, NuGet.
- **Zero Minimum-Range False Positives** — Monorepo-aware lockfile resolution strictly prioritizes exact locked versions over manifest minimum ranges (e.g., `^1.0.0`) and caches OSV.dev queries locally.

### 🧠 Next-Gen Capabilities (The "Secret Sauce")
- **AST Constant Folding & Dead-Branch Pruning** — Statically evaluates compile-time constants, ternaries, `if/else`, `switch`, and Python `match/case` branches so unreachable dead-code paths never trigger false alarms.
- **Flow-Sensitive, Collection-Aware Taint Engine v3** — Tracks taint in statement order with unconditional kill-sets (un-tainting overwritten constants), key-aware `Map`/`Properties`/`ConfigParser`/`dict` modeling, index-aware `List`/`ArrayList` tracking, inter-procedural helper summaries, and cross-file symbol graphs.
- **Proven-Clean Static Gating & Config Resolution** — Cross-checks static rules against taint cleanliness, recognizes input sanitizers/guards (`ESAPI`, `StringEscapeUtils`, early-return checks), and resolves Java `.properties` files to verify real deployed cipher/hash algorithms.
- **AI-Assisted Remediation** — Local (Ollama) or Cloud (OpenAI/Anthropic) LLM integration to automatically suggest fixes and weed out edge-case false alarms.

### 🌍 Universal Language Support
Scan your entire monorepo without installing 10 different tools:  
`JavaScript`, `TypeScript`, `Python`, `Java`, `Go`, `C/C++`, `C#`, `PHP`, `Ruby`, `Rust`, `Kotlin`, `Swift`

---

## 🚀 Quick Start

### Installation

Install globally from [npm](https://www.npmjs.com/package/deepscan-cli):

```bash
npm install -g deepscan-cli
```

### Basic Usage

```bash
# Initialize configuration
deepscan init

# Scan current directory (defaults to: security + ops)
deepscan scan

# Explicitly include quality & lockfile-first CVE scanners
deepscan scan ./src --scanners security,ops,quality,cve

# Save a baseline on legacy repos and fail CI only on newly introduced findings
deepscan scan ./src --save-baseline .deepscan-baseline.json
deepscan scan ./src --baseline .deepscan-baseline.json --fail-on critical,high

# Scan with specific format output
deepscan scan ./src --format json --output results.json
```

### Output Formats

```bash
# Console (default) — Beautiful terminal output
deepscan scan ./src

# JSON — Machine-readable
deepscan scan ./src --format json

# CSV — Spreadsheet compatible
deepscan scan ./src --format csv --output results.csv

# HTML — Interactive dashboard report
deepscan scan ./src --format html --output report.html

# SARIF — GitHub Code Scanning compatible
deepscan scan ./src --format sarif --output results.sarif
```

---

## ⚙️ Configuration

Create a `.deepscan.yml` in your project root:

```yaml
version: "1.0"

scanners:
  security:
    enabled: true
    severity: [critical, high, medium]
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
  ops:
    enabled: true
    severity: [critical, high, medium, low]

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
  file: deepscan-results.json

# AI Validation (optional, OFF by default)
ai:
  enabled: false
  provider: openai  # openai, anthropic, ollama
```

### Presets

```bash
# Use a preset for common project types
deepscan scan --preset node-api
deepscan scan --preset python-web
deepscan scan --preset java-spring
deepscan scan --preset minimal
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
# Use custom rules
deepscan scan --rules ./my-rules/
```

---

## 🔧 CLI Reference

### Scan Command Options (`deepscan scan`)

| Option | Shortcut | Description | Default | Example |
| :--- | :--- | :--- | :--- | :--- |
| `--scanners <names>` | `-s` | Comma-separated list of scanner engines to run (`security`, `ops`, `quality`, `cve`) | `security,ops` | `deepscan scan -s security,ops,cve` |
| `--security` | N/A | Run security scanner only | N/A | `deepscan scan --security` |
| `--ops` | N/A | Run operational & OOM reliability scanner only | N/A | `deepscan scan --ops` |
| `--quality` | N/A | Run quality scanner only | N/A | `deepscan scan --quality` |
| `--cve` | N/A | Run CVE/dependency scanner only | N/A | `deepscan scan --cve` |
| `--format <format>` | `-f` | Output format: `json`, `csv`, `html`, `sarif`, `console` | `console` | `deepscan scan -f html` |
| `--output <file>` | `-o` | Output file path (writes scan results to file) | Stdout / console | `deepscan scan -o report.html` |
| `--severity <levels>`| N/A | Filter findings by severity (`critical`, `high`, `medium`, `low`) | All | `deepscan scan --severity critical,high` |
| `--include <patterns>`| N/A | Include file patterns (comma-separated globs) | All files | `deepscan scan --include "src/**/*.ts"` |
| `--exclude <patterns>`| N/A | Exclude file patterns (comma-separated globs) | Config defaults | `deepscan scan --exclude "tests/**"` |
| `--rules <path>` | N/A | Path to custom rules directory | N/A | `deepscan scan --rules ./custom-rules` |
| `--deep` | N/A | Enable deep analysis (taint tracking, semantic analysis) | `false` | `deepscan scan --deep` |
| `--ai` | N/A | Enable AI-assisted validation (requires API key) | `false` | `deepscan scan --ai` |
| `--ai-provider <p>` | N/A | AI provider: `openai`, `anthropic`, `ollama` | `openai` | `deepscan scan --ai --ai-provider ollama` |
| `--parallel <n>` | N/A | Number of parallel execution workers | `4` | `deepscan scan --parallel 8` |
| `--incremental` | N/A | Only scan changed files (git-based) | `false` | `deepscan scan --incremental` |
| `--preset <name>` | N/A | Use preset config (`node-api`, `python-web`, `java-spring`, `minimal`) | N/A | `deepscan scan --preset node-api` |
| `--config <path>` | N/A | Path to configuration file | `.deepscan.yml` | `deepscan scan --config ./deepscan-ci.yml` |

### CLI Subcommands

```bash
# Rule management
deepscan rules list                     # List all loaded rules
deepscan rules list --category injection # Filter rules by category
deepscan rules low security/sql-injection  # Show detailed rule details
deepscan rules categories               # Show all available categories

# Configuration
deepscan init                           # Initialize standard config file
deepscan init --preset node-api         # Initialize config with preset

# Report conversion
deepscan report convert results.json --to html --output report.html
```

---

## 🤖 GitHub Actions (CI/CD & Code Scanning)

Available on [GitHub Actions Marketplace](https://github.com/marketplace/actions/deepscan-sast-secrets-cve-oom-scanner). Run DeepScan automatically on every push and pull request, detect security & OOM-kill bugs, and upload SARIF results directly to the **GitHub Security → Code Scanning** tab:

```yaml
name: DeepScan Security & Ops Check

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  deepscan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run DeepScan (SAST + Ops/OOM-Kill)
        uses: maiductuan/code-security-scanner@v1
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
| `output` | Output report file path | `deepscan-results.sarif` |
| `upload-sarif` | Upload SARIF report to GitHub Code Scanning | `true` |
| `baseline` | Optional baseline JSON file path to ignore existing findings | `""` |
| `deep` | Enable taint flow & semantic analysis | `false` |

---

## 🤖 AI-Assisted Validation

Enable AI validation to reduce false positives (optional):

```bash
# Set API key
export OPENAI_API_KEY=sk-...
# or
export ANTHROPIC_API_KEY=sk-ant-...

# Run with AI validation
deepscan scan --ai --ai-provider openai

# Or use local Ollama
deepscan scan --ai --ai-provider ollama
```

```yaml
# .deepscan.yml
ai:
  enabled: true
  provider: openai  # or anthropic, ollama
  model: gpt-4o-mini
  maxFindings: 20
```

---

## 🏗️ Architecture

```
CLI → Pipeline → File Discovery → Language Detection
                ↓
        Scanner Engines (parallel)
        ├── Security Scanner (patterns, taint, context)
        ├── Operations Scanner (OOM-kill, timeouts, leaks, N+1)
        ├── Quality Scanner (complexity, duplication, metrics)
        └── CVE Scanner (dependency parsing, OSV query)
                ↓
        Rule Engine (built-in + custom YAML rules)
                ↓
        [Optional] AI Validator
                ↓
        Reporter (JSON / CSV / HTML / SARIF / Console)
```

---

## 📊 Feature Comparison

| Feature | DeepScan | SonarQube Community | Semgrep OSS | Trivy | Gitleaks |
|---------|:--------:|:-------------------:|:-----------:|:-----:|:--------:|
| **SAST (13 Languages)** | ✅ (13/13) | ⚠️ (7/13 — C/C++/Swift Paywalled, Rust Unsupported, Java/C# require build) | ✅ | ❌ | ❌ |
| **SCA / CVE (Transitive Lockfiles, NuGet, Gradle TOML)** | ✅ | ❌ | ❌ | ✅ | ❌ |
| **Secrets & Standalone Cert/Config (`.pem`, `.key`, `.env`, `.conf`)** | ✅ | ⚠️ Partial | ✅ | ✅ | ✅ |
| **AST & Sanitizer Context-Aware FP Filtering** | ✅ | ⚠️ Partial | ⚠️ Partial | ❌ | ❌ |
| **Inter-Procedural Taint Tracking** | ✅ | ❌ (Paid Edition) | ⚠️ (Pro Engine) | ❌ | ❌ |
| **Code Quality, Complexity & Duplication** | ✅ | ✅ | ❌ | ❌ | ❌ |
| **AI-Assisted Validation & Auto-Remediation** | ✅ | ❌ | ⚠️ (Cloud Paid) | ❌ | ❌ |
| **Zero Infrastructure (Single CLI)** | ✅ | ❌ (Requires Server + DB) | ✅ | ✅ | ✅ |
| **Custom Rules (YAML) & SARIF / HTML Reports** | ✅ | ❌ | ✅ | ✅ | ✅ |
| **100% Free & Open Source** | ✅ | Partial | Partial | ✅ | ✅ |

---

## 🛠️ Developer & Source Guide

> [!NOTE]
> For our strict quality standards, testing rules, and contribution workflow, please read the [Contributing Guide](CONTRIBUTING.md).

This section is intended for developers and users who want to run DeepScan from source, contribute code, modify rule processing scripts, or debug CLI behaviors.

### Prerequisites
- Node.js >= 20.0.0
- npm or yarn

### Setup
Clone the repository and install all dependencies:
```bash
git clone https://github.com/maiductuan/code-security-scanner.git
cd code-security-scanner
npm install
```

### Running from Source
You can execute DeepScan directly from source code without a build step using JIT compilation. 

> [!IMPORTANT]
> When running through `npm run dev`, you must use a double dash (`--`) before passing arguments and options so that npm passes them correctly:

```bash
# General scanning
npm run dev -- scan ./src

# Scan with specific flags (e.g. security-only, JSON output)
npm run dev -- scan ./src --security --format json

# Run rule lists
npm run dev -- rules list
```

Alternatively, you can run using `npx` (which does not require the `--` separator):
```bash
npx tsx src/bin/deepscan.ts scan ./src --security
```

### Building the CLI
To compile the codebase into plain JavaScript for production testing or distribution:
```bash
npm run build
```
This compiles TypeScript source files into the `dist/` directory:
- `dist/bin/deepscan.js` (Executable entry point)
- `dist/index.js` (Library export)

Run the compiled JavaScript CLI bundle:
```bash
node dist/bin/deepscan.js scan ./src
```

### Testing, Linting & Typechecking
Before making changes, verify tests and static analysis pass.
```bash
# Run all tests once
npm run test

# Run tests in watch mode
npm run test:watch

# Typecheck TypeScript files
npm run typecheck

# Lint codebase (ESLint)
npm run lint
```

### Rule & Script Development
- To validate DeepScan's built-in rulesets ([security.yml](./rules/built-in/security.yml), [quality.yml](./rules/built-in/quality.yml), [operations.yml](./rules/built-in/operations.yml)) after editing rules:
  ```bash
  npm run rules:update
  ```
- Optional local helper for converting your own custom YAML rules into DeepScan custom rule format:
  ```bash
  npx tsx scripts/convert-rules.ts --input tests/fixtures/semgrep-sample.yml --output ./my-rules/converted.yml
  ```
- Run the test suite:
  ```bash
  npm run test
  ```

---

## 📊 Benchmark & Accuracy Results

We validate DeepScan using a **three-tier evaluation methodology**:
1. **Official OWASP Benchmark (3,970 Ground-Truth Test Cases — Java & Python)**: Evaluated unmodified against [OWASP BenchmarkJava v1.2](https://github.com/OWASP-Benchmark/BenchmarkJava) (`2,740` cases, 11 CWEs) and [OWASP BenchmarkPython v0.1](https://github.com/OWASP-Benchmark/BenchmarkPython) (`1,230` cases, 14 CWEs) using strict official CWE matching and Youden's Index (`Score = TPR − FPR`).
2. **Ground-Truth Monorepo Evaluation (`examples/`)**: Measures exact **Recall** and **Precision** across `106` paired vulnerable and remediated ("safe") implementations covering 8 ecosystems (`JavaScript/TypeScript`, `Python`, `Go`, `Java`, `PHP`, `Ruby`, `C#`, and `Docker/Compose IaC`).
3. **Global 39-Repository Open-Source Benchmark (13 Languages × 3 Tiers = 9,232 Files)**: Head-to-head comparison against **Semgrep (`p/default`)**, **Trivy (`vuln,secret`)**, **Gitleaks**, and **SonarQube Community** across **39 real-world GitHub repositories** (3 repositories per language: *Vulnerable Security Benchmarks*, *Real-World Applications*, and *Production Frameworks/Libraries*).

---

### 1. Official OWASP Benchmark Evaluation (Java v1.2 & Python v0.1)

Executed directly on the repository roots with `deepscan scan <repo> --security --deep --no-cache -f json`, scored strictly against OWASP's official `expectedresults-*.csv` ground truth (matching exact CWE per test case):

| Benchmark Suite | Test Cases (Pos / Neg) | Scan Time | Avg TPR (Recall) | **Avg FPR** | **OWASP Score (TPR − FPR)** | Micro Precision | Micro F1 |
| :--- | :---: | ---: | :---: | :---: | :---: | :---: | :---: |
| **[OWASP BenchmarkJava v1.2](https://github.com/OWASP-Benchmark/BenchmarkJava)** | 2,740 (1,415 / 1,325) | **26.8s** | **86.82%** | **0.00%** *(0 / 1,325 FP)* | **+86.82%** | **100.00%** | **93.93%** |
| **[OWASP BenchmarkPython v0.1](https://github.com/OWASP-Benchmark/BenchmarkPython)** | 1,230 (452 / 778) | **6.3s** | **71.93%** | **0.83%** *(13 / 778 FP)* | **+71.10%** | **96.41%** | **85.75%** |

#### OWASP BenchmarkJava v1.2 — Per-Category Scorecard (`0.0%` FPR across all 11 CWEs)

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

<details>
<summary><b>Click to expand OWASP BenchmarkPython v0.1 — 14-Category Scorecard (12/14 categories at 0.0% FPR)</b></summary>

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

---

### 2. Ground-Truth Monorepo Evaluation (`npm run evaluate`)

- **Total Ground-Truth Bugs**: `106` *(across 71 files, paired vulnerable + remediated safe targets)*
- **Recall (Detection Rate)**: **100.0%** (`106/106` bugs caught)
- **Precision (Zero False Positives)**: **100.0%** (`0` false alarms on safe equivalents)
- **F1 Score**: **100.0%**

| Ecosystem / Framework | Expected Bugs | Caught (TP) | Missed (FN) | False Alarms (FP) | Recall | Precision |
|----------------------|:-------------:|:-----------:|:-----------:|:-----------------:|:------:|:---------:|
| **JavaScript / TypeScript (Express, NestJS, React, MongoDB)** | 41 | 41 | 0 | 0 | **100.0%** | **100.0%** |
| **Python (Flask, Django)** | 21 | 21 | 0 | 0 | **100.0%** | **100.0%** |
| **Go (net/http, OOM/Ops)** | 10 | 10 | 0 | 0 | **100.0%** | **100.0%** |
| **Java (Maven, Spring)** | 9 | 9 | 0 | 0 | **100.0%** | **100.0%** |
| **PHP (Laravel, Blade, Legacy Include)** | 9 | 9 | 0 | 0 | **100.0%** | **100.0%** |
| **Ruby (Rails)** | 6 | 6 | 0 | 0 | **100.0%** | **100.0%** |
| **Docker / Compose IaC** | 6 | 6 | 0 | 0 | **100.0%** | **100.0%** |
| **C# (.NET / EF Core)** | 4 | 4 | 0 | 0 | **100.0%** | **100.0%** |

Run the ground-truth evaluation locally:
```bash
npm run evaluate
```

---

### 3. Global 39-Repository Benchmark: DeepScan vs. Semgrep, Trivy, Gitleaks & SonarQube (13 Languages)

Each of the **13 supported languages** is benchmarked across **3 repositories** (`39` repositories, `9,230` files total) covering deliberately vulnerable OWASP benchmarks, full-stack applications, and production frameworks.

#### Aggregated Results by Language (13 Languages × 3 Repositories = 39 Repos)

| Language (3 Repos / Lang) | Files Scanned | DeepScan Time | 🏆 DeepScan (`SAST / Sec / CVE`) | Semgrep Raw (`Real Code SAST* / Sec`) | Trivy (`CVE / Sec`) | Gitleaks (`Sec`) | SonarQube Community |
| :--- | ---: | ---: | :--- | :--- | :--- | :--- | :--- |
| **1. JavaScript** (`NodeGoat`, `dvna`, `express`) | 254 | **5.7s** | **`39` / `11` / `121`** | `86` (**`35` real**) / `4` | `93` / `1` | `3` | `17` Vuln on `NodeGoat` |
| **2. TypeScript** (`bulletproof`, `nestjs`, `zod`) | 1,007 | **40.3s** | **`4` / `0` / `918`** | `45` (**`3` real**) / `1` | `698` / `1` | `3` | `0` Vuln / `2` Hotspots |
| **3. Python** (`pygoat`, `vulpy`, `flask`) | 295 | **8.6s** | **`104` / `18` / `1,181`** | `225` (**`110` real**) / `2` | `583` / `4` | `17` | `59` Vuln on `pygoat` |
| **4. Java** (`WebGoat`, `VulnerableApp`, `petclinic`) | 1,099 | **15.7s** | **`113` / `25` / `190`** | `248` (**`119` real**) / `29` | `0` / `13` | `40` | ❌ **Failed** *(Requires `.class` build)* |
| **5. Go** (`go-test-bench`, `gin`, `echo`) | 351 | **10.7s** | **`26` / `2` / `58`** | `44` (**`28` real**) / `2` | `80` / `1` | `6` | `11` Vuln on `go-test-bench` |
| **6. PHP** (`DVWA`, `xvwa`, `Slim`) | 363 | **4.6s** | **`153` / `9` / `6`** | `90` (**`88` real**) / `0` | `1` / `0` | `1` | `78` Vuln on `DVWA` |
| **7. Ruby** (`railsgoat`, `sinatra`, `clearance`) | 458 | **8.0s** | **`41` / `4` / `384`** | `60` (**`45` real**) / `2` | `188` / `0` | `2` | `9` Vuln on `railsgoat` |
| **8. Rust** (`actix`, `axum`, `ripgrep`) | 763 | **21.4s** | **`7` / `15` / `719`** | `14` (**`0` in `.rs`**) / `13` | `6` / `7` | `16` | ❌ **Unsupported** |
| **9. C** (`hiredis`, `libyaml`, `mongoose`) | 1,110 | **83.6s** | **`16` / `41` / `0`** | `29` (**`0` in `.c`**) / `2` | `0` / `2` | `44` | ❌ **Paywalled** *(Developer Edition)* |
| **10. C++** (`fmt`, `spdlog`, `cpp-httplib`) | 317 | **22.8s** | **`8` / `0` / `0`** | `19` (**`14` real**) / `0` | `0` / `0` | `11` | ❌ **Paywalled** *(Developer Edition)* |
| **11. C#** (`eShopOnWeb`, `WebGoat.NET`, `Dapper`) | 601 | **6.4s** | **`42` / `3` / `14`** | `82` (**`28` real**) / `0` | `13` / `0` | `1` | ❌ **Failed** *(Requires MSBuild)* |
| **12. Kotlin** (`ktor-samples`, `koin`, `okhttp`) | 1,544 | **19.2s** | **`14` / `11` / `1`** | `26` (**`18` real**) / `1` | `78` / `1` | `22` | `0` Vuln / `4` Hotspots |
| **13. Swift** (`vapor`, `Alamofire`, `swift-crypto`) | 1,070 | **24.2s** | **`47` / `45` / `0`** | `347` (**`0` in `.swift`**) / `45` | `9` / `1` | `2,208`* | ❌ **Paywalled** *(Developer Edition)* |
| **TOTAL (39 Repos)** | **9,232** | **271.2s** | **`614` SAST / `184` Sec / `3,592` CVE** | `1,315` (**`~488` real**) / `99` Sec | `1,749` CVE / `30` Sec | `2,374`* Sec | **Only 7/13 Languages Supported** |

> \* **Note on Semgrep & Gitleaks Raw Counts**:
> - Bug-by-bug (`file:line`) inspection reveals that **~62% of Semgrep's raw alerts (`827 / 1,315`) are non-code noise or false positives**: `166` `django-no-csrf-token` alerts firing on static `.html` forms (including `107` in Java `WebGoat`, `4` in Rust `actix`, and `3` in Node.js `NodeGoat`), `346` duplicate GitHub Actions YAML alerts in `Alamofire`, `54` false SQLi alerts on `UPPER_SNAKE_CASE` constant table names (`+ USER_TB_NAME`) in `WebGoat.NET`, `53` CDN `<script>` `missing-integrity` alerts, and `63` regex alerts inside bundled vendor JS (`ace.js`, `moment.js`) or regex test suites (`zod`).
> - On `apple/swift-crypto`, Gitleaks flags `2,203` hex/base64 test vectors inside `Tests/` as secret leaks, whereas DeepScan and Semgrep report `38` and `37` PEM private keys respectively.

#### Key Benchmark Highlights
- **100% Zero False Positives on Clean Production Architectures**: Across **6 clean reference repositories** (`lujakob/nestjs-realworld-example-app`, `spring-projects/spring-petclinic`, `yaml/libyaml`, `gabime/spdlog`, `dotnet-architecture/eShopOnWeb`, and `Alamofire/Alamofire`), **DeepScan triggers `0` SAST false alarms (`0` findings)**.
- **Zero False Positives on Remediated `impossible.php` targets**: In `digininja/DVWA`, every vulnerability module includes `low.php`, `medium.php`, `high.php` (vulnerable) and `impossible.php` (securely patched with prepared statements and `intval()`). DeepScan catches **`123` real vulnerabilities** across `low`/`medium`/`high` while achieving **`0` false positives across all `impossible.php` files** (whereas Semgrep triggers 2 false positives on `impossible.php`).
- **2.05× More CVEs Detected than Trivy (`3,592` vs. `1,749`)**: DeepScan parses transitive dependency trees from `package-lock.json`, `yarn.lock`, `Gemfile.lock`, `Cargo.lock`, MSBuild `Directory.Packages.props` (with `$(Property)` variable substitution), and Gradle Version Catalogs (`gradle/libs.versions.toml`).

#### Detailed 39-Repository Breakdown

<details>
<summary><b>Click to expand all 39 repositories (13 Languages × 3 Tiers)</b></summary>

| # | Language | Repository | Tier | Files | Time | DeepScan (`SAST / Sec / CVE`) | Semgrep Raw (`Real / Sec`) | Trivy (`CVE / Sec`) | Gitleaks (`Sec`) |
| :-: | :--- | :--- | :--- | ---: | ---: | :--- | :--- | :--- | :--- |
| 1 | **JavaScript** | `OWASP/NodeGoat` | Vulnerable App | 44 | 4.0s | **`8` / `4` / `83`** | `23` (`7` real) / `4` | `93` / `1` | `3` |
| 2 | **JavaScript** | `appsecco/dvna` | Vulnerable App | 67 | 1.7s | **`21` / `1` / `36`** | `20` (`14` real) / `0` | `0` / `0` | `0` |
| 3 | **JavaScript** | `expressjs/express` | Production Lib | 143 | 2.6s | **`10` / `6` / `2`** | `43` (`14` real) / `0` | `0` / `0` | `0` |
| 4 | **TypeScript** | `alan2207/bulletproof-react` | Real-World App | 439 | 20.6s | **`3` / `0` / `762`** | `5` (`1` real) / `0` | `312` / `0` | `0` |
| 5 | **TypeScript** | `lujakob/nestjs-realworld-example-app` | Real-World App | 37 | 3.0s | **`0` / `0` / `127`** | `0` (`0` real) / `0` | `354` / `0` | `0` |
| 6 | **TypeScript** | `colinhacks/zod` | Production Lib | 531 | 16.7s | **`1` / `0` / `29`** | `40` (`2` real) / `1` | `32` / `1` | `3` |
| 7 | **Python** | `adeyosemanputra/pygoat` | Vulnerable App | 143 | 5.4s | **`56` / `15` / `1,125`** | `164` (`75` real) / `2` | `568` / `4` | `10` |
| 8 | **Python** | `fportantier/vulpy` | Vulnerable App | 64 | 0.5s | **`40` / `3` / `0`** | `45` (`29` real) / `0` | `0` / `0` | `1` |
| 9 | **Python** | `pallets/flask` | Production Lib | 88 | 2.8s | **`8` / `0` / `56`** | `16` (`5` real) / `0` | `15` / `0` | `6` |
| 10 | **Java** | `WebGoat/WebGoat` | Vulnerable App | 724 | 8.5s | **`54` / `17` / `169`** | `196` (`63` real) / `13` | `0` / `0` | `24` |
| 11 | **Java** | `SasanLabs/VulnerableApp` | Vulnerable App | 308 | 5.7s | **`59` / `8` / `0`** | `48` (`48` real) / `16` | `0` / `13` | `16` |
| 12 | **Java** | `spring-projects/spring-petclinic` | Real-World App | 67 | 1.5s | **`0` / `0` / `21`** | `4` (`1` real) / `0` | `0` / `0` | `0` |
| 13 | **Go** | `Contrast-Security-OSS/go-test-bench` | Vulnerable App | 131 | 2.2s | **`17` / `0` / `42`** | `21` (`21` real) / `0` | `64` / `0` | `0` |
| 14 | **Go** | `gin-gonic/gin` | Production Lib | 103 | 3.1s | **`6` / `1` / `8`** | `20` (`5` real) / `1` | `8` / `0` | `4` |
| 15 | **Go** | `labstack/echo` | Production Lib | 117 | 5.4s | **`3` / `1` / `8`** | `3` (`2` real) / `1` | `8` / `1` | `2` |
| 16 | **PHP** | `digininja/DVWA` | Vulnerable App | 181 | 1.9s | **`123` / `9` / `0`** | `71` (`69` real) / `0` | `1` / `0` | `1` |
| 17 | **PHP** | `s4n7h0/xvwa` | Vulnerable App | 56 | 0.5s | **`28` / `0` / `0`** | `19` (`18` real) / `0` | `0` / `0` | `0` |
| 18 | **PHP** | `slimphp/Slim` | Production Lib | 126 | 2.2s | **`2` / `0` / `6`** | `0` (`0` real) / `0` | `0` / `0` | `0` |
| 19 | **Ruby** | `OWASP/railsgoat` | Vulnerable App | 166 | 3.1s | **`28` / `2` / `74`** | `41` (`31` real) / `1` | `116` / `0` | `1` |
| 20 | **Ruby** | `sinatra/sinatra` | Production Lib | 173 | 3.5s | **`12` / `0` / `258`** | `5` (`5` real) / `1` | `0` / `0` | `1` |
| 21 | **Ruby** | `thoughtbot/clearance` | Production Lib | 119 | 1.4s | **`1` / `2` / `52`** | `14` (`9` real) / `0` | `72` / `0` | `0` |
| 22 | **Rust** | `actix/examples` | Real-World App | 266 | 7.1s | **`2` / `7` / `76`** | `10` (`0` `.rs`) / `6` | `6` / `7` | `7` |
| 23 | **Rust** | `tokio-rs/axum` | Production Lib | 383 | 8.8s | **`1` / `8` / `642`** | `2` (`0` `.rs`) / `7` | `0` / `0` | `9` |
| 24 | **Rust** | `BurntSushi/ripgrep` | Production Lib | 114 | 5.5s | **`4` / `0` / `1`** | `2` (`0` `.rs`) / `0` | `0` / `0` | `0` |
| 25 | **C** | `redis/hiredis` | Production Lib | 53 | 1.9s | **`3` / `0` / `0`** | `0` (`0` real) / `0` | `0` / `0` | `0` |
| 26 | **C** | `yaml/libyaml` | Production Lib | 24 | 1.4s | **`0` / `0` / `0`** | `0` (`0` real) / `0` | `0` / `0` | `0` |
| 27 | **C** | `cesanta/mongoose` | Production Lib | 1,033 | 80.3s | **`13` / `41` / `0`** | `29` (`0` `.c`) / `2` | `0` / `2` | `44` |
| 28 | **C++** | `fmtlib/fmt` | Production Lib | 83 | 5.2s | **`1` / `0` / `0`** | `5` (`1` `.cc`) / `0` | `0` / `0` | `0` |
| 29 | **C++** | `gabime/spdlog` | Production Lib | 154 | 3.3s | **`0` / `0` / `0`** | `0` (`0` real) / `0` | `0` / `0` | `0` |
| 30 | **C++** | `yhirose/cpp-httplib` | Production Lib | 80 | 14.3s | **`7` / `0` / `0`** | `14` (`13` real) / `0` | `0` / `0` | `11` |
| 31 | **C#** | `dotnet-architecture/eShopOnWeb` | Real-World App | 266 | 2.2s | **`0` / `2` / `5`** | `1` (`1` real) / `0` | `4` / `0` | `1` |
| 32 | **C#** | `jerryhoff/WebGoat.NET` | Vulnerable App | 166 | 1.2s | **`35` / `1` / `0`** | `70` (`16` real / `54` FP) / `0` | `0` / `0` | `0` |
| 33 | **C#** | `DapperLib/Dapper` | Production Lib | 169 | 3.0s | **`7` / `0` / `9`** | `11` (`11` real) / `0` | `9` / `0` | `0` |
| 34 | **Kotlin** | `ktorio/ktor-samples` | Real-World App | 275 | 2.3s | **`6` / `2` / `0`** | `3` (`3` real) / `0` | `0` / `0` | `1` |
| 35 | **Kotlin** | `InsertKoinIO/koin` | Production Lib | 569 | 5.2s | **`1` / `0` / `0`** | `3` (`0` `.kt`) / `0` | `0` / `0` | `0` |
| 36 | **Kotlin** | `square/okhttp` | Production Lib | 700 | 11.8s | **`7` / `9` / `1`** | `20` (`15` real) / `1` | `78` / `1` | `21` |
| 37 | **Swift** | `vapor/vapor` | Production Lib | 282 | 4.1s | **`9` / `7` / `0`** | `0` (`0` real) / `8` | `0` / `1` | `5` |
| 38 | **Swift** | `Alamofire/Alamofire` | Production Lib | 104 | 4.9s | **`0` / `0` / `0`** | `346` (`0` `.swift`) / `0` | `9` / `0` | `0` |
| 39 | **Swift** | `apple/swift-crypto` | Production Lib | 684 | 15.2s | **`38` / `38` / `0`** | `1` (`0` `.swift`) / `37` | `0` / `0` | `2,203` |

</details>

#### Running the 39-Repository Benchmark Suite (`npm run benchmark`)

```bash
# Run the full 39-repository benchmark across all 13 languages (auto-clones missing repos into .benchmark-repos/)
npm run benchmark

# Fast SAST + Secrets run (skip network OSV.dev CVE queries)
npm run benchmark -- --no-cve

# Filter by specific languages or repository IDs
npm run benchmark -- --lang=javascript,python,go,csharp

# Re-run live Docker containers (Semgrep, Trivy, Gitleaks) in 1-CPU throttled mode
npm run benchmark -- --with-docker
```

---

## 📚 Documentation

For detailed setup and operational instructions, see:
- [Administrator Guide](./docs/admin-guide.md) — System configuration, automatic ruleset updates, CLI options reference, and rule distribution.

---

## 📄 License

Licensed under the [Apache License 2.0](./LICENSE) — Copyright © 2026 DeepScan Contributors.
