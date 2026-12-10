# Benchmark Methodology & Reproducibility Guide

This document defines how the scanner is evaluated against **Semgrep**, **CodeQL**, **SonarQube**, **Trivy**, and **Gitleaks**. Every target repository, ground-truth suite, and baseline tool image in [manifest.json](./manifest.json) is pinned to an immutable version or commit SHA, and every run emits raw SARIF v2.1.0 artifacts for independent inspection.

---

## 1. Three-Tier Evaluation Architecture

| Tier | Target Dataset | Purpose | Independent? |
| :--- | :--- | :--- | :---: |
| **Tier 1** | **OWASP BenchmarkPython** & **OWASP BenchmarkJava** | Official TPR, FPR, Precision, Recall, F1, and Youden Index against third-party labeled test suites. | **Yes** |
| **Tier 2** | **39 Pinned Open-Source Repositories** (13 languages × 3 tiers) | Zero-build coverage, wall-clock execution time, SAST / Secrets / CVE / Ops finding counts, and raw SARIF artifacts. | **Yes** (real OSS repos) |
| **Tier 3** | **Internal Paired Regression Suite** (`examples/`) | Fast CI regression gate (`npm run evaluate`) verifying that paired vulnerable vs. remediated snippets stay intact across releases. | **No** (self-authored; never cited as an external accuracy claim) |

---

## 2. Honest Engine Coverage Disclosure

The local scanner runs in **zero-build mode** directly on source trees without requiring project compilation or database builds. Its internal analysis depth depends on whether a Tree-sitter grammar is bundled in `package.json`:

| Language | Analysis Engine Mode | Notes |
| :--- | :--- | :--- |
| **JavaScript, TypeScript, Python, Go, Java** | `tree-sitter-ast` | Uses Tree-sitter AST parsing (`web-tree-sitter` + language WASM grammars), semantic context model, and intra/cross-file taint tracking. |
| **PHP, Ruby, Rust, C, C++, C#, Kotlin, Swift** | `pattern-heuristic` | Uses rule-based pattern matching + context heuristics (`context-analyzer`), without a full Tree-sitter AST grammar yet. |

---

## 3. Architectural Trade-Offs vs. Baseline Tools

- **vs. CodeQL (`security-extended`)**: CodeQL constructs a full relational AST/CFG/DFG database and performs deep inter-procedural taint analysis across compiled projects. It achieves higher recall on complex multi-hop flows in compiled languages (Java, C/C++, C#), at the cost of requiring a build environment (`autobuild` or custom build commands), longer database creation times, and higher RAM/CPU footprint. CodeQL also does not support PHP or Rust.
- **vs. Semgrep (`p/default`)**: Both tools operate zero-build. Semgrep uses language-specific AST generic matching; our local scanner combines SAST + Lockfile-first SCA + Operations/OOM-kill reliability checks in a single pass.
- **vs. SonarQube Community**: SonarQube performs deep bytecode/type analysis on Java and C# when compiled artifacts are provided (`build_required`), and reserves C, C++, and Swift for commercial editions (`commercial_edition_only`). We record these constraints neutrally in benchmark outputs rather than labeling them as tool crashes.
- **vs. Trivy & Gitleaks**: Included specifically to benchmark SCA/lockfile CVE detection and secret detection accuracy separately from SAST.

---

## 4. Pinned Tool Versions

All baseline tools are pinned in [manifest.json](./manifest.json) (Docker `:latest` tags are rejected by schema validation):

- **Semgrep**: `semgrep/semgrep:1.106.0` (`--config p/default --sarif`)
- **CodeQL**: `codeql` CLI `>= 2.20.0` (`security-extended` query suites, `--format=sarif-latest`)
- **Trivy**: `aquasec/trivy:0.59.1` (`--scanners vuln,secret --format sarif`)
- **Gitleaks**: `zricethezav/gitleaks:v8.23.3` (`--report-format=sarif`)
- **SonarQube**: `sonarsource/sonar-scanner-cli:11.2` (Community Edition)

---

## 5. How to Reproduce Locally or in CI

### Refresh / Pin Remote Commit SHAs
```bash
npm run benchmark:pin
```

### Run Tier 1 OWASP Ground-Truth Evaluation
```bash
npm run benchmark:owasp
```
Or compare local scanner, Semgrep, and CodeQL together on OWASP BenchmarkPython:
```bash
npx tsx scripts/benchmark.ts --suite=owasp-python --tools=scanner,semgrep,codeql
```

### Score Any External SARIF File Offline Against OWASP CSV
```bash
npx tsx scripts/benchmark.ts \
  --score-owasp .benchmark-repos/owasp-benchmark-python/expectedresults-0.1.csv path/to/results.sarif \
  --tool codeql \
  --tool-version 2.20.4 \
  --suite-name "OWASP BenchmarkPython"
```

### Run Tier 2 Multi-Repository Corpus
```bash
# Local scanner only (fast)
npm run benchmark -- --lang=javascript,python,go,java

# Include Docker baselines (Semgrep, Trivy, Gitleaks) + CodeQL (if installed)
npx tsx scripts/benchmark.ts --suite=repos --lang=python,javascript,go --tools=scanner,semgrep,codeql,trivy,gitleaks
```

### Run Automated GitHub Actions Benchmark
Trigger `.github/workflows/benchmark.yml` via **Actions → Reproducible Benchmark Suite → Run workflow** to execute on `ubuntu-latest` with pinned CodeQL and Docker containers and download the full `summary.json`, `REPORT.md`, `SCORECARD.md`, and `raw/**/*.sarif` bundle.
