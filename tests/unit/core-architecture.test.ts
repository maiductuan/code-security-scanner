import { describe, it, expect } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { buildFileCodeModel, getScopeAtLine } from '../../src/core/code-model.js';
import { analyzeTaintFlow } from '../../src/core/taint-tracker.js';
import { buildProjectGraph } from '../../src/core/project-graph.js';
import { analyzeAstStructural } from '../../src/scanners/security/analyzers/ast-structural.js';
import { analyzeFileOps } from '../../src/scanners/security/analyzers/file-ops.js';
import { ScanPipeline } from '../../src/core/pipeline.js';
import { SecurityScanner } from '../../src/scanners/security/index.js';
import { DEFAULT_CONFIG } from '../../src/config/defaults.js';
import type { DiscoveredFile } from '../../src/types/scanner.js';

describe('Core Architecture v2: FileCodeModel, Scoped Taint v2, Cross-File Graph & AST Structural', () => {
  it('should build FileCodeModel with multi-line calls, destructuring, and isolated FunctionScopes', () => {
    const code = `
export function handlerA({ query, body }: Request, res: Response) {
  const { id, redirectUrl } = body;
  db.query(\`
    SELECT * FROM orders WHERE id = '\${id}'
  \`);
  res.redirect(redirectUrl);
}

export function handlerB(safeId: string) {
  const redirectUrl = '/home';
  db.query('SELECT * FROM orders WHERE id = ?', [safeId]);
  return redirectUrl;
}
`;
    const model = buildFileCodeModel(code, 'routes/orders.ts', 'typescript', null);
    expect(model.scopes.length).toBeGreaterThanOrEqual(2);
    expect(model.scopes[0].destructuredReqParams).toEqual(['query', 'body']);

    const multiSqlCall = model.callSites.find((c) => c.callee === 'db.query' && c.endLine > c.startLine);
    expect(multiSqlCall).toBeDefined();
    expect(multiSqlCall!.args[0].isLiteral).toBe(false);
    expect(multiSqlCall!.args[0].hasInterpolation).toBe(true);

    const parameterizedCall = model.callSites.find((c) => c.callee === 'db.query' && c.startLine === c.endLine);
    expect(parameterizedCall).toBeDefined();
    expect(parameterizedCall!.args[0].isLiteral).toBe(true);

    // Taint must stay inside handlerA and NEVER leak into handlerB's redirectUrl or parameterized query
    const flows = analyzeTaintFlow(code, 'routes/orders.ts', 'typescript', null, { codeModel: model });
    expect(flows.some((f) => f.sinkType === 'sql_injection')).toBe(true);
    expect(flows.some((f) => f.sinkType === 'open_redirect')).toBe(true);
    expect(flows.filter((f) => f.sinkType === 'sql_injection')).toHaveLength(1);
  });

  it('should suppress process.env by default in Taint v2, flag Express SSRF, and allow safe validated fetches & parameterized SQL', () => {
    const code = `
export async function profileImage(req, res) {
  const imageUrl = req.body.imageUrl;
  await fetch(imageUrl);
}

export async function safeProfileImage(req, res) {
  const url = req.body.imageUrl;
  if (!url.startsWith('https://cdn.example.com/')) {
    return res.status(400).end();
  }
  await fetch(url);
}

export async function envFetchAndParameterizedSql(req, res) {
  const endpoint = process.env.WEBHOOK_URL;
  await fetch(endpoint);
  await db.query('SELECT id, email FROM users WHERE id = ?', [req.params.id]);
}
`;
    const flows = analyzeTaintFlow(code, 'routes/profile.ts', 'typescript', null);
    // Only the unguarded fetch(imageUrl) in profileImage should be flagged
    expect(flows).toHaveLength(1);
    expect(flows[0].sinkType).toBe('ssrf');
    expect(flows[0].flow[flows[0].flow.length - 1].location.startLine).toBe(4);
  });

  it('should detect multi-line NoSQLi, multi-line SQLi, and Angular/Vue sanitizer bypasses while passing safe code', () => {
    const vulnTs = `
export function updateReview(req, res) {
  db.reviewsCollection.update(
    {
      _id: req.body.id
    },
    { $set: { message: req.body.message } }
  );
  return this.sanitizer.bypassSecurityTrustHtml(req.query.bio);
}
`;
    const vulnFindings = analyzeAstStructural({
      content: vulnTs,
      filePath: 'routes/updateReview.ts',
      language: 'typescript',
      tree: null,
      parser: null,
      config: DEFAULT_CONFIG,
      rules: [],
    });
    expect(vulnFindings.some((f) => f.ruleId === 'SEC-INJ-007')).toBe(true);
    expect(vulnFindings.some((f) => f.ruleId === 'SEC-XSS-002')).toBe(true);

    const safeTs = `
export function safeReview(req, res) {
  db.reviewsCollection.update(
    {
      _id: String(req.body.id)
    },
    { $set: { message: String(req.body.message) } }
  );
  return this.sanitizer.bypassSecurityTrustHtml('<b>Static</b>');
}
`;
    expect(
      analyzeAstStructural({
        content: safeTs,
        filePath: 'routes/safeReview.ts',
        language: 'typescript',
        tree: null,
        parser: null,
        config: DEFAULT_CONFIG,
        rules: [],
      }),
    ).toHaveLength(0);

    const vulnVue = `<template><div v-html="userBio"></div></template>`;
    const safeVue = `<template><div v-html="DOMPurify.sanitize(userBio)"></div></template>`;
    expect(
      analyzeAstStructural({
        content: vulnVue,
        filePath: 'src/Card.vue',
        language: 'html',
        tree: null,
        parser: null,
        config: DEFAULT_CONFIG,
        rules: [],
      }).some((f) => f.ruleId === 'SEC-XSS-002'),
    ).toBe(true);
    expect(
      analyzeAstStructural({
        content: safeVue,
        filePath: 'src/CardSafe.vue',
        language: 'html',
        tree: null,
        parser: null,
        config: DEFAULT_CONFIG,
        rules: [],
      }),
    ).toHaveLength(0);
  });

  it('should trace cross-file JS/TS helper sinks and PHP cross-file includes via ProjectSymbolGraph and ScanPipeline', async () => {
    const root = mkdtempSync(join(tmpdir(), 'deepscan-archv2-'));
    try {
      mkdirSync(join(root, 'routes'), { recursive: true });
      mkdirSync(join(root, 'helpers'), { recursive: true });
      mkdirSync(join(root, 'php', 'source'), { recursive: true });

      const helperPath = join(root, 'helpers', 'db.ts');
      const routePath = join(root, 'routes', 'user.ts');
      const phpSourcePath = join(root, 'php', 'source', 'low.php');
      const phpIndexPath = join(root, 'php', 'index.php');

      writeFileSync(
        helperPath,
        `export function runRawUserQuery(filter: string) {\n  return db.query(\`SELECT * FROM users WHERE name = '\${filter}'\`);\n}\nexport function normalizeArg(val: string) {\n  return val.trim();\n}\nexport function runShell(cmd: string) {\n  return exec(cmd);\n}\n`,
      );
      writeFileSync(
        routePath,
        `import { runRawUserQuery, normalizeArg, runShell } from '../helpers/db';\nexport function userCtrl(req, res) {\n  const name = req.query.name;\n  runRawUserQuery(name);\n  const cleaned = normalizeArg(req.body.cmd);\n  runShell(cleaned);\n}\n`,
      );
      writeFileSync(phpSourcePath, `<?php\n$file = $_GET['page'];\n?>\n`);
      writeFileSync(phpIndexPath, `<?php\nrequire_once 'source/low.php';\ninclude $file;\n?>\n`);

      const files: DiscoveredFile[] = [
        { path: helperPath, relativePath: 'helpers/db.ts', language: 'typescript', size: 200, isDependencyFile: false, isLockFile: false, isVendorFile: false, isMinified: false, isTestFile: false },
        { path: routePath, relativePath: 'routes/user.ts', language: 'typescript', size: 200, isDependencyFile: false, isLockFile: false, isVendorFile: false, isMinified: false, isTestFile: false },
        { path: phpSourcePath, relativePath: 'php/source/low.php', language: 'php', size: 40, isDependencyFile: false, isLockFile: false, isVendorFile: false, isMinified: false, isTestFile: false },
        { path: phpIndexPath, relativePath: 'php/index.php', language: 'php', size: 50, isDependencyFile: false, isLockFile: false, isVendorFile: false, isMinified: false, isTestFile: false },
      ];

      const graph = buildProjectGraph(files);
      const routeFlows = analyzeTaintFlow(
        `import { runRawUserQuery, normalizeArg, runShell } from '../helpers/db';\nexport function userCtrl(req, res) {\n  const name = req.query.name;\n  runRawUserQuery(name);\n  const cleaned = normalizeArg(req.body.cmd);\n  runShell(cleaned);\n}\n`,
        routePath,
        'typescript',
        null,
        { projectGraph: graph },
      );
      expect(routeFlows.some((f) => f.sinkType === 'sql_injection')).toBe(true);
      expect(routeFlows.some((f) => f.sinkType === 'command_injection')).toBe(true);

      const phpFlows = analyzeTaintFlow(
        `<?php\nrequire_once 'source/low.php';\ninclude $file;\n?>\n`,
        phpIndexPath,
        'php',
        null,
        { projectGraph: graph },
      );
      expect(phpFlows.some((f) => f.sinkType === 'file_inclusion')).toBe(true);

      // End-to-end ScanPipeline check with default deep=false
      const pipe = new ScanPipeline({
        ...DEFAULT_CONFIG,
        cache: false,
        deep: false,
        scanners: {
          ...DEFAULT_CONFIG.scanners,
          security: { enabled: true, severity: ['critical', 'high', 'medium', 'low'] },
          ops: { enabled: false, severity: ['critical', 'high', 'medium', 'low'] },
          quality: { enabled: false, thresholds: DEFAULT_CONFIG.scanners.quality.thresholds },
          cve: { enabled: false, sources: ['osv'] },
        },
      });
      pipe.addScanner(new SecurityScanner());
      const scanRes = await pipe.run({ targetPath: root });
      expect(scanRes.findings.some((f) => f.location.file.endsWith('user.ts') && f.ruleId === 'SEC-TAINT-SQLI' && (f.taintFlow?.length ?? 0) >= 2)).toBe(true);
      expect(scanRes.findings.some((f) => f.location.file.endsWith('index.php') && f.ruleId === 'SEC-TAINT-PATH')).toBe(true);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('should compute innermost scope ID with getScopeAtLine', () => {
    const code = `const top = 1;\nfunction outer() {\n  function inner() {\n    return 2;\n  }\n}\n`;
    const model = buildFileCodeModel(code, 'a.ts', 'typescript', null);
    expect(getScopeAtLine(model, 1)).toBe(0);
    expect(getScopeAtLine(model, 4)).toBeGreaterThanOrEqual(1);
  });

  it('should not flag safe Rails ActiveRecord hash where() or static Rails.root.join send_file while catching unsafe equivalents', () => {
    const safeRuby = `
class UsersSafeController < ApplicationController
  def show
    User.where(email: params[:email])
    send_file Rails.root.join("public", "report.pdf")
  end
end
`;
    expect(analyzeTaintFlow(safeRuby, 'app/controllers/users_safe_controller.rb', 'ruby')).toHaveLength(0);
    expect(
      analyzeFileOps({
        content: safeRuby,
        filePath: 'app/controllers/users_safe_controller.rb',
        language: 'ruby',
        tree: null,
        parser: null,
        config: DEFAULT_CONFIG,
        rules: [],
      }),
    ).toHaveLength(0);

    const vulnRuby = `
class UsersVulnController < ApplicationController
  def show
    User.where("email = '" + params[:email] + "'")
    report_path = params[:report]
    send_file report_path
  end
end
`;
    expect(analyzeTaintFlow(vulnRuby, 'app/controllers/users_vuln_controller.rb', 'ruby').some((f) => f.sinkType === 'sql_injection')).toBe(true);
    expect(
      analyzeFileOps({
        content: vulnRuby,
        filePath: 'app/controllers/users_vuln_controller.rb',
        language: 'ruby',
        tree: null,
        parser: null,
        config: DEFAULT_CONFIG,
        rules: [],
      }).some((f) => f.ruleId === 'SEC-FILE-001'),
    ).toBe(true);
  });
});
