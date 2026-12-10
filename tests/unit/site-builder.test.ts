import { describe, it, expect, afterEach } from 'vitest';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSite, ruleIdToSlug } from '../../scripts/build-site.js';

describe('Static SEO, GEO & Agentic Docs Site Builder', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir && existsSync(dir)) {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  function assertValidHtmlAndJsonLd(filePath: string) {
    expect(existsSync(filePath)).toBe(true);
    const html = readFileSync(filePath, 'utf-8');
    expect(html).toContain('<!DOCTYPE html>');
    expect(html).toMatch(/<title>[^<]+<\/title>/);
    expect(html).toMatch(/<meta name="description" content="[^"]+">/);
    expect(html).toMatch(/<link rel="canonical" href="https:\/\/[^"]+">/);

    const ldMatches = Array.from(
      html.matchAll(/<script type="application\/ld\+json">\s*([\s\S]*?)\s*<\/script>/g),
    );
    for (const m of ldMatches) {
      expect(() => JSON.parse(m[1])).not.toThrow();
    }
    return html;
  }

  it('builds 50+ HTML pages with valid JSON-LD, 44 rule docs, Markdown twins, and discovery files', () => {
    const outDir = mkdtempSync(join(tmpdir(), 'sastops-site-'));
    tempDirs.push(outDir);

    const summary = buildSite({
      outDir,
      baseUrl: 'https://maiductuan.github.io/sastops',
    });

    expect(summary.rulePages).toBe(44);
    expect(summary.htmlPages).toBeGreaterThanOrEqual(51); // home + compare hub + 3 compare + benchmarks + ai-agents + rules hub + 44 rules

    // Verify core HTML pages & JSON-LD
    const homeHtml = assertValidHtmlAndJsonLd(join(outDir, 'index.html'));
    expect(homeHtml).toContain('SoftwareApplication');
    expect(homeHtml).toContain('FAQPage');
    expect(homeHtml).toContain('86.82%');

    assertValidHtmlAndJsonLd(join(outDir, 'compare/index.html'));
    assertValidHtmlAndJsonLd(join(outDir, 'compare/sastops-vs-semgrep/index.html'));
    assertValidHtmlAndJsonLd(join(outDir, 'compare/sastops-vs-codeql/index.html'));
    assertValidHtmlAndJsonLd(join(outDir, 'compare/sastops-vs-sonarqube/index.html'));
    assertValidHtmlAndJsonLd(join(outDir, 'benchmarks/index.html'));
    assertValidHtmlAndJsonLd(join(outDir, 'ai-agents/index.html'));
    assertValidHtmlAndJsonLd(join(outDir, 'rules/index.html'));
    assertValidHtmlAndJsonLd(join(outDir, `rules/${ruleIdToSlug('ops/unbounded-query')}/index.html`));
    assertValidHtmlAndJsonLd(join(outDir, `rules/${ruleIdToSlug('security/sql-injection')}/index.html`));

    // Verify Markdown twins
    for (const mdRel of [
      'index.md',
      'compare/index.md',
      'compare/sastops-vs-semgrep.md',
      'compare/sastops-vs-codeql.md',
      'compare/sastops-vs-sonarqube.md',
      'benchmarks/index.md',
      'ai-agents/index.md',
      'rules/index.md',
    ]) {
      const mdPath = join(outDir, mdRel);
      expect(existsSync(mdPath)).toBe(true);
      expect(readFileSync(mdPath, 'utf-8').trim().length).toBeGreaterThan(20);
    }

    // Verify robots.txt with AI crawlers & Content-Signal
    const robots = readFileSync(join(outDir, 'robots.txt'), 'utf-8');
    expect(robots).toContain('OAI-SearchBot');
    expect(robots).toContain('PerplexityBot');
    expect(robots).toContain('Claude-SearchBot');
    expect(robots).toContain('Content-Signal: search=yes, ai-input=yes, ai-train=yes');
    expect(robots).toContain('Sitemap: https://maiductuan.github.io/sastops/sitemap.xml');

    // Verify sitemap.xml contains 50+ URLs
    const sitemap = readFileSync(join(outDir, 'sitemap.xml'), 'utf-8');
    const locCount = (sitemap.match(/<loc>/g) ?? []).length;
    expect(locCount).toBeGreaterThanOrEqual(51);

    // Verify llms.txt, llms-full.txt, .well-known/ai-catalog.json, og-image.svg, 404.html
    expect(readFileSync(join(outDir, 'llms.txt'), 'utf-8')).toContain('# SastOps');
    expect(readFileSync(join(outDir, 'llms-full.txt'), 'utf-8')).toContain('ops/unbounded-query');

    const catalog = JSON.parse(
      readFileSync(join(outDir, '.well-known/ai-catalog.json'), 'utf-8'),
    ) as { entries: Array<{ url: string }> };
    expect(catalog.entries.length).toBeGreaterThanOrEqual(6);

    expect(readFileSync(join(outDir, 'og-image.svg'), 'utf-8')).toContain('<svg');
    expect(existsSync(join(outDir, '404.html'))).toBe(true);
  });
});
