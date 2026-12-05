import { describe, it, expect } from 'vitest';
import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import yaml from 'js-yaml';

interface ActionManifest {
  name: string;
  author: string;
  description: string;
  branding?: {
    icon?: string;
    color?: string;
  };
  inputs?: Record<string, { description: string; required?: boolean; default?: string }>;
  outputs?: Record<string, { description: string; value: string }>;
  runs?: {
    using: string;
    steps: Array<{
      name?: string;
      id?: string;
      uses?: string;
      run?: string;
      shell?: string;
      env?: Record<string, string>;
    }>;
  };
}

describe('GitHub Actions Marketplace Manifest (action.yml)', () => {
  const actionPath = resolve(process.cwd(), 'action.yml');

  it('should exist and satisfy GitHub Actions Marketplace metadata constraints', () => {
    expect(existsSync(actionPath)).toBe(true);
    const parsed = yaml.load(readFileSync(actionPath, 'utf-8')) as ActionManifest;

    expect(parsed.name).toBeTruthy();
    expect(parsed.author).toBeTruthy();
    expect(parsed.description).toBeTruthy();
    expect(parsed.description.length).toBeLessThanOrEqual(125);
    expect(parsed.branding?.icon).toBe('shield');
    expect(parsed.branding?.color).toBe('blue');
    expect(parsed.runs?.using).toBe('composite');
  });

  it('should declare required inputs and outputs', () => {
    const parsed = yaml.load(readFileSync(actionPath, 'utf-8')) as ActionManifest;

    expect(parsed.inputs).toBeDefined();
    for (const key of ['path', 'scanners', 'severity', 'fail-on', 'format', 'output', 'upload-sarif', 'sarif-category']) {
      expect(parsed.inputs?.[key]).toBeDefined();
    }

    expect(parsed.outputs).toBeDefined();
    for (const key of ['report-path', 'exit-code', 'findings-count']) {
      expect(parsed.outputs?.[key]).toBeDefined();
    }
  });

  it('should never interpolate ${{ inputs.* }} directly inside shell run scripts', () => {
    const parsed = yaml.load(readFileSync(actionPath, 'utf-8')) as ActionManifest;
    const steps = parsed.runs?.steps ?? [];
    expect(steps.length).toBeGreaterThan(0);

    for (const step of steps) {
      if (step.run) {
        expect(step.run).not.toMatch(/\$\{\{\s*inputs\./);
      }
    }
  });
});
