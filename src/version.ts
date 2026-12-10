import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

function readPackageVersion(): string {
  try {
    const __dirname = dirname(fileURLToPath(import.meta.url));
    const candidates = [
      resolve(__dirname, '../package.json'),
      resolve(__dirname, '../../package.json'),
      resolve(process.cwd(), 'package.json'),
    ];
    for (const candidate of candidates) {
      if (existsSync(candidate)) {
        const pkg = JSON.parse(readFileSync(candidate, 'utf-8')) as { version?: string };
        if (pkg.version) return pkg.version;
      }
    }
  } catch {
    // Ignore read error and fall back to default
  }
  return '2.0.0';
}

export const SASTOPS_VERSION = readPackageVersion();

/** @deprecated Use SASTOPS_VERSION */
export const DEEPSCAN_VERSION = SASTOPS_VERSION;
