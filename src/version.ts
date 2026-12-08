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
  return '1.4.0';
}

export const DEEPSCAN_VERSION = readPackageVersion();
