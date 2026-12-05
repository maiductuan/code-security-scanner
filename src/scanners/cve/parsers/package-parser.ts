import { basename, dirname, extname, join, resolve } from 'node:path';
import { existsSync, readFileSync } from 'node:fs';
import yaml from 'js-yaml';

/**
 * Dependency information extracted from a manifest file
 */
export interface DependencyInfo {
  name: string;
  version: string;
  ecosystem: string;
  lineNumber?: number;
  isDev?: boolean;
  isDirect?: boolean;
}

/**
 * Normalize package names for lockfile lookups (PEP 503 for PyPI, lowercase elsewhere).
 */
export function normalizePkgName(name: string, ecosystem: string): string {
  const lower = name.toLowerCase().trim();
  return ecosystem === 'PyPI' ? lower.replace(/[-_.]+/g, '-') : lower;
}

/**
 * Return true if version represents a concrete, queryable version (not wildcard, workspace, or git/url ref).
 */
export function isValidResolvedVersion(version: string | undefined): boolean {
  if (!version) return false;
  const trimmed = version.trim();
  if (!trimmed) return false;
  if (/^(?:\*|latest|next|canary|nightly|workspace:|link:|file:|portal:|patch:|git\b|https?:|github:|\$)/i.test(trimmed)) {
    return false;
  }
  return /\d/.test(trimmed);
}

const MANIFEST_LOCKFILE_MAP: Record<string, string[]> = {
  'package.json': ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock'],
  'pyproject.toml': ['uv.lock', 'poetry.lock', 'Pipfile.lock'],
  'pipfile': ['Pipfile.lock', 'uv.lock', 'poetry.lock'],
  'cargo.toml': ['Cargo.lock'],
  'composer.json': ['composer.lock'],
  'gemfile': ['Gemfile.lock'],
};

/**
 * Locate the lockfile covering a manifest (checking sibling directory and walking up
 * workspace/monorepo parent directories up to 4 levels).
 */
export function findCoveringLockfile(
  manifestPath: string,
): { lockPath: string; lockType: string; isParent: boolean } | null {
  if (!manifestPath) return null;
  const manifestName = basename(manifestPath).toLowerCase();
  const candidates = MANIFEST_LOCKFILE_MAP[manifestName];
  if (!candidates) return null;

  const hasDirSep = /[\\/]/.test(manifestPath);
  const maxLevels = hasDirSep ? 4 : 0;
  let currentDir = dirname(resolve(manifestPath));

  for (let level = 0; level <= maxLevels; level++) {
    for (const candidate of candidates) {
      const lockPath = join(currentDir, candidate);
      if (existsSync(lockPath)) {
        return { lockPath, lockType: candidate.toLowerCase(), isParent: level > 0 };
      }
    }
    if (existsSync(join(currentDir, '.git'))) {
      break;
    }
    const parent = dirname(currentDir);
    if (parent === currentDir) break;
    currentDir = parent;
  }

  return null;
}

/**
 * Return true if dir configures an npm/pnpm workspace monorepo root.
 */
function isNpmWorkspaceRoot(dir: string): boolean {
  if (existsSync(join(dir, 'pnpm-workspace.yaml'))) {
    return true;
  }
  const rootPkgPath = join(dir, 'package.json');
  if (!existsSync(rootPkgPath)) return false;
  try {
    const pkg = JSON.parse(readFileSync(rootPkgPath, 'utf-8'));
    return Boolean(pkg && typeof pkg === 'object' && pkg.workspaces);
  } catch {
    return false;
  }
}

function loadLockfileMap(
  lockPath: string,
  ecosystem: string,
): { lockedVersions: Map<string, string>; lockDeps: DependencyInfo[] } {
  const lockedVersions = new Map<string, string>();
  let lockDeps: DependencyInfo[] = [];
  try {
    const content = readFileSync(lockPath, 'utf-8');
    lockDeps = parseDependencies(content, lockPath);
    for (const d of lockDeps) {
      const norm = normalizePkgName(d.name, d.ecosystem || ecosystem);
      if (!lockedVersions.has(norm) && isValidResolvedVersion(d.version)) {
        lockedVersions.set(norm, d.version);
      }
    }
  } catch {
    // Ignore unreadable lockfile
  }
  return { lockedVersions, lockDeps };
}

/**
 * Parse dependencies from a manifest file
 */
export function parseDependencies(content: string, filePath: string): DependencyInfo[] {
  const fileName = basename(filePath).toLowerCase();
  const ext = extname(filePath).toLowerCase();

  if (ext === '.csproj') {
    return parseNuGetXml(content);
  }

  switch (fileName) {
    case 'package.json':
      return parsePackageJson(content, filePath);
    case 'package-lock.json':
      return parsePackageLockJson(content);
    case 'pnpm-lock.yaml':
      return parsePnpmLockYaml(content);
    case 'bun.lock':
      return parseBunLock(content);
    case 'yarn.lock':
      return parseYarnLock(content);
    case 'requirements.txt':
      return parseRequirementsTxt(content);
    case 'pipfile':
    case 'pipfile.lock':
      return parsePipfile(content, fileName, filePath);
    case 'uv.lock':
      return parseUvLock(content);
    case 'poetry.lock':
      return parsePoetryLock(content);
    case 'go.mod':
      return parseGoMod(content);
    case 'go.sum':
      return parseGoSum(content);
    case 'pom.xml':
      return parsePomXml(content);
    case 'build.gradle':
    case 'build.gradle.kts':
      return parseGradle(content);
    case 'gradle.lockfile':
      return parseGradleLockfile(content);
    case 'libs.versions.toml':
      return parseGradleVersionCatalog(content);
    case 'cargo.toml':
      return parseCargoToml(content, filePath);
    case 'cargo.lock':
      return parseCargoLock(content);
    case 'gemfile':
    case 'gemfile.lock':
      return parseGemfile(content, fileName, filePath);
    case 'composer.json':
    case 'composer.lock':
      return parseComposerJson(content, fileName, filePath);
    case 'pyproject.toml':
      return parsePyprojectToml(content, filePath);
    case 'directory.packages.props':
      return parseNuGetXml(content);
    case 'packages.config':
      return parsePackagesConfig(content);
    case 'packages.lock.json':
      return parsePackagesLockJson(content);
    default:
      return [];
  }
}

/**
 * Parse package.json (npm/pnpm/yarn), strictly preferring exact locked versions from a covering
 * lockfile (sibling or monorepo workspace parent) over manifest minimum semver ranges.
 */
function parsePackageJson(content: string, filePath?: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  let pkg: Record<string, unknown>;
  try {
    pkg = JSON.parse(content);
  } catch {
    return deps;
  }
  if (!pkg || typeof pkg !== 'object') return deps;

  let hasLockfile = false;
  let lockedVersions = new Map<string, string>();
  let lockDeps: DependencyInfo[] = [];

  if (filePath) {
    const coveringLock = findCoveringLockfile(filePath);
    if (coveringLock) {
      const loaded = loadLockfileMap(coveringLock.lockPath, 'npm');
      const declaredNames: string[] = [];
      for (const section of ['dependencies', 'devDependencies'] as const) {
        const entries = pkg[section];
        if (entries && typeof entries === 'object') {
          declaredNames.push(...Object.keys(entries as Record<string, unknown>));
        }
      }
      const matchedCount = declaredNames.filter(name =>
        loaded.lockedVersions.has(normalizePkgName(name, 'npm')),
      ).length;

      // Only apply an ancestor lockfile when the parent configures workspaces or shares declared deps
      const applies =
        !coveringLock.isParent ||
        declaredNames.length === 0 ||
        matchedCount > 0 ||
        isNpmWorkspaceRoot(dirname(coveringLock.lockPath));

      if (applies) {
        hasLockfile = true;
        lockedVersions = loaded.lockedVersions;
        lockDeps = loaded.lockDeps;
      }
    }
  }

  const seen = new Set<string>();
  const addDep = (dep: DependencyInfo) => {
    if (!isValidResolvedVersion(dep.version)) return;
    const key = `${dep.name.toLowerCase()}@${dep.version}`;
    if (!seen.has(key)) {
      seen.add(key);
      deps.push(dep);
    }
  };

  for (const [section, isDev] of [['dependencies', false], ['devDependencies', true]] as const) {
    const entries = pkg[section];
    if (!entries || typeof entries !== 'object') continue;
    for (const [name, version] of Object.entries(entries as Record<string, unknown>)) {
      if (hasLockfile) {
        const locked = lockedVersions.get(normalizePkgName(name, 'npm'));
        if (locked) {
          addDep({ name, version: locked, ecosystem: 'npm', isDev, isDirect: true });
        }
        // When covered by a lockfile, NEVER fall back to minimum range (e.g. ^1.0.0)
      } else {
        const cleaned = cleanVersion(String(version));
        if (isValidResolvedVersion(cleaned)) {
          addDep({ name, version: cleaned, ecosystem: 'npm', isDev, isDirect: true });
        }
      }
    }
  }

  if (hasLockfile) {
    for (const td of lockDeps) {
      if (!td.isDev) {
        addDep({ ...td, isDirect: td.isDirect ?? false });
      }
    }
  }
  return deps;
}

/**
 * Parse package-lock.json (v1, v2, v3), preferring top-level installed entries over nested duplicates.
 */
function parsePackageLockJson(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const seen = new Set<string>();
  try {
    const lockfile = JSON.parse(content);

    if (lockfile.packages && typeof lockfile.packages === 'object') {
      const entries = Object.entries(lockfile.packages as Record<string, Record<string, unknown>>);
      // Top-level node_modules/<pkg> first (single node_modules/ segment), nested duplicates second
      const sorted = [
        ...entries.filter(([p]) => p && (p.match(/node_modules\//g) || []).length === 1),
        ...entries.filter(([p]) => p && (p.match(/node_modules\//g) || []).length > 1),
      ];

      for (const [pkgPath, pkg] of sorted) {
        const parts = pkgPath.split('node_modules/');
        const name = parts[parts.length - 1];
        const version = pkg?.version as string | undefined;
        if (name && isValidResolvedVersion(version)) {
          const key = `${name}@${version}`;
          if (!seen.has(key)) {
            seen.add(key);
            deps.push({
              name,
              version: version!,
              ecosystem: 'npm',
              isDev: pkg.dev === true,
            });
          }
        }
      }
    } else if (lockfile.dependencies && typeof lockfile.dependencies === 'object') {
      const walkV1 = (tree: Record<string, Record<string, unknown>>) => {
        for (const [name, info] of Object.entries(tree)) {
          const version = info?.version as string | undefined;
          if (name && isValidResolvedVersion(version)) {
            const key = `${name}@${version}`;
            if (!seen.has(key)) {
              seen.add(key);
              deps.push({
                name,
                version: version!,
                ecosystem: 'npm',
                isDev: info.dev === true,
              });
            }
          }
          if (info?.dependencies && typeof info.dependencies === 'object') {
            walkV1(info.dependencies as Record<string, Record<string, unknown>>);
          }
        }
      };
      walkV1(lockfile.dependencies as Record<string, Record<string, unknown>>);
    }
  } catch {
    // Invalid JSON
  }
  return deps;
}

function parsePnpmPkgKey(rawKey: string): { name: string; version: string } | null {
  const withoutLeadingSlash = rawKey.startsWith('/') ? rawKey.slice(1) : rawKey;
  const noPeers = withoutLeadingSlash.replace(/\(.*$/, '');
  const atIdx = noPeers.lastIndexOf('@');

  if (atIdx > 0) {
    const name = noPeers.slice(0, atIdx);
    const version = noPeers.slice(atIdx + 1).split('_')[0];
    if (name && isValidResolvedVersion(version)) {
      return { name, version };
    }
    return null;
  }

  // Legacy pnpm v5/v6 slash-delimited keys: @scope/pkg/1.2.3 or pkg/1.2.3
  const slashParts = noPeers.split('/');
  if (noPeers.startsWith('@') && slashParts.length >= 3) {
    const name = `${slashParts[0]}/${slashParts[1]}`;
    const version = slashParts[2].split('_')[0];
    if (isValidResolvedVersion(version)) return { name, version };
  } else if (!noPeers.startsWith('@') && slashParts.length >= 2) {
    const name = slashParts[0];
    const version = slashParts[1].split('_')[0];
    if (isValidResolvedVersion(version)) return { name, version };
  }
  return null;
}

/**
 * Parse pnpm-lock.yaml (v6–v9), extracting importers and resolved packages with exact versions.
 */
function parsePnpmLockYaml(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const seen = new Set<string>();
  const addDep = (name: string, version: string, isDev?: boolean, isDirect?: boolean) => {
    const cleanVer = version.replace(/\(.*$/, '').split('_')[0].trim();
    if (!name || !isValidResolvedVersion(cleanVer)) return;
    const key = `${name}@${cleanVer}`;
    if (!seen.has(key)) {
      seen.add(key);
      deps.push({ name, version: cleanVer, ecosystem: 'npm', isDev, isDirect });
    }
  };

  try {
    const doc = yaml.load(content) as Record<string, unknown> | null;
    if (!doc || typeof doc !== 'object') return deps;

    if (doc.importers && typeof doc.importers === 'object') {
      for (const imp of Object.values(doc.importers as Record<string, Record<string, unknown>>)) {
        if (!imp || typeof imp !== 'object') continue;
        for (const [section, isDev] of [
          ['dependencies', false],
          ['optionalDependencies', false],
          ['devDependencies', true],
        ] as const) {
          const group = imp[section] as Record<string, unknown> | undefined;
          if (!group || typeof group !== 'object') continue;
          for (const [pkgName, entry] of Object.entries(group)) {
            const rawVer = typeof entry === 'string' ? entry : (entry as Record<string, unknown> | null)?.version;
            if (typeof rawVer === 'string') {
              addDep(pkgName, rawVer, isDev, true);
            }
          }
        }
      }
    }

    if (doc.packages && typeof doc.packages === 'object') {
      for (const [rawKey, pkgMeta] of Object.entries(doc.packages as Record<string, Record<string, unknown>>)) {
        const parsed = parsePnpmPkgKey(rawKey);
        if (parsed) {
          addDep(parsed.name, parsed.version, pkgMeta?.dev === true, false);
        }
      }
    }
  } catch {
    // Invalid YAML
  }
  return deps;
}

function stripJsoncCommentsAndTrailingCommas(input: string): string {
  let out = '';
  let inStr = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (inStr) {
      out += ch;
      if (ch === '\\' && i + 1 < input.length) {
        out += input[++i];
      } else if (ch === '"') {
        inStr = false;
      }
      continue;
    }
    if (ch === '"') {
      inStr = true;
      out += ch;
    } else if (ch === '/' && input[i + 1] === '/') {
      while (i < input.length && input[i] !== '\n') i++;
      if (i < input.length) out += '\n';
    } else {
      out += ch;
    }
  }
  return out.replace(/,(\s*[}\]])/g, '$1');
}

/**
 * Parse bun.lock (Bun JSONC text lockfile)
 */
function parseBunLock(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const seen = new Set<string>();
  try {
    const cleaned = stripJsoncCommentsAndTrailingCommas(content);
    const lock = JSON.parse(cleaned) as { packages?: Record<string, unknown> };
    const packages = lock?.packages;
    if (!packages || typeof packages !== 'object') return deps;

    for (const entry of Object.values(packages)) {
      if (!Array.isArray(entry) || typeof entry[0] !== 'string') continue;
      const spec = entry[0].trim();
      const atIdx = spec.lastIndexOf('@');
      if (atIdx <= 0) continue;
      const name = spec.slice(0, atIdx);
      const version = spec.slice(atIdx + 1);
      if (!name || !isValidResolvedVersion(version)) continue;
      const key = `${name}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        deps.push({ name, version, ecosystem: 'npm' });
      }
    }
  } catch {
    // Invalid bun.lock
  }
  return deps;
}

/**
 * Parse yarn.lock (v1 / Berry)
 */
function parseYarnLock(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const seen = new Set<string>();
  const lines = content.split('\n');
  let currentNames: string[] = [];

  for (const rawLine of lines) {
    const line = rawLine.replace(/\r$/, '');
    if (!line || line.startsWith('#')) continue;

    // Header line: "pkg@^1.0.0", pkg@~1.0.0:
    if (!line.startsWith(' ') && line.endsWith(':')) {
      currentNames = [];
      const specs = line.slice(0, -1).split(',');
      for (const spec of specs) {
        const cleaned = spec.trim().replace(/^["']|["']$/g, '');
        const atIdx = cleaned.lastIndexOf('@');
        if (atIdx > 0) {
          const pkgName = cleaned.slice(0, atIdx);
          if (pkgName && !currentNames.includes(pkgName)) {
            currentNames.push(pkgName);
          }
        }
      }
      continue;
    }

    // Version line:   version "1.2.3" or   version: 1.2.3
    if (currentNames.length > 0) {
      const verMatch = line.match(/^\s+version(?::\s*|\s+)["']?([0-9A-Za-z._+-]+)["']?/);
      if (verMatch) {
        const version = verMatch[1];
        for (const name of currentNames) {
          const key = `${name}@${version}`;
          if (!seen.has(key)) {
            seen.add(key);
            deps.push({
              name,
              version,
              ecosystem: 'npm',
            });
          }
        }
        currentNames = [];
      }
    }
  }

  return deps;
}

function parsePythonDepSpec(spec: string): { name: string; version: string } | null {
  const withoutMarker = spec.split(';')[0].split('#')[0].trim();
  if (!withoutMarker) return null;
  const match = withoutMarker.match(/^([a-zA-Z0-9_.-]+)(?:\[[^\]]*\])?\s*(.*)$/);
  if (!match) return null;
  const name = match[1];
  const constraint = match[2].trim();
  if (constraint.startsWith('@')) return null; // direct URL/path reference
  const version = constraint ? cleanVersion(constraint) : '*';
  return { name, version };
}

/**
 * Parse requirements.txt (Python)
 */
function parseRequirementsTxt(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const lines = content.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#') || line.startsWith('-')) continue;

    const parsed = parsePythonDepSpec(line);
    if (parsed) {
      deps.push({
        name: parsed.name,
        version: parsed.version,
        ecosystem: 'PyPI',
        lineNumber: i + 1,
      });
    }
  }
  return deps;
}

/**
 * Parse uv.lock (Python uv), skipping editable/virtual/local workspace packages
 */
function parseUvLock(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const seen = new Set<string>();
  const blocks = content.split('[[package]]');

  for (let i = 1; i < blocks.length; i++) {
    const block = blocks[i];
    const sourceMatch = block.match(/^\s*source\s*=\s*([^\r\n]+)/m);
    if (sourceMatch && /\b(?:editable|virtual|directory)\s*=/.test(sourceMatch[1])) {
      continue;
    }

    const nameMatch = block.match(/^\s*name\s*=\s*"([^"]+)"/m);
    const verMatch = block.match(/^\s*version\s*=\s*"([^"]+)"/m);
    if (nameMatch && verMatch && isValidResolvedVersion(verMatch[1])) {
      const name = nameMatch[1];
      const version = verMatch[1];
      const key = `${normalizePkgName(name, 'PyPI')}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        deps.push({
          name,
          version,
          ecosystem: 'PyPI',
        });
      }
    }
  }
  return deps;
}

/**
 * Parse poetry.lock (Python Poetry)
 */
function parsePoetryLock(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const seen = new Set<string>();
  const blocks = content.split('[[package]]');

  for (let i = 1; i < blocks.length; i++) {
    const block = blocks[i];
    const nameMatch = block.match(/^\s*name\s*=\s*"([^"]+)"/m);
    const verMatch = block.match(/^\s*version\s*=\s*"([^"]+)"/m);
    const categoryMatch = block.match(/^\s*(?:groups|category)\s*=\s*([^\r\n]+)/m);
    if (nameMatch && verMatch && isValidResolvedVersion(verMatch[1])) {
      const name = nameMatch[1];
      const version = verMatch[1];
      const key = `${normalizePkgName(name, 'PyPI')}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        deps.push({
          name,
          version,
          ecosystem: 'PyPI',
          isDev: categoryMatch ? /\bdev\b/i.test(categoryMatch[1]) : false,
        });
      }
    }
  }
  return deps;
}

/**
 * Parse Pipfile/Pipfile.lock, preferring covering lockfile versions over Pipfile minimum ranges
 */
function parsePipfile(content: string, fileName: string, filePath?: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];

  if (fileName === 'pipfile.lock') {
    try {
      const lockfile = JSON.parse(content);
      for (const section of ['default', 'develop']) {
        const packages = lockfile[section] || {};
        for (const [name, info] of Object.entries(packages)) {
          const pkg = info as Record<string, unknown>;
          const ver = cleanVersion((pkg.version || '*') as string);
          if (isValidResolvedVersion(ver)) {
            deps.push({
              name,
              version: ver,
              ecosystem: 'PyPI',
              isDev: section === 'develop',
            });
          }
        }
      }
    } catch {
      // Invalid JSON
    }
  } else {
    let hasLockfile = false;
    let lockedVersions = new Map<string, string>();
    let lockDeps: DependencyInfo[] = [];
    if (filePath) {
      const coveringLock = findCoveringLockfile(filePath);
      if (coveringLock) {
        hasLockfile = true;
        const loaded = loadLockfileMap(coveringLock.lockPath, 'PyPI');
        lockedVersions = loaded.lockedVersions;
        lockDeps = loaded.lockDeps;
      }
    }

    const seen = new Set<string>();
    const addDep = (dep: DependencyInfo) => {
      if (!isValidResolvedVersion(dep.version)) return;
      const key = `${normalizePkgName(dep.name, 'PyPI')}@${dep.version}`;
      if (!seen.has(key)) {
        seen.add(key);
        deps.push(dep);
      }
    };

    let inPackages = false;
    let isDev = false;
    const lines = content.split('\n');

    for (const line of lines) {
      const trimmed = line.trim();
      if (trimmed === '[packages]') { inPackages = true; isDev = false; continue; }
      if (trimmed === '[dev-packages]') { inPackages = true; isDev = true; continue; }
      if (trimmed.startsWith('[')) { inPackages = false; continue; }

      if (inPackages) {
        const match = trimmed.match(/^([a-zA-Z0-9_.-]+)\s*=\s*"?([^"]*)"?/);
        if (match) {
          const name = match[1];
          if (hasLockfile) {
            const locked = lockedVersions.get(normalizePkgName(name, 'PyPI'));
            if (locked) addDep({ name, version: locked, ecosystem: 'PyPI', isDev });
          } else {
            addDep({ name, version: cleanVersion(match[2]), ecosystem: 'PyPI', isDev });
          }
        }
      }
    }

    if (hasLockfile) {
      for (const d of lockDeps) {
        if (!d.isDev) addDep(d);
      }
    }
  }
  return deps;
}

/**
 * Parse go.mod (Go)
 */
function parseGoMod(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const lines = content.split('\n');
  let inRequire = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();

    if (line === 'require (') {
      inRequire = true;
      continue;
    }
    if (line === ')') {
      inRequire = false;
      continue;
    }

    // Single-line require
    const singleMatch = line.match(/^require\s+(\S+)\s+(\S+)/);
    if (singleMatch) {
      deps.push({
        name: singleMatch[1],
        version: singleMatch[2],
        ecosystem: 'Go',
        lineNumber: i + 1,
      });
      continue;
    }

    // Multi-line require block
    if (inRequire) {
      const match = line.match(/^\s*(\S+)\s+(\S+)/);
      if (match && !match[1].startsWith('//')) {
        deps.push({
          name: match[1],
          version: match[2],
          ecosystem: 'Go',
          lineNumber: i + 1,
        });
      }
    }
  }
  return deps;
}

/**
 * Parse go.sum (Go module checksums)
 */
function parseGoSum(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const seen = new Set<string>();
  const lines = content.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('//')) continue;
    const match = line.match(/^(\S+)\s+(v[0-9A-Za-z.+-]+)(?:\/go\.mod)?\s+h1:/);
    if (match) {
      const name = match[1];
      const version = match[2];
      const key = `${name}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        deps.push({
          name,
          version,
          ecosystem: 'Go',
          lineNumber: i + 1,
        });
      }
    }
  }
  return deps;
}

/**
 * Parse pom.xml (Maven) - basic regex parsing
 */
function parsePomXml(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const depRegex = /<dependency>\s*<groupId>([^<]+)<\/groupId>\s*<artifactId>([^<]+)<\/artifactId>\s*(?:<version>([^<]+)<\/version>)?/g;

  let match;
  while ((match = depRegex.exec(content)) !== null) {
    deps.push({
      name: `${match[1]}:${match[2]}`,
      version: match[3] || '*',
      ecosystem: 'Maven',
    });
  }
  return deps;
}

/**
 * Parse build.gradle / build.gradle.kts
 */
function parseGradle(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  // Match: implementation 'group:artifact:version'
  const gradleRegex = /(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*[('"]([^:'"]+):([^:'"]+):([^'")\s]+)/g;

  let match;
  while ((match = gradleRegex.exec(content)) !== null) {
    deps.push({
      name: `${match[1]}:${match[2]}`,
      version: match[3],
      ecosystem: 'Maven',
    });
  }
  return deps;
}

/**
 * Parse gradle.lockfile (Gradle dependency locking)
 */
function parseGradleLockfile(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const seen = new Set<string>();
  const lines = content.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#') || line.startsWith('empty=')) continue;
    const match = line.match(/^([^:=]+):([^:=]+):([^:=]+)=/);
    if (match && isValidResolvedVersion(match[3])) {
      const name = `${match[1]}:${match[2]}`;
      const version = match[3];
      const key = `${name}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        deps.push({
          name,
          version,
          ecosystem: 'Maven',
          lineNumber: i + 1,
        });
      }
    }
  }
  return deps;
}

/**
 * Parse Cargo.toml (Rust), resolving locked versions strictly from covering Cargo.lock when available
 */
function parseCargoToml(content: string, filePath?: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const seen = new Set<string>();
  const addDep = (dep: DependencyInfo) => {
    if (!isValidResolvedVersion(dep.version)) return;
    const key = `${dep.name.toLowerCase()}@${dep.version}`;
    if (!seen.has(key)) {
      seen.add(key);
      deps.push(dep);
    }
  };

  let hasLockfile = false;
  let lockedVersions = new Map<string, string>();
  let lockDeps: DependencyInfo[] = [];
  if (filePath) {
    const coveringLock = findCoveringLockfile(filePath);
    if (coveringLock) {
      hasLockfile = true;
      const loaded = loadLockfileMap(coveringLock.lockPath, 'crates.io');
      lockedVersions = loaded.lockedVersions;
      lockDeps = loaded.lockDeps;
    }
  }

  let inDeps = false;
  let isDev = false;
  const lines = content.split('\n');

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed === '[dependencies]') { inDeps = true; isDev = false; continue; }
    if (trimmed === '[dev-dependencies]') { inDeps = true; isDev = true; continue; }
    if (trimmed.startsWith('[') && trimmed !== '[dependencies]' && trimmed !== '[dev-dependencies]') {
      inDeps = false; continue;
    }

    if (inDeps) {
      const simpleMatch = trimmed.match(/^([a-zA-Z0-9_-]+)\s*=\s*"([^"]+)"/);
      const complexMatch = !simpleMatch ? trimmed.match(/^([a-zA-Z0-9_-]+)\s*=\s*\{.*version\s*=\s*"([^"]+)"/) : null;
      const matched = simpleMatch || complexMatch;
      if (matched) {
        const name = matched[1];
        if (hasLockfile) {
          const locked = lockedVersions.get(normalizePkgName(name, 'crates.io'));
          if (locked) addDep({ name, version: locked, ecosystem: 'crates.io', isDev });
        } else {
          addDep({ name, version: cleanVersion(matched[2]), ecosystem: 'crates.io', isDev });
        }
      }
    }
  }

  if (hasLockfile) {
    for (const d of lockDeps) {
      addDep(d);
    }
  }

  return deps;
}

/**
 * Parse Cargo.lock (Rust)
 */
function parseCargoLock(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const seen = new Set<string>();
  const blocks = content.split('[[package]]');

  for (let i = 1; i < blocks.length; i++) {
    const block = blocks[i];
    const nameMatch = block.match(/^\s*name\s*=\s*"([^"]+)"/m);
    const verMatch = block.match(/^\s*version\s*=\s*"([^"]+)"/m);
    if (nameMatch && verMatch) {
      const name = nameMatch[1];
      const version = verMatch[1];
      const key = `${name}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        deps.push({
          name,
          version,
          ecosystem: 'crates.io',
        });
      }
    }
  }

  return deps;
}

/**
 * Parse Gemfile/Gemfile.lock (Ruby), strictly preferring exact locked versions from covering Gemfile.lock
 */
function parseGemfile(content: string, fileName: string, filePath?: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const seen = new Set<string>();
  const addDep = (dep: DependencyInfo) => {
    if (!isValidResolvedVersion(dep.version)) return;
    const key = `${dep.name.toLowerCase()}@${dep.version}`;
    if (!seen.has(key)) {
      seen.add(key);
      deps.push(dep);
    }
  };

  if (fileName === 'gemfile.lock') {
    let inSpecs = false;
    for (const rawLine of content.split('\n')) {
      const line = rawLine.replace(/\r$/, '');
      if (line.trim() === 'specs:') { inSpecs = true; continue; }
      if (!line.startsWith(' ') && inSpecs) { inSpecs = false; continue; }

      if (inSpecs) {
        const match = line.match(/^\s{4}(\S+)\s+\(([^)]+)\)/);
        if (match) {
          // Strip Ruby platform suffixes like 1.16.0-x86_64-linux -> 1.16.0
          const rawVer = match[2].split('-')[0];
          addDep({
            name: match[1],
            version: rawVer,
            ecosystem: 'RubyGems',
          });
        }
      }
    }
  } else {
    let hasLockfile = false;
    let lockedMap = new Map<string, string>();
    let lockedDeps: DependencyInfo[] = [];
    if (filePath) {
      const coveringLock = findCoveringLockfile(filePath);
      if (coveringLock) {
        hasLockfile = true;
        const loaded = loadLockfileMap(coveringLock.lockPath, 'RubyGems');
        lockedMap = loaded.lockedVersions;
        lockedDeps = loaded.lockDeps;
      }
    }

    const gemRegex = /gem\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?/g;
    let match;
    while ((match = gemRegex.exec(content)) !== null) {
      const name = match[1];
      if (hasLockfile) {
        const locked = lockedMap.get(normalizePkgName(name, 'RubyGems'));
        if (locked) addDep({ name, version: locked, ecosystem: 'RubyGems' });
      } else if (match[2]) {
        addDep({ name, version: cleanVersion(match[2]), ecosystem: 'RubyGems' });
      }
    }

    for (const ld of lockedDeps) {
      addDep(ld);
    }
  }
  return deps;
}

/**
 * Parse composer.json/composer.lock (PHP), strictly preferring exact locked versions from covering composer.lock
 */
function parseComposerJson(content: string, fileName: string, filePath?: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const seen = new Set<string>();
  const addDep = (dep: DependencyInfo) => {
    if (!isValidResolvedVersion(dep.version)) return;
    const key = `${dep.name.toLowerCase()}@${dep.version}`;
    if (!seen.has(key)) {
      seen.add(key);
      deps.push(dep);
    }
  };

  try {
    const pkg = JSON.parse(content);

    if (fileName === 'composer.lock') {
      for (const [group, isDev] of [['packages', false], ['packages-dev', true]] as const) {
        for (const p of (pkg[group] || [])) {
          if (p.name && p.version) {
            addDep({
              name: p.name,
              version: cleanVersion(p.version),
              ecosystem: 'Packagist',
              isDev,
            });
          }
        }
      }
    } else {
      let hasLockfile = false;
      let lockedVersions = new Map<string, string>();
      let lockDeps: DependencyInfo[] = [];
      if (filePath) {
        const coveringLock = findCoveringLockfile(filePath);
        if (coveringLock) {
          hasLockfile = true;
          const loaded = loadLockfileMap(coveringLock.lockPath, 'Packagist');
          lockedVersions = loaded.lockedVersions;
          lockDeps = loaded.lockDeps;
        }
      }

      for (const section of ['require', 'require-dev']) {
        const packages = pkg[section] || {};
        const isDev = section === 'require-dev';
        for (const [name, version] of Object.entries(packages)) {
          if (name === 'php' || name.startsWith('ext-')) continue;
          if (hasLockfile) {
            const locked = lockedVersions.get(normalizePkgName(name, 'Packagist'));
            if (locked) addDep({ name, version: locked, ecosystem: 'Packagist', isDev });
          } else {
            addDep({ name, version: cleanVersion(version as string), ecosystem: 'Packagist', isDev });
          }
        }
      }

      if (hasLockfile) {
        for (const ld of lockDeps) {
          if (!ld.isDev) addDep(ld);
        }
      }
    }
  } catch {
    // Invalid JSON
  }
  return deps;
}

/**
 * Parse pyproject.toml (Python - PEP 621), resolving exact locked versions strictly from covering uv.lock / poetry.lock
 */
function parsePyprojectToml(content: string, filePath?: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const seen = new Set<string>();
  const addDep = (dep: DependencyInfo) => {
    if (!isValidResolvedVersion(dep.version)) return;
    const key = `${normalizePkgName(dep.name, 'PyPI')}@${dep.version}`;
    if (!seen.has(key)) {
      seen.add(key);
      deps.push(dep);
    }
  };

  let hasLockfile = false;
  let lockedVersions = new Map<string, string>();
  let lockDeps: DependencyInfo[] = [];
  if (filePath) {
    const coveringLock = findCoveringLockfile(filePath);
    if (coveringLock) {
      hasLockfile = true;
      const loaded = loadLockfileMap(coveringLock.lockPath, 'PyPI');
      lockedVersions = loaded.lockedVersions;
      lockDeps = loaded.lockDeps;
    }
  }

  let inDeps = false;
  for (const line of content.split('\n')) {
    const trimmed = line.trim();
    if (/^(?:dependencies|dev)\s*=\s*\[/.test(trimmed)) {
      inDeps = !trimmed.includes(']');
      continue;
    }
    if (inDeps && trimmed.startsWith(']')) {
      inDeps = false;
      continue;
    }

    if (inDeps) {
      const strMatch = trimmed.match(/["']([^"']+)["']/);
      if (!strMatch) continue;
      const parsed = parsePythonDepSpec(strMatch[1]);
      if (!parsed) continue;

      if (hasLockfile) {
        const locked = lockedVersions.get(normalizePkgName(parsed.name, 'PyPI'));
        if (locked) {
          addDep({ name: parsed.name, version: locked, ecosystem: 'PyPI' });
        }
      } else if (isValidResolvedVersion(parsed.version)) {
        addDep({ name: parsed.name, version: parsed.version, ecosystem: 'PyPI' });
      }
    }
  }

  if (hasLockfile) {
    for (const d of lockDeps) {
      if (!d.isDev) addDep(d);
    }
  }
  return deps;
}

/**
 * Parse C# / .NET Directory.Packages.props or *.csproj (NuGet)
 */
function parseNuGetXml(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const props = new Map<string, string>();

  // Extract MSBuild properties (<AspNetVersion>8.0.2</AspNetVersion>)
  const propRegex = /<([A-Za-z0-9_]+)>([^<$]+)<\/\1>/g;
  let propMatch;
  while ((propMatch = propRegex.exec(content)) !== null) {
    props.set(propMatch[1], propMatch[2].trim());
  }

  const resolveMsBuildVar = (val: string): string => {
    return val.replace(/\$\(([A-Za-z0-9_]+)\)/g, (_, varName) => props.get(varName) || '*');
  };

  const lines = content.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const pkgMatch = line.match(/<(?:PackageVersion|PackageReference)\s+[^>]*Include=["']([^"']+)["'][^>]*Version=["']([^"']+)["']/i);
    if (pkgMatch) {
      const name = pkgMatch[1].trim();
      const rawVersion = resolveMsBuildVar(pkgMatch[2].trim());
      deps.push({
        name,
        version: cleanVersion(rawVersion),
        ecosystem: 'NuGet',
        lineNumber: i + 1,
      });
    }
  }

  return deps;
}

/**
 * Parse C# packages.config (NuGet)
 */
function parsePackagesConfig(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const lines = content.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const match = lines[i].match(/<package\s+[^>]*id=["']([^"']+)["'][^>]*version=["']([^"']+)["']/i);
    if (match) {
      deps.push({
        name: match[1].trim(),
        version: cleanVersion(match[2].trim()),
        ecosystem: 'NuGet',
        lineNumber: i + 1,
      });
    }
  }

  return deps;
}

/**
 * Parse C# packages.lock.json (NuGet)
 */
function parsePackagesLockJson(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const seen = new Set<string>();
  try {
    const data = JSON.parse(content);
    const frameworks = data.dependencies || {};
    for (const fwDeps of Object.values(frameworks)) {
      if (!fwDeps || typeof fwDeps !== 'object') continue;
      for (const [name, info] of Object.entries(fwDeps as Record<string, Record<string, unknown>>)) {
        const resolved = info?.resolved as string | undefined;
        if (name && resolved) {
          const key = `${name}@${resolved}`;
          if (!seen.has(key)) {
            seen.add(key);
            deps.push({
              name,
              version: resolved,
              ecosystem: 'NuGet',
            });
          }
        }
      }
    }
  } catch {
    // Ignore invalid JSON
  }
  return deps;
}

/**
 * Parse Gradle Version Catalog (gradle/libs.versions.toml)
 */
function parseGradleVersionCatalog(content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  const versions = new Map<string, string>();
  const lines = content.split('\n');
  let section = '';

  // Pass 1: collect [versions]
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const secMatch = line.match(/^\[([a-zA-Z0-9_-]+)\]/);
    if (secMatch) {
      section = secMatch[1].toLowerCase();
      continue;
    }
    if (section === 'versions') {
      const kv = line.match(/^([a-zA-Z0-9_.-]+)\s*=\s*["']([^"']+)["']/);
      if (kv) {
        versions.set(kv[1], kv[2]);
      }
    }
  }

  // Pass 2: collect [libraries]
  section = '';
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#')) continue;
    const secMatch = line.match(/^\[([a-zA-Z0-9_-]+)\]/);
    if (secMatch) {
      section = secMatch[1].toLowerCase();
      continue;
    }
    if (section !== 'libraries') continue;

    // Shorthand: lib = "group:artifact:version"
    const shortMatch = line.match(/^[a-zA-Z0-9_.-]+\s*=\s*["']([^:"']+:[^:"']+):([^:"']+)["']/);
    if (shortMatch) {
      deps.push({
        name: shortMatch[1],
        version: cleanVersion(shortMatch[2]),
        ecosystem: 'Maven',
        lineNumber: i + 1,
      });
      continue;
    }

    // Inline table: lib = { module = "group:artifact", version.ref = "ver" } or { group = "g", name = "a", version = "v" }
    const modMatch = line.match(/\bmodule\s*=\s*["']([^:"']+:[^"']+)["']/);
    const groupMatch = line.match(/\bgroup\s*=\s*["']([^"']+)["']/);
    const nameMatch = line.match(/\bname\s*=\s*["']([^"']+)["']/);
    const verRefMatch = line.match(/\bversion\.ref\s*=\s*["']([^"']+)["']/);
    const verDirectMatch = line.match(/\bversion\s*=\s*["']([^"']+)["']/);

    const coord = modMatch ? modMatch[1] : groupMatch && nameMatch ? `${groupMatch[1]}:${nameMatch[1]}` : null;
    const rawVer = verRefMatch ? versions.get(verRefMatch[1]) : verDirectMatch ? verDirectMatch[1] : null;

    if (coord && rawVer) {
      deps.push({
        name: coord,
        version: cleanVersion(rawVer),
        ecosystem: 'Maven',
        lineNumber: i + 1,
      });
    }
  }

  return deps;
}

/**
 * Clean version string by removing prefixes like ^, ~, >=, v, etc.
 * Handles union (`||`) and comma-separated AND ranges without mistaking `<upper>` bounds.
 */
function cleanVersion(version: string): string {
  const unionParts = version.split(/\s*(?:\|\||\|)\s*/).filter(Boolean);
  const branch = unionParts.length > 0 ? unionParts[unionParts.length - 1] : version;
  const clauses = branch.split(',').map((c) => c.trim()).filter(Boolean);

  let chosen: string | undefined;
  // Prefer explicit equality constraint first (e.g. ==1.2.3)
  const exactClause = clauses.find((c) => /^==\s*/.test(c));
  if (exactClause) {
    chosen = exactClause;
  } else {
    // Otherwise pick the lower/pinned bound, skipping pure upper/exclusion bounds (<, <=, !=)
    chosen = clauses.find((c) => !/^(?:<=|<|!=)/.test(c));
  }

  if (!chosen) return '*';
  const cleaned = chosen.replace(/^[~^>=<!\s]+/, '').replace(/^[vV](?=\d)/, '').trim();
  return cleaned || '*';
}
