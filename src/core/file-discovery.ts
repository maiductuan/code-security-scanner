import { readFileSync, statSync } from 'node:fs';
import { resolve, relative, extname, basename } from 'node:path';
import { execSync } from 'node:child_process';
import { glob } from 'glob';
import ignore, { type Ignore } from 'ignore';
import { consola } from 'consola';
import type { DiscoveredFile } from '../types/scanner.js';
import type { PathsConfig } from '../types/config.js';
import { getLanguageByExtension } from '../languages/registry.js';

/**
 * Get changed files using git status and git diff
 */
export function getGitChangedFiles(targetDir: string): Set<string> | null {
  try {
    const changedFiles = new Set<string>();

    // Get uncommitted / unstaged / untracked changes
    const statusOutput = execSync('git status --porcelain -uall', {
      cwd: targetDir,
      encoding: 'utf-8',
      stdio: ['pipe', 'pipe', 'ignore'],
    });

    for (const line of statusOutput.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      // Porcelain format: XY PATH or XY "PATH" or XY ORIG -> NEW
      const filePath = trimmed.substring(3).trim().replace(/^"|"$/g, '').split(' -> ').pop();
      if (filePath) {
        changedFiles.add(filePath.replace(/\\/g, '/'));
      }
    }

    // Get changes compared to HEAD (staged or committed locally)
    try {
      const diffOutput = execSync('git diff --name-only HEAD', {
        cwd: targetDir,
        encoding: 'utf-8',
        stdio: ['pipe', 'pipe', 'ignore'],
      });
      for (const line of diffOutput.split('\n')) {
        const filePath = line.trim();
        if (filePath) {
          changedFiles.add(filePath.replace(/\\/g, '/'));
        }
      }
    } catch {
      // HEAD may not exist on empty git repos, ignore
    }

    return changedFiles;
  } catch {
    consola.debug('Target is not a git repository or git is not installed; skipping incremental git filter.');
    return null;
  }
}

/** Dependency manifest files that trigger CVE scanning */
const DEPENDENCY_FILES = new Set([
  'package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock',
  'requirements.txt', 'Pipfile', 'Pipfile.lock', 'poetry.lock', 'uv.lock', 'setup.py', 'setup.cfg', 'pyproject.toml',
  'pom.xml', 'build.gradle', 'build.gradle.kts', 'gradle.lockfile', 'libs.versions.toml',
  'go.mod', 'go.sum',
  'Cargo.toml', 'Cargo.lock',
  'Gemfile', 'Gemfile.lock',
  'composer.json', 'composer.lock',
  'packages.config', 'Directory.Packages.props', 'packages.lock.json',
]);

function isDependencyManifest(name: string, ext: string): boolean {
  return DEPENDENCY_FILES.has(name) || ext === '.csproj';
}

/** Standalone certificate, private key, and configuration files scanned for hardcoded secrets */
const SECRET_CONFIG_EXTENSIONS = new Set([
  '.pem', '.key', '.env', '.conf', '.ini', '.properties',
]);

function isSecretConfigFile(name: string, ext: string): boolean {
  const lowerName = name.toLowerCase();
  if (/\.(?:example|sample|template|dist|bak)$/i.test(lowerName)) {
    return false;
  }
  if (/^\.env(?:\.[a-z0-9_-]+)?$/i.test(lowerName)) {
    return true;
  }
  return SECRET_CONFIG_EXTENSIONS.has(ext);
}

/** Detect Dockerfile / Docker Compose IaC manifests */
function getIaCLanguage(name: string): string | null {
  if (/^(?:dockerfile(?:\.[^/\\]+)?|[^/\\]+\.dockerfile)$/i.test(name)) {
    return 'dockerfile';
  }
  if (/^(?:docker-)?compose(?:\.[^/\\]+)?\.ya?ml$/i.test(name)) {
    return 'yaml';
  }
  return null;
}

/** Lock files — should be scanned for CVE but NOT for security patterns */
const LOCK_FILES = new Set([
  'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock',
  'Pipfile.lock', 'poetry.lock', 'uv.lock', 'composer.lock',
  'Cargo.lock', 'Gemfile.lock', 'gradle.lockfile', 'libs.versions.toml',
  'packages.lock.json', 'go.sum',
]);

/** Vendor/third-party directory patterns */
const VENDOR_DIR_PATTERN = /(?:^|[\\/])(?:vendor|third[_-]?party|bower_components|externals?|static[\\/]js[\\/]libs|public[\\/]libs?|assets[\\/]javascripts[\\/](?:date-picker|plugins))[\\/]/i;

/** Known vendor/bundled files by filename */
const KNOWN_VENDOR_FILES_PATTERN = /(?:^(?:jquery|lodash|underscore|backbone|angular|react\.production|vue\.global|bootstrap|popper|moment(?:\.min)?|d3|select2|sweetalert|highlight|prism|firebug|ace|require|lte-ie7|prettify|modernizr)(?:[\.-][\w.]+)?\.js$|^(?:gmock-gtest-all|gtest-all)\.(?:cc|cpp)$)/i;

/** Minified or bundled file patterns */
const MINIFIED_PATTERN = /\.(?:min|bundle|chunk)\.(?:js|css)$/i;

/** Test file/directory patterns */
const TEST_PATH_PATTERN = /(?:^|[\\/])(?:tests?|__tests__|spec|__spec__|fixtures?|mocks?|__mocks__|e2e|integration|cypress|playwright|scratch)[\\/]/i;
const TEST_FILE_PATTERN = /(?:\.(?:test|spec|mock|fixture|e2e|cy)\.|^(?:test[_-][\w.-]+|[\w.-]+[_-](?:test|spec))\.(?:[cm]?[jt]sx?|py|go|rb|php|java|kt|kts|swift|cs|rs)$)/i;

function classifyFile(relPath: string, name: string): {
  isLockFile: boolean;
  isVendorFile: boolean;
  isMinified: boolean;
  isTestFile: boolean;
} {
  return {
    isLockFile: LOCK_FILES.has(name),
    isVendorFile: VENDOR_DIR_PATTERN.test(relPath) || KNOWN_VENDOR_FILES_PATTERN.test(name),
    isMinified: MINIFIED_PATTERN.test(name),
    isTestFile: TEST_PATH_PATTERN.test(relPath) || TEST_FILE_PATTERN.test(name),
  };
}

/** Binary/generated file extensions to always skip */
const SKIP_EXTENSIONS = new Set([
  '.exe', '.dll', '.so', '.dylib', '.o', '.obj', '.class',
  '.jar', '.war', '.ear', '.zip', '.tar', '.gz', '.rar',
  '.png', '.jpg', '.jpeg', '.gif', '.ico', '.svg', '.bmp', '.webp',
  '.mp3', '.mp4', '.wav', '.avi', '.mov', '.wmv',
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.pyc', '.pyo', '.wasm',
]);

/**
 * Discover all files to scan in the target directory
 */
export async function discoverFiles(
  targetPath: string,
  paths: PathsConfig,
  languages: string[],
  incremental: boolean = false,
): Promise<DiscoveredFile[]> {
  const absoluteTarget = resolve(targetPath);

  // If incremental mode is enabled, discover which files were changed in Git
  let gitChangedFiles: Set<string> | null = null;
  if (incremental) {
    gitChangedFiles = getGitChangedFiles(absoluteTarget);
    if (gitChangedFiles) {
      consola.info(`Git incremental scan active: ${gitChangedFiles.size} changed/staged files detected`);
    }
  }

  // If targetPath is a file, return it directly if it matches language and size limits
  try {
    const stat = statSync(absoluteTarget);
    if (stat.isFile()) {
      const ext = extname(absoluteTarget).toLowerCase();
      const name = basename(absoluteTarget);
      
      // Skip binary files
      if (SKIP_EXTENSIONS.has(ext)) {
        return [];
      }
      
      const language = getLanguageByExtension(ext) || (isSecretConfigFile(name, ext) ? 'config' : null);
      const isDepFile = isDependencyManifest(name, ext);
      if (!language && !isDepFile) {
        return [];
      }

      // Filter by configured languages
      if (
        languages.length > 0 &&
        !languages.includes('auto') &&
        language &&
        !languages.includes(language)
      ) {
        return [];
      }

      // Skip very large files (>5MB)
      if (stat.size > 5 * 1024 * 1024) {
        consola.debug(`Skipping large file: ${name} (${(stat.size / 1024 / 1024).toFixed(1)}MB)`);
        return [];
      }

      consola.info(`Discovered 1 file to scan`);
      const classification = classifyFile(name, name);
      return [{
        path: absoluteTarget,
        relativePath: name,
        language: language || 'unknown',
        size: stat.size,
        isDependencyFile: isDepFile,
        ...classification,
      }];
    }
  } catch {
    // If file/directory doesn't exist, proceed to globbing which will handle/log
  }

  // Load .gitignore, .sastopsignore, and legacy .deepscanignore
  const ig = ignore();
  loadIgnoreFile(absoluteTarget, '.gitignore', ig);
  loadIgnoreFile(absoluteTarget, '.sastopsignore', ig);
  loadIgnoreFile(absoluteTarget, '.deepscanignore', ig);

  // Add configured exclude patterns
  for (const pattern of paths.exclude) {
    ig.add(pattern);
  }

  // Find all matching files
  const files = await glob(paths.include, {
    cwd: absoluteTarget,
    nodir: true,
    dot: false,
    absolute: false,
  });

  const discovered: DiscoveredFile[] = [];

  for (const relPath of files) {
    const normalizedRelPath = relPath.replace(/\\/g, '/');

    // Check ignore patterns
    if (ig.ignores(relPath)) continue;

    // Check git incremental filter if active
    if (gitChangedFiles && !gitChangedFiles.has(normalizedRelPath)) {
      continue;
    }

    const ext = extname(relPath).toLowerCase();
    const name = basename(relPath);
    const absPath = resolve(absoluteTarget, relPath);

    // Skip binary files
    if (SKIP_EXTENSIONS.has(ext)) continue;

    // Detect language
    const language = getIaCLanguage(name) || getLanguageByExtension(ext) || (isSecretConfigFile(name, ext) ? 'config' : null);
    const isDepFile = isDependencyManifest(name, ext);
    if (!language && !isDepFile) continue;

    // Filter by configured languages
    if (
      languages.length > 0 &&
      !languages.includes('auto') &&
      language &&
      !languages.includes(language)
    ) {
      continue;
    }

    // Get file size
    let size = 0;
    try {
      const stat = statSync(absPath);
      size = stat.size;

      // Skip very large files (>5MB)
      if (size > 5 * 1024 * 1024) {
        consola.debug(`Skipping large file: ${relPath} (${(size / 1024 / 1024).toFixed(1)}MB)`);
        continue;
      }
    } catch {
      continue;
    }

    const classification = classifyFile(relPath, name);
    discovered.push({
      path: absPath,
      relativePath: relPath,
      language: language || 'unknown',
      size,
      isDependencyFile: isDepFile,
      ...classification,
    });
  }

  consola.info(`Discovered ${discovered.length} files to scan`);
  return discovered;
}

/**
 * Load an ignore file (.gitignore, .sastopsignore, or .deepscanignore)
 */
function loadIgnoreFile(
  dir: string,
  fileName: string,
  ig: Ignore,
): void {
  try {
    const filePath = resolve(dir, fileName);
    const content = readFileSync(filePath, 'utf-8');
    ig.add(content);
  } catch {
    // File doesn't exist, skip
  }
}

/**
 * Read file content safely
 */
export function readFileContent(filePath: string): string | null {
  try {
    return readFileSync(filePath, 'utf-8');
  } catch (error) {
    consola.debug(`Failed to read file: ${filePath}`, error);
    return null;
  }
}
