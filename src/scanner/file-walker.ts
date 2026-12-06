import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';
import type { ScannedFile } from '../types.js';

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.next',
  'dist',
  'build',
  'out',
  'coverage',
  '.turbo',
  '.vercel',
  '.wrangler',
  '__pycache__',
  '.venv',
  'venv',
  '.pytest_cache',
  'vendor',
  'target',
]);

const SKIP_TOP_LEVEL_DIRS = new Set(['fixtures']);

const BINARY_EXTS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.svg',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.pdf',
  '.zip',
  '.gz',
  '.tar',
  '.tgz',
  '.lockb',
  '.sqlite',
  '.db',
  '.wasm',
  '.pyc',
]);

const SKIP_CONTENT_FILENAMES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  'bun.lockb',
  'poetry.lock',
  'uv.lock',
  'Pipfile.lock',
  'DAY2_REPORT.md',
  'day2-audit.sarif',
]);

const MAX_FILE_BYTES = 1024 * 1024; // 1 MB

function toPosix(p: string): string {
  return p.split(path.sep).join('/');
}

function escapeRegexChar(ch: string): string {
  return /[.*+?^${}()|[\]\\]/.test(ch) ? `\\${ch}` : ch;
}

function globToRegexSource(glob: string): string {
  let out = '';
  let i = 0;
  while (i < glob.length) {
    const ch = glob[i]!;
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        if (glob[i + 2] === '/') {
          out += '(?:.+/)?';
          i += 3;
          continue;
        }
        out += '.*';
        i += 2;
        continue;
      }
      out += '[^/]*';
      i++;
      continue;
    }
    if (ch === '?') {
      out += '[^/]';
      i++;
      continue;
    }
    out += escapeRegexChar(ch);
    i++;
  }
  return out;
}

interface CompiledExclude {
  raw: string;
  hasSlash: boolean;
  hasGlob: boolean;
  fullRegex: RegExp;
  subtreePrefixRegex?: RegExp;
}

function compileExcludePattern(rawPattern: string): CompiledExclude | null {
  const normalized = rawPattern
    .replace(/\\/g, '/')
    .trim()
    .replace(/^(?:\.\/|\/)+/, '')
    .replace(/\/+$/, '');
  if (!normalized) return null;

  const hasSlash = normalized.includes('/');
  const hasGlob = /[*?]/.test(normalized);
  const fullRegex = new RegExp(`^${globToRegexSource(normalized)}$`);

  let subtreePrefixRegex: RegExp | undefined;
  if (hasSlash && normalized.endsWith('/**')) {
    const prefix = normalized.slice(0, -3);
    if (prefix) {
      subtreePrefixRegex = new RegExp(`^${globToRegexSource(prefix)}$`);
    }
  }

  return {
    raw: normalized,
    hasSlash,
    hasGlob,
    fullRegex,
    subtreePrefixRegex,
  };
}

export class ExcludeMatcher {
  private readonly patterns: CompiledExclude[];

  constructor(excludePatterns: string[] = []) {
    this.patterns = excludePatterns
      .map(compileExcludePattern)
      .filter((p): p is CompiledExclude => p !== null);
  }

  isDirectoryExcluded(relDirPath: string, dirName: string): boolean {
    if (this.patterns.length === 0) return false;
    for (const pat of this.patterns) {
      if (!pat.hasSlash) {
        if (!pat.hasGlob && dirName === pat.raw) return true;
        if (pat.hasGlob && !pat.raw.includes('.') && pat.fullRegex.test(dirName)) {
          return true;
        }
        continue;
      }

      if (!pat.hasGlob) {
        if (relDirPath === pat.raw || relDirPath.startsWith(`${pat.raw}/`)) {
          return true;
        }
      } else if (pat.subtreePrefixRegex?.test(relDirPath)) {
        return true;
      }
    }
    return false;
  }

  isFileExcluded(relPath: string): boolean {
    if (this.patterns.length === 0) return false;
    const segments = relPath.split('/');
    const basename = segments[segments.length - 1] ?? relPath;

    for (const pat of this.patterns) {
      if (!pat.hasSlash) {
        if (pat.fullRegex.test(basename)) return true;
        if (segments.some((seg) => pat.fullRegex.test(seg))) return true;
        continue;
      }

      if (pat.fullRegex.test(relPath)) return true;
      if (!pat.hasGlob && relPath.startsWith(`${pat.raw}/`)) return true;
    }
    return false;
  }
}

function isTestPath(relPath: string): boolean {
  return (
    /(?:^|\/)(?:__tests__|tests?)\//.test(relPath) ||
    /\.(?:test|spec)\.[jt]sx?$/.test(relPath) ||
    /(?:^|\/)test_[^/]+\.py$/.test(relPath) ||
    /_test\.py$/.test(relPath)
  );
}

function looksBinary(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 512);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

export interface WalkResult {
  files: ScannedFile[];
  allPaths: string[];
  gitTrackedEnvFiles: string[];
}

export interface WalkOptions {
  exclude?: string[];
}

export function detectGitTrackedEnvFiles(targetDir: string): string[] {
  const gitDir = path.join(targetDir, '.git');
  if (!existsSync(gitDir)) return [];

  try {
    const stdout = execFileSync(
      'git',
      ['ls-files', '--', '.env', '.env.*', '**/.env', '**/.env.*'],
      {
        cwd: targetDir,
        timeout: 500,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      },
    );
    return stdout
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean)
      .filter((rel) => {
        const base = path.basename(rel).toLowerCase();
        return (
          base !== '.env.example' &&
          base !== '.env.sample' &&
          base !== '.env.template' &&
          base !== '.env.dist'
        );
      });
  } catch {
    return [];
  }
}

export async function walkRepository(
  targetDir: string,
  options: WalkOptions = {},
): Promise<WalkResult> {
  const files: ScannedFile[] = [];
  const allPaths: string[] = [];
  const matcher = new ExcludeMatcher(options.exclude);

  async function walk(currentDir: string, depth: number): Promise<void> {
    let entries;
    try {
      entries = await fs.readdir(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      const absPath = path.join(currentDir, entry.name);
      const relPath = toPosix(path.relative(targetDir, absPath));

      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        if (depth === 0 && SKIP_TOP_LEVEL_DIRS.has(entry.name)) continue;
        if (matcher.isDirectoryExcluded(relPath, entry.name)) continue;
        await walk(absPath, depth + 1);
        continue;
      }

      if (!entry.isFile()) continue;
      if (matcher.isFileExcluded(relPath)) continue;

      allPaths.push(relPath);

      const base = entry.name;
      const ext = path.extname(base).toLowerCase();
      if (BINARY_EXTS.has(ext) || SKIP_CONTENT_FILENAMES.has(base)) {
        continue;
      }

      try {
        const stat = await fs.stat(absPath);
        if (stat.size > MAX_FILE_BYTES) continue;

        const buf = await fs.readFile(absPath);
        if (looksBinary(buf)) continue;

        const content = buf.toString('utf8');
        files.push({
          relPath,
          absPath,
          ext,
          isTest: isTestPath(relPath),
          content,
          lines: content.split(/\r?\n/),
        });
      } catch {
        continue;
      }
    }
  }

  await walk(targetDir, 0);
  const gitTrackedEnvFiles = detectGitTrackedEnvFiles(targetDir).filter(
    (rel) => !matcher.isFileExcluded(rel),
  );

  return { files, allPaths, gitTrackedEnvFiles };
}
