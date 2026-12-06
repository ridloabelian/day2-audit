import path from 'node:path';
import { getAllPackageDeps } from '../detector/stack-detector.js';
import {
  getLineSnippet,
  offsetToLine,
  stripCommentsKeepLines,
} from '../scanner/code-analyzer.js';
import { CATEGORIES, type Finding, type PackageJsonContext, type Rule, type ScanContext } from '../types.js';

const CATEGORY = 'ops-hygiene' as const;
const CATEGORY_LABEL = CATEGORIES[CATEGORY];

const LOCALHOST_RE = /['"`](https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::\d+)?)/gi;
const ENV_GUARD_RE =
  /\b(?:process\.env|import\.meta\.env|os\.getenv|os\.environ|NODE_ENV|ENVIRONMENT|__DEV__)\b/;

const DB_DEP_NAMES = new Set([
  'prisma',
  '@prisma/client',
  'drizzle-orm',
  '@supabase/supabase-js',
  'pg',
  'postgres',
  'mysql2',
  'mongoose',
  'typeorm',
  'sequelize',
  'knex',
]);

function findJsonKeyLine(lines: string[], key: string): number {
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`"${escaped}"\\s*:`);
  for (let i = 0; i < lines.length; i++) {
    if (re.test(lines[i]!)) return i + 1;
  }
  return 1;
}

function getPackageJsonList(ctx: ScanContext): PackageJsonContext[] {
  if (ctx.packageJsons.length > 0) return ctx.packageJsons;
  return ctx.packageJson ? [ctx.packageJson] : [];
}

export const opsHygieneRules: Rule[] = [
  {
    id: 'DAY2-OPS-001',
    title: 'Hardcoded Localhost URL in Runtime Code',
    category: CATEGORY,
    severity: 'HIGH',
    description:
      'Hardcoded http://localhost or 127.0.0.1 URLs without environment variable fallbacks break immediately after deployment.',
    check(ctx: ScanContext): Finding[] {
      const findings: Finding[] = [];

      for (const file of ctx.files) {
        if (file.isTest) continue;
        if (
          /(?:^|\/)(?:scripts\/|Dockerfile|\.env)/.test(file.relPath) ||
          /\.config\.[jt]s$/.test(file.relPath) ||
          /(?:^|\/)(?:health|healthz)\//.test(file.relPath)
        ) {
          continue;
        }
        const lang: 'js' | 'py' | null =
          file.ext === '.py'
            ? 'py'
            : ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'].includes(file.ext)
              ? 'js'
              : null;
        if (!lang) continue;

        const stripped = stripCommentsKeepLines(file.content, lang);
        const re = new RegExp(LOCALHOST_RE.source, LOCALHOST_RE.flags);
        const seenLines = new Set<number>();

        let m: RegExpExecArray | null;
        while ((m = re.exec(stripped)) !== null) {
          const line = offsetToLine(stripped, m.index);
          if (seenLines.has(line)) continue;
          const lineText = file.lines[line - 1] ?? '';
          if (ENV_GUARD_RE.test(lineText)) continue;
          seenLines.add(line);

          findings.push({
            ruleId: 'DAY2-OPS-001',
            title: 'Hardcoded Localhost URL in Runtime Code',
            category: CATEGORY,
            categoryLabel: CATEGORY_LABEL,
            severity: 'HIGH',
            file: file.relPath,
            line,
            message: `Hardcoded local URL "${m[1]}" will fail in staging and production environments.`,
            snippet: getLineSnippet(file.lines, line),
            remediation: `Read the service URL from environment configuration:\nconst baseUrl = process.env.INTERNAL_API_URL;\nif (!baseUrl) throw new Error('INTERNAL_API_URL is not configured');`,
          });
        }
      }

      return findings;
    },
  },
  {
    id: 'DAY2-OPS-002',
    title: 'Missing Lockfile or Unpinned Wildcard Dependencies',
    category: CATEGORY,
    severity: 'MEDIUM',
    description:
      'Missing lockfiles or "*" / "latest" dependencies lead to non-deterministic builds and surprise breaking upgrades.',
    check(ctx: ScanContext): Finding[] {
      const findings: Finding[] = [];
      const pkgs = getPackageJsonList(ctx);

      if (pkgs.length > 0) {
        const hasAnyDeps = pkgs.some((pkg) => Object.keys(getAllPackageDeps(pkg)).length > 0);
        if (hasAnyDeps && !ctx.stack.hasLockfile) {
          findings.push({
            ruleId: 'DAY2-OPS-002',
            title: 'Missing Lockfile or Unpinned Wildcard Dependencies',
            category: CATEGORY,
            categoryLabel: CATEGORY_LABEL,
            severity: 'MEDIUM',
            file: pkgs[0]!.raw.relPath,
            line: 1,
            message: 'No package manager lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock, or bun.lock) found.',
            remediation: 'Generate and commit a deterministic lockfile by running `npm install --package-lock-only` (or `pnpm install`).',
          });
        }

        for (const pkg of pkgs) {
          for (const section of ['dependencies', 'devDependencies'] as const) {
            const rawSection = pkg.data[section];
            if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
              continue;
            }
            for (const [name, version] of Object.entries(rawSection as Record<string, unknown>)) {
              if (typeof version !== 'string') continue;
              const trimmed = version.trim();
              if (trimmed === '*' || trimmed === '' || trimmed === 'latest') {
                const line = findJsonKeyLine(pkg.raw.lines, name);
                findings.push({
                  ruleId: 'DAY2-OPS-002',
                  title: 'Missing Lockfile or Unpinned Wildcard Dependencies',
                  category: CATEGORY,
                  categoryLabel: CATEGORY_LABEL,
                  severity: 'MEDIUM',
                  file: pkg.raw.relPath,
                  line,
                  message: `Dependency "${name}" uses unpinned version "${trimmed || '(empty)'}".`,
                  snippet: getLineSnippet(pkg.raw.lines, line),
                  remediation: `Pin "${name}" to an explicit semver range (e.g., "${name}": "^4.86.0").`,
                });
              }
            }
          }
        }
      }

      const hasPyLock = ctx.stack.lockfiles.some((l) =>
        /(?:poetry\.lock|uv\.lock|Pipfile\.lock)$/.test(l),
      );
      const reqFiles = ctx.files.filter(
        (f) => !f.isTest && path.posix.basename(f.relPath) === 'requirements.txt',
      );
      for (const reqTxt of reqFiles) {
        reqTxt.lines.forEach((rawLine, idx) => {
          const lineNo = idx + 1;
          const clean = rawLine.split('#')[0]?.trim() ?? '';
          if (!clean || clean.startsWith('-')) return;
          if (/\*/.test(clean) || (!hasPyLock && /^[A-Za-z0-9_.-]+$/.test(clean))) {
            findings.push({
              ruleId: 'DAY2-OPS-002',
              title: 'Missing Lockfile or Unpinned Wildcard Dependencies',
              category: CATEGORY,
              categoryLabel: CATEGORY_LABEL,
              severity: 'MEDIUM',
              file: reqTxt.relPath,
              line: lineNo,
              message: `Python dependency "${clean}" is unpinned without a lockfile.`,
              snippet: clean,
              remediation: `Pin the dependency version (e.g., "${clean}==0.115.0") or commit uv.lock / poetry.lock.`,
            });
          }
        });
      }

      return findings;
    },
  },
  {
    id: 'DAY2-OPS-003',
    title: 'Missing Database Migration Workflow or Backup Scripts',
    category: CATEGORY,
    severity: 'MEDIUM',
    description:
      'Database-backed projects should use versioned migrations (never destructive push in build scripts) and have documented backup automation.',
    check(ctx: ScanContext): Finding[] {
      const pkgs = getPackageJsonList(ctx);
      const hasDbDep = pkgs.some((pkg) =>
        Object.keys(getAllPackageDeps(pkg)).some((d) => DB_DEP_NAMES.has(d)),
      );
      const pyDepFile = ctx.files.find((f) => {
        const base = path.posix.basename(f.relPath);
        return (
          (base === 'pyproject.toml' || base === 'requirements.txt') &&
          /\b(?:sqlalchemy|psycopg|alembic|prisma|supabase)\b/i.test(f.content)
        );
      });

      const usesDatabase =
        ctx.stack.stacks.includes('prisma') ||
        ctx.stack.stacks.includes('drizzle') ||
        ctx.stack.stacks.includes('supabase') ||
        hasDbDep ||
        Boolean(pyDepFile);

      if (!usesDatabase) return [];

      const findings: Finding[] = [];
      const allScriptEntries: Array<[string, unknown]> = [];
      const allScriptKeys: string[] = [];

      for (const pkg of pkgs) {
        const rawScripts = pkg.data['scripts'];
        if (!rawScripts || typeof rawScripts !== 'object' || Array.isArray(rawScripts)) {
          continue;
        }
        const scriptsObj = rawScripts as Record<string, unknown>;
        for (const [k, v] of Object.entries(scriptsObj)) {
          allScriptEntries.push([k, v]);
          allScriptKeys.push(k);
        }

        // 1. Check destructive db push in build/start/deploy/postinstall scripts
        for (const scriptName of ['build', 'start', 'deploy', 'postinstall']) {
          const cmd = scriptsObj[scriptName];
          if (typeof cmd === 'string' && /\b(?:prisma\s+db\s+push|drizzle-kit\s+push)\b/.test(cmd)) {
            const line = findJsonKeyLine(pkg.raw.lines, scriptName);
            findings.push({
              ruleId: 'DAY2-OPS-003',
              title: 'Missing Database Migration Workflow or Backup Scripts',
              category: CATEGORY,
              categoryLabel: CATEGORY_LABEL,
              severity: 'MEDIUM',
              file: pkg.raw.relPath,
              line,
              message: `Script "${scriptName}" runs destructive schema push ("${cmd}") instead of versioned migrations.`,
              snippet: getLineSnippet(pkg.raw.lines, line),
              remediation:
                'Replace `prisma db push` / `drizzle-kit push` in build/deploy scripts with `prisma migrate deploy` or `drizzle-kit migrate`.',
            });
          }
        }
      }

      const anchorFile =
        ctx.packageJson?.raw.relPath ??
        pkgs[0]?.raw.relPath ??
        pyDepFile?.relPath ??
        ctx.files[0]?.relPath ??
        'package.json';

      // 2. Check presence of migration files or migration script
      const hasMigrationFiles = ctx.allPaths.some((p) =>
        /(?:^|\/)(?:prisma\/migrations|supabase\/migrations|drizzle|migrations|alembic)\/.+/.test(
          p,
        ),
      );
      const hasMigrateScript = allScriptEntries.some(
        ([k, v]) =>
          /migrate/i.test(k) ||
          (typeof v === 'string' && /\b(?:migrate\s+deploy|drizzle-kit\s+migrate|alembic\s+upgrade)\b/.test(v)),
      );

      if (!hasMigrationFiles && !hasMigrateScript) {
        findings.push({
          ruleId: 'DAY2-OPS-003',
          title: 'Missing Database Migration Workflow or Backup Scripts',
          category: CATEGORY,
          categoryLabel: CATEGORY_LABEL,
          severity: 'MEDIUM',
          file: anchorFile,
          line: 1,
          message: 'Database stack detected, but no versioned migration directory or migrate script was found.',
          remediation:
            'Add versioned migrations (e.g., `prisma/migrations` + `"db:migrate": "prisma migrate deploy"` in package.json).',
        });
      }

      // 3. Check presence of backup script or CI backup workflow
      const hasBackupScript = allScriptKeys.some((k) => /backup/i.test(k));
      const hasBackupFile = ctx.allPaths.some(
        (p) =>
          /(?:^|\/)scripts\/[^/]*backup[^/]*$/.test(p) ||
          /(?:^|\/)\.github\/workflows\/[^/]*backup[^/]*\.ya?ml$/.test(p),
      );

      if (!hasBackupScript && !hasBackupFile) {
        findings.push({
          ruleId: 'DAY2-OPS-003',
          title: 'Missing Database Migration Workflow or Backup Scripts',
          category: CATEGORY,
          categoryLabel: CATEGORY_LABEL,
          severity: 'MEDIUM',
          file: anchorFile,
          line: 1,
          message: 'Database stack detected, but no backup script (`db:backup`, `scripts/*backup*`, or backup workflow) was found.',
          remediation:
            'Add a repeatable backup script (`scripts/backup-db.sh` with `pg_dump` or managed snapshot schedule) and `"db:backup"` script.',
        });
      }

      return findings;
    },
  },
  {
    id: 'DAY2-OPS-004',
    title: 'Container Running as Root or Unpinned :latest Base Image',
    category: CATEGORY,
    severity: 'MEDIUM',
    description:
      'Dockerfiles should pin base images to explicit tags/digests (avoid :latest) and run the final container stage as a non-root USER.',
    check(ctx: ScanContext): Finding[] {
      const findings: Finding[] = [];
      const dockerfiles = ctx.files.filter(
        (f) => !f.isTest && /(?:^|\/)Dockerfile(?:\.[^/]+)?$/.test(f.relPath),
      );

      for (const df of dockerfiles) {
        const aliases = new Set<string>();
        let hasFrom = false;
        let lastUser: string | null = null;
        let lastUserLine = 1;

        for (let idx = 0; idx < df.lines.length; idx++) {
          const lineNo = idx + 1;
          const rawLine = df.lines[idx] ?? '';
          const trimmed = rawLine.trim();
          if (!trimmed || trimmed.startsWith('#')) continue;

          const fromMatch = /^FROM\s+(.+)$/i.exec(trimmed);
          if (fromMatch) {
            hasFrom = true;
            lastUser = null;
            const tokens = fromMatch[1]!.split(/\s+/).filter(Boolean);
            let cursor = 0;
            while (cursor < tokens.length && tokens[cursor]!.startsWith('--')) {
              cursor++;
            }
            const image = tokens[cursor];
            if (image) {
              const lowerImg = image.toLowerCase();
              const isStageAlias = aliases.has(lowerImg);
              const isScratch = lowerImg === 'scratch';
              const isArgVar = image.startsWith('$');

              if (!isScratch && !isStageAlias && !isArgVar) {
                const hasDigest = image.includes('@sha256:');
                const usesLatestTag = /:latest$/i.test(image);
                // Ignore port numbers on registry host (e.g. localhost:5000/img) by inspecting last segment
                const lastSegment = image.split('/').pop() ?? image;
                const hasExplicitTag = lastSegment.includes(':');

                if (!hasDigest && (usesLatestTag || !hasExplicitTag)) {
                  findings.push({
                    ruleId: 'DAY2-OPS-004',
                    title: 'Container Running as Root or Unpinned :latest Base Image',
                    category: CATEGORY,
                    categoryLabel: CATEGORY_LABEL,
                    severity: 'MEDIUM',
                    file: df.relPath,
                    line: lineNo,
                    message: `Base image "${image}" is unpinned or uses mutable ":latest" tag.`,
                    snippet: getLineSnippet(df.lines, lineNo),
                    remediation:
                      'Pin base image to an explicit version tag or immutable digest (e.g., `FROM node:22.12.0-alpine`).',
                  });
                }
              }

              const asIdx = tokens.findIndex(
                (t, ti) => ti > cursor && t.toUpperCase() === 'AS',
              );
              if (asIdx !== -1 && tokens[asIdx + 1]) {
                aliases.add(tokens[asIdx + 1]!.toLowerCase());
              }
            }
            continue;
          }

          const userMatch = /^USER\s+([^\s#]+)/i.exec(trimmed);
          if (userMatch) {
            lastUser = userMatch[1]!.trim();
            lastUserLine = lineNo;
          }
        }

        if (hasFrom) {
          const normalizedUser = lastUser?.toLowerCase();
          const isRoot =
            !normalizedUser ||
            normalizedUser === 'root' ||
            normalizedUser === '0' ||
            normalizedUser.startsWith('root:') ||
            normalizedUser.startsWith('0:');

          if (isRoot) {
            const line = lastUser ? lastUserLine : 1;
            findings.push({
              ruleId: 'DAY2-OPS-004',
              title: 'Container Running as Root or Unpinned :latest Base Image',
              category: CATEGORY,
              categoryLabel: CATEGORY_LABEL,
              severity: 'MEDIUM',
              file: df.relPath,
              line,
              message: `${df.relPath} runs the final container stage as root; configure a non-root USER.`,
              snippet: getLineSnippet(df.lines, line),
              remediation:
                'Switch to a non-root user before CMD/ENTRYPOINT (e.g., `USER node` or `RUN adduser -D appuser && USER appuser`).',
            });
          }
        }
      }

      return findings;
    },
  },
];
