import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';
import { scanRepository } from '../src/scanner/engine.js';
import { ExcludeMatcher } from '../src/scanner/file-walker.js';
import type { ScanResult } from '../src/types.js';
import { withTempRepo } from './helpers.js';

const execFileAsync = promisify(execFile);
const ROOT_DIR = path.resolve(import.meta.dirname, '..');
const CLI_BIN = path.join(ROOT_DIR, 'dist', 'cli.js');

async function runCli(
  args: string[],
  cwd = ROOT_DIR,
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_BIN, ...args], { cwd });
    return { exitCode: 0, stdout, stderr };
  } catch (err) {
    const e = err as { code?: number; stdout?: string; stderr?: string };
    return {
      exitCode: typeof e.code === 'number' ? e.code : 1,
      stdout: e.stdout ?? '',
      stderr: e.stderr ?? '',
    };
  }
}

describe('Config loader, --exclude globs, and inline ignore directives', () => {
  it('auto-discovers .day2auditrc.json, day2-audit.config.json, and package.json["day2-audit"] in precedence order', async () => {
    await withTempRepo(
      {
        '.day2auditrc.json': JSON.stringify({
          ignoreRules: ['day2-ops-002'],
          exclude: ['legacy/**'],
          severityOverrides: { 'day2-ops-001': 'MEDIUM' },
          failOn: 'high',
        }),
        'day2-audit.config.json': JSON.stringify({ ignoreRules: ['DAY2-API-002'] }),
        'package.json': JSON.stringify({
          dependencies: { openai: '*' },
          'day2-audit': { ignoreRules: ['DAY2-REL-001'] },
        }),
        'src/app.ts': 'export const api = "http://localhost:3000";\n',
        'legacy/old.ts': 'export const old = "http://127.0.0.1:9999";\n',
      },
      async (dir) => {
        const loaded = await loadConfig(dir);
        expect(loaded.source).toBe(path.join(dir, '.day2auditrc.json'));
        expect(loaded.config.ignoreRules).toEqual(['DAY2-OPS-002']);

        const res = await scanRepository(dir);
        expect(res.findings.some((f) => f.ruleId === 'DAY2-OPS-002')).toBe(false);
        expect(res.findings.some((f) => f.file.startsWith('legacy/'))).toBe(false);
        const ops1 = res.findings.find((f) => f.ruleId === 'DAY2-OPS-001');
        expect(ops1?.severity).toBe('MEDIUM');
      },
    );

    await withTempRepo(
      {
        'day2-audit.config.json': JSON.stringify({ ignoreRules: ['DAY2-OPS-001'] }),
        'package.json': JSON.stringify({ 'day2-audit': { ignoreRules: ['DAY2-OPS-002'] } }),
      },
      async (dir) => {
        const loaded = await loadConfig(dir);
        expect(loaded.source).toBe(path.join(dir, 'day2-audit.config.json'));
        expect(loaded.config.ignoreRules).toEqual(['DAY2-OPS-001']);
      },
    );

    await withTempRepo(
      {
        'package.json': JSON.stringify({
          'day2-audit': {
            category: 'ops-hygiene',
            failOn: 'medium',
          },
        }),
      },
      async (dir) => {
        const loaded = await loadConfig(dir);
        expect(loaded.source).toBe(path.join(dir, 'package.json'));
        expect(loaded.config.category).toBe('ops-hygiene');
        expect(loaded.config.failOn).toBe('medium');
      },
    );
  });

  it('supports explicit --config, --no-config, config failOn, and strict config validation', async () => {
    await withTempRepo(
      {
        '.day2auditrc.json': JSON.stringify({
          ignoreRules: ['DAY2-OPS-001'],
          failOn: 'medium',
        }),
        'custom-config.json': JSON.stringify({
          exclude: ['src/**'],
          failOn: 'none',
        }),
        'src/dev.ts': 'export const url = "http://localhost:4000";\n',
      },
      async (dir) => {
        // Auto config ignores DAY2-OPS-001 -> 0 findings -> exit 0
        const defaultRun = await runCli(['scan', dir, '--json']);
        expect(defaultRun.exitCode).toBe(0);
        const defaultParsed = JSON.parse(defaultRun.stdout) as ScanResult;
        expect(defaultParsed.findings).toHaveLength(0);

        // --no-config ignores .day2auditrc.json, so DAY2-OPS-001 triggers, fail-on defaults to none -> exit 0
        const noCfgRun = await runCli(['scan', dir, '--no-config', '--json']);
        expect(noCfgRun.exitCode).toBe(0);
        const noCfgParsed = JSON.parse(noCfgRun.stdout) as ScanResult;
        expect(noCfgParsed.findings.some((f) => f.ruleId === 'DAY2-OPS-001')).toBe(true);

        // Explicit --config uses custom-config.json
        const customRun = await runCli([
          'scan',
          dir,
          '--config',
          path.join(dir, 'custom-config.json'),
          '--json',
        ]);
        expect(customRun.exitCode).toBe(0);
        const customParsed = JSON.parse(customRun.stdout) as ScanResult;
        expect(customParsed.findings).toHaveLength(0);

        // Missing explicit config fails with exit code 2
        const missingCfg = await runCli(['scan', dir, '--config', path.join(dir, 'nope.json')]);
        expect(missingCfg.exitCode).toBe(2);

        // Config failOn applies when --fail-on is omitted
        await fs.writeFile(
          path.join(dir, '.day2auditrc.json'),
          JSON.stringify({ failOn: 'high' }),
          'utf8',
        );
        const failOnConfig = await runCli(['scan', dir, '--json']);
        expect(failOnConfig.exitCode).toBe(1);

        // Explicit CLI --fail-on none overrides config failOn
        const cliOverride = await runCli(['scan', dir, '--fail-on', 'none', '--json']);
        expect(cliOverride.exitCode).toBe(0);
      },
    );

    await withTempRepo(
      {
        '.day2auditrc.json': '{ not valid json',
      },
      async (dir) => {
        await expect(loadConfig(dir)).rejects.toThrow(/Failed to parse config/);
      },
    );

    await withTempRepo(
      {
        '.day2auditrc.json': JSON.stringify({ failOn: 'bogus' }),
      },
      async (dir) => {
        await expect(loadConfig(dir)).rejects.toThrow(/Invalid "failOn"/);
      },
    );
  });

  it('matches glob exclude patterns and prunes excluded directories', async () => {
    const matcher = new ExcludeMatcher([
      './apps/legacy/',
      'packages/*/generated/**',
      '*.gen.ts',
      'src/file-?.ts',
    ]);

    expect(matcher.isDirectoryExcluded('apps/legacy', 'legacy')).toBe(true);
    expect(matcher.isDirectoryExcluded('packages/web/generated', 'generated')).toBe(true);
    expect(matcher.isDirectoryExcluded('src', 'src')).toBe(false);

    expect(matcher.isFileExcluded('apps/legacy/index.ts')).toBe(true);
    expect(matcher.isFileExcluded('packages/web/generated/client.ts')).toBe(true);
    expect(matcher.isFileExcluded('src/types.gen.ts')).toBe(true);
    expect(matcher.isFileExcluded('src/file-1.ts')).toBe(true);
    expect(matcher.isFileExcluded('src/file-10.ts')).toBe(false);
    expect(matcher.isFileExcluded('src/app.ts')).toBe(false);

    await withTempRepo(
      {
        'src/keep.ts': 'export const ok = 1;\n',
        'src/skip.gen.ts': 'export const url = "http://localhost:8080";\n',
        'legacy/nested/bad.ts': 'export const bad = "http://127.0.0.1:9000";\n',
      },
      async (dir) => {
        const res = await runCli([
          'scan',
          dir,
          '--exclude',
          '*.gen.ts',
          '--exclude',
          'legacy/**',
          '--json',
        ]);
        expect(res.exitCode).toBe(0);
        const parsed = JSON.parse(res.stdout) as ScanResult;
        expect(parsed.findings).toHaveLength(0);
      },
    );
  });

  it('suppresses findings via inline ignore comments in JS, Python, SQL, and Dockerfile while ignoring strings', async () => {
    await withTempRepo(
      {
        'src/client.ts': [
          'const a = "http://localhost:3000"; // day2-audit-ignore DAY2-OPS-001 -- local proxy',
          '/* day2-audit-ignore-next-line DAY2-API-003 */',
          'const q = (prisma: any, id: string) => prisma.$queryRawUnsafe(`SELECT * FROM t WHERE id = ${id}`);',
          'const notSuppressed = "http://localhost:4000 // day2-audit-ignore DAY2-OPS-001";',
        ].join('\n'),
        'src/file-ignored.ts': [
          '// day2-audit-ignore-file DAY2-OPS-001',
          'export const x = "http://localhost:5000";',
          'export const y = "http://127.0.0.1:6000";',
        ].join('\n'),
        'supabase/migrations/001.sql': [
          '-- day2-audit-ignore-next-line DAY2-AUTH-001',
          'CREATE TABLE public.scratch (id uuid);',
        ].join('\n'),
        'scripts/backup-db.sh': '#!/usr/bin/env bash\necho ok\n',
        'app.py': [
          'try:',
          '    do_work()',
          '# day2-audit-ignore-next-line DAY2-REL-003',
          'except Exception:',
          '    pass',
        ].join('\n'),
        Dockerfile: [
          '# day2-audit-ignore-file DAY2-REL-001',
          'FROM node:22-alpine',
          'USER node',
          'CMD ["node", "index.js"]',
        ].join('\n'),
      },
      async (dir) => {
        const res = await scanRepository(dir);
        expect(res.summary.suppressed).toBeGreaterThanOrEqual(6);

        // Only line 4 in src/client.ts (where directive was inside a string literal) should remain
        expect(res.findings).toHaveLength(1);
        expect(res.findings[0]?.file).toBe('src/client.ts');
        expect(res.findings[0]?.line).toBe(4);
        expect(res.findings[0]?.ruleId).toBe('DAY2-OPS-001');
      },
    );
  });
});
