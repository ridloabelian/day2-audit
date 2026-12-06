import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import { ALL_RULES } from '../src/rules/index.js';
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

describe('SARIF 2.1.0 reporter, baseline diffing, and init command', () => {
  it('outputs valid SARIF 2.1.0 to stdout and file with rule metadata and fingerprints', async () => {
    const stdoutRes = await runCli([
      'scan',
      'fixtures/vulnerable-vibe-app',
      '--sarif',
      '-',
    ]);
    expect(stdoutRes.exitCode).toBe(0);

    const sarif = JSON.parse(stdoutRes.stdout) as {
      $schema: string;
      version: string;
      runs: Array<{
        tool: {
          driver: {
            name: string;
            rules: Array<{
              id: string;
              defaultConfiguration: { level: string };
              properties: { 'security-severity': string };
            }>;
          };
        };
        results: Array<{
          ruleId: string;
          level: string;
          locations: Array<{
            physicalLocation: {
              artifactLocation: { uri: string };
              region: { startLine: number };
            };
          }>;
          partialFingerprints: { primaryLocationLineHash: string };
        }>;
      }>;
    };

    expect(sarif.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs).toHaveLength(1);

    const run = sarif.runs[0]!;
    expect(run.tool.driver.name).toBe('day2-audit');
    expect(run.tool.driver.rules).toHaveLength(ALL_RULES.length);
    expect(run.results.length).toBeGreaterThan(0);

    const firstResult = run.results[0]!;
    expect(['error', 'warning']).toContain(firstResult.level);
    expect(firstResult.locations[0]?.physicalLocation.region.startLine).toBeGreaterThanOrEqual(1);
    expect(firstResult.partialFingerprints.primaryLocationLineHash).toMatch(/^[a-f0-9]{16}$/);

    await withTempRepo({}, async (tmpDir) => {
      const sarifPath = path.join(tmpDir, 'out.sarif');
      const fileRes = await runCli([
        'scan',
        'fixtures/vulnerable-vibe-app',
        '--sarif',
        sarifPath,
      ]);
      expect(fileRes.exitCode).toBe(0);
      const written = await fs.readFile(sarifPath, 'utf8');
      expect(JSON.parse(written).version).toBe('2.1.0');
    });
  });

  it('writes baseline and diffs future scans with count-based fingerprint matching', async () => {
    await withTempRepo(
      {
        'src/a.ts': 'export const api = "http://localhost:3000";\n',
      },
      async (dir) => {
        const baselinePath = path.join(dir, '.day2-audit-baseline.json');

        const writeRes = await runCli([
          'scan',
          dir,
          '--write-baseline',
          baselinePath,
          '--json',
        ]);
        expect(writeRes.exitCode).toBe(0);
        const initial = JSON.parse(writeRes.stdout) as ScanResult;
        expect(initial.findings).toHaveLength(1);
        expect(initial.findings[0]?.fingerprint).toMatch(/^[a-f0-9]{16}$/);

        // Re-scan with baseline suppresses existing finding and passes --fail-on medium
        const cleanRes = await runCli([
          'scan',
          dir,
          '--baseline',
          baselinePath,
          '--fail-on',
          'medium',
          '--json',
        ]);
        expect(cleanRes.exitCode).toBe(0);
        const cleanParsed = JSON.parse(cleanRes.stdout) as ScanResult;
        expect(cleanParsed.findings).toHaveLength(0);
        expect(cleanParsed.summary.baselined).toBe(1);
        expect(cleanParsed.score).toBe(100);

        // Adding a duplicate identical line still reports the 1 new finding
        await fs.writeFile(
          path.join(dir, 'src/a.ts'),
          [
            'export const api = "http://localhost:3000";',
            'export const api = "http://localhost:3000";',
          ].join('\n'),
          'utf8',
        );
        const diffRes = await runCli([
          'scan',
          dir,
          '--baseline',
          baselinePath,
          '--fail-on',
          'medium',
          '--json',
        ]);
        expect(diffRes.exitCode).toBe(1);
        const diffParsed = JSON.parse(diffRes.stdout) as ScanResult;
        expect(diffParsed.findings).toHaveLength(1);
        expect(diffParsed.summary.baselined).toBe(1);

        // Missing baseline file fails cleanly with exit code 2
        const missingRes = await runCli([
          'scan',
          dir,
          '--baseline',
          path.join(dir, 'missing-baseline.json'),
        ]);
        expect(missingRes.exitCode).toBe(2);
      },
    );
  });

  it('scaffolds .day2auditrc.json and workflow via init without overwriting unless --force', async () => {
    await withTempRepo({}, async (dir) => {
      const initRes = await runCli(['init', dir, '--ci']);
      expect(initRes.exitCode).toBe(0);

      const rcPath = path.join(dir, '.day2auditrc.json');
      const wfPath = path.join(dir, '.github/workflows/day2-audit.yml');

      const rc = JSON.parse(await fs.readFile(rcPath, 'utf8')) as { failOn: string };
      expect(rc.failOn).toBe('critical');

      const wf = await fs.readFile(wfPath, 'utf8');
      expect(wf).toContain('day2-audit');

      // Modify config and verify init without --force skips overwriting
      await fs.writeFile(rcPath, JSON.stringify({ failOn: 'high' }, null, 2), 'utf8');
      const skipRes = await runCli(['init', dir]);
      expect(skipRes.exitCode).toBe(0);
      expect(skipRes.stdout).toContain('Skipped existing');
      const stillModified = JSON.parse(await fs.readFile(rcPath, 'utf8')) as { failOn: string };
      expect(stillModified.failOn).toBe('high');

      // With --force, overwrites with starter config
      const forceRes = await runCli(['init', dir, '--force']);
      expect(forceRes.exitCode).toBe(0);
      const resetRc = JSON.parse(await fs.readFile(rcPath, 'utf8')) as { failOn: string };
      expect(resetRc.failOn).toBe('critical');
    });
  });
});
