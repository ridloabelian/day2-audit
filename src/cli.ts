#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import { Command } from 'commander';
import pc from 'picocolors';
import { loadConfig } from './config.js';
import { renderJsonReport } from './reporters/json.js';
import { renderMarkdownReport } from './reporters/markdown.js';
import { renderPromptReport } from './reporters/prompt.js';
import { renderSarifReport } from './reporters/sarif.js';
import { renderTerminalReport } from './reporters/terminal.js';
import { ALL_RULES } from './rules/index.js';
import { writeBaseline } from './scanner/baseline.js';
import { scanRepository } from './scanner/engine.js';
import { CATEGORY_ORDER, type CategoryId, type FailOnLevel, type ScanResult } from './types.js';
import { TOOL_VERSION } from './version.js';

const VALID_FAIL_ON = new Set<FailOnLevel>(['critical', 'high', 'medium', 'none']);

function shouldFail(result: ScanResult, failOn: FailOnLevel): boolean {
  switch (failOn) {
    case 'critical':
      return result.summary.critical > 0;
    case 'high':
      return result.summary.critical + result.summary.high > 0;
    case 'medium':
      return result.summary.total > 0;
    case 'none':
      return false;
  }
}

function collectCommaList(value: string, prev: string[]): string[] {
  return prev.concat(
    value
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  );
}

async function fileExists(filePath: string): Promise<boolean> {
  try {
    await fs.stat(filePath);
    return true;
  } catch {
    return false;
  }
}

interface ScanCliOptions {
  json?: boolean;
  markdown?: string | boolean;
  prompt?: string | boolean;
  sarif?: string | boolean;
  baseline?: string;
  writeBaseline?: string | boolean;
  failOn: string;
  category?: string;
  ignoreRule?: string;
  config?: string | boolean;
  exclude: string[];
}

const program = new Command();

program
  .name('day2-audit')
  .description('Fast offline Day-2 production readiness scanner for vibe-coded web & AI repositories')
  .version(TOOL_VERSION);

program
  .command('scan', { isDefault: true })
  .description('Audit a repository directory for Day-2 production readiness risks')
  .argument('[target]', 'Target directory to scan', '.')
  .option('--json', 'Output scan results as JSON')
  .option('--markdown [file]', 'Write Markdown report (default: DAY2_REPORT.md, or "-" for stdout)')
  .option('--prompt [file]', 'Generate a copy-paste AI coding agent remediation prompt')
  .option('--sarif [file]', 'Write SARIF 2.1.0 report (default: day2-audit.sarif, or "-" for stdout)')
  .option('--baseline <file>', 'Ignore findings already recorded in a baseline JSON file')
  .option(
    '--write-baseline [file]',
    'Write current findings to a baseline JSON file (default: .day2-audit-baseline.json)',
  )
  .option(
    '--fail-on <level>',
    'Exit with code 1 when findings meet threshold (critical|high|medium|none)',
    'none',
  )
  .option('--category <id>', `Filter rules by category (${CATEGORY_ORDER.join('|')})`)
  .option('--ignore-rule <ids>', 'Comma-separated rule IDs to ignore')
  .option('--config <file>', 'Path to config file (.day2auditrc.json)')
  .option('--no-config', 'Disable automatic config file loading')
  .option('--exclude <patterns>', 'Comma-separated glob patterns to exclude', collectCommaList, [])
  .action(async (target: string, opts: ScanCliOptions, command: Command) => {
    const failOnSource = command.getOptionValueSource('failOn');
    let failOnRaw = opts.failOn.toLowerCase() as FailOnLevel;
    if (failOnSource === 'cli' && !VALID_FAIL_ON.has(failOnRaw)) {
      console.error(
        pc.red(`Invalid --fail-on value "${opts.failOn}". Expected critical, high, medium, or none.`),
      );
      process.exitCode = 2;
      return;
    }

    let categoryFilter: CategoryId | undefined;
    if (opts.category) {
      if (!CATEGORY_ORDER.includes(opts.category as CategoryId)) {
        console.error(
          pc.red(
            `Invalid --category "${opts.category}". Expected one of: ${CATEGORY_ORDER.join(', ')}.`,
          ),
        );
        process.exitCode = 2;
        return;
      }
      categoryFilter = opts.category as CategoryId;
    }

    const ignoreRules = opts.ignoreRule
      ? opts.ignoreRule.split(',').map((s) => s.trim()).filter(Boolean)
      : [];

    const useConfig = opts.config !== false;
    const explicitConfigPath =
      typeof opts.config === 'string' ? path.resolve(opts.config) : undefined;
    const baselinePath = opts.baseline ? path.resolve(opts.baseline) : undefined;

    let result: ScanResult;
    try {
      result = await scanRepository(target, {
        category: categoryFilter,
        ignoreRules,
        exclude: opts.exclude,
        configPath: explicitConfigPath,
        useConfig,
        baselinePath,
      });
      if (useConfig && failOnSource !== 'cli') {
        const { config } = await loadConfig(path.resolve(target), explicitConfigPath);
        if (config.failOn) {
          failOnRaw = config.failOn;
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error(pc.red(`Scan failed: ${msg}`));
      process.exitCode = 2;
      return;
    }

    let wroteStdoutReport = false;
    const stdoutMode =
      Boolean(opts.json) ||
      opts.markdown === '-' ||
      opts.sarif === '-' ||
      opts.prompt === true;

    if (opts.writeBaseline !== undefined) {
      const outFile =
        typeof opts.writeBaseline === 'string'
          ? path.resolve(opts.writeBaseline)
          : path.resolve(process.cwd(), '.day2-audit-baseline.json');
      await writeBaseline(outFile, result.findings);
      if (!stdoutMode) {
        console.error(pc.green(`Baseline written to ${outFile} (${result.findings.length} entries)`));
      }
    }

    if (opts.markdown !== undefined) {
      const mdContent = renderMarkdownReport(result);
      if (opts.markdown === '-') {
        process.stdout.write(mdContent);
        wroteStdoutReport = true;
      } else {
        const outFile =
          typeof opts.markdown === 'string'
            ? path.resolve(opts.markdown)
            : path.resolve(process.cwd(), 'DAY2_REPORT.md');
        await fs.mkdir(path.dirname(outFile), { recursive: true });
        await fs.writeFile(outFile, mdContent, 'utf8');
        if (!stdoutMode) {
          console.error(pc.green(`Markdown report written to ${outFile}`));
        }
      }
    }

    if (opts.sarif !== undefined) {
      const sarifContent = renderSarifReport(result);
      if (opts.sarif === '-') {
        process.stdout.write(sarifContent);
        wroteStdoutReport = true;
      } else {
        const outFile =
          typeof opts.sarif === 'string'
            ? path.resolve(opts.sarif)
            : path.resolve(process.cwd(), 'day2-audit.sarif');
        await fs.mkdir(path.dirname(outFile), { recursive: true });
        await fs.writeFile(outFile, sarifContent, 'utf8');
        if (!stdoutMode) {
          console.error(pc.green(`SARIF report written to ${outFile}`));
        }
      }
    }

    if (opts.prompt !== undefined) {
      const promptContent = renderPromptReport(result);
      if (typeof opts.prompt === 'string') {
        const outFile = path.resolve(opts.prompt);
        await fs.mkdir(path.dirname(outFile), { recursive: true });
        await fs.writeFile(outFile, promptContent, 'utf8');
        if (!stdoutMode) {
          console.error(pc.green(`AI remediation prompt written to ${outFile}`));
        }
      } else {
        process.stdout.write(promptContent);
        wroteStdoutReport = true;
      }
    }

    if (opts.json) {
      process.stdout.write(renderJsonReport(result));
    } else if (!wroteStdoutReport) {
      process.stdout.write(renderTerminalReport(result));
    }

    if (shouldFail(result, failOnRaw)) {
      process.exitCode = 1;
    }
  });

program
  .command('rules')
  .description('List all built-in Day-2 readiness rules')
  .option('--json', 'Output rules catalog as JSON')
  .action((opts: { json?: boolean }) => {
    if (opts.json) {
      const payload = ALL_RULES.map((r) => ({
        id: r.id,
        title: r.title,
        category: r.category,
        severity: r.severity,
        description: r.description,
      }));
      process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
      return;
    }

    console.log('');
    console.log(pc.bold(`day2-audit built-in rules (${ALL_RULES.length})`));
    console.log('');
    for (const rule of ALL_RULES) {
      console.log(
        `  ${pc.bold(rule.id)}  [${rule.severity}]  ${rule.title} ${pc.dim(`(${rule.category})`)}`,
      );
    }
    console.log('');
  });

program
  .command('init')
  .description('Scaffold starter .day2auditrc.json (and optional GitHub Actions workflow)')
  .argument('[target]', 'Target repository directory', '.')
  .option('--ci', 'Also create .github/workflows/day2-audit.yml')
  .option('--force', 'Overwrite existing configuration or workflow files')
  .action(async (target: string, opts: { ci?: boolean; force?: boolean }) => {
    const absTarget = path.resolve(target);
    try {
      const stat = await fs.stat(absTarget);
      if (!stat.isDirectory()) {
        console.error(pc.red(`Init failed: target is not a directory: ${absTarget}`));
        process.exitCode = 2;
        return;
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error(pc.red(`Init failed: ${msg}`));
      process.exitCode = 2;
      return;
    }

    const rcPath = path.join(absTarget, '.day2auditrc.json');
    const starterConfig = {
      failOn: 'critical',
      ignoreRules: [],
      exclude: [],
    };

    if ((await fileExists(rcPath)) && !opts.force) {
      console.log(pc.yellow(`Skipped existing ${rcPath} (use --force to overwrite)`));
    } else {
      await fs.writeFile(rcPath, `${JSON.stringify(starterConfig, null, 2)}\n`, 'utf8');
      console.log(pc.green(`Created ${rcPath}`));
    }

    if (opts.ci) {
      const wfPath = path.join(absTarget, '.github', 'workflows', 'day2-audit.yml');
      if ((await fileExists(wfPath)) && !opts.force) {
        console.log(pc.yellow(`Skipped existing ${wfPath} (use --force to overwrite)`));
      } else {
        await fs.mkdir(path.dirname(wfPath), { recursive: true });
        const workflowYaml = [
          'name: Day-2 Readiness Audit',
          '',
          'on:',
          '  pull_request:',
          '  push:',
          '    branches: [main]',
          '',
          'permissions:',
          '  contents: read',
          '',
          'jobs:',
          '  day2-audit:',
          '    runs-on: ubuntu-latest',
          '    steps:',
          '      - uses: actions/checkout@v4',
          '      - uses: ridloabelian/day2-audit@v0.2.0',
          '        with:',
          '          fail-on: critical',
          '',
        ].join('\n');
        await fs.writeFile(wfPath, workflowYaml, 'utf8');
        console.log(pc.green(`Created ${wfPath}`));
      }
    }
  });

await program.parseAsync(process.argv);
