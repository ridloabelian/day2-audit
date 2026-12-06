import fs from 'node:fs/promises';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { loadConfig } from '../config.js';
import {
  detectStack,
  parseAllPackageJsons,
  parsePackageJson,
} from '../detector/stack-detector.js';
import { ALL_RULES } from '../rules/index.js';
import { scoreFindings } from '../scoring/scorer.js';
import type {
  Day2Config,
  Finding,
  ScanContext,
  ScanOptions,
  ScanResult,
  Severity,
} from '../types.js';
import { SCHEMA_VERSION, TOOL_VERSION } from '../version.js';
import { applyBaseline, computeFindingFingerprint, loadBaseline } from './baseline.js';
import { walkRepository, type WalkOptions } from './file-walker.js';
import { buildInlineIgnoreIndex, isFindingSuppressed } from './inline-ignore.js';

export async function buildScanContext(
  targetDir: string,
  options: WalkOptions = {},
): Promise<ScanContext> {
  const absTarget = path.resolve(targetDir);
  const { files, allPaths, gitTrackedEnvFiles } = await walkRepository(absTarget, options);

  const fileMap = new Map(files.map((f) => [f.relPath, f]));
  const packageJson = parsePackageJson(files);
  const packageJsons = parseAllPackageJsons(files);
  const gitignoreContent = fileMap.get('.gitignore')?.content ?? '';
  const stack = detectStack(files, allPaths, packageJson, packageJsons);

  return {
    targetDir: absTarget,
    files,
    fileMap,
    allPaths,
    packageJson,
    packageJsons,
    gitignoreContent,
    gitTrackedEnvFiles,
    stack,
  };
}

export async function scanRepository(
  targetDir: string,
  options: ScanOptions = {},
): Promise<ScanResult> {
  const start = performance.now();
  const absTarget = path.resolve(targetDir);

  const stat = await fs.stat(absTarget);
  if (!stat.isDirectory()) {
    throw new Error(`Target path is not a directory: ${absTarget}`);
  }

  let config: Day2Config = {};
  if (options.useConfig !== false) {
    const loaded = await loadConfig(absTarget, options.configPath);
    config = loaded.config;
  }

  const mergedExclude = Array.from(
    new Set([...(config.exclude ?? []), ...(options.exclude ?? [])]),
  );
  const ctx = await buildScanContext(absTarget, { exclude: mergedExclude });

  const ignoreSet = new Set(
    [...(config.ignoreRules ?? []), ...(options.ignoreRules ?? [])]
      .map((r) => r.trim().toUpperCase())
      .filter(Boolean),
  );
  const effectiveCategory = options.category ?? config.category;

  const activeRules = ALL_RULES.filter((rule) => {
    if (effectiveCategory && rule.category !== effectiveCategory) return false;
    if (ignoreSet.has(rule.id)) return false;
    return true;
  });

  const rawFindings: Finding[] = [];
  for (const rule of activeRules) {
    rawFindings.push(...rule.check(ctx));
  }

  const ignoreIndex = buildInlineIgnoreIndex(ctx.files);
  const unsuppressedFindings: Finding[] = [];
  let suppressedCount = 0;
  for (const finding of rawFindings) {
    if (isFindingSuppressed(finding, ignoreIndex)) {
      suppressedCount++;
    } else {
      unsuppressedFindings.push(finding);
    }
  }

  const severityOverrides: Record<string, Severity> = {
    ...(config.severityOverrides ?? {}),
  };
  if (options.severityOverrides) {
    for (const [ruleId, sev] of Object.entries(options.severityOverrides)) {
      severityOverrides[ruleId.trim().toUpperCase()] = sev;
    }
  }

  const normalizedFindings: Finding[] = unsuppressedFindings.map((finding) => {
    const overridden = severityOverrides[finding.ruleId.toUpperCase()];
    const updated = overridden ? { ...finding, severity: overridden } : { ...finding };
    return {
      ...updated,
      fingerprint: computeFindingFingerprint(updated),
    };
  });

  const rawBaselinePath = options.baselinePath ?? config.baseline;
  let finalFindings = normalizedFindings;
  let baselinedCount = 0;

  if (rawBaselinePath) {
    const resolvedBaseline = path.isAbsolute(rawBaselinePath)
      ? rawBaselinePath
      : path.resolve(absTarget, rawBaselinePath);
    const baseline = await loadBaseline(resolvedBaseline);
    const applied = applyBaseline(normalizedFindings, baseline);
    finalFindings = applied.remaining;
    baselinedCount = applied.baselinedCount;
  }

  const scored = scoreFindings(finalFindings, {
    suppressed: suppressedCount,
    baselined: baselinedCount,
  });
  const durationMs = Math.max(1, Math.round(performance.now() - start));

  return {
    schemaVersion: SCHEMA_VERSION,
    toolVersion: TOOL_VERSION,
    target: absTarget,
    durationMs,
    score: scored.score,
    grade: scored.grade,
    status: scored.status,
    stack: ctx.stack,
    summary: scored.summary,
    findings: scored.findings,
  };
}
