import fs from 'node:fs/promises';
import path from 'node:path';
import {
  CATEGORY_ORDER,
  type CategoryId,
  type Day2Config,
  type FailOnLevel,
  type Severity,
} from './types.js';

const VALID_FAIL_ON = new Set<FailOnLevel>(['critical', 'high', 'medium', 'none']);
const VALID_SEVERITIES = new Set<Severity>(['CRITICAL', 'HIGH', 'MEDIUM']);
const VALID_CATEGORIES = new Set<CategoryId>(CATEGORY_ORDER);
const ALLOWED_CONFIG_KEYS = new Set([
  '$schema',
  'ignoreRules',
  'exclude',
  'severityOverrides',
  'failOn',
  'category',
  'baseline',
]);

export interface LoadedConfig {
  config: Day2Config;
  source?: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function validateStringArray(
  value: unknown,
  field: string,
  source: string,
  uppercase = false,
): string[] {
  if (!Array.isArray(value)) {
    throw new Error(`Invalid "${field}" in ${source}: expected an array of strings.`);
  }
  const out: string[] = [];
  for (const item of value) {
    if (typeof item !== 'string' || item.trim() === '') {
      throw new Error(`Invalid "${field}" entry in ${source}: expected non-empty string.`);
    }
    const trimmed = item.trim();
    out.push(uppercase ? trimmed.toUpperCase() : trimmed);
  }
  return out;
}

export function validateConfigObject(raw: unknown, source: string): Day2Config {
  if (!isPlainObject(raw)) {
    throw new Error(`Invalid config in ${source}: expected a JSON object.`);
  }

  for (const key of Object.keys(raw)) {
    if (!ALLOWED_CONFIG_KEYS.has(key)) {
      throw new Error(`Unknown configuration key "${key}" in ${source}.`);
    }
  }

  const config: Day2Config = {};

  if (raw['ignoreRules'] !== undefined) {
    config.ignoreRules = validateStringArray(raw['ignoreRules'], 'ignoreRules', source, true);
  }

  if (raw['exclude'] !== undefined) {
    config.exclude = validateStringArray(raw['exclude'], 'exclude', source, false);
  }

  if (raw['severityOverrides'] !== undefined) {
    const overridesRaw = raw['severityOverrides'];
    if (!isPlainObject(overridesRaw)) {
      throw new Error(`Invalid "severityOverrides" in ${source}: expected an object.`);
    }
    const normalized: Record<string, Severity> = {};
    for (const [ruleId, sevRaw] of Object.entries(overridesRaw)) {
      const cleanId = ruleId.trim().toUpperCase();
      if (!cleanId) {
        throw new Error(`Invalid empty rule ID in "severityOverrides" in ${source}.`);
      }
      if (typeof sevRaw !== 'string') {
        throw new Error(
          `Invalid severity override for "${ruleId}" in ${source}: expected CRITICAL, HIGH, or MEDIUM.`,
        );
      }
      const upperSev = sevRaw.trim().toUpperCase() as Severity;
      if (!VALID_SEVERITIES.has(upperSev)) {
        throw new Error(
          `Invalid severity "${sevRaw}" for "${ruleId}" in ${source}: expected CRITICAL, HIGH, or MEDIUM.`,
        );
      }
      normalized[cleanId] = upperSev;
    }
    config.severityOverrides = normalized;
  }

  if (raw['failOn'] !== undefined) {
    if (typeof raw['failOn'] !== 'string') {
      throw new Error(
        `Invalid "failOn" in ${source}: expected critical, high, medium, or none.`,
      );
    }
    const normalized = raw['failOn'].trim().toLowerCase() as FailOnLevel;
    if (!VALID_FAIL_ON.has(normalized)) {
      throw new Error(
        `Invalid "failOn" value "${raw['failOn']}" in ${source}: expected critical, high, medium, or none.`,
      );
    }
    config.failOn = normalized;
  }

  if (raw['category'] !== undefined) {
    if (typeof raw['category'] !== 'string') {
      throw new Error(
        `Invalid "category" in ${source}: expected one of ${CATEGORY_ORDER.join(', ')}.`,
      );
    }
    const normalized = raw['category'].trim() as CategoryId;
    if (!VALID_CATEGORIES.has(normalized)) {
      throw new Error(
        `Invalid "category" value "${raw['category']}" in ${source}: expected one of ${CATEGORY_ORDER.join(', ')}.`,
      );
    }
    config.category = normalized;
  }

  if (raw['baseline'] !== undefined) {
    if (typeof raw['baseline'] !== 'string' || raw['baseline'].trim() === '') {
      throw new Error(`Invalid "baseline" in ${source}: expected a non-empty file path string.`);
    }
    config.baseline = raw['baseline'].trim();
  }

  return config;
}

async function readJsonFile(filePath: string): Promise<unknown> {
  const raw = await fs.readFile(filePath, 'utf8');
  try {
    return JSON.parse(raw) as unknown;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to parse config file ${filePath}: ${msg}`);
  }
}

async function fileExists(filePath: string): Promise<boolean> {
  try {
    const stat = await fs.stat(filePath);
    return stat.isFile();
  } catch {
    return false;
  }
}

export async function loadConfig(
  targetDir: string,
  explicitPath?: string,
): Promise<LoadedConfig> {
  if (explicitPath) {
    const resolved = path.isAbsolute(explicitPath)
      ? explicitPath
      : path.resolve(targetDir, explicitPath);
    if (!(await fileExists(resolved))) {
      throw new Error(`Config file not found: ${resolved}`);
    }
    const parsed = await readJsonFile(resolved);
    return {
      config: validateConfigObject(parsed, resolved),
      source: resolved,
    };
  }

  for (const candidate of ['.day2auditrc.json', 'day2-audit.config.json']) {
    const fullPath = path.join(targetDir, candidate);
    if (await fileExists(fullPath)) {
      const parsed = await readJsonFile(fullPath);
      return {
        config: validateConfigObject(parsed, fullPath),
        source: fullPath,
      };
    }
  }

  const pkgPath = path.join(targetDir, 'package.json');
  if (await fileExists(pkgPath)) {
    let pkgParsed: unknown;
    try {
      pkgParsed = JSON.parse(await fs.readFile(pkgPath, 'utf8')) as unknown;
    } catch {
      return { config: {} };
    }
    if (isPlainObject(pkgParsed) && pkgParsed['day2-audit'] !== undefined) {
      return {
        config: validateConfigObject(pkgParsed['day2-audit'], `${pkgPath}#day2-audit`),
        source: pkgPath,
      };
    }
  }

  return { config: {} };
}
