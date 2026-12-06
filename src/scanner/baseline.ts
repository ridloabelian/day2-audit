import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import type { Finding } from '../types.js';
import { SCHEMA_VERSION, TOOL_VERSION } from '../version.js';

export interface BaselineEntry {
  fingerprint: string;
  ruleId: string;
  file: string;
  line: number;
}

export interface BaselineFile {
  schemaVersion: string;
  toolVersion: string;
  generatedAt: string;
  entries: BaselineEntry[];
}

export function computeFindingFingerprint(finding: Finding): string {
  const anchor = (finding.snippet ?? finding.message).replace(/\s+/g, ' ').trim();
  const payload = `${finding.ruleId}\0${finding.file}\0${anchor}`;
  return createHash('sha256').update(payload, 'utf8').digest('hex').slice(0, 16);
}

export function createBaseline(findings: Finding[]): BaselineFile {
  const entries: BaselineEntry[] = findings.map((f) => ({
    fingerprint: f.fingerprint ?? computeFindingFingerprint(f),
    ruleId: f.ruleId,
    file: f.file,
    line: f.line,
  }));

  return {
    schemaVersion: SCHEMA_VERSION,
    toolVersion: TOOL_VERSION,
    generatedAt: new Date().toISOString(),
    entries,
  };
}

export async function loadBaseline(filePath: string): Promise<BaselineFile> {
  let raw: string;
  try {
    raw = await fs.readFile(filePath, 'utf8');
  } catch (err) {
    const code = (err as { code?: string }).code;
    if (code === 'ENOENT') {
      throw new Error(`Baseline file not found: ${filePath}`);
    }
    throw new Error(
      `Failed to read baseline file ${filePath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch (err) {
    throw new Error(
      `Failed to parse baseline file ${filePath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (
    !parsed ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    !Array.isArray((parsed as { entries?: unknown }).entries)
  ) {
    throw new Error(`Invalid baseline file ${filePath}: expected an object with an "entries" array.`);
  }

  const rawEntries = (parsed as { entries: unknown[] }).entries;
  const entries: BaselineEntry[] = [];
  for (const item of rawEntries) {
    if (
      !item ||
      typeof item !== 'object' ||
      typeof (item as { fingerprint?: unknown }).fingerprint !== 'string'
    ) {
      throw new Error(
        `Invalid baseline entry in ${filePath}: expected each entry to have a string "fingerprint".`,
      );
    }
    const entry = item as Record<string, unknown>;
    entries.push({
      fingerprint: String(entry['fingerprint']),
      ruleId: typeof entry['ruleId'] === 'string' ? entry['ruleId'] : '',
      file: typeof entry['file'] === 'string' ? entry['file'] : '',
      line: typeof entry['line'] === 'number' ? entry['line'] : 1,
    });
  }

  const obj = parsed as Record<string, unknown>;
  return {
    schemaVersion: typeof obj['schemaVersion'] === 'string' ? obj['schemaVersion'] : SCHEMA_VERSION,
    toolVersion: typeof obj['toolVersion'] === 'string' ? obj['toolVersion'] : TOOL_VERSION,
    generatedAt: typeof obj['generatedAt'] === 'string' ? obj['generatedAt'] : '',
    entries,
  };
}

export async function writeBaseline(filePath: string, findings: Finding[]): Promise<void> {
  const baseline = createBaseline(findings);
  await fs.mkdir(path.dirname(filePath), { recursive: true });
  await fs.writeFile(filePath, `${JSON.stringify(baseline, null, 2)}\n`, 'utf8');
}

export function applyBaseline(
  findings: Finding[],
  baseline: BaselineFile,
): { remaining: Finding[]; baselinedCount: number } {
  const counts = new Map<string, number>();
  for (const entry of baseline.entries) {
    counts.set(entry.fingerprint, (counts.get(entry.fingerprint) ?? 0) + 1);
  }

  const remaining: Finding[] = [];
  let baselinedCount = 0;

  for (const finding of findings) {
    const fp = finding.fingerprint ?? computeFindingFingerprint(finding);
    const available = counts.get(fp) ?? 0;
    if (available > 0) {
      counts.set(fp, available - 1);
      baselinedCount++;
    } else {
      remaining.push(finding.fingerprint ? finding : { ...finding, fingerprint: fp });
    }
  }

  return { remaining, baselinedCount };
}
