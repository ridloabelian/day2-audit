import fs from 'node:fs';

function readPackageVersion(): string {
  try {
    const raw = fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8');
    const parsed = JSON.parse(raw) as { version?: unknown };
    if (typeof parsed.version === 'string' && parsed.version.trim()) {
      return parsed.version.trim();
    }
    return '0.2.0';
  } catch {
    return '0.2.0';
  }
}

export const TOOL_VERSION: string = readPackageVersion();
export const SCHEMA_VERSION = '0.2.0';
