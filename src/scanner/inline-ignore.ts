import path from 'node:path';
import type { Finding, ScannedFile } from '../types.js';

type CommentSyntax = 'js' | 'sql' | 'py' | 'hash' | 'none';

export interface FileInlineIgnores {
  fileAll: boolean;
  fileRules: Set<string>;
  lineAll: Set<number>;
  lineRules: Map<number, Set<string>>;
}

interface CommentLine {
  line: number;
  text: string;
}

const RULE_ID_RE = /\bDAY2-[A-Z]+-\d{3}\b/gi;
const NEXT_LINE_DIRECTIVE_RE = /\bday2-audit-ignore-next-line\b(.*)$/i;
const FILE_DIRECTIVE_RE = /\bday2-audit-ignore-file\b(.*)$/i;
const LINE_DIRECTIVE_RE = /\bday2-audit-ignore\b(?!-)(.*)$/i;

function detectCommentSyntax(file: ScannedFile): CommentSyntax {
  const base = path.posix.basename(file.relPath).toLowerCase();
  if (['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'].includes(file.ext)) return 'js';
  if (file.ext === '.sql') return 'sql';
  if (file.ext === '.py') return 'py';
  if (
    ['.yml', '.yaml', '.toml', '.sh', '.bash', '.zsh'].includes(file.ext) ||
    base === 'dockerfile' ||
    base.startsWith('dockerfile.') ||
    base === '.env' ||
    base.startsWith('.env.') ||
    base === 'requirements.txt' ||
    base === 'pipfile'
  ) {
    return 'hash';
  }
  return 'none';
}

function extractCommentLines(content: string, syntax: CommentSyntax): CommentLine[] {
  if (syntax === 'none') return [];

  const comments: CommentLine[] = [];
  const len = content.length;
  let i = 0;
  let line = 1;

  while (i < len) {
    const ch = content[i]!;
    const next = content[i + 1];

    if (ch === '\n') {
      line++;
      i++;
      continue;
    }

    // Triple-quoted strings in Python
    if (
      syntax === 'py' &&
      (ch === '"' || ch === "'") &&
      content[i + 1] === ch &&
      content[i + 2] === ch
    ) {
      const quote = ch;
      i += 3;
      while (i < len) {
        const c = content[i]!;
        if (c === '\n') line++;
        if (c === '\\' && i + 1 < len) {
          if (content[i + 1] === '\n') line++;
          i += 2;
          continue;
        }
        if (c === quote && content[i + 1] === quote && content[i + 2] === quote) {
          i += 3;
          break;
        }
        i++;
      }
      continue;
    }

    // Quoted string literals
    const isStringQuote =
      ch === "'" || ch === '"' || (syntax === 'js' && ch === '`');
    if (isStringQuote) {
      const quote = ch;
      i++;
      while (i < len) {
        const c = content[i]!;
        if (c === '\n') {
          line++;
          // Unquoted-ish single line in hash configs stops on newline
          if (syntax === 'hash') {
            i++;
            break;
          }
        }
        if (c === '\\' && i + 1 < len) {
          if (content[i + 1] === '\n') line++;
          i += 2;
          continue;
        }
        if (syntax === 'sql' && quote === "'" && c === "'" && content[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (c === quote) {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    // Line comments
    const isJsLine = syntax === 'js' && ch === '/' && next === '/';
    const isSqlLine = syntax === 'sql' && ch === '-' && next === '-';
    const isPyLine = syntax === 'py' && ch === '#';
    const isHashLine =
      syntax === 'hash' &&
      ch === '#' &&
      (i === 0 || content[i - 1] === '\n' || /\s/.test(content[i - 1]!));

    if (isJsLine || isSqlLine || isPyLine || isHashLine) {
      const startLine = line;
      const offset = isJsLine || isSqlLine ? 2 : 1;
      i += offset;
      const startIdx = i;
      while (i < len && content[i] !== '\n') {
        i++;
      }
      comments.push({ line: startLine, text: content.slice(startIdx, i) });
      continue;
    }

    // Block comments (JS & SQL)
    if ((syntax === 'js' || syntax === 'sql') && ch === '/' && next === '*') {
      i += 2;
      let segmentLine = line;
      let segmentStart = i;
      while (i < len) {
        const c = content[i]!;
        if (c === '*' && content[i + 1] === '/') {
          comments.push({ line: segmentLine, text: content.slice(segmentStart, i) });
          i += 2;
          break;
        }
        if (c === '\n') {
          comments.push({ line: segmentLine, text: content.slice(segmentStart, i) });
          line++;
          segmentLine = line;
          i++;
          segmentStart = i;
          continue;
        }
        i++;
      }
      continue;
    }

    i++;
  }

  return comments;
}

function extractRuleIds(trailingText: string): string[] {
  const matches = trailingText.match(RULE_ID_RE);
  if (!matches) return [];
  return matches.map((m) => m.toUpperCase());
}

function addLineRules(
  ignores: FileInlineIgnores,
  targetLine: number,
  ruleIds: string[],
): void {
  if (ruleIds.length === 0) {
    ignores.lineAll.add(targetLine);
    return;
  }
  let set = ignores.lineRules.get(targetLine);
  if (!set) {
    set = new Set<string>();
    ignores.lineRules.set(targetLine, set);
  }
  for (const id of ruleIds) {
    set.add(id);
  }
}

export function parseInlineIgnores(file: ScannedFile): FileInlineIgnores {
  const ignores: FileInlineIgnores = {
    fileAll: false,
    fileRules: new Set<string>(),
    lineAll: new Set<number>(),
    lineRules: new Map<number, Set<string>>(),
  };

  const syntax = detectCommentSyntax(file);
  if (syntax === 'none') return ignores;

  const commentLines = extractCommentLines(file.content, syntax);
  for (const entry of commentLines) {
    const nextMatch = NEXT_LINE_DIRECTIVE_RE.exec(entry.text);
    if (nextMatch) {
      addLineRules(ignores, entry.line + 1, extractRuleIds(nextMatch[1] ?? ''));
    }

    const fileMatch = FILE_DIRECTIVE_RE.exec(entry.text);
    if (fileMatch) {
      const ruleIds = extractRuleIds(fileMatch[1] ?? '');
      if (ruleIds.length === 0) {
        ignores.fileAll = true;
      } else {
        for (const id of ruleIds) {
          ignores.fileRules.add(id);
        }
      }
    }

    const lineMatch = LINE_DIRECTIVE_RE.exec(entry.text);
    if (lineMatch) {
      addLineRules(ignores, entry.line, extractRuleIds(lineMatch[1] ?? ''));
    }
  }

  return ignores;
}

export function buildInlineIgnoreIndex(
  files: ScannedFile[],
): Map<string, FileInlineIgnores> {
  const index = new Map<string, FileInlineIgnores>();
  for (const file of files) {
    const parsed = parseInlineIgnores(file);
    if (
      parsed.fileAll ||
      parsed.fileRules.size > 0 ||
      parsed.lineAll.size > 0 ||
      parsed.lineRules.size > 0
    ) {
      index.set(file.relPath, parsed);
    }
  }
  return index;
}

export function isFindingSuppressed(
  finding: Finding,
  indexOrFileMap: Map<string, FileInlineIgnores> | Map<string, ScannedFile>,
): boolean {
  const entry = indexOrFileMap.get(finding.file);
  if (!entry) return false;

  const ignores: FileInlineIgnores =
    'fileAll' in entry ? entry : parseInlineIgnores(entry);
  const ruleId = finding.ruleId.toUpperCase();

  if (ignores.fileAll || ignores.fileRules.has(ruleId)) return true;
  if (ignores.lineAll.has(finding.line)) return true;
  if (ignores.lineRules.get(finding.line)?.has(ruleId)) return true;

  return false;
}
