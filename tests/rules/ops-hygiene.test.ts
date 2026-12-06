import { describe, expect, it } from 'vitest';
import { opsHygieneRules } from '../../src/rules/ops-hygiene.js';
import { buildScanContext } from '../../src/scanner/engine.js';
import { withTempRepo } from '../helpers.js';

function runRule(id: string, ctx: Awaited<ReturnType<typeof buildScanContext>>) {
  const rule = opsHygieneRules.find((r) => r.id === id);
  if (!rule) throw new Error(`Missing rule ${id}`);
  return rule.check(ctx);
}

describe('Ops & Dependency Hygiene rules', () => {
  it('DAY2-OPS-001 flags hardcoded localhost URLs while ignoring env fallbacks and comments', async () => {
    await withTempRepo(
      {
        'src/client.ts': [
          '// http://localhost:3000 in comment',
          'const safe = process.env.API_URL ?? "http://localhost:3000";',
          'const bad = "http://127.0.0.1:8080/api";',
        ].join('\n'),
      },
      async (dir) => {
        const ctx = await buildScanContext(dir);
        const findings = runRule('DAY2-OPS-001', ctx);
        expect(findings).toHaveLength(1);
        expect(findings[0]?.line).toBe(3);
      },
    );
  });

  it('DAY2-OPS-002 flags missing lockfile and wildcard/latest dependencies', async () => {
    await withTempRepo(
      {
        'package.json': JSON.stringify(
          {
            dependencies: {
              openai: '*',
              zod: 'latest',
              express: '^4.21.0',
            },
          },
          null,
          2,
        ),
      },
      async (dir) => {
        const ctx = await buildScanContext(dir);
        const findings = runRule('DAY2-OPS-002', ctx);
        expect(findings).toHaveLength(3);
      },
    );
  });

  it('DAY2-OPS-003 flags db push in build script and missing migration/backup setup', async () => {
    await withTempRepo(
      {
        'package.json': JSON.stringify(
          {
            scripts: {
              build: 'prisma db push && next build',
            },
            dependencies: {
              '@prisma/client': '^6.2.0',
            },
          },
          null,
          2,
        ),
      },
      async (dir) => {
        const ctx = await buildScanContext(dir);
        const findings = runRule('DAY2-OPS-003', ctx);
        expect(findings).toHaveLength(3);
      },
    );
  });

  it('DAY2-OPS-002 and DAY2-OPS-003 inspect monorepo subpackage package.json files', async () => {
    await withTempRepo(
      {
        'package.json': JSON.stringify({ name: 'root', private: true }),
        'package-lock.json': '{"lockfileVersion":3}',
        'apps/web/package.json': JSON.stringify(
          {
            name: 'web',
            scripts: {
              build: 'drizzle-kit push && next build',
            },
            dependencies: {
              'drizzle-orm': '^0.39.0',
              zod: 'latest',
            },
          },
          null,
          2,
        ),
      },
      async (dir) => {
        const ctx = await buildScanContext(dir);
        const ops2 = runRule('DAY2-OPS-002', ctx);
        expect(ops2).toHaveLength(1);
        expect(ops2[0]?.file).toBe('apps/web/package.json');

        const ops3 = runRule('DAY2-OPS-003', ctx);
        expect(ops3.some((f) => f.file === 'apps/web/package.json' && f.message.includes('drizzle-kit push'))).toBe(true);
      },
    );
  });

  it('DAY2-OPS-004 flags root containers and :latest/unpinned base images while allowing multi-stage pinned builds', async () => {
    await withTempRepo(
      {
        Dockerfile: [
          'FROM node:latest AS builder',
          'WORKDIR /app',
          'FROM alpine',
          'CMD ["sh"]',
        ].join('\n'),
        'Dockerfile.prod': [
          'FROM node:22.12.0-alpine AS builder',
          'WORKDIR /app',
          'FROM builder AS runner',
          'USER node',
          'CMD ["node", "dist/cli.js"]',
        ].join('\n'),
      },
      async (dir) => {
        const ctx = await buildScanContext(dir);
        const findings = runRule('DAY2-OPS-004', ctx);
        expect(findings).toHaveLength(3);
        expect(findings.every((f) => f.file === 'Dockerfile')).toBe(true);
      },
    );
  });
});
