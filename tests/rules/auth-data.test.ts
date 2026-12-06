import { execFileSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';
import { authDataRules } from '../../src/rules/auth-data.js';
import { buildScanContext } from '../../src/scanner/engine.js';
import { withTempRepo } from '../helpers.js';

function runRule(id: string, ctx: Awaited<ReturnType<typeof buildScanContext>>) {
  const rule = authDataRules.find((r) => r.id === id);
  if (!rule) throw new Error(`Missing rule ${id}`);
  return rule.check(ctx);
}

describe('Auth & Data Exposure rules', () => {
  it('DAY2-AUTH-001 flags Supabase tables missing ENABLE ROW LEVEL SECURITY and ignores hardened ones', async () => {
    await withTempRepo(
      {
        'supabase/migrations/001_tables.sql': [
          'CREATE TABLE public.items (id uuid primary key);',
          'CREATE TABLE public.orders (id uuid primary key);',
          '-- CREATE TABLE public.commented_out (id uuid);',
        ].join('\n'),
        'supabase/migrations/002_rls.sql': 'ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;\n',
      },
      async (dir) => {
        const ctx = await buildScanContext(dir);
        const findings = runRule('DAY2-AUTH-001', ctx);
        expect(findings).toHaveLength(1);
        expect(findings[0]?.line).toBe(2);
        expect(findings[0]?.message).toContain('public.orders');
      },
    );
  });

  it('DAY2-AUTH-002 flags mutating routes without auth and passes authenticated/exempt routes', async () => {
    await withTempRepo(
      {
        'app/api/posts/route.ts': [
          'export async function POST(req: Request) {',
          '  const body = await req.json();',
          '  return Response.json(body);',
          '}',
        ].join('\n'),
        'app/api/secure/route.ts': [
          'export async function POST(req: Request) {',
          '  const session = await getServerSession();',
          '  if (!session) return new Response("Unauthorized", { status: 401 });',
          '  return Response.json({ ok: true });',
          '}',
        ].join('\n'),
        'app/api/auth/login/route.ts':
          'export async function POST(req: Request) { return Response.json({ ok: true }); }\n',
        'api.py': [
          'from fastapi import FastAPI',
          'app = FastAPI()',
          '@app.delete("/items/{item_id}")',
          'async def delete_item(item_id: str):',
          '    return {"deleted": item_id}',
        ].join('\n'),
      },
      async (dir) => {
        const ctx = await buildScanContext(dir);
        const findings = runRule('DAY2-AUTH-002', ctx);
        expect(findings).toHaveLength(2);
        expect(findings.map((f) => f.file).sort()).toEqual([
          'api.py',
          'app/api/posts/route.ts',
        ]);
      },
    );
  });

  it('DAY2-AUTH-003 detects NEXT_PUBLIC_ secrets, hardcoded keys, and git-tracked .env files', async () => {
    const fakeOpenAiKey = 'sk-proj-' + 'a1B2c3D4e5F6g7H8i9J0';
    await withTempRepo(
      {
        '.gitignore': 'node_modules/\n',
        '.env': 'DATABASE_URL=postgres://user:pass@db.example.com:5432/app\n',
        '.env.example': 'NEXT_PUBLIC_APP_URL=https://example.com\n',
        'src/client.ts': [
          'const pub = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;',
          `const key = "${fakeOpenAiKey}";`,
          `// ${fakeOpenAiKey} in a comment should be ignored`,
        ].join('\n'),
      },
      async (dir) => {
        execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
        execFileSync('git', ['add', '-f', '.env'], { cwd: dir, stdio: 'ignore' });

        const ctx = await buildScanContext(dir);
        const findings = runRule('DAY2-AUTH-003', ctx);
        expect(findings.length).toBeGreaterThanOrEqual(3);
        expect(findings.some((f) => f.file === '.env')).toBe(true);
        expect(findings.some((f) => f.file === 'src/client.ts' && f.line === 1)).toBe(true);
        expect(findings.some((f) => f.file === 'src/client.ts' && f.line === 2)).toBe(true);
        expect(findings.some((f) => f.file === 'src/client.ts' && f.line === 3)).toBe(false);
        expect(findings.every((f) => !(f.snippet ?? '').includes(fakeOpenAiKey))).toBe(true);
      },
    );
  });

  it('DAY2-AUTH-001 flags permissive RLS write policies while allowing FOR SELECT and TO service_role', async () => {
    await withTempRepo(
      {
        'supabase/migrations/001_policies.sql': [
          'CREATE TABLE public.posts (id uuid primary key, user_id uuid);',
          'ALTER TABLE public.posts ENABLE ROW LEVEL SECURITY;',
          'CREATE POLICY "public_read" ON public.posts FOR SELECT USING (true);',
          'CREATE POLICY "service_write" ON public.posts FOR ALL TO service_role USING (true);',
          'CREATE POLICY "anyone_can_write" ON public.posts FOR INSERT WITH CHECK (true);',
          'CREATE POLICY "anyone_all" ON public.posts USING (true);',
        ].join('\n'),
      },
      async (dir) => {
        const ctx = await buildScanContext(dir);
        const findings = runRule('DAY2-AUTH-001', ctx);
        expect(findings).toHaveLength(2);
        expect(findings.map((f) => f.line)).toEqual([5, 6]);
      },
    );
  });

  it('DAY2-AUTH-002 checks Next.js Server Actions and requires middleware auth enforcement', async () => {
    await withTempRepo(
      {
        'middleware.ts': [
          'export async function middleware(req: Request) {',
          '  await getToken({ req });',
          '  return new Response(null);',
          '}',
        ].join('\n'),
        'app/actions.ts': [
          '"use server";',
          'export async function createInvoice(data: FormData) {',
          '  return prisma.invoice.create({ data });',
          '}',
          'export async function deleteAccount(id: string) {',
          '  const session = await getServerSession();',
          '  if (!session) throw new Error("Unauthorized");',
          '  return prisma.user.delete({ where: { id } });',
          '}',
          'export async function getPublicPosts() {',
          '  return prisma.post.findMany();',
          '}',
          'export async function signIn() {',
          '  return { ok: true };',
          '}',
        ].join('\n'),
        'app/components/Form.tsx': [
          'export function InlineForm() {',
          '  async function submitInline(fd: FormData) {',
          '    "use server";',
          '    await fetch("https://example.com/save");',
          '  }',
          '  return submitInline;',
          '}',
        ].join('\n'),
        'app/api/orders/route.ts':
          'export async function POST() { return Response.json({ ok: true }); }\n',
      },
      async (dir) => {
        const ctx = await buildScanContext(dir);
        const findings = runRule('DAY2-AUTH-002', ctx);
        expect(findings).toHaveLength(3);
        expect(findings.map((f) => f.file).sort()).toEqual([
          'app/actions.ts',
          'app/api/orders/route.ts',
          'app/components/Form.tsx',
        ]);
      },
    );
  });

  it('DAY2-AUTH-003 detects and masks Gemini, GitHub PAT, Slack, Groq, Resend, PEM, and EXPO_PUBLIC secrets', async () => {
    const geminiKey = 'AIza' + 'SyD1234567890abcdefghijklmnopqrstuv';
    const ghPat = 'github_pat_' + '11ABCDEFG0123456789abcdef';
    const slackTok = 'xoxb-' + '123456789012-abcdef';
    const groqKey = 'gsk_' + '1234567890abcdefghijkl';
    const resendKey = 're_' + '1234567890abcdefghijkl';
    const pemHeader = '-----BEGIN ' + 'RSA PRIVATE KEY-----';

    await withTempRepo(
      {
        'src/secrets.ts': [
          'const mobile = process.env.EXPO_PUBLIC_STRIPE_SECRET;',
          `const g = "${geminiKey}";`,
          `const p = "${ghPat}";`,
          `const s = "${slackTok}";`,
          `const q = "${groqKey}";`,
          `const r = "${resendKey}";`,
          `const k = "${pemHeader}";`,
          'const m = "mongodb+srv://admin:supersecret@cluster0.example.net/prod";',
        ].join('\n'),
      },
      async (dir) => {
        const ctx = await buildScanContext(dir);
        const findings = runRule('DAY2-AUTH-003', ctx);
        expect(findings).toHaveLength(8);
        for (const secret of [geminiKey, ghPat, slackTok, groqKey, resendKey, 'supersecret']) {
          expect(findings.every((f) => !(f.snippet ?? '').includes(secret))).toBe(true);
        }
      },
    );
  });

  it('DAY2-AUTH-004 flags web/API stacks missing HTTP security headers and passes with helmet or headers', async () => {
    await withTempRepo(
      {
        'package.json': JSON.stringify({ dependencies: { express: '^4.21.0' } }),
        'src/server.ts': 'import express from "express";\nconst app = express();\n',
      },
      async (dir) => {
        const ctx = await buildScanContext(dir);
        const findings = runRule('DAY2-AUTH-004', ctx);
        expect(findings).toHaveLength(1);
        expect(findings[0]?.ruleId).toBe('DAY2-AUTH-004');
      },
    );

    await withTempRepo(
      {
        'package.json': JSON.stringify({
          dependencies: { express: '^4.21.0', helmet: '^8.0.0' },
        }),
        'src/server.ts': 'import express from "express";\nimport helmet from "helmet";\nconst app = express();\napp.use(helmet());\n',
      },
      async (dir) => {
        const ctx = await buildScanContext(dir);
        expect(runRule('DAY2-AUTH-004', ctx)).toHaveLength(0);
      },
    );
  });
});
