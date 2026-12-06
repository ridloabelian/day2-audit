# day2-audit

[![CI](https://github.com/ridloabelian/day2-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/ridloabelian/day2-audit/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Fast, offline **Day-2 production readiness CLI scanner** for weekend and vibe-coded web & AI repositories.

Shipped your MVP with Cursor, Claude, or v0? `day2-audit` audits your codebase in milliseconds — with **zero external paid API calls** — to catch the security, cost-runaway, API safety, reliability, and operational gaps that break real-world production launches.

---

## Features

- **Zero-API Offline Analysis**: Comment-aware & regex-aware lexical + config + route scanner runs locally in milliseconds.
- **Stack & Monorepo Auto-Detection**: Automatically detects **Next.js** (App/Pages Router + Server Actions), **React**, **Node APIs** (Express, Fastify, Hono, NestJS), **Supabase**, **Prisma**, **Drizzle**, **Cloudflare Workers**, **Docker**, **Python / FastAPI**, and AI SDKs (**OpenAI**, **Anthropic**, **Vercel AI SDK**, **Google Gemini**, **LangChain**) across single repos and monorepos.
- **20 Concrete Day-2 Rules across 5 Categories**: Scoring `0–100`, severity breakdown (`CRITICAL` / `HIGH` / `MEDIUM`), exact `file:line` pointers, and copy-paste remediation snippets.
- **Team & CI Workflows**:
  - `.day2auditrc.json` / `day2-audit.config.json` / `package.json["day2-audit"]` config discovery
  - Comment-only inline suppressions (`day2-audit-ignore`, `day2-audit-ignore-next-line`, `day2-audit-ignore-file`)
  - Count-based baseline diffing (`--write-baseline` / `--baseline`)
  - Reusable composite GitHub Action (`action.yml`) with PR comments & SARIF upload
- **Actionable Output Modes**:
  - Rich colorized terminal scorecard
  - `--json` for CI pipelines & dashboards
  - `--markdown` (`DAY2_REPORT.md`) for pull request reviews & GitHub Job Summaries
  - `--sarif` (`day2-audit.sarif`) for GitHub Code Scanning (SARIF 2.1.0)
  - `--prompt` to generate a ready-to-paste remediation prompt for your AI coding agent

---

## Quickstart

Requires **Node.js 22+**.

```bash
# Install dependencies and build from source
npm install
npm run build

# Scan the included vulnerable weekend app fixture
node dist/cli.js scan fixtures/vulnerable-vibe-app

# Scan the included hardened reference app
node dist/cli.js scan fixtures/hardened-app --fail-on medium
```

Or run directly via npx when published:

```bash
npx day2-audit scan .
```

---

## CLI Usage

```text
Usage: day2-audit [options] [command]

Commands:
  scan [options] [target]  Audit a repository directory for Day-2 production readiness risks (default)
  rules [options]          List all built-in Day-2 readiness rules
  init [options] [target]  Scaffold starter .day2auditrc.json (and optional GitHub Actions workflow)
```

### Options for `scan`

| Flag | Description |
| --- | --- |
| `--json` | Output structured JSON (`ScanResult`) to stdout |
| `--markdown [file]` | Write Markdown report (default `DAY2_REPORT.md`, or `-` for stdout) |
| `--sarif [file]` | Write SARIF 2.1.0 report (default `day2-audit.sarif`, or `-` for stdout) |
| `--prompt [file]` | Output a ready-to-paste AI coding agent remediation prompt (or write to file) |
| `--baseline <file>` | Ignore findings already recorded in a baseline JSON file |
| `--write-baseline [file]` | Write current findings to a baseline JSON file (default `.day2-audit-baseline.json`) |
| `--fail-on <level>` | Exit with code `1` when findings meet threshold: `critical`, `high`, `medium`, or `none` |
| `--category <id>` | Run only one category (`auth-data`, `cost-abuse`, `api-safety`, `reliability`, `ops-hygiene`) |
| `--ignore-rule <ids>` | Comma-separated rule IDs to ignore (e.g. `DAY2-OPS-001,DAY2-API-002`) |
| `--exclude <patterns>` | Comma-separated glob patterns to exclude (repeatable, e.g. `legacy/**,*.gen.ts`) |
| `--config <file>` | Path to an explicit JSON config file |
| `--no-config` | Disable automatic config file loading |

### Options for `init`

| Flag | Description |
| --- | --- |
| `--ci` | Also scaffold `.github/workflows/day2-audit.yml` |
| `--force` | Overwrite existing config or workflow files |

---

## Configuration & Suppressions

### Project Config (`.day2auditrc.json`)

`day2-audit` automatically looks for `.day2auditrc.json`, `day2-audit.config.json`, or a `"day2-audit"` key in `package.json`:

```json
{
  "failOn": "critical",
  "ignoreRules": ["DAY2-OPS-001"],
  "exclude": ["apps/legacy/**", "*.generated.ts"],
  "severityOverrides": {
    "DAY2-API-002": "HIGH"
  },
  "baseline": ".day2-audit-baseline.json"
}
```

### Inline Ignore Comments

Suppress intentional exceptions directly in comments (strings are never treated as directives):

```ts
const devProxy = 'http://localhost:8080'; // day2-audit-ignore DAY2-OPS-001 -- local tunnel only

// day2-audit-ignore-next-line DAY2-API-003
const rows = await prisma.$queryRawUnsafe(validatedStaticSql);

// day2-audit-ignore-file DAY2-COST-004
```

Works in JS/TS (`//`, `/* ... */`), SQL (`--`, `/* ... */`), and Python/YAML/Shell/Dockerfiles (`#`).

### Baseline Diffing

Adopt `day2-audit` incrementally on existing repositories without blocking on legacy debt:

```bash
# Snapshot existing findings once
npx day2-audit scan . --write-baseline .day2-audit-baseline.json

# Fail CI only on newly introduced issues
npx day2-audit scan . --baseline .day2-audit-baseline.json --fail-on high
```

---

## Built-In Day-2 Checkers (20 Rules)

### 1. Auth & Data Exposure (`auth-data`)
| Rule ID | Severity | Check |
| --- | --- | --- |
| `DAY2-AUTH-001` | `CRITICAL` | Supabase / SQL migrations missing `ENABLE ROW LEVEL SECURITY` or permissive `USING (true)` write policies |
| `DAY2-AUTH-002` | `CRITICAL` | State-mutating HTTP routes (`POST`/`PUT`/`PATCH`/`DELETE`) and Next.js Server Actions missing auth checks |
| `DAY2-AUTH-003` | `CRITICAL` | Leaked secrets in `NEXT_PUBLIC_*` / `VITE_*` / `EXPO_PUBLIC_*` / `REACT_APP_*`, tracked `.env` files, or hardcoded API keys/PEMs |
| `DAY2-AUTH-004` | `HIGH` | Web apps and HTTP APIs missing security headers (`helmet`, CSP, HSTS, `X-Frame-Options`, `X-Content-Type-Options`) |

### 2. Cost & Abuse Protection (`cost-abuse`)
| Rule ID | Severity | Check |
| --- | --- | --- |
| `DAY2-COST-001` | `HIGH` | OpenAI / Anthropic / Vercel AI SDK / Gemini / LangChain calls missing `max_tokens` or `timeout` / `AbortSignal` |
| `DAY2-COST-002` | `HIGH` | Public API routes missing rate-limiting middleware |
| `DAY2-COST-003` | `HIGH` | Unbounded loops (`while (true)`, `for (;;)`, `while True:`) calling async/AI services |
| `DAY2-COST-004` | `HIGH` | Outbound `fetch`, `axios`, `requests`, or `httpx` HTTP calls missing `timeout` / `AbortSignal` |

### 3. API & Webhook Safety (`api-safety`)
| Rule ID | Severity | Check |
| --- | --- | --- |
| `DAY2-API-001` | `CRITICAL` | Webhook endpoints missing signature verification (`constructEvent`, Svix, HMAC) |
| `DAY2-API-002` | `MEDIUM` | Permissive wildcard CORS (`*` or bare `cors()`) |
| `DAY2-API-003` | `HIGH` | Unsafe raw SQL string interpolation (`$queryRawUnsafe`, template strings, Python f-strings) |
| `DAY2-API-004` | `HIGH` | Mutating API routes reading request bodies without runtime validation (Zod, Pydantic, or 400/422 checks) |

### 4. Reliability & Resilience (`reliability`)
| Rule ID | Severity | Check |
| --- | --- | --- |
| `DAY2-REL-001` | `MEDIUM` | Missing HTTP healthcheck route (`/health`, `/api/health`) or Docker `HEALTHCHECK` |
| `DAY2-REL-002` | `MEDIUM` | Missing error boundary (`error.tsx`, `ErrorBoundary`) or global API error middleware |
| `DAY2-REL-003` | `HIGH` | Swallowed errors (`catch {}`, `.catch(() => {})`, `except: pass/...`) or Node servers lacking `unhandledRejection` |
| `DAY2-REL-004` | `HIGH` | Error stack traces (`err.stack`) or Python `traceback.format_exc()` leaked in HTTP responses |

### 5. Ops & Dependency Hygiene (`ops-hygiene`)
| Rule ID | Severity | Check |
| --- | --- | --- |
| `DAY2-OPS-001` | `HIGH` | Hardcoded `http://localhost` / `127.0.0.1` URLs without environment fallback |
| `DAY2-OPS-002` | `MEDIUM` | Missing lockfile or unpinned `*` / `latest` dependencies (across monorepo `package.json` files) |
| `DAY2-OPS-003` | `MEDIUM` | Missing DB migration workflow/backup scripts or destructive `db push` in `build` scripts |
| `DAY2-OPS-004` | `MEDIUM` | Dockerfiles running the final stage as `root` or using unpinned / `:latest` base images |

---

## Sample Output

Running `node dist/cli.js scan fixtures/vulnerable-vibe-app`:

```text
day2-audit v0.2.0  •  Scanned vulnerable-vibe-app in 54ms
Stack: Next.js (App Router), React, Supabase, Prisma, Docker  |  AI SDKs: OpenAI
────────────────────────────────────────────────────────────────────────────
Day-2 Readiness Score: 0/100  [░░░░░░░░░░░░░░░░░░░░░░░░░░░░]  Grade F  (CRITICAL RISK)
Findings: 6 CRITICAL  •  10 HIGH  •  9 MEDIUM  (25 total)

Category Scorecard
  Auth & Data Exposure          17/100   6 issues
  Cost & Abuse Protection       68/100   4 issues
  API & Webhook Safety          65/100   4 issues
  Reliability & Resilience      72/100   5 issues
  Ops & Dependency Hygiene      72/100   6 issues
```

---

## GitHub Actions CI Integration

Use the built-in composite GitHub Action (`action.yml`) with optional SARIF upload and sticky PR comments:

```yaml
name: Day-2 Readiness Audit

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  day2-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ridloabelian/day2-audit@v0.2.0
        with:
          fail-on: critical
          upload-sarif: 'true'
          comment-pr: 'true'
```

---

## Programmatic API

```ts
import { scanRepository, renderMarkdownReport, renderSarifReport } from 'day2-audit';

const result = await scanRepository('./my-app');
console.log(`Score: ${result.score}/100 (${result.grade})`);
const markdown = renderMarkdownReport(result);
const sarif = renderSarifReport(result);
```

---

## Development & Tests

```bash
npm run typecheck
npm run build
npm test
```

## License

MIT
