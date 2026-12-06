# Changelog

All notable changes to `day2-audit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-06

### Added
- **5 new Day-2 readiness rules (20 total across 5 categories)**:
  - `DAY2-AUTH-004` (`HIGH`): Missing HTTP security headers (`helmet`, CSP, HSTS, `X-Frame-Options`, `X-Content-Type-Options`).
  - `DAY2-COST-004` (`HIGH`): Outbound `fetch`, `axios`, `requests`, and `httpx` calls missing timeout or `AbortSignal`.
  - `DAY2-API-004` (`HIGH`): Mutating API routes reading request bodies without runtime validation (Zod, Joi, Valibot, Pydantic `BaseModel`, or explicit 400/422 checks).
  - `DAY2-REL-004` (`HIGH`): Error stack traces (`err.stack`) or Python `traceback.format_exc()` leaked in HTTP responses.
  - `DAY2-OPS-004` (`MEDIUM`): Docker containers running as root or using unpinned / `:latest` base images.
- **Project config loader (`.day2auditrc.json`)**: Auto-discovers `.day2auditrc.json`, `day2-audit.config.json`, or `package.json["day2-audit"]`, plus `--config <file>` and `--no-config`, supporting `ignoreRules`, `exclude`, `severityOverrides`, `failOn`, `category`, and `baseline`.
- **Exclude globs (`--exclude`)**: Zero-dependency `*`, `**`, `?` pattern matching with directory-prefix pruning during repository traversal.
- **Comment-aware inline ignore directives**: Supports `day2-audit-ignore`, `day2-audit-ignore-next-line`, and `day2-audit-ignore-file` across JS/TS, Python, SQL, YAML/TOML, Shell, and Dockerfiles.
- **SARIF 2.1.0 reporter (`--sarif [file]`)**: Emits GitHub Code Scanning-compatible SARIF output with rule metadata, `security-severity`, and `partialFingerprints`.
- **Baseline diffing (`--baseline` / `--write-baseline`)**: SHA-256 count-based finding fingerprints to suppress legacy debt while catching newly introduced issues.
- **Scaffold command (`day2-audit init`)**: Generates `.day2auditrc.json` and optional `.github/workflows/day2-audit.yml` (`--ci`).
- **Reusable Composite GitHub Action (`action.yml`)**: Supports score/grade outputs, Markdown Job Summaries, SARIF upload, and sticky PR comments.
- **Monorepo workspace support**: Aggregates dependencies, lockfile checks, and destructive migration checks across all non-test `package.json` files.

### Changed
- Upgraded `DAY2-AUTH-001` to detect permissive Supabase RLS write policies (`USING (true)` / `WITH CHECK (true)` without `TO service_role`).
- Upgraded `DAY2-AUTH-002` to audit Next.js Server Actions (`'use server'`) and require enforcement status/redirects in global auth middleware.
- Expanded `DAY2-AUTH-003` secret detection and redaction (`EXPO_PUBLIC_*`, `REACT_APP_*`, Gemini, GitHub fine-grained PAT, Slack, Groq, Resend, PEM headers, MongoDB/MySQL/Redis URIs).
- Expanded `DAY2-COST-001` to cover Google Gemini SDK and LangChain calls alongside OpenAI, Anthropic, and Vercel AI SDK.
- Upgraded `DAY2-REL-003` to catch swallowed `.catch(() => {})` promises and Python `except: ...` blocks.
- Improved comment and regex-literal handling in the offline code analyzer and upgraded test runner to Vitest 4 (`#1`).

## [0.1.0] - 2026-11-21

### Added
- Initial release of `day2-audit` CLI scanner with stack auto-detection, 15 Day-2 rules across 5 categories, Terminal/JSON/Markdown/AI-Prompt reporters, fixtures, and test suite.
