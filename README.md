# NEXORA ZEROFIND AI

An early-stage defensive security research workspace. It combines deterministic source-code heuristics, optional AI-assisted reasoning (disabled until zero-cost access is verified), and narrowly scoped passive HTTPS checks.

## API routes
- `GET /api/health`: service availability and readiness flags.
- `POST /api/analyze-source`: bounded static source analysis (128 KB / 3,000 lines).
- `POST /api/assess-web`: one HTTPS root-page posture observation for a DNS-verified customer domain.
- `POST /api/assess-api`: up to 10 explicitly supplied HTTPS endpoints on a DNS-verified domain; GET, HEAD or OPTIONS only.
- `POST /api/reason-findings`: optional evidence-bounded AI reasoning through Vercel AI Gateway. Requires a signed-in account and explicit provider enablement.
- `POST /api/remediation/sandbox`: authenticated isolated patch preview for selected findings. The current deterministic auto-fix supports only simple JavaScript/TypeScript hardcoded-secret declarations (ZF001); other rules are returned for manual remediation.
- `POST /api/remediation/retest`: authenticated static re-analysis of the user-submitted sandbox result; stores only hashes and finding metadata, not source text.
- `POST /api/remediation/decision`: records approve/reject decisions; does not change source files or deploy code.
- `GET /api/audit/list`: returns the signed-in user's latest 100 audit events.
- `POST /api/auth/register`, `GET /api/auth/verify-email`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`: customer account APIs.
- `POST /api/domains/challenge`, `POST /api/domains/verify`: DNS TXT domain ownership proof.

## Free-first configuration
The project uses its existing PostgreSQL connection and no new paid database. Email verification is implemented using Resend's free tier, but the account owner must create a free provider account, verify a sender/domain and add `RESEND_API_KEY` plus `ZEROFIND_FROM_EMAIL` as encrypted Vercel environment variables. Registration fails closed until then; email verification is not bypassed.

AI reasoning is currently disabled in Production to prevent accidental usage charges. Vercel AI Gateway OIDC can be used in Vercel deployments, but free AI credits may require payment-method verification and model usage can be billable. Do not enable it until a genuinely zero-cost route is confirmed. No AI Gateway key, payment method, paid plan or budget has been created by this project change.

## Website and API assessment scope
The web assessment performs one unauthenticated HTTPS request and observes selected headers/cookie attributes. API assessment is limited to explicitly supplied read-only GET, HEAD or OPTIONS requests on a verified domain. Redirects, private/reserved IPs, IP-literal targets, non-HTTPS URLs, credentials and nonstandard ports are rejected. No crawling, fuzzing, payload injection, authentication attempts, mutation methods, exploitation or penetration testing is performed. The authorization attestation is not legal verification; assess only assets with documented permission.

## Sandbox and retesting safety
Sandbox previews never write to a repository or production environment. The only current automatic patch replaces a simple JavaScript/TypeScript hardcoded secret literal with a `process.env.*` reference; the matching environment variable must be configured securely by the developer. Unsupported patterns remain manual-review items. Retesting reruns static rules on submitted text only. No submitted code is executed, and no production files are changed.

The database schema in `db/schema.sql` includes the sandbox run metadata table. The additive `zf_sandbox_runs` table and index have been applied to the existing Neon PostgreSQL database. Raw source code is not persisted by the sandbox APIs.

## Remaining prerequisites
- Configure a free email sender before customer registration/login can be exercised end-to-end.
- Confirm a truly free AI inference route before enabling model calls.
- Add authenticated customer UI for account/domain/audit/sandbox workflows.
- Expand auto-fix rules only where a safe, deterministic transformation can be proven.
- Run GitHub Actions, preview deployment tests and production E2E tests after the branch is reviewed and merged.
- Complete independent security, privacy, load, monitoring and backup reviews before commercial production use.

## Responsible use
Only assess assets you own or are explicitly authorized to test. Human review and approval are required before applying any fix or conducting broader testing. This tool is not a security certification and a clean report does not prove that software is secure.
