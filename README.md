# NEXORA ZEROFIND AI

An early-stage defensive security research workspace. The platform combines deterministic source-code heuristics with optional AI-assisted reasoning and a narrowly scoped, non-invasive HTTPS posture check.

## Available API routes
- `GET /api/health`: service availability and declared capability check.
- `POST /api/analyze-source`: bounded source-code static analysis.
- `POST /api/assess-web`: one HTTPS `GET /` observation for a DNS-verified customer domain. Redirects, private/reserved IPs, IP-literal targets, non-HTTPS URLs, non-root paths, credentials and nonstandard ports are rejected.
- `POST /api/assess-api`: up to 10 explicitly supplied HTTPS API endpoints on a DNS-verified domain, using only GET, HEAD or OPTIONS with no request body or authentication. No crawling, fuzzing, payloads, login, mutation methods, or exploit attempts.
- `POST /api/reason-findings`: optional AI reasoning over supplied findings using Vercel AI Gateway. Requires `AI_GATEWAY_API_KEY` and `ZEROFIND_MODEL` environment variables. It is intentionally unavailable until configured.

## AI configuration
Set `ZEROFIND_AI_ENABLED=true`, `AI_GATEWAY_API_KEY` and `ZEROFIND_MODEL` as deployment environment variables. All three are required. Do not commit secrets or paste them into source files. Model usage may incur provider charges; keep it disabled until the account owner explicitly configures and approves it. AI output is advisory, evidence-bounded and requires human review.

## Web assessment scope
The web assessment performs one unauthenticated HTTPS root-page request, pins a DNS-resolved public IPv4 address for the request, refuses non-public IPv4 results, does not follow redirects, and observes a small set of security headers and cookie attributes. It is not a penetration test or comprehensive vulnerability scan. The authorization attestation is not legal verification; assess only assets with documented permission.

## Current limitations
Source analysis remains heuristic and can produce false positives or false negatives. Passive web checks are narrow and cannot establish exploitability. No submitted source is executed; no target is exploited; no files are automatically changed. AI reasoning is not active until provider credentials and a model are configured. Authenticated accounts, tenant isolation, durable audit logs, global rate limiting, monitoring, backups, load testing, privacy review and independent security review remain prerequisites for customer production use.

## Responsible use
Only assess assets you own or are explicitly authorized to test. Human approval is required before remediation or any broader testing.


## Customer accounts, domain proof and audit trail
The account APIs use PostgreSQL (pg) and the SQL schema in db/schema.sql. Apply that schema to a PostgreSQL database before enabling customer registration. Configure DATABASE_URL as an encrypted Vercel production environment variable. Use a managed PostgreSQL provider with TLS; keep credentials out of Git.
- POST /api/auth/register: creates a pending account and sends a 30-minute email verification link through Resend.
- GET /api/auth/verify-email?token=...: consumes a single-use verification token.
- POST /api/auth/login, POST /api/auth/logout, GET /api/auth/me: secure HttpOnly session cookie.
- POST /api/domains/challenge: issues a per-account DNS TXT proof.
- POST /api/domains/verify: confirms the DNS TXT proof. Verified apex domains authorize their subdomains.
- GET /api/audit/list: returns the signed-in customer's latest 100 audit events.
- POST /api/remediation/decision: records approve/reject decisions for manual fixes; it never changes source files or deploys code.
- POST /api/assess-web and POST /api/reason-findings require a verified customer account. Web assessment additionally requires a DNS-verified domain.

Configure RESEND_API_KEY and ZEROFIND_FROM_EMAIL for email verification. Registration fails closed until both are configured. Set PUBLIC_APP_URL only if the production app URL changes. Database and email provider credentials must be configured in Vercel encrypted environment variables, never in source control.

## Deployment setup still required
1. Provision a PostgreSQL database on a provider/plan you approve and apply db/schema.sql.
2. Add DATABASE_URL to Vercel Production as an encrypted secret.
3. Configure a verified sender with Resend, then add RESEND_API_KEY and ZEROFIND_FROM_EMAIL.
4. Redeploy and confirm the health endpoint reports database and email readiness.
5. Create an AI Gateway key with an explicit expiry and spend cap, store it as AI_GATEWAY_API_KEY, then enable AI only after authenticated end-to-end tests.

The current deployment has no PostgreSQL or email provider configured. These account, domain-proof, persistent-audit and remediation-decision APIs are implemented but cannot operate until the required services and schema are configured.
