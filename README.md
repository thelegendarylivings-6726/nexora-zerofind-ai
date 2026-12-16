# NEXORA ZEROFIND AI

An early-stage defensive security research workspace. The platform combines deterministic source-code heuristics with optional AI-assisted reasoning and a narrowly scoped, non-invasive HTTPS posture check.

## Available API routes
- `GET /api/health`: service availability and declared capability check.
- `POST /api/analyze-source`: bounded source-code static analysis.
- `POST /api/assess-web`: one unauthenticated HTTPS `GET /` observation for a domain the caller explicitly attests they own or are authorized to assess. Redirects, private/reserved IPs, IP-literal targets, non-HTTPS URLs, non-root paths, credentials and nonstandard ports are rejected. No crawling, fuzzing, payloads, login, or exploit attempts.
- `POST /api/reason-findings`: optional AI reasoning over supplied findings using Vercel AI Gateway. Requires `AI_GATEWAY_API_KEY` and `ZEROFIND_MODEL` environment variables. It is intentionally unavailable until configured.

## AI configuration
Set `ZEROFIND_AI_ENABLED=true`, `AI_GATEWAY_API_KEY` and `ZEROFIND_MODEL` as deployment environment variables. All three are required. Do not commit secrets or paste them into source files. Model usage may incur provider charges; keep it disabled until the account owner explicitly configures and approves it. AI output is advisory, evidence-bounded and requires human review.

## Web assessment scope
The web assessment performs one unauthenticated HTTPS root-page request, pins a DNS-resolved public IPv4 address for the request, refuses non-public IPv4 results, does not follow redirects, and observes a small set of security headers and cookie attributes. It is not a penetration test or comprehensive vulnerability scan. The authorization attestation is not legal verification; assess only assets with documented permission.

## Current limitations
Source analysis remains heuristic and can produce false positives or false negatives. Passive web checks are narrow and cannot establish exploitability. No submitted source is executed; no target is exploited; no files are automatically changed. AI reasoning is not active until provider credentials and a model are configured. Authenticated accounts, tenant isolation, durable audit logs, global rate limiting, monitoring, backups, load testing, privacy review and independent security review remain prerequisites for customer production use.

## Responsible use
Only assess assets you own or are explicitly authorized to test. Human approval is required before remediation or any broader testing.
