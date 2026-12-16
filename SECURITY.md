# Security notes — NEXORA ZEROFIND AI

## Current backend scope
The deployed backend provides:
- `GET /api/health` for service health.
- `POST /api/analyze-source` for bounded static analysis of source text.
- Ten heuristic rules (ZF001–ZF010) with severity, confidence, file and line references, plus remediation guidance.

The analyzer does not execute submitted code, connect to remote targets, exploit systems, persist submitted source, or automatically modify files.

## API safeguards
- Maximum source size: 128 KB.
- Maximum source length: 3,000 lines.
- Best-effort in-memory rate limit: 12 requests per minute per forwarded client IP and serverless instance. This is not a global rate limiter.
- Rejects non-JSON content types and invalid request payloads.
- Responses include no-store and basic content-sniffing/referrer protections.
- Matched source snippets and secret values are not included in findings.
- No permissive CORS policy is enabled.

## Important limitations
Static pattern matches are leads for manual review, not proof of exploitability. False positives and false negatives are possible. A clean report does not prove code is secure. The current backend is an early source-code review engine, not a complete autonomous security platform.

## Before production/customer use
Add centralized rate limiting, authenticated user accounts, project-level access control, audit logging, dependency and secret scanning, monitoring/alerting, backup and restore exercises, load testing, and independent security review. Add live web/API assessments only with explicit asset ownership/authorization and strict scope enforcement.
