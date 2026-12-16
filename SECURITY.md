# Security notes — NEXORA ZEROFIND AI

## Current backend scope
- `GET /api/health` reports service availability; it is not a certification of scan quality or end-to-end readiness.
- `POST /api/analyze-source` accepts bounded source text and runs ten heuristic static rules.
- The defensive review orchestrator structures the work into input/scope checks, inventory, analysis, evidence triage, remediation planning and retest readiness.
- The orchestrator is deterministic. No LLM provider is connected.

The service does not execute submitted code, connect to remote targets, exploit systems, persist submitted source, or automatically modify files. Retest is not performed until a human applies a fix and submits the changed source again.

## Failure handling
- Responses include stable request IDs and no-store/security headers.
- Public error messages are deliberately generic and do not disclose stack traces or source content.
- Internal exception details are not returned to callers.
- A failed request is never represented as a successful analysis.
- The UI displays a safe retry message rather than raw browser/network internals.

## Safeguards and known limitations
- Maximum source size: 128 KB; maximum source length: 3,000 lines.
- In-memory rate limiting is best-effort and per serverless instance only; it is not a global abuse-control mechanism.
- No user authentication, tenant isolation, centralized rate limiting, or persistent audit store exists yet.
- Static pattern matches are leads for manual review, not proof of exploitability. False positives and false negatives are possible.
- No permissive CORS policy is enabled.
- Submitted source is not intentionally persisted by application code, but users should not submit highly sensitive source until a full data-handling review is complete.

## Before customer production use
Add authenticated accounts, project-level authorization, a managed shared rate limiter, persistent audit events with retention controls, dependency and secret scanning, monitoring/alerting, backup and restore exercises, load testing, privacy/data-retention review, and independent security review. Add LLM-assisted analysis and live web/API assessments only with separately configured providers, explicit asset ownership/authorization, strict scope enforcement, and human approval for intrusive tests or changes.
