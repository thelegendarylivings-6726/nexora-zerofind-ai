# NEXORA ZEROFIND AI

An early-stage defensive security research workspace. The live backend currently runs a deterministic source-code review pipeline; it is not yet a full autonomous AI cybersecurity product.

## Live capabilities
- `GET /api/health`: service availability and declared capability check.
- `POST /api/analyze-source`: bounded source-code static analysis.
- Ten heuristic rules (ZF001–ZF010), severity/confidence, file and line references, and remediation guidance.
- Defensive review orchestration: input checks → source inventory → static analysis → evidence triage → remediation plan → retest readiness.
- Stable request IDs and customer-safe error responses that do not expose stack traces or submitted secret values.
- GitHub Actions unit tests, syntax checks, and production smoke tests for the deployed frontend and API.

## What it does today
Paste source code you own or are authorized to review. The backend checks patterns such as possible hardcoded secrets, dynamic evaluation, unsafe HTML sinks, SQL concatenation, disabled TLS verification, risky command construction, weak hashes, insecure randomness, wildcard CORS and debug settings.

## Important limitations
This is deterministic heuristic static analysis, **not an LLM-powered autonomous security engine**. Findings can be false positives or false negatives. A clean report does not prove code is secure. The service does not execute submitted code, contact remote targets, exploit vulnerabilities, persist submitted source, or automatically modify files. Retest remains pending until a human applies and submits a fix.

## API
- `GET /api/health`
- `POST /api/analyze-source`

Example:
```json
{ "filename": "app.js", "source": "const value = Math.random();" }
```

See [BACKEND.md](BACKEND.md) and [SECURITY.md](SECURITY.md) for safeguards and remaining production requirements.

## Responsible use
Only review source code you own or are explicitly authorized to assess. Before customer production use, add authenticated accounts, project-level access controls, centralized rate limiting, persistent audit logs, dependency and secret scanning, monitoring/alerting, backup and restore exercises, load testing, and independent security review. LLM-assisted analysis and live web/API assessments require separately configured providers, explicit authorization scope and human approval gates.
