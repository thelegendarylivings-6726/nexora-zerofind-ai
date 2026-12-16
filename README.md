# NEXORA ZEROFIND AI

An early-stage, authorized defensive security research workspace with a live static source-code analysis API.

## Current status
- Responsive research interface deployed on Vercel and connected to the GitHub `main` branch.
- `GET /api/health`: service health endpoint.
- `POST /api/analyze-source`: live static source-code pattern analysis.
- Ten documented heuristic rules (ZF001–ZF010), severity/confidence, line references and remediation guidance.
- Browser workspace sends pasted source code to the API and displays findings.
- GitHub Actions runs scanner and API regression tests on pushes and pull requests.

## What it does today
Paste source code you own or are authorized to review into the workspace. The backend checks documented patterns such as possible hardcoded secrets, dynamic evaluation, unsafe HTML sinks, SQL concatenation, disabled TLS verification, risky command construction, weak hashes, insecure randomness, wildcard CORS and debug settings.

## Important limitations
This is **static pattern analysis**, not a complete vulnerability scanner or autonomous AI security engine. Results can contain false positives and false negatives. A clean report does not prove code is secure. The service does not execute submitted code, contact remote targets, exploit vulnerabilities, persist submitted source, or automatically modify files.

## API
- `GET /api/health`
- `POST /api/analyze-source`

Example request:
```json
{ "filename": "app.js", "source": "const value = Math.random();" }
```

See [BACKEND.md](BACKEND.md) and [SECURITY.md](SECURITY.md) for limits, safeguards and setup.

## Responsible use
Only review source code you own or are explicitly authorized to assess. Before customer/production use, the platform still needs authenticated accounts, centralized rate limiting, audit logging, dependency and secret scanning, monitoring, load testing, backup/restore exercises and independent security review.
