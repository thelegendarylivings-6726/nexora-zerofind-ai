# ZEROFIND backend v0.1.0

## Included
- `GET /api/health`: service health and capability status.
- `POST /api/analyze-source`: bounded static analysis of one source file.
- Ten pattern rules (`ZF001`–`ZF010`) covering possible hardcoded secrets, dynamic evaluation, unsafe HTML sinks, possible SQL concatenation, disabled TLS verification, possible shell-command construction, weak hashes, insecure randomness, wildcard CORS, and debug mode.
- Node's built-in test runner; no third-party runtime dependencies.

## Analyze source
Send JSON:
```json
{ "filename": "app.js", "source": "const value = Math.random();" }
```

The response includes rule ID, severity, confidence, file, line, description and remediation. Source snippets and matched secret values are not returned.

## Limits and safeguards
- Maximum source size: 128 KB; maximum 3,000 lines.
- Best-effort per-instance rate limit: 12 requests per minute per forwarded client IP. Serverless instances do not share this counter; it is not a centralized rate limiter.
- This code does not persist source or send it to an external service.
- No code execution, network scanning, exploitation, file modification or automatic remediation.
- Matches can be false positives and require human review. No findings does not prove code is secure.
- This is an early backend foundation, not a complete vulnerability research platform.

## Local tests
Run `npm test` with Node.js 20 or later.

## Vercel routes
- `GET /api/health`
- `POST /api/analyze-source`

Vercel deploys files in `api/` as serverless functions when the repository is connected to the project.
