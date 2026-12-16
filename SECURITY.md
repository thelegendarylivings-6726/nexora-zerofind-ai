# Security and deployment notes

## Scope
The initial ZEROFIND backend accepts source text and performs heuristic static checks only. It does not crawl, probe, exploit, or connect to remote targets. It never executes submitted code and does not automatically edit files.

## Configure the scan API
Before using `POST /api/scan`, configure a random secret of at least 32 characters as the Vercel environment variable `ZEROFIND_API_KEY` for the Production and Preview environments as appropriate. Send it only as an HTTPS bearer token. Do not commit the secret to GitHub or expose it in frontend JavaScript. Rotate it immediately if exposed.

Without a configured key, the scan endpoint fails closed with HTTP 503. Invalid or missing credentials receive HTTP 401. Health status does not reveal the secret.

## Limits and safeguards
- Maximum source text: 200,000 characters.
- Request content length limit: 220,000 bytes.
- Findings include rule IDs, severity, CWE references, and line numbers; source snippets and secret values are not returned.
- No permissive CORS policy is enabled.
- Static rules are heuristic and may produce false positives or false negatives.
- Findings require human validation before any production change.

## Before production use
Add managed rate limiting, per-user authentication and authorization, audit retention, dependency and secret scanning, alerting, backup/restore exercises, load tests, and independent security review. Do not treat this prototype as a certified security product.
