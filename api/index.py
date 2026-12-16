"""NEXORA ZEROFIND AI — defensive source-code analysis API.

This service analyzes submitted source text only. It never connects to or probes
remote hosts, executes submitted code, or applies fixes automatically.
"""
from __future__ import annotations

import hmac
import os
import re
from typing import Literal

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

app = FastAPI(
    title="NEXORA ZEROFIND AI API",
    version="0.1.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

MAX_BODY_BYTES = 220_000
MAX_SOURCE_CHARS = 200_000

# No permissive CORS policy: browser clients should call this API same-origin.
# The API key is checked with constant-time comparison and is never logged.
RULES = [
    ("ZF001", "Potential hardcoded credential", "high", "CWE-798",
     re.compile(r"""(?i)\b(api[_-]?key|secret|password|passwd|token)\b\s*[:=]\s*['"][^'"]{8,}['"]"""),
     "Move credentials to a secret manager or environment variable; rotate any exposed value."),
    ("ZF002", "Possible SQL injection pattern", "high", "CWE-89",
     re.compile(r"""(?i)(execute|executemany|raw)\s*\(\s*f['"]|\+\s*(request\.|req\.|params\[|user_input)"""),
     "Use parameterized queries and validate inputs with allowlists."),
    ("ZF003", "Dynamic code execution", "critical", "CWE-95",
     re.compile(r"""\b(eval|exec)\s*\("""),
     "Avoid evaluating untrusted strings; use a constrained parser or explicit dispatch."),
    ("ZF004", "Subprocess with shell enabled", "high", "CWE-78",
     re.compile(r"""(?i)shell\s*=\s*True"""),
     "Pass an argument array to subprocess and keep shell=False; validate each argument."),
    ("ZF005", "Unsafe pickle deserialization", "high", "CWE-502",
     re.compile(r"""\bpickle\.(loads|load)\s*\("""),
     "Do not deserialize untrusted pickle data; use a safe, schema-validated format."),
    ("ZF006", "TLS certificate verification disabled", "high", "CWE-295",
     re.compile(r"""(?i)verify\s*=\s*False"""),
     "Keep TLS certificate verification enabled and configure trusted certificates."),
    ("ZF007", "Potential unsafe YAML loading", "medium", "CWE-502",
     re.compile(r"""\byaml\.load\s*\("""),
     "Use yaml.safe_load for untrusted YAML and validate the resulting schema."),
    ("ZF008", "Unsafe HTML injection sink", "high", "CWE-79",
     re.compile(r"""\.innerHTML\s*="""),
     "Prefer textContent or a vetted HTML sanitizer; never insert untrusted HTML directly."),
    ("ZF009", "Debug mode enabled", "medium", "CWE-489",
     re.compile(r"""(?i)\b(debug|DEBUG)\s*=\s*True\b"""),
     "Disable debug mode in production and keep detailed errors in protected logs."),
    ("ZF010", "Wildcard CORS origin", "medium", "CWE-942",
     re.compile(r"""(?i)(allow_origins|Access-Control-Allow-Origin)\s*[:=]\s*\[[^\]]*\*|Access-Control-Allow-Origin['"]?\s*:\s*['"]\*['"]"""),
     "Allow only the exact trusted frontend origins required by the application."),
]

class ScanRequest(BaseModel):
    source: str = Field(min_length=1, max_length=MAX_SOURCE_CHARS)
    filename: str = Field(default="submitted-source", max_length=160)
    language: Literal["python", "javascript", "typescript", "java", "php", "ruby", "go", "other"] = "other"

class Finding(BaseModel):
    rule_id: str
    title: str
    severity: str
    cwe: str
    line: int
    remediation: str
    confidence: str = "medium"

class ScanResponse(BaseModel):
    scan_engine: str
    status: str
    filename: str
    language: str
    lines_analyzed: int
    findings_count: int
    findings: list[Finding]
    limitations: list[str]

@app.middleware("http")
async def enforce_body_limit(request: Request, call_next):
    length = request.headers.get("content-length")
    if length:
        try:
            if int(length) > MAX_BODY_BYTES:
                return __import__("fastapi").responses.JSONResponse(
                    status_code=413, content={"detail": "Request body too large."}
                )
        except ValueError:
            return __import__("fastapi").responses.JSONResponse(
                status_code=400, content={"detail": "Invalid Content-Length."}
            )
    return await call_next(request)

def analyze_source(source: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_number, line in enumerate(source.splitlines(), start=1):
        # Ignore obvious full-line comments to reduce noise; this is not a parser.
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        for rule_id, title, severity, cwe, pattern, remediation in RULES:
            if pattern.search(line):
                findings.append(Finding(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    cwe=cwe,
                    line=line_number,
                    remediation=remediation,
                ))
    return findings

def require_api_key(authorization: str | None) -> None:
    expected = os.getenv("ZEROFIND_API_KEY", "")
    if len(expected) < 32:
        raise HTTPException(status_code=503, detail="Scan API is not configured. Set a strong ZEROFIND_API_KEY.")
    scheme, _, supplied = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Valid bearer token required.")

@app.get("/api/health")
async def health():
    configured = len(os.getenv("ZEROFIND_API_KEY", "")) >= 32
    return {
        "service": "NEXORA ZEROFIND AI API",
        "status": "ok",
        "engine": "static-source-rules-v1",
        "scan_api_configured": configured,
        "remote_target_scanning": False,
        "automatic_code_changes": False,
    }

@app.post("/api/scan", response_model=ScanResponse)
async def scan(payload: ScanRequest, authorization: str | None = Header(default=None)):
    require_api_key(authorization)
    findings = analyze_source(payload.source)
    return ScanResponse(
        scan_engine="static-source-rules-v1",
        status="completed",
        filename=payload.filename,
        language=payload.language,
        lines_analyzed=len(payload.source.splitlines()),
        findings_count=len(findings),
        findings=findings,
        limitations=[
            "Heuristic static analysis only; findings may include false positives or miss vulnerabilities.",
            "No submitted code is executed.",
            "No remote website, API, or host is contacted.",
            "A qualified reviewer must validate findings before remediation.",
        ],
    )
