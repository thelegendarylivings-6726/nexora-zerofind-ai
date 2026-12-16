"use strict";

const RULES = [
  { id:"ZF001", title:"Possible hardcoded secret", severity:"high", confidence:"medium", pattern:/\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd|secret)\b\s*[:=]\s*["'][^"'\s]{8,}["']/i, exclude:/(?:process\.env|import\.meta\.env|os\.environ|getenv|example|placeholder|changeme|your[_-])/i, remediation:"Load secrets from environment variables or a secret store. Rotate credentials that may have been committed." },
  { id:"ZF002", title:"Dynamic code evaluation", severity:"high", confidence:"high", pattern:/\beval\s*\(|\bnew\s+Function\s*\(/, remediation:"Avoid evaluating dynamically constructed code. Use explicit parsers and allow-listed operations." },
  { id:"ZF003", title:"Unsafe HTML injection sink", severity:"high", confidence:"medium", pattern:/\.innerHTML\s*=(?!=)|dangerouslySetInnerHTML\s*=/, remediation:"Prefer textContent or framework-safe rendering. If HTML is required, sanitize it with a maintained sanitizer." },
  { id:"ZF004", title:"Possible SQL query concatenation", severity:"high", confidence:"low", pattern:/(?:query|execute|raw)\s*\(\s*[^)]*(?:\+\s*[A-Za-z_$]|\$\{)/i, remediation:"Use parameterized queries or prepared statements. Do not concatenate untrusted values into SQL." },
  { id:"ZF005", title:"TLS certificate verification disabled", severity:"high", confidence:"high", pattern:/(?:rejectUnauthorized|verify)\s*:\s*false|CERT_NONE/, remediation:"Keep TLS certificate and hostname verification enabled. Fix the trust chain instead of disabling verification." },
  { id:"ZF006", title:"Potential command execution with variable input", severity:"critical", confidence:"low", pattern:/\b(?:exec|execSync|spawn|system|popen)\s*\(\s*(?:[\x60"'][^\x60"']*[+$]|\w+\s*\+)/, remediation:"Avoid shell command construction. Use a fixed executable with argument arrays and strict allow-list validation." },
  { id:"ZF007", title:"Weak cryptographic hash", severity:"medium", confidence:"high", pattern:/\b(?:md5|sha1)\s*\(/i, remediation:"Do not use MD5 or SHA-1 for security-sensitive integrity or password storage. Use modern cryptographic primitives." },
  { id:"ZF008", title:"Insecure random number source", severity:"medium", confidence:"low", pattern:/Math\.random\s*\(/, remediation:"For tokens, keys, sessions or security decisions, use a cryptographically secure random generator." },
  { id:"ZF009", title:"Wildcard CORS origin", severity:"medium", confidence:"high", pattern:/(?:Access-Control-Allow-Origin|allow_origins)\s*[:=]\s*(?:["']\*["']|\[\s*["']\*["']\s*\])/i, remediation:"Restrict cross-origin access to the exact trusted origins required by the application." },
  { id:"ZF010", title:"Debug mode enabled", severity:"low", confidence:"medium", pattern:/\b(?:debug|DEBUG)\s*[:=]\s*(?:true|True|1)\b/, remediation:"Disable debug mode in production and avoid exposing detailed stack traces." }
];

function analyzeSource(source, filename = "source.txt") {
  if (typeof source !== "string") throw new TypeError("source must be a string");
  const lines = source.split(/\r?\n/);
  const findings = [];
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("*")) continue;
    for (const rule of RULES) {
      if (rule.exclude && rule.exclude.test(line)) continue;
      if (rule.pattern.test(line)) {
        findings.push({
          id: rule.id, title: rule.title, severity: rule.severity, confidence: rule.confidence,
          file: filename, line: index + 1,
          description: "A source pattern matched this rule. Manual review is required to confirm context and exploitability.",
          remediation: rule.remediation
        });
      }
    }
  }
  const severityCounts = { critical:0, high:0, medium:0, low:0 };
  for (const finding of findings) severityCounts[finding.severity] += 1;
  return {
    engine:"NEXORA ZEROFIND static rules", engineVersion:"0.1.0", mode:"static-pattern-review",
    filesAnalyzed:1, linesAnalyzed:lines.length, findingCount:findings.length, severityCounts, findings,
    limitations:[
      "Pattern matches are leads for manual review, not proof of an exploitable vulnerability.",
      "This engine does not execute code, contact targets, exploit systems, or modify files.",
      "Coverage is limited to documented rules; no findings does not mean the code is secure."
    ]
  };
}
module.exports = { analyzeSource, RULES };
