"use strict";
module.exports = function handler(req,res) {
  res.setHeader("Cache-Control","no-store");
  res.setHeader("X-Content-Type-Options","nosniff");
  if(req.method!=="GET"){res.setHeader("Allow","GET");return res.status(405).json({ok:false,code:"METHOD_NOT_ALLOWED",message:"Method not allowed."});}
  const databaseConfigured=Boolean(process.env.DATABASE_URL);
  const emailConfigured=Boolean(process.env.RESEND_API_KEY&&process.env.ZEROFIND_FROM_EMAIL);
  // AI Gateway uses Vercel OIDC in production; no static API key is required.
  const aiConfigured=Boolean(process.env.ZEROFIND_AI_ENABLED==="true"&&process.env.ZEROFIND_MODEL);
  return res.status(200).json({
    ok:true,service:"NEXORA ZEROFIND AI API",apiVersion:"0.3.0",
    engine:"defensive-review-orchestrator",status:"operational",
    capabilities:["health-check","source-code-static-analysis","risk-triage","remediation-planning","passive-authorized-https-posture-check","passive-authorized-api-endpoint-review","customer-auth-api","dns-domain-verification-api","persistent-audit-api","human-remediation-decision-api","optional-ai-reasoning-api"],
    readiness:{databaseConfigured,emailVerificationConfigured:emailConfigured,aiReasoningEnabled:aiConfigured,customerAuthAvailable:databaseConfigured&&emailConfigured,persistentAuditAvailable:databaseConfigured,domainVerificationAvailable:databaseConfigured},
    limitations:[...(databaseConfigured?[]:["postgres-database-not-configured"]),...(emailConfigured?[]:["email-verification-provider-not-configured"]),...(aiConfigured?[]:["ai-provider-not-enabled"]), "web-and-api-assessment-is-limited-to-passive-read-only-requests","no-crawling-or-active-penetration-testing","no-code-execution","no-automatic-source-remediation"],
    note:"Service availability is not a security certification. Customer accounts, domain verification and audit persistence require the database; registration also requires email delivery."
  });
};
