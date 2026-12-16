"use strict";
module.exports = function handler(req,res) {
  res.setHeader("Cache-Control","no-store");
  res.setHeader("X-Content-Type-Options","nosniff");
  if(req.method!=="GET"){res.setHeader("Allow","GET");return res.status(405).json({ok:false,code:"METHOD_NOT_ALLOWED",message:"Method not allowed."});}
  return res.status(200).json({
    ok:true,service:"NEXORA ZEROFIND AI API",apiVersion:"0.2.0",
    engine:"defensive-review-orchestrator",status:"operational",
    capabilities:["health-check","source-code-static-analysis","risk-triage","remediation-planning"],
    limitations:["no-llm-provider-connected","no-live-target-scanning","no-code-execution","no-automatic-remediation"],
    note:"Health indicates service availability only; it does not certify scan accuracy or end-to-end readiness."
  });
};
