"use strict";

module.exports = function handler(req, res) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ ok:false, error:"Method not allowed" });
  }
  return res.status(200).json({
    ok:true, service:"NEXORA ZEROFIND AI API", apiVersion:"0.1.0",
    engine:"static-source-analyzer", status:"operational",
    capabilities:["health-check","static-source-analysis"],
    limitations:["no-live-target-scanning","no-exploitation","no-automatic-remediation"]
  });
};
