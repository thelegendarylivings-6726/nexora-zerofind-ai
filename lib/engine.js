"use strict";
const { analyzeSource } = require("./scanner");
const { randomUUID } = require("node:crypto");

// Deterministic orchestration, not an LLM or autonomous exploit engine.
function runDefensiveReview({ source, filename = "source.txt" }) {
  const startedAt = new Date().toISOString();
  const report = analyzeSource(source, filename);
  const stages = [
    { id:"scope", name:"Input and scope validation", status:"completed" },
    { id:"discover", name:"Source inventory", status:"completed" },
    { id:"analyze", name:"Static security analysis", status:"completed" },
    { id:"verify", name:"Evidence triage", status:"completed" },
    { id:"remediate", name:"Remediation planning", status:report.findingCount ? "completed" : "not_required" },
    { id:"retest", name:"Retest readiness", status:"awaiting_human_fix" }
  ];
  const weights = { critical:10, high:6, medium:3, low:1 };
  const score = report.findings.reduce((sum, item) => sum + weights[item.severity], 0);
  return {
    runId:randomUUID(), status:"completed_with_review_required", startedAt,
    completedAt:new Date().toISOString(),
    engine:{ name:"NEXORA Defensive Review Orchestrator", version:"0.2.0", mode:"deterministic-static-analysis" },
    stages,
    risk:{ weightedScore:score, band:score >= 10 ? "elevated" : score >= 4 ? "moderate" : "lower", note:"Heuristic prioritization only; not a probability or proof of compromise." },
    report,
    nextActions:report.findings.map(item => ({ findingId:item.id, severity:item.severity, action:item.remediation, requiresHumanApproval:true })),
    safety:{ sourceExecuted:false, remoteTargetsContacted:false, filesModified:false, humanReviewRequired:true }
  };
}
module.exports = { runDefensiveReview };
