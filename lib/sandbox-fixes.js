"use strict";
const crypto=require("node:crypto");
const {analyzeSource}=require("./scanner");

function hashSource(source){return crypto.createHash("sha256").update(source,"utf8").digest("hex");}
function envName(identifier){
 return identifier.replace(/([a-z0-9])([A-Z])/g,"$1_$2").replace(/[^A-Za-z0-9]+/g,"_").replace(/^_+|_+$/g,"").toUpperCase();
}
function createSandboxFix({source,filename,selectedFindingIds}){
 if(typeof source!=="string"||Buffer.byteLength(source,"utf8")>128*1024||source.split(/\r?\n/).length>3000)throw new Error("SOURCE_LIMIT_EXCEEDED");
 if(!Array.isArray(selectedFindingIds)||!selectedFindingIds.length||selectedFindingIds.length>10)throw new Error("INVALID_FINDING_SELECTION");
 const report=analyzeSource(source,filename);
 const selected=[...new Set(selectedFindingIds)];
 const actual=report.findings.filter(f=>selected.includes(f.id));
 const missing=selected.filter(id=>!actual.some(f=>f.id===id));
 if(missing.length)throw new Error("FINDING_NOT_PRESENT");
 const lines=source.split(/\r?\n/),applied=[],manual=[];
 for(const finding of actual){
  if(finding.id!=="ZF001"||! /\.(?:[cm]?[jt]sx?)$/i.test(filename)){manual.push({findingId:finding.id,line:finding.line,reason:"No safe deterministic patch is available for this rule/file type."});continue;}
  const i=finding.line-1,line=lines[i];
  const match=line.match(/^(\s*(?:const|let|var)\s+)([A-Za-z_$][\w$]*)(\s*=\s*)["'][^"'\r\n]{8,}["'](\s*;?\s*)$/);
  if(!match){manual.push({findingId:finding.id,line:finding.line,reason:"The assignment is not a simple JavaScript/TypeScript variable declaration."});continue;}
  const key=envName(match[2]);
  if(!key){manual.push({findingId:finding.id,line:finding.line,reason:"Could not derive a safe environment-variable name."});continue;}
  lines[i]=match[1]+match[2]+match[3]+"process.env."+key+match[4];
  applied.push({findingId:finding.id,line:finding.line,environmentVariable:key});
 }
 const proposedSource=lines.join("\n"),after=analyzeSource(proposedSource,filename);
 return {proposedSource,applied,manual,originalFindingIds:report.findings.map(f=>f.id),proposedFindingIds:after.findings.map(f=>f.id),originalFindingCount:report.findingCount,proposedFindingCount:after.findingCount,safety:{sourceExecuted:false,remoteTargetsContacted:false,originalFilesModified:false,liveDeploymentChanged:false,humanReviewRequired:true}};
}
function evaluateRetest({source,filename,selectedFindingIds}){
 const report=analyzeSource(source,filename),remaining=selectedFindingIds.filter(id=>report.findings.some(f=>f.id===id));
 return {passed:remaining.length===0,remainingFindingIds:remaining,findingIds:report.findings.map(f=>f.id),findingCount:report.findingCount,severityCounts:report.severityCounts,limitations:report.limitations,safety:{sourceExecuted:false,remoteTargetsContacted:false,filesModified:false,liveDeploymentChanged:false}};
}
module.exports={hashSource,createSandboxFix,evaluateRetest};
