"use strict";
const {randomUUID}=require("node:crypto");
const {query}=require("../../lib/db");
const {requireUser,audit,sameOrigin}=require("../../lib/auth");
const {hashSource,createSandboxFix}=require("../../lib/sandbox-fixes");
module.exports=async function(req,res){
 const requestId=randomUUID();res.setHeader("Cache-Control","no-store");res.setHeader("X-Content-Type-Options","nosniff");res.setHeader("X-Request-Id",requestId);
 if(req.method!=="POST"){res.setHeader("Allow","POST");return res.status(405).json({ok:false,requestId});}
 if(!sameOrigin(req))return res.status(403).json({ok:false,code:"ORIGIN_REJECTED",requestId});
 try{
  const user=await requireUser(req,res);if(!user)return res.status(401).json({ok:false,code:"AUTHENTICATION_REQUIRED",requestId});
  const body=req.body||{},source=body.source,filename=typeof body.filename==="string"?body.filename.replace(/[^\w.\-/]/g,"_").slice(0,120):"source.js";
  if(body.authorized!==true)return res.status(400).json({ok:false,code:"AUTHORIZATION_REQUIRED",message:"Confirm that you own this source or have permission to modify it.",requestId});
  if(typeof source!=="string"||!source.length||Buffer.byteLength(source,"utf8")>128*1024||source.split(/\r?\n/).length>3000)return res.status(413).json({ok:false,code:"SOURCE_LIMIT_EXCEEDED",requestId});
  const result=createSandboxFix({source,filename,selectedFindingIds:body.findingIds});
  const runId=randomUUID(),sourceHash=hashSource(source),proposedHash=hashSource(result.proposedSource);
  await query("INSERT INTO zf_sandbox_runs(run_id,user_id,filename,source_hash,proposed_source_hash,selected_finding_ids,original_finding_ids,proposed_finding_ids,status) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8::jsonb,'preview_created')",[runId,user.id,filename,sourceHash,proposedHash,JSON.stringify([...new Set(body.findingIds)]),JSON.stringify(result.originalFindingIds),JSON.stringify(result.proposedFindingIds)]);
  await audit({userId:user.id,eventType:"remediation.sandbox_preview_created",resourceType:"sandbox_run",resourceId:runId,requestId,outcome:"preview_created",metadata:{appliedCount:result.applied.length,manualCount:result.manual.length,sourceHash,proposedHash}});
  return res.status(200).json({ok:true,runId,...result,requestId,note:"This is an isolated preview only. No uploaded file, repository, or production deployment has been changed. Review the proposed source before using it."});
 }catch(error){
  const code=error.message==="FINDING_NOT_PRESENT"?"FINDING_NOT_PRESENT":error.message==="INVALID_FINDING_SELECTION"?"INVALID_FINDING_SELECTION":error.message==="SOURCE_LIMIT_EXCEEDED"?"SOURCE_LIMIT_EXCEEDED":"SANDBOX_UNAVAILABLE";
  return res.status(code==="SANDBOX_UNAVAILABLE"?503:400).json({ok:false,code,requestId});
 }
};
