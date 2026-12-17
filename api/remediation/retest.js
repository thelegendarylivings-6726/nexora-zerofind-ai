"use strict";
const {randomUUID}=require("node:crypto");
const {query}=require("../../lib/db");
const {requireUser,audit,sameOrigin}=require("../../lib/auth");
const {hashSource,evaluateRetest}=require("../../lib/sandbox-fixes");
module.exports=async function(req,res){
 const requestId=randomUUID();res.setHeader("Cache-Control","no-store");res.setHeader("X-Content-Type-Options","nosniff");res.setHeader("X-Request-Id",requestId);
 if(req.method!=="POST"){res.setHeader("Allow","POST");return res.status(405).json({ok:false,requestId});}
 if(!sameOrigin(req))return res.status(403).json({ok:false,code:"ORIGIN_REJECTED",requestId});
 try{
  const user=await requireUser(req,res);if(!user)return res.status(401).json({ok:false,code:"AUTHENTICATION_REQUIRED",requestId});
  const body=req.body||{},runId=typeof body.runId==="string"?body.runId:"",source=body.source;
  if(!/^[0-9a-f-]{36}$/i.test(runId)||typeof source!=="string"||!source.length||Buffer.byteLength(source,"utf8")>128*1024||source.split(/\r?\n/).length>3000)return res.status(400).json({ok:false,code:"INVALID_RETEST_REQUEST",requestId});
  const row=await query("SELECT run_id,filename,selected_finding_ids,status FROM zf_sandbox_runs WHERE run_id=$1 AND user_id=$2 LIMIT 1",[runId,user.id]);
  if(!row.rowCount)return res.status(404).json({ok:false,code:"SANDBOX_RUN_NOT_FOUND",requestId});
  if(row.rows[0].status!=="preview_created")return res.status(409).json({ok:false,code:"RETEST_ALREADY_RECORDED",requestId});
  const selected=Array.isArray(row.rows[0].selected_finding_ids)?row.rows[0].selected_finding_ids:[];
  const result=evaluateRetest({source,filename:row.rows[0].filename,selectedFindingIds:selected});
  const status=result.passed?"retest_passed":"retest_needs_review";
  await query("UPDATE zf_sandbox_runs SET proposed_source_hash=$1,proposed_finding_ids=$2::jsonb,status=$3,retested_at=now() WHERE run_id=$4 AND user_id=$5",[hashSource(source),JSON.stringify(result.remainingFindingIds),status,runId,user.id]);
  await audit({userId:user.id,eventType:"remediation.sandbox_retested",resourceType:"sandbox_run",resourceId:runId,requestId,outcome:status,metadata:{remainingSelectedFindings:result.remainingFindingIds.length,findingCount:result.findingCount}});
  return res.status(200).json({ok:true,runId,status,...result,requestId,note:"Retest reran static rules against the submitted sandbox text only. No code was executed and no live asset was contacted."});
 }catch(_){return res.status(503).json({ok:false,code:"RETEST_UNAVAILABLE",requestId});}
};
