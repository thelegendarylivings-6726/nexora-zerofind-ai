"use strict";
const {randomUUID}=require("node:crypto");const {query}=require("../../lib/db");const {requireUser,audit,sameOrigin}=require("../../lib/auth");
module.exports=async function(req,res){
 const requestId=randomUUID();res.setHeader("Cache-Control","no-store");
 if(req.method!=="POST"){res.setHeader("Allow","POST");return res.status(405).json({ok:false,requestId});}
 if(!sameOrigin(req))return res.status(403).json({ok:false,code:"ORIGIN_REJECTED",requestId});
 try{const user=await requireUser(req,res);if(!user)return res.status(401).json({ok:false,code:"AUTHENTICATION_REQUIRED",requestId});
 const body=req.body||{},findingId=typeof body.findingId==="string"?body.findingId.slice(0,80):"",decision=body.decision,rationale=typeof body.rationale==="string"?body.rationale.slice(0,1000):"";
 if(!findingId||!["approved_for_manual_fix","rejected"].includes(decision))return res.status(400).json({ok:false,code:"INVALID_DECISION",requestId});
 const row=await query("INSERT INTO zf_remediation_decisions(user_id,finding_id,decision,rationale,request_id) VALUES($1,$2,$3,$4,$5) RETURNING id,created_at",[user.id,findingId,decision,rationale,requestId]);
 await audit({userId:user.id,eventType:"remediation.decision_recorded",resourceType:"finding",resourceId:findingId,requestId,outcome:decision,metadata:{approvalOnly:true}});
 return res.status(201).json({ok:true,decision,approvalOnly:true,note:"This records human approval only. It does not change source files or deploy a fix.",recordId:row.rows[0].id,requestId});
 }catch(_){return res.status(503).json({ok:false,code:"DECISION_UNAVAILABLE",requestId});}
};
