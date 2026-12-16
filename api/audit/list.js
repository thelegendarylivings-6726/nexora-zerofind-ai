"use strict";
const {randomUUID}=require("node:crypto");const {query}=require("../../lib/db");const {requireUser}=require("../../lib/auth");
module.exports=async function(req,res){
 const requestId=randomUUID();res.setHeader("Cache-Control","no-store");
 if(req.method!=="GET"){res.setHeader("Allow","GET");return res.status(405).json({ok:false,requestId});}
 try{const user=await requireUser(req,res);if(!user)return res.status(401).json({ok:false,code:"AUTHENTICATION_REQUIRED",requestId});
 const rows=await query("SELECT id,event_type,resource_type,resource_id,request_id,outcome,metadata,created_at FROM zf_audit_events WHERE user_id=$1 ORDER BY created_at DESC LIMIT 100",[user.id]);
 return res.status(200).json({ok:true,events:rows.rows,requestId});}
 catch(_){return res.status(503).json({ok:false,code:"AUDIT_UNAVAILABLE",requestId});}
};
