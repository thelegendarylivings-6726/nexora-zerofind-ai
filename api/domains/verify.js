"use strict";
const dns=require("node:dns").promises;const {randomUUID}=require("node:crypto");const {query}=require("../../lib/db");const {requireUser,audit,sameOrigin}=require("../../lib/auth");
module.exports=async function(req,res){
 const requestId=randomUUID();res.setHeader("Cache-Control","no-store");if(req.method!=="POST"){res.setHeader("Allow","POST");return res.status(405).json({ok:false,requestId});}
 if(!sameOrigin(req))return res.status(403).json({ok:false,code:"ORIGIN_REJECTED",requestId});
 try{const user=await requireUser(req,res);if(!user)return res.status(401).json({ok:false,code:"AUTHENTICATION_REQUIRED",requestId});
  const domain=typeof req.body?.domain==="string"?req.body.domain.trim().toLowerCase().replace(/\.$/,""):"";
  const row=await query("SELECT id,challenge_token FROM zf_domains WHERE user_id=$1 AND domain=$2 LIMIT 1",[user.id,domain]);if(!row.rowCount)return res.status(404).json({ok:false,code:"CHALLENGE_NOT_FOUND",requestId});
  const records=await dns.resolveTxt("_zerofind-challenge."+domain);const expected="zerofind-verification="+row.rows[0].challenge_token;
  if(!records.some(parts=>parts.join("")===expected))return res.status(409).json({ok:false,code:"DNS_PROOF_NOT_FOUND",message:"The DNS TXT record was not found yet. Check the record and retry.",requestId});
  await query("UPDATE zf_domains SET verified_at=now() WHERE id=$1 AND user_id=$2",[row.rows[0].id,user.id]);
  await audit({userId:user.id,eventType:"domain.ownership_verified",resourceType:"domain",resourceId:row.rows[0].id,requestId,outcome:"success",metadata:{domain}});
  return res.status(200).json({ok:true,domain,verified:true,requestId});
 }catch(_){return res.status(503).json({ok:false,code:"DOMAIN_VERIFICATION_UNAVAILABLE",requestId});}
};
