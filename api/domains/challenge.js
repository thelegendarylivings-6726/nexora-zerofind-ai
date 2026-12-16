"use strict";
const crypto=require("node:crypto");const {randomUUID}=require("node:crypto");const {query}=require("../../lib/db");const {requireUser,audit,sameOrigin}=require("../../lib/auth");
module.exports=async function(req,res){
 const requestId=randomUUID();res.setHeader("Cache-Control","no-store");if(req.method!=="POST"){res.setHeader("Allow","POST");return res.status(405).json({ok:false,requestId});}
 if(!sameOrigin(req))return res.status(403).json({ok:false,code:"ORIGIN_REJECTED",requestId});
 try{const user=await requireUser(req,res);if(!user)return res.status(401).json({ok:false,code:"AUTHENTICATION_REQUIRED",requestId});
  const raw=req.body&&req.body.domain;if(typeof raw!=="string"||raw.length>253)return res.status(400).json({ok:false,code:"INVALID_DOMAIN",requestId});
  const domain=raw.trim().toLowerCase().replace(/\.$/,"");if(!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain))return res.status(400).json({ok:false,code:"INVALID_DOMAIN",message:"Enter a valid public domain name.",requestId});
  const token=crypto.randomBytes(24).toString("hex");
  const row=await query("INSERT INTO zf_domains(user_id,domain,challenge_token) VALUES($1,$2,$3) ON CONFLICT(user_id,domain) DO UPDATE SET challenge_token=EXCLUDED.challenge_token,verified_at=NULL RETURNING id,domain,challenge_token",[user.id,domain,token]);
  await audit({userId:user.id,eventType:"domain.challenge_created",resourceType:"domain",resourceId:row.rows[0].id,requestId,outcome:"pending",metadata:{domain}});
  return res.status(200).json({ok:true,domain,record:{type:"TXT",name:"_zerofind-challenge."+domain,value:"zerofind-verification="+token},requestId});
 }catch(_){return res.status(503).json({ok:false,code:"DOMAIN_CHALLENGE_UNAVAILABLE",requestId});}
};
