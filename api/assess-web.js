"use strict";
const { assessAuthorizedWebTarget } = require("../lib/web-assessment");
const { randomUUID } = require("node:crypto");
const { query } = require("../lib/db");
const { requireUser, audit, sameOrigin } = require("../lib/auth");
const requests = new Map();
const MAX_TRACKED_CLIENTS=2000;
module.exports = async function handler(req,res) {
  const requestId=randomUUID();
  res.setHeader("Cache-Control","no-store");
  res.setHeader("X-Content-Type-Options","nosniff");
  res.setHeader("Referrer-Policy","no-referrer");
  res.setHeader("X-Request-Id",requestId);
  if(req.method!=="POST"){res.setHeader("Allow","POST");return res.status(405).json({ok:false,code:"METHOD_NOT_ALLOWED",requestId});}
  if(!sameOrigin(req))return res.status(403).json({ok:false,code:"ORIGIN_REJECTED",requestId});
  try {
    const user=await requireUser(req,res);
    if(!user)return res.status(401).json({ok:false,code:"AUTHENTICATION_REQUIRED",message:"Sign in and verify your email before assessing a domain.",requestId});
    const ip=typeof req.headers["x-forwarded-for"]==="string"?req.headers["x-forwarded-for"].split(",")[0].trim().slice(0,80):"unknown";
    const now=Date.now(), prior=requests.get(ip);
    if(prior&&now-prior<60000)return res.status(429).json({ok:false,code:"RATE_LIMITED",message:"Please wait before starting another assessment.",requestId});
    if(requests.size>=MAX_TRACKED_CLIENTS){for(const [key,time] of requests){if(now-time>=60000)requests.delete(key);if(requests.size<MAX_TRACKED_CLIENTS)break;}if(requests.size>=MAX_TRACKED_CLIENTS)requests.delete(requests.keys().next().value);}
    requests.set(ip,now);
    const body=req.body;
    if(!body||typeof body!=="object"||Array.isArray(body)||body.authorized!==true||typeof body.target!=="string")return res.status(400).json({ok:false,code:"AUTHORIZATION_REQUIRED",message:"Confirm that you own this domain or have explicit permission to assess it.",requestId});
    if(body.target.length>2048)return res.status(400).json({ok:false,code:"INVALID_TARGET",message:"Please provide one HTTPS origin only.",requestId});
    const parsed=new URL(body.target);
    const domains=await query("SELECT id,domain FROM zf_domains WHERE user_id=$1 AND verified_at IS NOT NULL",[user.id]);
    const owned=domains.rows.find(d=>parsed.hostname===d.domain||parsed.hostname.endsWith("."+d.domain));
    if(!owned)return res.status(403).json({ok:false,code:"DOMAIN_NOT_VERIFIED",message:"Verify this domain by DNS TXT before assessment.",requestId});
    const result=await assessAuthorizedWebTarget(body.target);
    const saved=await query("INSERT INTO zf_assessments(user_id,domain_id,request_id,assessment_type,status,summary,completed_at) VALUES($1,$2,$3,'passive_https_headers','completed',$4::jsonb,now()) RETURNING id",[user.id,owned.id,requestId,JSON.stringify({target:result.target,statusCode:result.statusCode,checkCount:result.checks.length,checks:result.checks})]);
    await audit({userId:user.id,eventType:"assessment.completed",resourceType:"assessment",resourceId:saved.rows[0].id,requestId,outcome:"success",metadata:{domain:owned.domain,checkCount:result.checks.length}});
    return res.status(200).json({ok:true,requestId,assessmentId:saved.rows[0].id,result});
  } catch(error) {
    const code=error.message==="TARGET_TIMEOUT"?"TARGET_TIMEOUT":error.message==="RESPONSE_TOO_LARGE"?"RESPONSE_TOO_LARGE":error.message==="INVALID_TARGET"?"INVALID_TARGET":error.message==="TARGET_NOT_ALLOWED"?"TARGET_NOT_ALLOWED":"ASSESSMENT_UNAVAILABLE";
    const status=code==="TARGET_TIMEOUT"?504:code==="ASSESSMENT_UNAVAILABLE"?503:400;
    console.error(JSON.stringify({event:"web_assessment_failed",requestId,code}));
    return res.status(status).json({ok:false,code,message:status===504?"The target did not respond in time. No result was recorded.":status===503?"Assessment services are temporarily unavailable.":"This target could not be assessed under the current safety restrictions.",requestId,retryable:status>=500});
  }
};
