"use strict";
const {randomUUID}=require("node:crypto");
const {assessAuthorizedApiEndpoints}=require("../lib/web-assessment");
const {query}=require("../lib/db");
const {requireUser,audit,sameOrigin}=require("../lib/auth");
const requests=new Map();
module.exports=async function(req,res){
 const requestId=randomUUID();res.setHeader("Cache-Control","no-store");res.setHeader("X-Content-Type-Options","nosniff");res.setHeader("X-Request-Id",requestId);
 if(req.method!=="POST"){res.setHeader("Allow","POST");return res.status(405).json({ok:false,requestId});}
 if(!sameOrigin(req))return res.status(403).json({ok:false,code:"ORIGIN_REJECTED",requestId});
 try{
  const user=await requireUser(req,res);if(!user)return res.status(401).json({ok:false,code:"AUTHENTICATION_REQUIRED",requestId});
  const ip=typeof req.headers["x-forwarded-for"]==="string"?req.headers["x-forwarded-for"].split(",")[0].trim().slice(0,80):"unknown";
  const now=Date.now(),prior=requests.get(ip);if(prior&&now-prior<60000)return res.status(429).json({ok:false,code:"RATE_LIMITED",requestId});
  if(requests.size>2000)requests.delete(requests.keys().next().value);requests.set(ip,now);
  const body=req.body||{};if(body.authorized!==true||!Array.isArray(body.endpoints))return res.status(400).json({ok:false,code:"AUTHORIZATION_REQUIRED",requestId});
  const domains=await query("SELECT id,domain FROM zf_domains WHERE user_id=$1 AND verified_at IS NOT NULL",[user.id]);
  const first=body.endpoints[0];let hostname;
  try{hostname=new URL(first.url).hostname;}catch(_){return res.status(400).json({ok:false,code:"INVALID_TARGET",requestId});}
  const owned=domains.rows.find(d=>hostname===d.domain||hostname.endsWith("."+d.domain));if(!owned)return res.status(403).json({ok:false,code:"DOMAIN_NOT_VERIFIED",requestId});
  const result=await assessAuthorizedApiEndpoints(body.endpoints,owned.domain);
  const saved=await query("INSERT INTO zf_assessments(user_id,domain_id,request_id,assessment_type,status,summary,completed_at) VALUES($1,$2,$3,'passive_api_endpoint_review','completed',$4::jsonb,now()) RETURNING id",[user.id,owned.id,requestId,JSON.stringify({endpointCount:result.results.length,results:result.results})]);
  await audit({userId:user.id,eventType:"api_assessment.completed",resourceType:"assessment",resourceId:saved.rows[0].id,requestId,outcome:"success",metadata:{domain:owned.domain,endpointCount:result.results.length}});
  return res.status(200).json({ok:true,requestId,assessmentId:saved.rows[0].id,result});
 }catch(error){
  const code=["INVALID_ENDPOINTS","INVALID_TARGET","TARGET_NOT_ALLOWED","DOMAIN_NOT_VERIFIED","TARGET_TIMEOUT","RESPONSE_TOO_LARGE"].includes(error.message)?error.message:"ASSESSMENT_UNAVAILABLE";
  const status=code==="ASSESSMENT_UNAVAILABLE"?503:code==="TARGET_TIMEOUT"?504:400;
  console.error(JSON.stringify({event:"api_assessment_failed",requestId,code}));
  return res.status(status).json({ok:false,code,message:status===503?"Assessment service is temporarily unavailable.":"The API endpoint checks could not be completed within the permitted scope.",requestId,retryable:status>=500});
 }
};
