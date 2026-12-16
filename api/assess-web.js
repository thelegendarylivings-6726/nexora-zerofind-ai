"use strict";
const { assessAuthorizedWebTarget } = require("../lib/web-assessment");
const { randomUUID } = require("node:crypto");
const requests = new Map();
const MAX_TRACKED_CLIENTS=2000;
module.exports = async function handler(req,res) {
  const requestId=randomUUID();
  res.setHeader("Cache-Control","no-store");
  res.setHeader("X-Content-Type-Options","nosniff");
  res.setHeader("Referrer-Policy","no-referrer");
  if(req.method!=="POST"){res.setHeader("Allow","POST");return res.status(405).json({ok:false,code:"METHOD_NOT_ALLOWED",requestId});}
  const ip=typeof req.headers["x-forwarded-for"]==="string"?req.headers["x-forwarded-for"].split(",")[0].trim().slice(0,80):"unknown";
  const now=Date.now(), prior=requests.get(ip);
  if(prior&&now-prior<60000)return res.status(429).json({ok:false,code:"RATE_LIMITED",message:"Please wait before starting another assessment.",requestId});
  if(requests.size>=MAX_TRACKED_CLIENTS){for(const [key,time] of requests){if(now-time>=60000)requests.delete(key);if(requests.size<MAX_TRACKED_CLIENTS)break;}if(requests.size>=MAX_TRACKED_CLIENTS)requests.delete(requests.keys().next().value);}
  requests.set(ip,now);
  try {
    const body=req.body;
    if(!body||typeof body!=="object"||Array.isArray(body)||body.authorized!==true||typeof body.target!=="string") {
      return res.status(400).json({ok:false,code:"AUTHORIZATION_REQUIRED",message:"Confirm that you own this domain or have explicit permission to assess it.",requestId});
    }
    if(body.target.length>2048)return res.status(400).json({ok:false,code:"INVALID_TARGET",message:"Please provide one HTTPS origin only.",requestId});
    const result=await assessAuthorizedWebTarget(body.target);
    return res.status(200).json({ok:true,requestId,result});
  } catch(error) {
    const code=error.message==="TARGET_TIMEOUT"?"TARGET_TIMEOUT":error.message==="RESPONSE_TOO_LARGE"?"RESPONSE_TOO_LARGE":error.message==="INVALID_TARGET"?"INVALID_TARGET":"TARGET_NOT_ALLOWED";
    const status=code==="TARGET_TIMEOUT"?504:400;
    console.error(JSON.stringify({event:"web_assessment_failed",requestId,code}));
    return res.status(status).json({ok:false,code,message:code==="TARGET_TIMEOUT"?"The target did not respond in time. No result was recorded.":"This target could not be assessed under the current safety restrictions.",requestId,retryable:status===504});
  }
};
