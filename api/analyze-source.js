"use strict";
const { runDefensiveReview } = require("../lib/engine");
const { randomUUID } = require("node:crypto");
const MAX_SOURCE_BYTES = 128 * 1024, MAX_LINES = 3000, WINDOW_MS = 60000;
const MAX_REQUESTS_PER_WINDOW = 12, MAX_TRACKED_CLIENTS = 5000;
const requests = new Map();

function headers(res, id) {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Request-Id", id);
}
function rateLimited(key) {
  const now = Date.now(), entry = requests.get(key);
  if (!entry || now - entry.startedAt >= WINDOW_MS) {
    if (requests.size >= MAX_TRACKED_CLIENTS) {
      for (const [k, v] of requests) { if (now-v.startedAt >= WINDOW_MS) requests.delete(k); if (requests.size < MAX_TRACKED_CLIENTS) break; }
      if (requests.size >= MAX_TRACKED_CLIENTS) requests.delete(requests.keys().next().value);
    }
    requests.set(key,{startedAt:now,count:1}); return false;
  }
  entry.count += 1; return entry.count > MAX_REQUESTS_PER_WINDOW;
}
function error(res,status,code,message,id,retryAfter) {
  if (retryAfter) res.setHeader("Retry-After",String(retryAfter));
  return res.status(status).json({ok:false,code,message,requestId:id,retryable:status>=500||status===429});
}
module.exports = function handler(req,res) {
  const id=randomUUID(); headers(res,id);
  try {
    if(req.method!=="POST"){res.setHeader("Allow","POST");return error(res,405,"METHOD_NOT_ALLOWED","This action is not available. Please use the analysis form.",id);}
    const length=Number(req.headers["content-length"]||0);
    if(Number.isFinite(length)&&length>MAX_SOURCE_BYTES+2048)return error(res,413,"REQUEST_TOO_LARGE","The submitted source is too large. Reduce it and try again.",id);
    if(req.headers["content-type"]&&!req.headers["content-type"].toLowerCase().includes("application/json"))return error(res,415,"UNSUPPORTED_MEDIA_TYPE","Please submit source code using the standard analysis form.",id);
    const forwarded=req.headers["x-forwarded-for"];
    const client=typeof forwarded==="string"?forwarded.split(",")[0].trim().slice(0,80):"unknown";
    if(rateLimited(client))return error(res,429,"RATE_LIMITED","Too many requests were received. Please wait one minute and try again.",id,60);
    const body=req.body;
    if(!body||typeof body!=="object"||Array.isArray(body))return error(res,400,"INVALID_REQUEST","We could not read that submission. Please check it and try again.",id);
    const source=body.source;
    if(typeof source!=="string"||!source.length)return error(res,400,"SOURCE_REQUIRED","Please paste source code before starting the review.",id);
    if(Buffer.byteLength(source,"utf8")>MAX_SOURCE_BYTES)return error(res,413,"SOURCE_TOO_LARGE","The submitted source is too large. Reduce it and try again.",id);
    if(source.split(/\r?\n/).length>MAX_LINES)return error(res,413,"TOO_MANY_LINES","The submission has too many lines. Split it into smaller files and try again.",id);
    const filename=typeof body.filename==="string"?body.filename.replace(/[^\w.\-/]/g,"_").slice(0,120)||"source.txt":"source.txt";
    return res.status(200).json({ok:true,requestId:id,result:runDefensiveReview({source,filename})});
  } catch(_err) {
    console.error(JSON.stringify({event:"analysis_failed",requestId:id,code:"TEMPORARY_ANALYSIS_FAILURE"}));
    return error(res,500,"TEMPORARY_ANALYSIS_FAILURE","We could not complete this review. It has not been confirmed as analyzed. Please retry later. Reference: "+id,id);
  }
};
