"use strict";
const crypto = require("node:crypto");
const { query } = require("./db");
function hashToken(value) { return crypto.createHash("sha256").update(value).digest("hex"); }
function parseCookies(header="") {
  return Object.fromEntries(header.split(";").map(x=>x.trim()).filter(Boolean).map(x=>{const i=x.indexOf("=");return i<0?[x,""]:[x.slice(0,i),decodeURIComponent(x.slice(i+1))];}));
}
function setSessionCookie(res, token, maxAge) {
  res.setHeader("Set-Cookie", "zf_session="+encodeURIComponent(token)+"; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age="+maxAge);
}
function clearSessionCookie(res) { res.setHeader("Set-Cookie","zf_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"); }
function sameOrigin(req) {
  const origin=req.headers.origin;
  if(!origin)return true;
  try { return new URL(origin).host === String(req.headers.host||"").toLowerCase(); } catch (_) { return false; }
}
async function requireUser(req,res) {
  const token=parseCookies(req.headers.cookie||"").zf_session;
  if(!token||token.length>200)return null;
  const result=await query("SELECT u.id,u.email FROM zf_sessions s JOIN zf_users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now() AND u.disabled_at IS NULL AND u.email_verified_at IS NOT NULL LIMIT 1",[hashToken(token)]);
  return result.rows[0]||null;
}
async function audit({userId=null,eventType,resourceType=null,resourceId=null,requestId,outcome,metadata={}}) {
  await query("INSERT INTO zf_audit_events(user_id,event_type,resource_type,resource_id,request_id,outcome,metadata) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb)",[userId,eventType,resourceType,resourceId,requestId,outcome,JSON.stringify(metadata)]);
}
module.exports={hashToken,parseCookies,setSessionCookie,clearSessionCookie,sameOrigin,requireUser,audit};
