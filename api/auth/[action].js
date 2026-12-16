"use strict";
const crypto=require("node:crypto");
const {promisify}=require("node:util");
const scrypt=promisify(crypto.scrypt);
const {query}=require("../../lib/db");
const {hashToken,parseCookies,setSessionCookie,clearSessionCookie,requireUser,audit,sameOrigin}=require("../../lib/auth");
const {randomUUID}=require("node:crypto");
const authAttempts=new Map();
function blocked(req,action,limit,windowMs){
 const ip=typeof req.headers["x-forwarded-for"]==="string"?req.headers["x-forwarded-for"].split(",")[0].trim().slice(0,80):"unknown";
 const key=action+":"+ip,now=Date.now(),entry=authAttempts.get(key);
 if(!entry||now-entry.startedAt>=windowMs){if(authAttempts.size>3000)authAttempts.delete(authAttempts.keys().next().value);authAttempts.set(key,{startedAt:now,count:1});return false;}
 entry.count++;return entry.count>limit;
}

module.exports=async function handler(req,res){
 const action=String(req.query?.action||"");
 const requestId=randomUUID();res.setHeader("Cache-Control","no-store");res.setHeader("X-Request-Id",requestId);
 if(action==="register"){
  if(req.method!=="POST"){res.setHeader("Allow","POST");return res.status(405).json({ok:false,requestId});}
  if(!sameOrigin(req))return res.status(403).json({ok:false,code:"ORIGIN_REJECTED",requestId});
  if(blocked(req,"register",5,600000))return res.status(429).json({ok:false,code:"RATE_LIMITED",message:"Too many registration attempts. Please try again later.",requestId});
  if(!process.env.RESEND_API_KEY||!process.env.ZEROFIND_FROM_EMAIL)return res.status(503).json({ok:false,code:"EMAIL_VERIFICATION_NOT_CONFIGURED",message:"Account registration is temporarily unavailable until email verification is configured.",requestId});
  if(!req.body||typeof req.body.email!=="string"||typeof req.body.password!=="string")return res.status(400).json({ok:false,code:"INVALID_INPUT",requestId});
  const email=req.body.email.trim().toLowerCase(),password=req.body.password;
  if(email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||password.length<12||password.length>128)return res.status(400).json({ok:false,code:"PASSWORD_OR_EMAIL_POLICY",message:"Use a valid email and a password of 12–128 characters.",requestId});
  try{
   const salt=crypto.randomBytes(16),derived=await scrypt(password,salt,64);
   const inserted=await query("INSERT INTO zf_users(email,password_hash) VALUES($1,$2) ON CONFLICT(email) DO NOTHING RETURNING id",[email,salt.toString("hex")+":"+derived.toString("hex")]);
   if(!inserted.rowCount)return res.status(409).json({ok:false,code:"ACCOUNT_EXISTS",message:"An account already exists for this email.",requestId});
   const userId=inserted.rows[0].id,token=crypto.randomBytes(32).toString("base64url");
   await query("INSERT INTO zf_email_verifications(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '30 minutes')",[hashToken(token),userId]);
   const verifyUrl=new URL("/api/auth/verify-email",process.env.PUBLIC_APP_URL||"https://nexora-zerofind-ai.vercel.app");verifyUrl.searchParams.set("token",token);
   const mail=await fetch("https://api.resend.com/emails",{method:"POST",headers:{"Authorization":"Bearer "+process.env.RESEND_API_KEY,"Content-Type":"application/json"},body:JSON.stringify({from:process.env.ZEROFIND_FROM_EMAIL,to:[email],subject:"Verify your NEXORA ZEROFIND AI account",html:'<p>Confirm your email to activate your security workspace.</p><p><a href="'+verifyUrl.toString()+'">Verify email</a></p><p>This link expires in 30 minutes.</p>'}),signal:AbortSignal.timeout(10000)});
   if(!mail.ok){await query("DELETE FROM zf_users WHERE id=$1",[userId]);throw new Error("EMAIL_DELIVERY_FAILED");}
   await audit({userId,eventType:"account.registration_requested",requestId,outcome:"verification_email_sent"});
   return res.status(202).json({ok:true,message:"Check your email to verify your account.",requestId});
  }catch(error){console.error(JSON.stringify({event:"registration_failed",requestId,code:error.message==="DATABASE_NOT_CONFIGURED"?"DATABASE_NOT_CONFIGURED":"REGISTRATION_UNAVAILABLE"}));return res.status(503).json({ok:false,code:"REGISTRATION_UNAVAILABLE",message:"Account registration could not be completed. Please retry later.",requestId});}
 }
 if(action==="verify-email"){
  if(req.method!=="GET"){res.setHeader("Allow","GET");return res.status(405).json({ok:false,requestId});}
  const token=typeof req.query?.token==="string"?req.query.token:"";
  if(token.length<32||token.length>200)return res.status(400).json({ok:false,code:"INVALID_VERIFICATION_LINK",requestId});
  try{
   const found=await query("WITH consumed AS (DELETE FROM zf_email_verifications WHERE token_hash=$1 AND expires_at>now() RETURNING user_id), verified AS (UPDATE zf_users SET email_verified_at=COALESCE(email_verified_at,now()) WHERE id IN (SELECT user_id FROM consumed) RETURNING id) SELECT id FROM verified LIMIT 1",[hashToken(token)]);
   if(!found.rowCount)return res.status(400).json({ok:false,code:"VERIFICATION_LINK_EXPIRED",message:"This verification link is invalid or expired. Request a new one.",requestId});
   await audit({userId:found.rows[0].id,eventType:"account.email_verified",requestId,outcome:"success"});
   return res.status(200).json({ok:true,message:"Email verified. You can now sign in.",requestId});
  }catch(_){return res.status(503).json({ok:false,code:"VERIFICATION_UNAVAILABLE",requestId});}
 }
 if(action==="login"){
  if(req.method!=="POST"){res.setHeader("Allow","POST");return res.status(405).json({ok:false,requestId});}
  if(!sameOrigin(req))return res.status(403).json({ok:false,code:"ORIGIN_REJECTED",requestId});
  if(blocked(req,"login",10,900000))return res.status(429).json({ok:false,code:"RATE_LIMITED",message:"Too many sign-in attempts. Please try again later.",requestId});
  if(!req.body||typeof req.body.email!=="string"||typeof req.body.password!=="string")return res.status(400).json({ok:false,code:"INVALID_INPUT",requestId});
  try{
   const result=await query("SELECT id,email,password_hash,email_verified_at FROM zf_users WHERE email=$1 AND disabled_at IS NULL LIMIT 1",[req.body.email.trim().toLowerCase()]);
   if(!result.rowCount)return res.status(401).json({ok:false,code:"INVALID_CREDENTIALS",message:"Email or password is incorrect.",requestId});
   const user=result.rows[0];if(!user.email_verified_at)return res.status(403).json({ok:false,code:"EMAIL_NOT_VERIFIED",message:"Verify your email before signing in.",requestId});
   const [saltHex,hashHex]=user.password_hash.split(":");const expected=Buffer.from(hashHex,"hex");const actual=await scrypt(req.body.password,Buffer.from(saltHex,"hex"),expected.length);
   if(expected.length!==actual.length||!crypto.timingSafeEqual(expected,actual))return res.status(401).json({ok:false,code:"INVALID_CREDENTIALS",message:"Email or password is incorrect.",requestId});
   const token=crypto.randomBytes(32).toString("base64url");
   await query("INSERT INTO zf_sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '7 days')",[hashToken(token),user.id]);
   setSessionCookie(res,token,604800);await audit({userId:user.id,eventType:"account.login",requestId,outcome:"success"});
   return res.status(200).json({ok:true,user:{id:user.id,email:user.email},requestId});
  }catch(_){return res.status(503).json({ok:false,code:"LOGIN_UNAVAILABLE",message:"Sign-in is temporarily unavailable.",requestId});}
 }
 if(action==="logout"){
  if(req.method!=="POST"){res.setHeader("Allow","POST");return res.status(405).json({ok:false,requestId});}
  if(!sameOrigin(req))return res.status(403).json({ok:false,code:"ORIGIN_REJECTED",requestId});
  try{const token=parseCookies(req.headers.cookie||"").zf_session;if(token){const found=await query("DELETE FROM zf_sessions WHERE token_hash=$1 RETURNING user_id",[hashToken(token)]);if(found.rowCount)await audit({userId:found.rows[0].user_id,eventType:"account.logout",requestId,outcome:"success"});}clearSessionCookie(res);return res.status(200).json({ok:true,requestId});}
  catch(_){clearSessionCookie(res);return res.status(503).json({ok:false,code:"LOGOUT_UNAVAILABLE",requestId});}
 }
 if(action==="me"){
  if(req.method!=="GET"){res.setHeader("Allow","GET");return res.status(405).json({ok:false,requestId});}
  try{const user=await requireUser(req,res);if(!user)return res.status(401).json({ok:false,code:"AUTHENTICATION_REQUIRED",requestId});return res.status(200).json({ok:true,user,requestId});}
  catch(_){return res.status(503).json({ok:false,code:"AUTH_SERVICE_UNAVAILABLE",requestId});}
 }
 return res.status(404).json({ok:false,code:"AUTH_ROUTE_NOT_FOUND",requestId});
};
