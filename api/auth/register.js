"use strict";
const crypto=require("node:crypto");
const {promisify}=require("node:util");
const scrypt=promisify(crypto.scrypt);
const {query}=require("../../lib/db");
const {hashToken,audit,sameOrigin}=require("../../lib/auth");
const {randomUUID}=require("node:crypto");
module.exports=async function(req,res){
 const requestId=randomUUID();res.setHeader("Cache-Control","no-store");
 if(req.method!=="POST"){res.setHeader("Allow","POST");return res.status(405).json({ok:false,code:"METHOD_NOT_ALLOWED",requestId});}
 if(!sameOrigin(req))return res.status(403).json({ok:false,code:"ORIGIN_REJECTED",requestId});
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
};
