"use strict";
const crypto=require("node:crypto");const {promisify}=require("node:util");const scrypt=promisify(crypto.scrypt);
const {query}=require("../../lib/db");const {hashToken,setSessionCookie,audit,sameOrigin}=require("../../lib/auth");
const {randomUUID}=require("node:crypto");
module.exports=async function(req,res){
 const requestId=randomUUID();res.setHeader("Cache-Control","no-store");
 if(req.method!=="POST"){res.setHeader("Allow","POST");return res.status(405).json({ok:false,code:"METHOD_NOT_ALLOWED",requestId});}
 if(!sameOrigin(req))return res.status(403).json({ok:false,code:"ORIGIN_REJECTED",requestId});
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
 }catch(error){console.error(JSON.stringify({event:"login_failed",requestId}));return res.status(503).json({ok:false,code:"LOGIN_UNAVAILABLE",message:"Sign-in is temporarily unavailable.",requestId});}
};
