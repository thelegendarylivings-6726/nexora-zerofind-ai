"use strict";
const {randomUUID}=require("node:crypto");
const {query}=require("../../lib/db");
const {hashToken,audit}=require("../../lib/auth");
module.exports=async function(req,res){
 const requestId=randomUUID();res.setHeader("Cache-Control","no-store");
 if(req.method!=="GET"){res.setHeader("Allow","GET");return res.status(405).json({ok:false,code:"METHOD_NOT_ALLOWED",requestId});}
 const token=typeof req.query?.token==="string"?req.query.token:"";
 if(token.length<32||token.length>200)return res.status(400).json({ok:false,code:"INVALID_VERIFICATION_LINK",requestId});
 try{
  const found=await query("SELECT user_id FROM zf_email_verifications WHERE token_hash=$1 AND expires_at>now() LIMIT 1",[hashToken(token)]);
  if(!found.rowCount)return res.status(400).json({ok:false,code:"VERIFICATION_LINK_EXPIRED",message:"This verification link is invalid or expired. Request a new one.",requestId});
  const userId=found.rows[0].user_id;
  await query("BEGIN");
  try{await query("UPDATE zf_users SET email_verified_at=COALESCE(email_verified_at,now()) WHERE id=$1",[userId]);await query("DELETE FROM zf_email_verifications WHERE token_hash=$1",[hashToken(token)]);await query("COMMIT");}
  catch(e){await query("ROLLBACK");throw e;}
  await audit({userId,eventType:"account.email_verified",requestId,outcome:"success"});
  return res.status(200).json({ok:true,message:"Email verified. You can now sign in.",requestId});
 }catch(error){console.error(JSON.stringify({event:"email_verification_failed",requestId}));return res.status(503).json({ok:false,code:"VERIFICATION_UNAVAILABLE",message:"Email verification is temporarily unavailable.",requestId});}
};
