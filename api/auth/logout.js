"use strict";
const {randomUUID}=require("node:crypto");const {query}=require("../../lib/db");const {parseCookies,hashToken,clearSessionCookie,audit}=require("../../lib/auth");
module.exports=async function(req,res){
 const requestId=randomUUID();res.setHeader("Cache-Control","no-store");if(req.method!=="POST"){res.setHeader("Allow","POST");return res.status(405).json({ok:false,requestId});}
 try{const token=parseCookies(req.headers.cookie||"").zf_session;if(token){const found=await query("DELETE FROM zf_sessions WHERE token_hash=$1 RETURNING user_id",[hashToken(token)]);if(found.rowCount)await audit({userId:found.rows[0].user_id,eventType:"account.logout",requestId,outcome:"success"});}clearSessionCookie(res);return res.status(200).json({ok:true,requestId});}
 catch(_){clearSessionCookie(res);return res.status(503).json({ok:false,code:"LOGOUT_UNAVAILABLE",requestId});}
};
