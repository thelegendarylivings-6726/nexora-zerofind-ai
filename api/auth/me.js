"use strict";
const {randomUUID}=require("node:crypto");
const {requireUser}=require("../../lib/auth");
module.exports=async function(req,res){
 const requestId=randomUUID();res.setHeader("Cache-Control","no-store");
 if(req.method!=="GET"){res.setHeader("Allow","GET");return res.status(405).json({ok:false,requestId});}
 try{const user=await requireUser(req,res);if(!user)return res.status(401).json({ok:false,code:"AUTHENTICATION_REQUIRED",requestId});return res.status(200).json({ok:true,user,requestId});}
 catch(_){return res.status(503).json({ok:false,code:"AUTH_SERVICE_UNAVAILABLE",requestId});}
};
