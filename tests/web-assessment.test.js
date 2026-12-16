"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {isPublicIPv4}=require("../lib/web-assessment");
test("rejects private, loopback, link-local and reserved IPv4 ranges",()=>{
 for(const ip of ["127.0.0.1","10.0.0.1","172.16.0.1","192.168.1.1","169.254.1.1","100.64.0.1","224.0.0.1","198.51.100.2"])assert.equal(isPublicIPv4(ip),false,ip);
});
test("accepts ordinary public IPv4 addresses",()=>{
 for(const ip of ["1.1.1.1","8.8.8.8","93.184.216.34"])assert.equal(isPublicIPv4(ip),true,ip);
});

const assessHandler=require("../api/assess-web");
const reasonHandler=require("../api/reason-findings");
function invoke(handler,body,method="POST"){
 const res={statusCode:200,headers:{},payload:null,setHeader(k,v){this.headers[k.toLowerCase()]=v;},status(n){this.statusCode=n;return this;},json(v){this.payload=v;return this;}};
 return Promise.resolve(handler({method,body,headers:{"x-forwarded-for":"198.51.100.99"}},res)).then(()=>res);
}
test("web assessment requires a verified authenticated account",async()=>{
 const r=await invoke(assessHandler,{target:"https://example.com",authorized:false});
 assert.equal(r.statusCode,401);assert.equal(r.payload.code,"AUTHENTICATION_REQUIRED");
});
test("AI reasoning requires customer authentication before provider access",async()=>{
 const r=await invoke(reasonHandler,{findings:[]});assert.equal(r.statusCode,401);assert.equal(r.payload.code,"AUTHENTICATION_REQUIRED");
});

const {assessAuthorizedApiEndpoints}=require("../lib/web-assessment");
test("API endpoint assessment rejects mutation methods before network access",async()=>{
 await assert.rejects(()=>assessAuthorizedApiEndpoints([{url:"https://example.com/api/delete",method:"DELETE"}],"example.com"),/INVALID_ENDPOINTS/);
});
test("API endpoint assessment rejects cross-domain targets before network access",async()=>{
 await assert.rejects(()=>assessAuthorizedApiEndpoints([{url:"https://other.example.net/health",method:"GET"}],"example.com"),/DOMAIN_NOT_VERIFIED/);
});
test("API endpoint assessment rejects request bodies and unsupported method descriptors",async()=>{
 await assert.rejects(()=>assessAuthorizedApiEndpoints([{url:"https://example.com/health",method:"POST"}],"example.com"),/INVALID_ENDPOINTS/);
});
