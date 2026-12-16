"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const handler=require("../api/analyze-source");
function invoke({method="POST",body,headers={}}={}) {
  const res={statusCode:200,headers:{},payload:undefined,
    setHeader(k,v){this.headers[k.toLowerCase()]=v;return this;},
    status(n){this.statusCode=n;return this;},
    json(v){this.payload=v;return this;}};
  handler({method,body,headers:{"x-forwarded-for":"198.51.100.77",...headers}},res);
  return res;
}
test("rejects non-POST requests and advertises allowed method",()=>{
 const r=invoke({method:"GET"});assert.equal(r.statusCode,405);assert.equal(r.headers.allow,"POST");
});
test("rejects malformed payloads with a stable public error",()=>{
 const r=invoke({body:[]});assert.equal(r.statusCode,400);assert.equal(r.payload.code,"INVALID_REQUEST");assert.ok(r.payload.requestId);
});
test("rejects oversized declared request bodies",()=>{
 const r=invoke({body:{source:"x"},headers:{"content-length":String(140*1024)}});
 assert.equal(r.statusCode,413);assert.equal(r.payload.code,"REQUEST_TOO_LARGE");
});
test("runs orchestrator and never returns submitted secret",()=>{
 const secret="super-secret-value-123";
 const r=invoke({body:{filename:"app.js",source:'const api_key = "'+secret+'";'},headers:{"content-type":"application/json"}});
 assert.equal(r.statusCode,200);assert.equal(r.payload.ok,true);
 assert.equal(r.payload.result.report.findings[0].id,"ZF001");
 assert.equal(r.payload.result.safety.sourceExecuted,false);
 assert.equal(JSON.stringify(r.payload).includes(secret),false);
 assert.equal(r.headers["cache-control"],"no-store");
 assert.ok(r.payload.requestId);
});
test("rejects too many source lines",()=>{
 const r=invoke({body:{source:Array(3001).fill("const x=1;").join("\n")}});
 assert.equal(r.statusCode,413);assert.equal(r.payload.code,"TOO_MANY_LINES");
});
