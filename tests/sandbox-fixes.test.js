"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {createSandboxFix,evaluateRetest,hashSource}=require("../lib/sandbox-fixes");

test("creates a sandbox-only environment variable replacement for a simple JS hardcoded secret",()=>{
 const source='const api_key = "abc123456789secret";\nconsole.log("ready");';
 const result=createSandboxFix({source,filename:"app.js",selectedFindingIds:["ZF001"]});
 assert.equal(result.applied.length,1);
 assert.match(result.proposedSource,/process\.env\.API_KEY/);
 assert.equal(result.proposedSource.includes("abc123456789secret"),false);
 assert.equal(result.proposedFindingIds.includes("ZF001"),false);
 assert.equal(result.safety.sourceExecuted,false);
 assert.equal(result.safety.liveDeploymentChanged,false);
});

test("does not attempt unsafe generic auto-fixes",()=>{
 const source='eval(userInput);';
 const result=createSandboxFix({source,filename:"app.js",selectedFindingIds:["ZF002"]});
 assert.equal(result.applied.length,0);
 assert.equal(result.manual.length,1);
 assert.equal(result.proposedSource,source);
});

test("refuses stale or fabricated finding IDs",()=>{
 assert.throws(()=>createSandboxFix({source:"const ok=1;",filename:"app.js",selectedFindingIds:["ZF001"]}),/FINDING_NOT_PRESENT/);
});

test("retest passes only when selected finding is absent",()=>{
 const result=evaluateRetest({source:"const api_key = process.env.API_KEY;",filename:"app.js",selectedFindingIds:["ZF001"]});
 assert.equal(result.passed,true);
 assert.deepEqual(result.remainingFindingIds,[]);
 assert.equal(result.safety.sourceExecuted,false);
});

test("retest remains pending when selected finding is still present",()=>{
 const result=evaluateRetest({source:'const api_key = "abc123456789secret";',filename:"app.js",selectedFindingIds:["ZF001"]});
 assert.equal(result.passed,false);
 assert.deepEqual(result.remainingFindingIds,["ZF001"]);
});

test("source hashes are stable and content-sensitive",()=>{
 assert.equal(hashSource("x"),hashSource("x"));
 assert.notEqual(hashSource("x"),hashSource("y"));
});
