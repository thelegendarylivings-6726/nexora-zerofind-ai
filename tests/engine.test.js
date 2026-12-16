"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {runDefensiveReview}=require("../lib/engine");
test("runs ordered defensive stages and marks approval boundaries",()=>{
 const result=runDefensiveReview({source:'const api_key = "secret-value-long";\neval(input);',filename:"test.js"});
 assert.equal(result.status,"completed_with_review_required");
 assert.deepEqual(result.stages.map(x=>x.status),["completed","completed","completed","completed","completed","awaiting_human_fix"]);
 assert.equal(result.report.findingCount,2);
 assert.ok(result.nextActions.every(x=>x.requiresHumanApproval));
 assert.deepEqual(result.safety,{sourceExecuted:false,remoteTargetsContacted:false,filesModified:false,humanReviewRequired:true});
});
test("clean source does not claim the system is secure",()=>{
 const result=runDefensiveReview({source:"const value = 42;"});
 assert.equal(result.report.findingCount,0);
 assert.match(result.report.limitations.join(" "), /no findings does not mean the code is secure/i);
});
