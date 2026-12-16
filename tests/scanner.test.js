"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { analyzeSource } = require("../lib/scanner");

test("detects a possible hardcoded credential without returning its value", () => {
  const report = analyzeSource('const api_key = "super-secret-value-123";', "sample.js");
  assert.equal(report.findingCount, 1);
  assert.equal(report.findings[0].id, "ZF001");
  assert.equal(report.findings[0].file, "sample.js");
  assert.equal(report.findings[0].line, 1);
  assert.equal(JSON.stringify(report).includes("super-secret-value-123"), false);
});
test("detects unsafe HTML assignment and dynamic evaluation", () => {
  const report = analyzeSource("node.innerHTML = input;\neval(userInput);");
  assert.deepEqual(report.findings.map(item => item.id), ["ZF003", "ZF002"]);
});
test("ignores commented-out examples", () => {
  const report = analyzeSource("// eval(userInput)\n# password = 'not-real-example'");
  assert.equal(report.findingCount, 0);
});
test("returns empty severity counts for clean input", () => {
  const report = analyzeSource("const answer = 42;");
  assert.equal(report.findingCount, 0);
  assert.deepEqual(report.severityCounts, { critical:0, high:0, medium:0, low:0 });
});
test("reports accurate line numbers", () => {
  const report = analyzeSource("const x = 1;\nconst y = Math.random();");
  assert.equal(report.findings[0].line, 2);
  assert.equal(report.findings[0].id, "ZF008");
});
