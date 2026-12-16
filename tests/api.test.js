"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const handler = require("../api/analyze-source");

function invoke({ method = "POST", body, headers = {} } = {}) {
  const response = {
    statusCode: 200,
    headers: {},
    payload: undefined,
    setHeader(name, value) { this.headers[name.toLowerCase()] = value; return this; },
    status(code) { this.statusCode = code; return this; },
    json(value) { this.payload = value; return this; }
  };
  handler({ method, body, headers: { "x-forwarded-for": "198.51.100." + Math.floor(Math.random() * 200 + 1), ...headers } }, response);
  return response;
}

test("rejects non-POST requests and advertises allowed method", () => {
  const response = invoke({ method:"GET" });
  assert.equal(response.statusCode, 405);
  assert.equal(response.headers.allow, "POST");
});

test("rejects malformed payloads", () => {
  const response = invoke({ body: [] });
  assert.equal(response.statusCode, 400);
});

test("rejects oversized declared request bodies", () => {
  const response = invoke({ body:{ source:"x" }, headers:{ "content-length":String(140 * 1024) } });
  assert.equal(response.statusCode, 413);
});

test("analyzes submitted source without echoing source text", () => {
  const secret = "super-secret-value-123";
  const response = invoke({
    body:{ filename:"app.js", source:'const api_key = "' + secret + '";' },
    headers:{ "content-type":"application/json" }
  });
  assert.equal(response.statusCode, 200);
  assert.equal(response.payload.ok, true);
  assert.equal(response.payload.report.findings[0].id, "ZF001");
  assert.equal(JSON.stringify(response.payload).includes(secret), false);
  assert.equal(response.headers["cache-control"], "no-store");
});
