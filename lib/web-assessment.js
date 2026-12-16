"use strict";
const dns = require("node:dns").promises;
const https = require("node:https");
const net = require("node:net");

function isPublicIPv4(ip) {
  if (net.isIP(ip) !== 4) return false;
  const p = ip.split(".").map(Number);
  const [a,b] = p;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0) return false;
  if (a === 198 && (b === 18 || b === 19 || b === 51)) return false;
  if (a === 203 && b === 0) return false;
  return true;
}

async function resolvePublicHost(hostname) {
  if (net.isIP(hostname) || hostname === "localhost" || hostname.endsWith(".localhost") || hostname.endsWith(".local")) {
    throw new Error("TARGET_NOT_ALLOWED");
  }
  const records = await dns.lookup(hostname, { all: true, family: 4, verbatim: true });
  if (!records.length || records.some(record => !isPublicIPv4(record.address))) {
    throw new Error("TARGET_NOT_ALLOWED");
  }
  return records[0].address;
}

function requestOnce(url, pinnedAddress, method = "GET") {
  return new Promise((resolve, reject) => {
    const req = https.request(url, {
      method,
      agent: false,
      servername: url.hostname,
      lookup: (_hostname, _options, callback) => callback(null, pinnedAddress, 4),
      headers: { "User-Agent": "NEXORA-ZEROFIND-Authorized-Assessment/1.0", "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1", "Connection": "close" }
    }, response => {
      const headers = response.headers;
      let bytes = 0;
      response.on("data", chunk => { bytes += chunk.length; if (bytes > 65536) req.destroy(new Error("RESPONSE_TOO_LARGE")); });
      response.on("end", () => resolve({ statusCode: response.statusCode || 0, headers }));
      response.on("error", reject);
      response.resume();
    });
    req.setTimeout(7000, () => req.destroy(new Error("TARGET_TIMEOUT")));
    req.on("error", reject);
    req.end();
  });
}

async function assessAuthorizedWebTarget(target) {
  let url;
  try { url = new URL(target); } catch (_) { throw new Error("INVALID_TARGET"); }
  if (url.protocol !== "https:" || url.username || url.password || url.port && url.port !== "443" || url.pathname !== "/" || url.search || url.hash) {
    throw new Error("TARGET_NOT_ALLOWED");
  }
  const address = await resolvePublicHost(url.hostname);
  const response = await requestOnce(url, address);
  const h = response.headers;
  const checks = [
    ["strict-transport-security", "HSTS header", Boolean(h["strict-transport-security"])],
    ["content-security-policy", "Content Security Policy", Boolean(h["content-security-policy"])],
    ["x-content-type-options", "X-Content-Type-Options", Boolean(h["x-content-type-options"])],
    ["referrer-policy", "Referrer-Policy", Boolean(h["referrer-policy"])],
    ["permissions-policy", "Permissions-Policy", Boolean(h["permissions-policy"])]
  ].map(([id,title,passed]) => ({ id, title, status: passed ? "present" : "not_observed", severity: passed ? "info" : "low" }));
  const cookies = Array.isArray(h["set-cookie"]) ? h["set-cookie"] : [];
  for (let i=0;i<cookies.length;i++) {
    const cookie = cookies[i];
    checks.push({ id:"COOKIE_SECURE_"+i, title:"Cookie Secure attribute", status:/;\s*secure(?:;|$)/i.test(cookie)?"present":"not_observed", severity:/;\s*secure(?:;|$)/i.test(cookie)?"info":"medium" });
    checks.push({ id:"COOKIE_HTTPONLY_"+i, title:"Cookie HttpOnly attribute", status:/;\s*httponly(?:;|$)/i.test(cookie)?"present":"not_observed", severity:/;\s*httponly(?:;|$)/i.test(cookie)?"info":"medium" });
    checks.push({ id:"COOKIE_SAMESITE_"+i, title:"Cookie SameSite attribute", status:/;\s*samesite=/i.test(cookie)?"present":"not_observed", severity:/;\s*samesite=/i.test(cookie)?"info":"low" });
  }
  return {
    target: url.origin, method:"GET /", statusCode:response.statusCode,
    checks, completedAt:new Date().toISOString(),
    safety:{ authorizationAttested:true, codeExecuted:false, payloadsSent:false, authenticationAttempted:false, redirectsFollowed:false, filesModified:false },
    limitations:["Single unauthenticated HTTPS root-page observation only.","No crawling, fuzzing, injection, exploit attempts, login, or authenticated routes.","Missing headers are review leads, not proof of vulnerability; application context matters."]
  };
}

async function assessAuthorizedApiEndpoints(targets, verifiedDomain) {
  if (!Array.isArray(targets) || targets.length < 1 || targets.length > 10) throw new Error("INVALID_ENDPOINTS");
  const results = [];
  for (const item of targets) {
    if (!item || typeof item.url !== "string" || !["GET","HEAD","OPTIONS"].includes(item.method || "GET")) throw new Error("INVALID_ENDPOINTS");
    let url;
    try { url = new URL(item.url); } catch (_) { throw new Error("INVALID_TARGET"); }
    if (url.protocol !== "https:" || url.username || url.password || (url.port && url.port !== "443") || url.search || url.hash || url.pathname.length > 300) throw new Error("TARGET_NOT_ALLOWED");
    if (!(url.hostname === verifiedDomain || url.hostname.endsWith("." + verifiedDomain))) throw new Error("DOMAIN_NOT_VERIFIED");
    const address = await resolvePublicHost(url.hostname);
    const response = await requestOnce(url, address, item.method || "GET");
    const h=response.headers;
    results.push({
      url:url.origin+url.pathname,method:item.method||"GET",statusCode:response.statusCode,
      headers:{
        contentType:h["content-type"]||null,
        cacheControl:h["cache-control"]||null,
        allow:h.allow||null,
        accessControlAllowOrigin:h["access-control-allow-origin"]||null,
        accessControlAllowMethods:h["access-control-allow-methods"]||null,
        strictTransportSecurity:h["strict-transport-security"]||null,
        contentSecurityPolicy:h["content-security-policy"]||null,
        xContentTypeOptions:h["x-content-type-options"]||null
      }
    });
  }
  return {
    verifiedDomain,results,completedAt:new Date().toISOString(),
    safety:{authorizationAttested:true,dnsOwnershipVerified:true,methods:["GET","HEAD","OPTIONS"],requestBodiesSent:false,authenticationAttempted:false,redirectsFollowed:false,filesModified:false,codeExecuted:false},
    limitations:["Read-only endpoint observations only; GET endpoints must be safe and side-effect free.","No fuzzing, injection, authentication, crawling, exploit attempts or mutation methods.","HTTP status and headers are observations, not proof of vulnerability."]
  };
}

module.exports = { assessAuthorizedWebTarget, assessAuthorizedApiEndpoints, isPublicIPv4 };
