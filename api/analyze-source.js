"use strict";

const { analyzeSource } = require("../lib/scanner");
const MAX_SOURCE_BYTES = 128 * 1024;
const MAX_LINES = 3000;
const WINDOW_MS = 60 * 1000;
const MAX_REQUESTS_PER_WINDOW = 12;
const MAX_TRACKED_CLIENTS = 5000;
const requests = new Map();

function secureHeaders(res) {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
}
function clientKey(req) {
  const forwarded = req.headers["x-forwarded-for"];
  const ip = typeof forwarded === "string" ? forwarded.split(",")[0].trim() : "unknown";
  return ip.slice(0, 80) || "unknown";
}
function isRateLimited(key) {
  const now = Date.now();
  const entry = requests.get(key);
  if (!entry || now - entry.startedAt >= WINDOW_MS) {
    if (requests.size >= MAX_TRACKED_CLIENTS) {
      for (const [client, value] of requests) {
        if (now - value.startedAt >= WINDOW_MS) requests.delete(client);
        if (requests.size < MAX_TRACKED_CLIENTS) break;
      }
      if (requests.size >= MAX_TRACKED_CLIENTS) requests.delete(requests.keys().next().value);
    }
    requests.set(key, { startedAt:now, count:1 });
    return false;
  }
  entry.count += 1;
  return entry.count > MAX_REQUESTS_PER_WINDOW;
}

module.exports = function handler(req, res) {
  secureHeaders(res);
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ ok:false, error:"Method not allowed" });
  }
  const declaredLength = Number(req.headers["content-length"] || 0);
  if (Number.isFinite(declaredLength) && declaredLength > MAX_SOURCE_BYTES + 2048) {
    return res.status(413).json({ ok:false, error:"Request exceeds the 128 KB limit." });
  }
  if (req.headers["content-type"] && !req.headers["content-type"].toLowerCase().includes("application/json")) {
    return res.status(415).json({ ok:false, error:"Content-Type must be application/json." });
  }
  if (isRateLimited(clientKey(req))) {
    res.setHeader("Retry-After", "60");
    return res.status(429).json({ ok:false, error:"Rate limit exceeded. Try again in one minute." });
  }
  const body = req.body;
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return res.status(400).json({ ok:false, error:"Send JSON with source and optional filename." });
  }
  const source = body.source;
  if (typeof source !== "string" || source.length === 0) {
    return res.status(400).json({ ok:false, error:"source must be a non-empty string." });
  }
  if (Buffer.byteLength(source, "utf8") > MAX_SOURCE_BYTES) {
    return res.status(413).json({ ok:false, error:"Source exceeds the 128 KB request limit." });
  }
  if (source.split(/\r?\n/).length > MAX_LINES) {
    return res.status(413).json({ ok:false, error:"Source exceeds the 3000 line limit." });
  }
  const filename = typeof body.filename === "string"
    ? body.filename.replace(/[^\w.\-/]/g, "_").slice(0, 120) || "source.txt"
    : "source.txt";
  try {
    return res.status(200).json({ ok:true, report:analyzeSource(source, filename) });
  } catch (_error) {
    return res.status(500).json({ ok:false, error:"Analysis failed." });
  }
};
