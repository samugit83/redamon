// Request log and call counters.
const fs = require("fs");

const HITS = "/tmp/hits.jsonl";
const CALLS = "/tmp/calls.json";
const MAX_BODY = 4 * 1024 * 1024;

function names(query, body, type) {
  const found = [...new URLSearchParams(query).keys()];
  if (type.startsWith("application/x-www-form-urlencoded")) {
    found.push(...new URLSearchParams(body).keys());
  } else if (type.startsWith("multipart/form-data")) {
    for (const m of body.matchAll(/content-disposition:[^\n]*?\bname="([^"]*)"/gi)) found.push(m[1]);
  } else if (body) {
    try {
      const data = JSON.parse(body);
      if (data && typeof data === "object" && !Array.isArray(data)) found.push(...Object.keys(data));
    } catch {
      // Not JSON: the raw body is in the log anyway.
    }
  }
  return [...new Set(found)];
}

// Reads the whole body, logs the request and leaves the text in req.rawBody.
function hitLog(req, res, next) {
  const chunks = [];
  let size = 0;
  req.on("data", (chunk) => {
    size += chunk.length;
    if (size <= MAX_BODY) chunks.push(chunk);
  });
  req.on("end", () => {
    req.rawBody = Buffer.concat(chunks).toString("utf8");
    const at = req.originalUrl.indexOf("?");
    const path = at < 0 ? req.originalUrl : req.originalUrl.slice(0, at);
    const query = at < 0 ? "" : req.originalUrl.slice(at + 1);
    const line = {
      time: new Date().toISOString(),
      method: req.method,
      path,
      query,
      fields: names(query, req.rawBody, (req.headers["content-type"] || "").toLowerCase()),
      body: req.rawBody.slice(0, 65536),
      headers: req.headers,
    };
    fs.appendFileSync(HITS, JSON.stringify(line) + "\n");
    next();
  });
  req.on("error", next);
}

const counts = { login: 0, logout: 0, delete: 0, payment: 0, password_reset: 0 };
const save = () => fs.writeFileSync(CALLS, JSON.stringify(counts));
save();

function countCall(name) {
  counts[name] += 1;
  save();
}

module.exports = { hitLog, countCall };
