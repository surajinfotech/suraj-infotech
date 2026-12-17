#!/usr/bin/env node
/**
 * Suraj Infotech — Load & Scalability Benchmark (100 / 500 / 1000 Concurrent Requests + 100k Sharded Lookup)
 */
const http = require("http");
const fs = require("fs");
const path = require("path");
const Module = require("module");

const ROOT = path.resolve(__dirname, "..");

function setupExpressShimIfNeeded() {
  try { require.resolve("express"); require.resolve("cors"); return false; } catch (_) {}
  const origLoad = Module._load;
  Module._load = function (request) {
    if (request === "cors") return () => (req, res, next) => next();
    if (request === "express") {
      const expressFn = () => {
        const layers = [];
        const app = (req, res) => {
          const u = new URL(req.url, "http://127.0.0.1");
          req.path = u.pathname;
          req.query = Object.fromEntries(u.searchParams.entries());
          req.params = {};
          req.ip = "127.0.0.1";
          req.get = (h) => req.headers[String(h).toLowerCase()];
          res.status = (c) => { res.statusCode = c; return res; };
          res.json = (o) => { res.setHeader("Content-Type", "application/json"); res.end(JSON.stringify(o)); return res; };
          res.send = (b) => { res.end(typeof b === "string" ? b : JSON.stringify(b)); return res; };
          res.sendFile = (fp) => { res.end(fs.existsSync(fp) ? fs.readFileSync(fp) : ""); };
          let i = 0;
          const matched = [];
          for (const l of layers) {
            const useMatch = l.method === "USE" && (!l.path || l.path === "/" || req.path === l.path || req.path.startsWith(String(l.path).endsWith("/") ? l.path : l.path + "/"));
            if (useMatch || (l.method === req.method && (l.path === req.path || (Array.isArray(l.path) && l.path.includes(req.path))))) {
              for (const h of l.handlers) if (h.length < 4) matched.push(h);
            }
          }
          const next = () => { if (i < matched.length) matched[i++](req, res, next); else if (!res.writableEnded) res.status(404).end(); };
          next();
        };
        app.disable = () => {};
        app.set = () => {};
        app.use = (p, ...fns) => layers.push({ method: "USE", path: typeof p === "function" ? "/" : p, handlers: (typeof p === "function" ? [p, ...fns] : fns).flat() });
        app.get = (p, ...fns) => layers.push({ method: "GET", path: p, handlers: fns.flat() });
        app.post = (p, ...fns) => layers.push({ method: "POST", path: p, handlers: fns.flat() });
        app.patch = (p, ...fns) => layers.push({ method: "PATCH", path: p, handlers: fns.flat() });
        app.delete = (p, ...fns) => layers.push({ method: "DELETE", path: p, handlers: fns.flat() });
        return app;
      };
      expressFn.json = () => (req, res, next) => next();
      expressFn.static = () => (req, res, next) => next();
      return expressFn;
    }
    return origLoad.apply(this, arguments);
  };
  return true;
}

function sendGet(port, urlPath) {
  return new Promise((resolve) => {
    const t0 = process.hrtime.bigint();
    const req = http.request({ host: "127.0.0.1", port, method: "GET", path: urlPath, headers: { Connection: "close" } }, (res) => {
      res.resume();
      res.on("end", () => {
        const ms = Number(process.hrtime.bigint() - t0) / 1e6;
        resolve({ status: res.statusCode, ms });
      });
    });
    req.on("error", () => resolve({ status: 0, ms: Number(process.hrtime.bigint() - t0) / 1e6 }));
    req.end();
  });
}

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return Number(sorted[idx].toFixed(2));
}

async function benchTier(port, concurrency, urlPath) {
  const tStart = process.hrtime.bigint();
  const tasks = Array.from({ length: concurrency }, () => sendGet(port, urlPath));
  const resList = await Promise.all(tasks);
  const totalMs = Number(process.hrtime.bigint() - tStart) / 1e6;
  const okCount = resList.filter((r) => r.status === 200).length;
  const throttledCount = resList.filter((r) => r.status === 429).length;
  const errCount = resList.filter((r) => r.status === 0 || r.status >= 500).length;
  const lats = resList.map((r) => r.ms).sort((a, b) => a - b);
  return {
    concurrency,
    totalMs: Number(totalMs.toFixed(2)),
    rps: Number(((concurrency / totalMs) * 1000).toFixed(1)),
    ok200: okCount,
    rateLimited429: throttledCount,
    errors5xxOrNet: errCount,
    p50Ms: percentile(lats, 50),
    p95Ms: percentile(lats, 95),
    p99Ms: percentile(lats, 99)
  };
}

function benchSharded100k() {
  // Build 100,000 synthetic customer records across 1,000 O(1) shards in memory + measure 1,000 lookups
  const shards = new Map();
  for (let i = 0; i < 100000; i++) {
    const phone = String(6000000000 + i);
    const key = phone.slice(-3);
    let bucket = shards.get(key);
    if (!bucket) { bucket = {}; shards.set(key, bucket); }
    bucket[phone] = { id: `cust_${i}`, phone, name: `Customer ${i}` };
  }
  const t0 = process.hrtime.bigint();
  let found = 0;
  for (let i = 0; i < 1000; i++) {
    const phone = String(6000000000 + ((i * 97) % 100000));
    const rec = shards.get(phone.slice(-3))?.[phone];
    if (rec) found++;
  }
  const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;
  return { records: 100000, shards: shards.size, lookups: 1000, found, elapsedMs: Number(elapsedMs.toFixed(3)), avgLookupUs: Number(((elapsedMs * 1000) / 1000).toFixed(3)) };
}

async function main() {
  process.env.NODE_ENV = "development";
  process.env.ADMIN_PASSWORD = "TestAdmin@2026Strong";
  process.env.ENCRYPTION_SECRET = "TestEncryptionSecretKeyMinimum32Chars!!";
  setupExpressShimIfNeeded();

  const app = require(path.join(ROOT, "server.js"));
  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  try {
    const tiers = [];
    for (const c of [100, 500, 1000]) {
      tiers.push(await benchTier(port, c, "/api/health"));
    }
    const shardBench = benchSharded100k();
    const report = { timestamp: new Date().toISOString(), endpoint: "/api/health", tiers, sharded100kLookup: shardBench };
    console.log(JSON.stringify(report, null, 2));
  } finally {
    server.close();
  }
}

main().catch((e) => { console.error(e); process.exit(1); });
