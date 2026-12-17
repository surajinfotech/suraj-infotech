#!/usr/bin/env node
/**
 * Suraj Infotech — Document 5-Admin-Download Auto-Shred & 30-Day Receipt Lifecycle Tests
 */
const assert = require("assert");
const fs = require("fs");
const path = require("path");
const http = require("http");
const crypto = require("crypto");
const Module = require("module");

const ROOT = path.join(__dirname, "..");

function setupExpressShim() {
  try {
    require.resolve("express");
    require.resolve("cors");
    return;
  } catch (_) {}

  const origLoad = Module._load;
  Module._load = function (request) {
    if (request === "cors") {
      return () => (req, res, next) => next();
    }
    if (request === "express") {
      const expressFn = () => {
        const layers = [];
        function addLayer(method, p, handlers) {
          layers.push({ method, path: p, handlers: handlers.flat() });
        }
        const app = (req, res) => {
          const u = new URL(req.url, "http://127.0.0.1");
          req.path = u.pathname;
          req.query = Object.fromEntries(u.searchParams.entries());
          req.params = {};
          req.ip = req.socket?.remoteAddress || "127.0.0.1";
          req.get = (h) => req.headers[String(h).toLowerCase()];
          res.status = (code) => { res.statusCode = code; return res; };
          res.json = (obj) => {
            if (!res.getHeader("Content-Type")) res.setHeader("Content-Type", "application/json; charset=utf-8");
            res.end(JSON.stringify(obj));
            return res;
          };
          res.send = (body) => {
            if (Buffer.isBuffer(body)) return res.end(body);
            if (typeof body === "object") return res.json(body);
            res.end(String(body ?? ""));
            return res;
          };
          res.sendFile = (fp) => {
            if (!fs.existsSync(fp)) return res.status(404).send("Not found");
            res.end(fs.readFileSync(fp));
          };

          let idx = 0;
          const matchRoute = (layer) => {
            if (layer.method !== "USE" && layer.method !== req.method) return false;
            if (!layer.path) return true;
            const patterns = Array.isArray(layer.path) ? layer.path : [layer.path];
            for (const pat of patterns) {
              if (layer.method === "USE") {
                if (pat === "/" || req.path === pat || req.path.startsWith(pat.endsWith("/") ? pat : pat + "/")) return true;
              } else if (typeof pat === "string") {
                if (!pat.includes(":")) {
                  if (pat === req.path) return true;
                } else {
                  const pParts = pat.split("/");
                  const rParts = req.path.split("/");
                  if (pParts.length === rParts.length) {
                    const params = {};
                    let ok = true;
                    for (let i = 0; i < pParts.length; i++) {
                      if (pParts[i].startsWith(":")) params[pParts[i].slice(1)] = decodeURIComponent(rParts[i]);
                      else if (pParts[i] !== rParts[i]) { ok = false; break; }
                    }
                    if (ok) { req.params = params; return true; }
                  }
                }
              }
            }
            return false;
          };

          const next = (err) => {
            while (idx < layers.length) {
              const layer = layers[idx++];
              if (!matchRoute(layer)) continue;
              let hIdx = 0;
              const runH = (e) => {
                if (e) err = e;
                while (hIdx < layer.handlers.length) {
                  const fn = layer.handlers[hIdx++];
                  if (err && fn.length < 4) continue;
                  if (!err && fn.length === 4) continue;
                  try {
                    if (err) fn(err, req, res, runH);
                    else fn(req, res, runH);
                  } catch (ex) {
                    err = ex;
                    runH(ex);
                  }
                  return;
                }
                next(err);
              };
              runH();
              return;
            }
            if (!res.writableEnded) res.status(err ? 500 : 404).end();
          };
          next();
        };
        app.disable = () => {};
        app.set = () => {};
        app.listen = (port, host, cb) => http.createServer(app).listen(port, host, cb);
        app.use = (...args) => {
          if (typeof args[0] === "string" || Array.isArray(args[0])) addLayer("USE", args[0], args.slice(1));
          else addLayer("USE", null, args);
        };
        for (const m of ["get", "post", "patch", "delete", "put"]) {
          app[m] = (p, ...h) => addLayer(m.toUpperCase(), p, h);
        }
        return app;
      };
      expressFn.json = () => (req, res, next) => {
        if (req.body !== undefined) return next();
        const chunks = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          const raw = Buffer.concat(chunks).toString("utf8");
          if (!raw) { req.body = {}; return next(); }
          try { req.body = JSON.parse(raw); next(); } catch (e) { e.type = "entity.parse.failed"; next(e); }
        });
      };
      expressFn.static = () => (req, res, next) => next();
      return expressFn;
    }
    return origLoad.apply(this, arguments);
  };
}

function solveCaptcha(q) {
  const m = q.match(/(\d+)\s*\+\s*(\d+)/);
  return String(Number(m[1]) + Number(m[2]));
}

function generateTotp(secretBase32) {
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of secretBase32.toUpperCase().replace(/=+$/, "")) {
    const idx = alpha.indexOf(ch);
    if (idx >= 0) bits += idx.toString(2).padStart(5, "0");
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  const key = Buffer.from(bytes);
  const step = Math.floor(Date.now() / 30000);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(step));
  const hmac = crypto.createHmac("sha1", key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac[offset] & 0x7f) << 24) | ((hmac[offset + 1] & 0xff) << 16) | ((hmac[offset + 2] & 0xff) << 8) | (hmac[offset + 3] & 0xff);
  return String(code % 1000000).padStart(6, "0");
}

function httpReq(port, method, urlPath, { headers = {}, body = null, rawBinary = false } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body !== null && typeof body !== "string" && !Buffer.isBuffer(body) ? JSON.stringify(body) : body;
    const reqHeaders = { Connection: "close", "User-Agent": "LifecycleTestUA/1.0", ...headers };
    if (payload && !reqHeaders["Content-Type"]) reqHeaders["Content-Type"] = "application/json";
    if (payload) reqHeaders["Content-Length"] = Buffer.byteLength(payload);
    const req = http.request({ hostname: "127.0.0.1", port, path: urlPath, method, headers: reqHeaders }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const raw = Buffer.concat(chunks);
        let json = null;
        if (!rawBinary) {
          try { json = JSON.parse(raw.toString("utf8")); } catch (_) {}
        }
        resolve({ status: res.statusCode, headers: res.headers, raw, json });
      });
    });
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function startTestServer(extraEnv = {}) {
  const dataDir = path.join(ROOT, "data");
  const shardsDir = path.join(dataDir, "customers_shards");
  const vaultDir = path.join(ROOT, "private_uploads");
  for (const f of ["login-attempts.json", "customer-attempts.json", "inquiry-attempts.json", "sessions.json", "rate-limits.json", "inquiries.json", "complaints.json", "documents.json", "shop-products.json", "audit-log.json"]) {
    const p = path.join(dataDir, f);
    if (fs.existsSync(p)) fs.unlinkSync(p);
  }
  if (fs.existsSync(shardsDir)) fs.rmSync(shardsDir, { recursive: true, force: true });
  if (fs.existsSync(vaultDir)) {
    for (const f of fs.readdirSync(vaultDir)) {
      if (f.endsWith(".enc")) fs.unlinkSync(path.join(vaultDir, f));
    }
  }

  setupExpressShim();
  delete require.cache[require.resolve("../server")];
  process.env.NODE_ENV = "development";
  process.env.DATABASE_URL = "";
  process.env.ADMIN_PASSWORD = "LifecycleTestAdmin@2026";
  process.env.ADMIN_TOTP_SECRET = "JBSWY3DPEHPK3PXP";
  process.env.ENCRYPTION_SECRET = "LifecycleVaultKeySecret_MustBe32Chars!!";
  process.env.ALLOW_NO_AV_SCAN = "1";
  for (const [k, v] of Object.entries(extraEnv)) process.env[k] = String(v);

  const app = require("../server");
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  return { server, port: server.address().port, dataDir, shardsDir, vaultDir };
}

function cleanupTestEnv(envObj) {
  const { server, dataDir, shardsDir, vaultDir } = envObj;
  server.close();
  for (const f of ["login-attempts.json", "customer-attempts.json", "inquiry-attempts.json", "sessions.json", "rate-limits.json", "inquiries.json", "complaints.json", "documents.json", "shop-products.json", "audit-log.json"]) {
    const p = path.join(dataDir, f);
    if (fs.existsSync(p)) fs.unlinkSync(p);
  }
  if (fs.existsSync(shardsDir)) fs.rmSync(shardsDir, { recursive: true, force: true });
  if (fs.existsSync(vaultDir)) {
    for (const f of fs.readdirSync(vaultDir)) {
      if (f.endsWith(".enc")) fs.unlinkSync(path.join(vaultDir, f));
    }
  }
}

async function run() {
  console.log("=== Running Document & Receipt Lifecycle Tests ===");
  const cleanPdf = Buffer.from("%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n%%EOF\n", "utf8");

  // Part A: 10s debounce check
  const envA = await startTestServer({ DOC_ADMIN_DEBOUNCE_MS: "10000", DOC_ADMIN_MAX_DOWNLOADS: "5" });
  try {
    const capAdm = await httpReq(envA.port, "GET", "/api/captcha");
    const admLog = await httpReq(envA.port, "POST", "/api/admin/login", {
      body: {
        password: process.env.ADMIN_PASSWORD,
        totpCode: generateTotp(process.env.ADMIN_TOTP_SECRET),
        captchaId: capAdm.json.id,
        captchaAnswer: solveCaptcha(capAdm.json.question)
      }
    });
    assert.strictEqual(admLog.status, 200);
    const ownerTok = admLog.json.token;

    const capCust = await httpReq(envA.port, "GET", "/api/captcha");
    const regCust = await httpReq(envA.port, "POST", "/api/customer/register", {
      body: {
        name: "Lifecycle User",
        phone: "9855555555",
        password: "LifecycleUser@2026",
        captchaId: capCust.json.id,
        captchaAnswer: solveCaptcha(capCust.json.question),
        consent: true
      }
    });
    assert.strictEqual(regCust.status, 201);
    const custTok = regCust.json.token;

    const up = await httpReq(envA.port, "POST", "/api/customer/documents", {
      headers: { Authorization: `Bearer ${custTok}` },
      body: { filename: "aadhaar.pdf", base64Data: "data:application/pdf;base64," + cleanPdf.toString("base64") }
    });
    assert.strictEqual(up.status, 201);
    const docId = up.json.data.id;

    // Customer download does NOT increment Admin count
    const custDl = await httpReq(envA.port, "GET", `/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${custTok}` },
      rawBinary: true
    });
    assert.strictEqual(custDl.status, 200);
    const listAfterCust = await httpReq(envA.port, "GET", "/api/customer/documents", {
      headers: { Authorization: `Bearer ${custTok}` }
    });
    assert.strictEqual(listAfterCust.json.data[0].adminDownloadCount, 0, "Customer download must not consume Admin count");

    // Admin 1st & immediate 2nd download within 10s debounce -> count stays 1
    const admDl1 = await httpReq(envA.port, "GET", `/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${ownerTok}` },
      rawBinary: true
    });
    assert.strictEqual(admDl1.status, 200);
    assert.strictEqual(admDl1.headers["x-admin-downloads-count"], "1");
    assert.strictEqual(admDl1.headers["x-admin-downloads-remaining"], "4");

    const admDl2 = await httpReq(envA.port, "GET", `/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${ownerTok}` },
      rawBinary: true
    });
    assert.strictEqual(admDl2.status, 200);
    assert.strictEqual(admDl2.headers["x-admin-downloads-count"], "1", "Rapid retry within 10s must be debounced");
    console.log("  [PASS] 01. Customer download does not consume Admin count & 10s debounce prevents double-counting");
  } finally {
    cleanupTestEnv(envA);
  }

  // Part B: 5th Admin download auto-shreds & 30-day receipt lifecycle
  const envB = await startTestServer({ DOC_ADMIN_DEBOUNCE_MS: "0", DOC_ADMIN_MAX_DOWNLOADS: "5", RECEIPT_RETENTION_DAYS: "30" });
  try {
    const capAdm = await httpReq(envB.port, "GET", "/api/captcha");
    const admLog = await httpReq(envB.port, "POST", "/api/admin/login", {
      body: {
        password: process.env.ADMIN_PASSWORD,
        totpCode: generateTotp(process.env.ADMIN_TOTP_SECRET),
        captchaId: capAdm.json.id,
        captchaAnswer: solveCaptcha(capAdm.json.question)
      }
    });
    const ownerTok = admLog.json.token;

    const capCust = await httpReq(envB.port, "GET", "/api/captcha");
    const regCust = await httpReq(envB.port, "POST", "/api/customer/register", {
      body: {
        name: "Shred User",
        phone: "9866666666",
        password: "ShredUser@2026",
        captchaId: capCust.json.id,
        captchaAnswer: solveCaptcha(capCust.json.question),
        consent: true
      }
    });
    const custTok = regCust.json.token;

    const up = await httpReq(envB.port, "POST", "/api/customer/documents", {
      headers: { Authorization: `Bearer ${custTok}` },
      body: { filename: "pan_card.pdf", base64Data: "data:application/pdf;base64," + cleanPdf.toString("base64") }
    });
    assert.strictEqual(up.status, 201);
    const docId = up.json.data.id;

    for (let i = 1; i <= 4; i++) {
      const r = await httpReq(envB.port, "GET", `/api/documents/${docId}/download`, {
        headers: { Authorization: `Bearer ${ownerTok}` },
        rawBinary: true
      });
      assert.strictEqual(r.status, 200);
      assert.strictEqual(r.headers["x-admin-downloads-count"], String(i));
      assert.strictEqual(r.headers["x-admin-downloads-remaining"], String(5 - i));
      assert.strictEqual(r.headers["x-admin-download-deleted"], "0");
    }

    // 5th download returns 200 OK with decrypted bytes AND shreds the file
    const r5 = await httpReq(envB.port, "GET", `/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${ownerTok}` },
      rawBinary: true
    });
    assert.strictEqual(r5.status, 200);
    assert(r5.raw.equals(cleanPdf), "5th Admin download must still deliver decrypted PDF");
    assert.strictEqual(r5.headers["x-admin-downloads-count"], "5");
    assert.strictEqual(r5.headers["x-admin-downloads-remaining"], "0");
    assert.strictEqual(r5.headers["x-admin-download-deleted"], "1");
    assert.strictEqual(fs.readdirSync(envB.vaultDir).filter((f) => f.endsWith(".enc")).length, 0, "Vault file must be shredded after 5th Admin download");

    // 6th download must return 404
    const r6 = await httpReq(envB.port, "GET", `/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${ownerTok}` }
    });
    assert.strictEqual(r6.status, 404);

    // Audit log contains AUTO_SHRED_5_ADMIN_DOWNLOADS
    const logs = JSON.parse(fs.readFileSync(path.join(envB.dataDir, "audit-log.json"), "utf8"));
    assert(logs.some((l) => l.action === "AUTO_SHRED_5_ADMIN_DOWNLOADS"), "Audit log must record AUTO_SHRED_5_ADMIN_DOWNLOADS");
    console.log("  [PASS] 02. 5th Admin download delivers file and permanently shreds vault copy + DB record");

    // Receipt 30-day lifecycle (does NOT delete after 5 customer downloads; expires after 30 days)
    const recUp = await httpReq(envB.port, "POST", "/api/admin/receipts", {
      headers: { Authorization: `Bearer ${ownerTok}` },
      body: { phone: "9866666666", title: "RTPS Slip", filename: "rtps.pdf", base64Data: "data:application/pdf;base64," + cleanPdf.toString("base64") }
    });
    assert.strictEqual(recUp.status, 201);
    const recId = recUp.json.data.id;
    assert(recUp.json.data.expiresAt, "Receipt must include expiresAt");

    for (let i = 1; i <= 5; i++) {
      const cDl = await httpReq(envB.port, "GET", `/api/documents/${recId}/download`, {
        headers: { Authorization: `Bearer ${custTok}` },
        rawBinary: true
      });
      assert.strictEqual(cDl.status, 200, `Receipt download #${i} should succeed within 30 days`);
    }

    // Backdate receipt expiry past 30 days
    const docsPath = path.join(envB.dataDir, "documents.json");
    const docsArr = JSON.parse(fs.readFileSync(docsPath, "utf8"));
    const recRow = docsArr.find((d) => d.id === recId);
    recRow.createdAt = new Date(Date.now() - 31 * 86400000).toISOString();
    recRow.expiresAt = new Date(Date.now() - 1000).toISOString();
    fs.writeFileSync(docsPath, JSON.stringify(docsArr, null, 2));

    const custRecList = await httpReq(envB.port, "GET", "/api/customer/receipts", {
      headers: { Authorization: `Bearer ${custTok}` }
    });
    assert.strictEqual(custRecList.json.data.length, 0, "Expired receipt must not appear in customer list");

    const expiredDl = await httpReq(envB.port, "GET", `/api/documents/${recId}/download`, {
      headers: { Authorization: `Bearer ${custTok}` }
    });
    assert.strictEqual(expiredDl.status, 404, "Expired receipt must return 404 and auto-delete");
    assert.strictEqual(fs.readdirSync(envB.vaultDir).filter((f) => f.endsWith(".enc")).length, 0, "Expired receipt vault file must be deleted");
    console.log("  [PASS] 03. Customer receipt survives 5+ downloads and auto-deletes after 30 days");

    console.log("\nALL 3/3 DOCUMENT & RECEIPT LIFECYCLE TESTS PASSED!");
  } finally {
    cleanupTestEnv(envB);
  }
}

run().catch((err) => {
  console.error("DOC LIFECYCLE TEST FAILED:", err);
  process.exit(1);
});
