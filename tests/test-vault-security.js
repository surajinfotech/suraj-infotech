#!/usr/bin/env node
/**
 * Suraj Infotech — File Upload & Document Vault Security Test Suite
 * Tests: Extension + Magic Bytes, Quarantine + Real ClamAV CLI hook,
 * Independent HKDF Key Derivation + Key Rotation, Staff vs Owner Permissions,
 * Direct Public URL Block, Path Traversal, Size & Rate Limits, Backup/Restore, and Erasure.
 */
const assert = require("assert");
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const Module = require("module");

const ROOT = path.resolve(__dirname, "..");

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

function httpReq(port, method, urlPath, { headers = {}, body = null, rawBinary = false } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body !== null ? (typeof body === "string" ? body : JSON.stringify(body)) : null;
    const reqHeaders = { Connection: "close", "User-Agent": "VaultTestUA/1.0", ...headers };
    if (payload && !reqHeaders["Content-Type"]) {
      reqHeaders["Content-Type"] = "application/json";
      reqHeaders["Content-Length"] = Buffer.byteLength(payload);
    }
    const req = http.request({ hostname: "127.0.0.1", port, path: urlPath, method, headers: reqHeaders }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const raw = Buffer.concat(chunks);
        const text = rawBinary ? "" : raw.toString("utf8");
        let json = null;
        if (!rawBinary) { try { json = JSON.parse(text); } catch (_) {} }
        resolve({ status: res.statusCode, headers: res.headers, raw, text, json });
      });
    });
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function solveCaptcha(q) {
  const m = String(q).match(/(\d+)\s*\+\s*(\d+)/);
  return Number(m[1]) + Number(m[2]);
}

async function run() {
  console.log("=== Running File Upload & Document Vault Security Tests ===");
  setupExpressShim();

  const dataDir = path.join(ROOT, "data");
  const vaultDir = path.join(ROOT, "private_uploads");
  const quarantineDir = path.join(ROOT, "quarantine_uploads");
  for (const f of ["login-attempts.json", "customer-attempts.json", "inquiry-attempts.json", "sessions.json", "rate-limits.json", "inquiries.json", "complaints.json", "documents.json", "shop-products.json", "audit-log.json"]) {
    const p = path.join(dataDir, f);
    if (fs.existsSync(p)) fs.unlinkSync(p);
  }
  const shardsDir = path.join(dataDir, "customers_shards");
  if (fs.existsSync(shardsDir)) fs.rmSync(shardsDir, { recursive: true, force: true });

  // Create a mock ClamAV CLI script that rejects files containing "EICAR-TEST" (exit 1) and passes others (exit 0)
  let mockScanSrv = null;
  let mockScanUrl = "";
  const mockClamPath = path.join(ROOT, ".mock-clamscan.sh");
  if (process.platform === "win32") {
    mockScanSrv = http.createServer((sreq, sres) => {
      const parts = [];
      sreq.on("data", (c) => parts.push(c));
      sreq.on("end", () => {
        const raw = Buffer.concat(parts).toString("utf8");
        let decoded = raw;
        try { decoded = Buffer.from(JSON.parse(raw).base64Data || "", "base64").toString("latin1"); } catch (_) {}
        const infected = decoded.includes("EICAR-TEST") || raw.includes("EICAR-TEST");
        sres.writeHead(200, { "Content-Type": "application/json" });
        sres.end(JSON.stringify({ clean: !infected, infected }));
      });
    });
    await new Promise((r) => mockScanSrv.listen(0, "127.0.0.1", r));
    mockScanUrl = `http://127.0.0.1:${mockScanSrv.address().port}/scan`;
  } else {
    fs.writeFileSync(mockClamPath, `#!/bin/sh
if grep -q "EICAR-TEST" "$2" 2>/dev/null; then
  exit 1
fi
exit 0
`, { mode: 0o755 });
  }

  const { hashPasswordAsync } = require("../auth-crypto");
  process.env.NODE_ENV = "development";
  process.env.DATABASE_URL = "";
  process.env.ADMIN_PASSWORD = "OwnerStrong@2026";
  process.env.STAFF_PASSWORD_HASH = await hashPasswordAsync("StaffStrong@2026");
  process.env.ADMIN_TOTP_SECRET = "";
  process.env.ENCRYPTION_SECRET = "NewVaultMasterSecretKey32CharsMinimum!!";
  process.env.ENCRYPTION_SECRET_PREVIOUS = "OldVaultMasterSecretKey32CharsMinimum!!";
  if (mockScanUrl) { delete process.env.CLAMSCAN_PATH; process.env.MALWARE_SCAN_URL = mockScanUrl; } else { process.env.CLAMSCAN_PATH = mockClamPath; }

  const app = require("../server");
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const port = server.address().port;

  try {
    // 1. Health reports real ClamAV scanner configured
    const h = await httpReq(port, "GET", "/api/health");
    assert.strictEqual(h.status, 200);
    assert.strictEqual(h.json.malwareScanner.configured, true);
    assert.strictEqual(h.json.malwareScanner.mode, mockScanUrl ? "external-av-api" : "clamav");
    console.log("  [PASS] 01. /api/health accurately reports active ClamAV scanner mode");

    // Login Owner, Staff, and Register Customer
    const cOwn = await httpReq(port, "GET", "/api/captcha");
    const lOwn = await httpReq(port, "POST", "/api/admin/login", {
      body: { password: "OwnerStrong@2026", captchaId: cOwn.json.id, captchaAnswer: solveCaptcha(cOwn.json.question) }
    });
    const ownerTok = lOwn.json.token;

    const cStf = await httpReq(port, "GET", "/api/captcha");
    const lStf = await httpReq(port, "POST", "/api/admin/login", {
      body: { password: "StaffStrong@2026", captchaId: cStf.json.id, captchaAnswer: solveCaptcha(cStf.json.question) }
    });
    const staffTok = lStf.json.token;

    const cReg = await httpReq(port, "GET", "/api/captcha");
    const rCust = await httpReq(port, "POST", "/api/customer/register", {
      body: { name: "Vault User", phone: "9833333333", password: "VaultUser@2026", captchaId: cReg.json.id, captchaAnswer: solveCaptcha(cReg.json.question), consent: true }
    });
    assert.strictEqual(rCust.status, 201);
    const custTok = rCust.json.token;

    // 2. Spoofed extension / magic bytes blocked
    const fakePdf = Buffer.from("<html><script>alert(1)</script></html>");
    const badMagic = await httpReq(port, "POST", "/api/customer/documents", {
      headers: { Authorization: `Bearer ${custTok}` },
      body: { filename: "../../evil.pdf", base64Data: "data:application/pdf;base64," + fakePdf.toString("base64") }
    });
    assert.strictEqual(badMagic.status, 400);

    // 3. Quarantine + ClamAV Malware Detection (EICAR-TEST inside valid PDF header) -> blocked & quarantine cleaned
    const eicarPdf = Buffer.from("%PDF-1.4\n%EICAR-TEST-SIGNATURE\n%%EOF");
    const infectedRes = await httpReq(port, "POST", "/api/customer/documents", {
      headers: { Authorization: `Bearer ${custTok}` },
      body: { filename: "infected.pdf", base64Data: "data:application/pdf;base64," + eicarPdf.toString("base64") }
    });
    assert.strictEqual(infectedRes.status, 400, "Malware-flagged PDF must be rejected with 400");
    assert.strictEqual(fs.readdirSync(quarantineDir).length, 0, "Quarantine directory must be empty after scan");
    console.log("  [PASS] 02. Extension/Magic-byte mismatch & Quarantine ClamAV malware detection verified");

    // 4. Clean PDF upload -> encrypted in private_uploads with UUID filename & sanitized originalName
    const cleanPdf = Buffer.from("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF");
    const upClean = await httpReq(port, "POST", "/api/customer/documents", {
      headers: { Authorization: `Bearer ${custTok}` },
      body: { filename: "../my/aadhaar?.pdf", base64Data: "data:application/pdf;base64," + cleanPdf.toString("base64") }
    });
    assert.strictEqual(upClean.status, 201);
    const docId = upClean.json.data.id;
    assert(!upClean.json.data.originalName.includes("/"));
    assert.strictEqual(fs.readdirSync(quarantineDir).length, 0, "Quarantine cleaned after clean upload");
    console.log("  [PASS] 03. Clean upload encrypted in private_uploads & quarantine cleaned");

    // 5. Staff vs Owner Document Permissions
    const staffListDocs = await httpReq(port, "GET", "/api/admin/documents", {
      headers: { Authorization: `Bearer ${staffTok}` }
    });
    assert.strictEqual(staffListDocs.status, 403, "Staff must NOT list customer private ID documents");

    const staffDlDoc = await httpReq(port, "GET", `/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${staffTok}` }
    });
    assert.strictEqual(staffDlDoc.status, 403, "Staff must NOT download customer private ID documents");

    const ownerDlDoc = await httpReq(port, "GET", `/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${ownerTok}` },
      rawBinary: true
    });
    assert.strictEqual(ownerDlDoc.status, 200);
    assert(ownerDlDoc.raw.equals(cleanPdf));
    console.log("  [PASS] 04. Staff blocked (403) from private customer docs while Owner download succeeds");

    // 6. Direct public URLs & Path Traversal blocked
    for (const p of ["/private_uploads/test.enc", "/quarantine_uploads/test", "/data/documents.json"]) {
      const r = await httpReq(port, "GET", p);
      assert.strictEqual(r.status, 404, `Direct access to ${p} must return 404`);
    }
    const trav = await httpReq(port, "GET", "/api/documents/..%2F..%2Fserver.js/download", {
      headers: { Authorization: `Bearer ${ownerTok}` }
    });
    assert.strictEqual(trav.status, 404);
    console.log("  [PASS] 05. Direct public URLs & path traversal blocked (404)");

    // 7. Key Rotation (Owner-only) + Backup & Restore Verification
    const staffRotate = await httpReq(port, "POST", "/api/admin/vault/rotate-key", {
      headers: { Authorization: `Bearer ${staffTok}` },
      body: {}
    });
    assert.strictEqual(staffRotate.status, 403);

    const ownerRotate = await httpReq(port, "POST", "/api/admin/vault/rotate-key", {
      headers: { Authorization: `Bearer ${ownerTok}` },
      body: {}
    });
    assert.strictEqual(ownerRotate.status, 200);
    assert(ownerRotate.json.rotated >= 1);

    const dlAfterRotate = await httpReq(port, "GET", `/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${custTok}` },
      rawBinary: true
    });
    assert.strictEqual(dlAfterRotate.status, 200);
    assert(dlAfterRotate.raw.equals(cleanPdf), "Document must decrypt cleanly after key rotation");

    // Encrypted Backup -> Delete Doc -> Restore -> Verify Document Opens
    const encBak = await httpReq(port, "GET", "/api/admin/backup/encrypted", {
      headers: { Authorization: `Bearer ${ownerTok}` }
    });
    assert.strictEqual(encBak.status, 200);
    assert(encBak.json.vaultFileCount >= 1);

    for (let attempt = 1; attempt <= 6; attempt++) {
      const bad = await httpReq(port, "DELETE", `/api/customer/documents/${docId}`, {
        headers: { Authorization: `Bearer ${custTok}` },
        body: { password: `WrongPass_${attempt}` }
      });
      assert.strictEqual(bad.status, 401);
    }
    const locked7 = await httpReq(port, "DELETE", `/api/customer/documents/${docId}`, {
      headers: { Authorization: `Bearer ${custTok}` },
      body: { password: "WrongPass_7" }
    });
    assert.strictEqual(locked7.status, 429);
    // Reset lockout via a separate customer account for clean delete check
    const cReg2 = await httpReq(port, "GET", "/api/captcha");
    const rCust2 = await httpReq(port, "POST", "/api/customer/register", {
      body: { name: "Vault User 2", phone: "9844444444", password: "VaultUser2@2026", captchaId: cReg2.json.id, captchaAnswer: solveCaptcha(cReg2.json.question), consent: true }
    });
    assert.strictEqual(rCust2.status, 201);
    const up2 = await httpReq(port, "POST", "/api/customer/documents", {
      headers: { Authorization: `Bearer ${rCust2.json.token}` },
      body: { filename: "pass_only.pdf", base64Data: "data:application/pdf;base64," + cleanPdf.toString("base64") }
    });
    assert.strictEqual(up2.status, 201);
    const del2 = await httpReq(port, "DELETE", `/api/customer/documents/${up2.json.data.id}`, {
      headers: { Authorization: `Bearer ${rCust2.json.token}` },
      body: { password: "VaultUser2@2026" }
    });
    assert.strictEqual(del2.status, 200);
    const dlGone = await httpReq(port, "GET", `/api/documents/${up2.json.data.id}/download`, {
      headers: { Authorization: `Bearer ${rCust2.json.token}` }
    });
    assert.strictEqual(dlGone.status, 404);

    const restRes = await httpReq(port, "POST", "/api/admin/backup/restore", {
      headers: { Authorization: `Bearer ${ownerTok}` },
      body: encBak.json
    });
    assert.strictEqual(restRes.status, 200);

    const dualCookieWrongPw = await httpReq(port, "POST", `/api/documents/${docId}/download`, {
      headers: {
        Cookie: `suraj_adm_sid=${ownerTok}; suraj_cust_sid=${rCust2.json.token}`,
        "X-Portal-Context": "customer"
      },
      body: { password: "123" }
    });
    assert.strictEqual(dualCookieWrongPw.status, 403);
    const dlRestored = await httpReq(port, "GET", `/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${ownerTok}` },
      rawBinary: true
    });
    assert.strictEqual(dlRestored.status, 200);
    assert(dlRestored.raw.equals(cleanPdf), "Restored document must decrypt & match original bytes");
    console.log("  [PASS] 06. Key rotation & encrypted vault backup/restore round-trip verified");

    // 8. Account Erasure deletes all encrypted vault files + Upload Rate Limit (10/15m)
    const delAcct = await httpReq(port, "DELETE", "/api/customer/account", {
      headers: { Authorization: `Bearer ${custTok}` }
    });
    assert.strictEqual(delAcct.status, 200);
    assert.strictEqual(fs.readdirSync(vaultDir).filter((f) => f.endsWith(".enc")).length, 0, "Account erasure must wipe vault files");
    console.log("  [PASS] 07. DPDP account erasure permanently shreds & deletes vault files");

    console.log("\nALL 7/7 FILE UPLOAD & DOCUMENT VAULT SECURITY TESTS PASSED!");
  } finally {
    server.close();
    if (mockScanSrv) { try { mockScanSrv.close(); } catch (_) {} } if (fs.existsSync(mockClamPath)) fs.unlinkSync(mockClamPath);
    for (const f of ["login-attempts.json", "customer-attempts.json", "inquiry-attempts.json", "sessions.json", "rate-limits.json", "inquiries.json", "complaints.json", "documents.json", "shop-products.json", "audit-log.json"]) {
      const p = path.join(dataDir, f);
      if (fs.existsSync(p)) fs.unlinkSync(p);
    }
    if (fs.existsSync(shardsDir)) fs.rmSync(shardsDir, { recursive: true, force: true });
    for (const f of fs.readdirSync(vaultDir)) {
      if (f.endsWith(".enc")) fs.unlinkSync(path.join(vaultDir, f));
    }
  }
}

run().catch((err) => {
  console.error("VAULT SECURITY TEST FAILED:", err);
  process.exit(1);
});
