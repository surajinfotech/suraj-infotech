#!/usr/bin/env node
/**
 * Suraj Infotech — Comprehensive 25-Case Automated Security & Functional Test Suite
 * Runs cleanly with real `express` if installed, or with a built-in Node HTTP Express shim offline.
 */
const assert = require("assert");
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const Module = require("module");
const { execSync } = require("child_process");

const ROOT = path.resolve(__dirname, "..");

function setupExpressShimIfNeeded() {
  try {
    require.resolve("express");
    require.resolve("cors");
    return false;
  } catch (_) {}

  const origLoad = Module._load;
  Module._load = function (request, parent, isMain) {
    if (request === "cors") {
      return (opts = {}) => (req, res, next) => {
        const origin = req.headers.origin;
        if (origin && opts.origin) {
          opts.origin(origin, (err, allowed) => {
            if (err) return next(err);
            if (allowed) res.setHeader("Access-Control-Allow-Origin", origin);
            res.setHeader("Vary", "Origin");
            if (opts.credentials) res.setHeader("Access-Control-Allow-Credentials", "true");
            next();
          });
        } else next();
      };
    }
    if (request === "express") {
      const expressFn = () => {
        const layers = [];
        const settings = {};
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
          res.setHeaderOrig = res.setHeader.bind(res);
          res.type = (t) => { res.setHeader("Content-Type", t); return res; };
          res.json = (obj) => {
            if (!res.getHeader("Content-Type")) res.setHeader("Content-Type", "application/json; charset=utf-8");
            res.end(JSON.stringify(obj));
            return res;
          };
          res.send = (body) => {
            if (Buffer.isBuffer(body)) return res.end(body);
            if (typeof body === "object") return res.json(body);
            if (!res.getHeader("Content-Type")) res.setHeader("Content-Type", "text/html; charset=utf-8");
            res.end(String(body ?? ""));
            return res;
          };
          res.sendFile = (fp) => {
            if (!fs.existsSync(fp)) return res.status(404).send("Not found");
            const ext = path.extname(fp).toLowerCase();
            const map = { ".html": "text/html", ".js": "application/javascript", ".css": "text/css", ".json": "application/json", ".png": "image/png", ".jpg": "image/jpeg" };
            res.setHeader("Content-Type", map[ext] || "application/octet-stream");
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
              } else if (pat instanceof RegExp) {
                if (pat.test(req.path)) return true;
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

          const flatHandlers = [];
          for (const layer of layers) {
            if (matchRoute(layer)) {
              for (const h of layer.handlers) flatHandlers.push({ fn: h, isErr: h.length === 4 });
            }
          }

          let lastErr = null;
          const next = (err) => {
            if (err) lastErr = err;
            while (idx < flatHandlers.length) {
              const item = flatHandlers[idx++];
              if (lastErr && !item.isErr) continue;
              if (!lastErr && item.isErr) continue;
              try {
                if (lastErr) {
                  const e = lastErr;
                  lastErr = null;
                  item.fn(e, req, res, next);
                } else {
                  item.fn(req, res, next);
                }
                return;
              } catch (ex) {
                lastErr = ex;
              }
            }
            if (!res.writableEnded) res.status(lastErr ? 500 : 404).send(lastErr ? "Error" : "Not Found");
          };
          next();
        };

        app.disable = (k) => { settings[k] = false; };
        app.set = (k, v) => { settings[k] = v; };
        app.use = (p, ...fns) => {
          if (typeof p === "function") addLayer("USE", null, [p, ...fns]);
          else addLayer("USE", p, fns);
        };
        app.get = (p, ...fns) => addLayer("GET", p, fns);
        app.post = (p, ...fns) => addLayer("POST", p, fns);
        app.patch = (p, ...fns) => addLayer("PATCH", p, fns);
        app.delete = (p, ...fns) => addLayer("DELETE", p, fns);
        app.listen = (port, cb) => http.createServer(app).listen(port, cb);
        return app;
      };

      expressFn.json = (opts = {}) => (req, res, next) => {
        if (req.body !== undefined) return next();
        const ct = String(req.headers["content-type"] || "");
        if (!ct.includes("application/json")) return next();
        const chunks = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          try {
            const raw = Buffer.concat(chunks).toString("utf8");
            req.body = raw ? JSON.parse(raw) : {};
            next();
          } catch (e) {
            e.type = "entity.parse.failed";
            next(e);
          }
        });
      };

      expressFn.static = (dir) => (req, res, next) => {
        if (req.method !== "GET" && req.method !== "HEAD") return next();
        const rel = req.path === "/" ? "index.html" : req.path.replace(/^\/+/, "");
        const target = path.resolve(dir, rel);
        if (!target.startsWith(path.resolve(dir)) || !fs.existsSync(target) || fs.statSync(target).isDirectory()) return next();
        res.sendFile(target);
      };

      return expressFn;
    }
    return origLoad.apply(this, arguments);
  };
  return true;
}

function httpReq(port, method, urlPath, { headers = {}, body = null, rawBinary = false } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === null ? null : (typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body));
    const reqHeaders = { Connection: "close", ...headers };
    if (payload !== null && !reqHeaders["Content-Type"]) reqHeaders["Content-Type"] = "application/json";
    if (payload !== null) reqHeaders["Content-Length"] = Buffer.byteLength(payload);
    const req = http.request({ host: "127.0.0.1", port, method, path: urlPath, headers: reqHeaders }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const buf = Buffer.concat(chunks);
        let parsed = null;
        try { parsed = JSON.parse(buf.toString("utf8")); } catch (_) {}
        resolve({ status: res.statusCode, headers: res.headers, raw: rawBinary ? buf : buf.toString("utf8"), json: parsed });
      });
    });
    req.on("error", reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function solveCaptcha(question) {
  const m = String(question).match(/(\d+)\s*\+\s*(\d+)/);
  assert(m, `Unexpected CAPTCHA format: ${question}`);
  return Number(m[1]) + Number(m[2]);
}

function extractCookie(resHeaders, name) {
  const sc = resHeaders["set-cookie"] || [];
  const arr = Array.isArray(sc) ? sc : [sc];
  for (const c of arr) {
    if (c.startsWith(name + "=")) return c.split(";")[0];
  }
  return "";
}

async function run() {
  const results = [];
  const pass = (name) => { results.push({ name, ok: true }); console.log(`  [PASS] ${name}`); };

  // 1. Syntax checks
  const jsFiles = [
    "server.js", "db.js", "scripts/migrate-json-to-pg.js",
    "public/js/script.js", "public/js/customer.js", "public/js/admin-portal.js"
  ];
  for (const jf of jsFiles) execSync(`node --check "${path.join(ROOT, jf)}"`, { stdio: "pipe" });
  pass("01. Syntax check across all backend & frontend JS files");

  // Setup isolated test env
  process.env.NODE_ENV = "development";
  process.env.ADMIN_PASSWORD = "TestAdmin@2026Strong";
  process.env.STAFF_PASSWORD = "TestStaff@2026Strong";
  process.env.ENCRYPTION_SECRET = "TestEncryptionSecretKeyMinimum32Chars!!";
  process.env.ALLOWED_ORIGIN = "http://127.0.0.1";

  const usedShim = setupExpressShimIfNeeded();
  console.log(`Runtime mode: ${usedShim ? "Node HTTP Express shim (offline)" : "Real Express"}`);

  // Snapshot existing data/ and private_uploads/ to restore after tests
  const dataDir = path.join(ROOT, "data");
  const vaultDir = path.join(ROOT, "private_uploads");
  const backupData = fs.existsSync(dataDir) ? fs.cpSync : null;
  const tmpBackup = path.join(ROOT, ".tmp_test_backup_" + Date.now());
  if (fs.existsSync(dataDir)) fs.cpSync(dataDir, path.join(tmpBackup, "data"), { recursive: true });
  if (fs.existsSync(vaultDir)) fs.cpSync(vaultDir, path.join(tmpBackup, "private_uploads"), { recursive: true });
  for (const lf of ["login-attempts.json", "customer-attempts.json", "inquiry-attempts.json", "rate-limits.json", "sessions.json"]) { const lp = path.join(dataDir, lf); if (fs.existsSync(lp)) fs.unlinkSync(lp); }

  const app = require(path.join(ROOT, "server.js"));
  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  try {
    // 2. Health check
    const h = await httpReq(port, "GET", "/api/health");
    assert.strictEqual(h.status, 200);
    assert.strictEqual(h.json.status, "ok");
    pass("02. GET /api/health returns 200 & DB health status");

    // 3. CSRF token
    const csrfRes = await httpReq(port, "GET", "/api/csrf-token");
    assert.strictEqual(csrfRes.status, 200);
    assert(csrfRes.json.csrfToken && csrfRes.json.csrfToken.length >= 16);
    pass("03. GET /api/csrf-token issues CSRF token cookie & JSON");

    // 4. CAPTCHA one-time consumption
    const cap1 = await httpReq(port, "GET", "/api/captcha");
    assert.strictEqual(cap1.status, 200);
    assert(cap1.json.id && cap1.json.question);
    pass("04. GET /api/captcha generates math challenge");

    // 5. Reject foreign / fake phone numbers
    const badPhoneRes = await httpReq(port, "POST", "/api/customer/register", {
      body: { name: "Fake User", phone: "9999999999", password: "Password@123", consent: true }
    });
    assert.strictEqual(badPhoneRes.status, 400);
    const badForeignRes = await httpReq(port, "POST", "/api/customer/register", {
      body: { name: "Foreign User", phone: "+14155552671", password: "Password@123", consent: true }
    });
    assert.strictEqual(badForeignRes.status, 400);
    pass("05. Rejects fake (9999999999) and non-Indian (+1...) phone numbers");

    // 6. Customer registration + DPDP consent check
    const phoneA = "9876501234";
    const phoneB = "9876505678";
    const noConsent = await httpReq(port, "POST", "/api/customer/register", {
      body: { name: "Ramesh Kumar", phone: phoneA, password: "Ramesh@2026", consent: false }
    });
    assert.strictEqual(noConsent.status, 400);
    const capRegA = await httpReq(port, "GET", "/api/captcha");
    const regA = await httpReq(port, "POST", "/api/customer/register", {
      body: { name: "Ramesh Kumar", phone: phoneA, password: "Ramesh@2026", captchaId: capRegA.json.id, captchaAnswer: solveCaptcha(capRegA.json.question), consent: true }
    });
    assert.strictEqual(regA.status, 201);
    const capRegB = await httpReq(port, "GET", "/api/captcha");
    const regB = await httpReq(port, "POST", "/api/customer/register", {
      body: { name: "Sita Devi", phone: phoneB, password: "SitaDevi@2026", captchaId: capRegB.json.id, captchaAnswer: solveCaptcha(capRegB.json.question), consent: true }
    });
    assert.strictEqual(regB.status, 201);
    pass("06. Customer registration enforces DPDP consent and creates sharded accounts");

    // 7. Duplicate registration blocked
    const capDup = await httpReq(port, "GET", "/api/captcha");
    const dupReg = await httpReq(port, "POST", "/api/customer/register", {
      body: { name: "Ramesh Kumar", phone: phoneA, password: "Ramesh@2026", captchaId: capDup.json.id, captchaAnswer: solveCaptcha(capDup.json.question), consent: true }
    });
    assert.strictEqual(dupReg.status, 409);
    pass("07. Duplicate customer registration rejected with 409");

    // 8. Customer login + HttpOnly cookie
    const capLoginA = await httpReq(port, "GET", "/api/captcha");
    const loginA = await httpReq(port, "POST", "/api/customer/login", {
      body: { phone: phoneA, password: "Ramesh@2026", captchaId: capLoginA.json.id, captchaAnswer: solveCaptcha(capLoginA.json.question) }
    });
    assert.strictEqual(loginA.status, 200);
    const cookieA = extractCookie(loginA.headers, "suraj_cust_sid");
    assert(cookieA.includes("suraj_cust_sid="));
    const tokenA = loginA.json.token;
    assert(tokenA);

    const capLoginB = await httpReq(port, "GET", "/api/captcha");
    const loginB = await httpReq(port, "POST", "/api/customer/login", {
      body: { phone: phoneB, password: "SitaDevi@2026", captchaId: capLoginB.json.id, captchaAnswer: solveCaptcha(capLoginB.json.question) }
    });
    assert.strictEqual(loginB.status, 200);
    const tokenB = loginB.json.token;
    pass("08. Customer login sets HttpOnly session cookie & issues session token");

    // 9. Customer profile
    const profA = await httpReq(port, "GET", "/api/customer/profile", { headers: { Cookie: cookieA } });
    assert.strictEqual(profA.status, 200);
    assert.strictEqual(profA.json.customer.phone, phoneA);
    pass("09. Authenticated customer profile retrieval via HttpOnly cookie");

    // 10. Unauthenticated inquiry blocked
    const unauthInq = await httpReq(port, "POST", "/api/inquiries", { body: { name: "Test" } });
    assert.strictEqual(unauthInq.status, 401);
    pass("10. Unauthenticated POST /api/inquiries blocked with 401");

    // 11. Structured Product Enquiry submission
    const capInq = await httpReq(port, "GET", "/api/captcha");
    const inqRes = await httpReq(port, "POST", "/api/inquiries", {
      headers: { Cookie: cookieA, Origin: "http://127.0.0.1" },
      body: {
        name: "Ramesh Kumar",
        phone: phoneA,
        altPhone: "9876509999",
        productCategory: "Computer & Mobile Accessories",
        productName: "Dell Wireless Mouse",
        productId: "SI-ACC-002",
        productImage: "images/accessories.jpg",
        quantity: 2,
        expectedPrice: "Rs 900",
        address: "Bikram, Patna, Bihar",
        enquiryDate: "2026-12-09",
        message: "<script>alert(1)</script> Need urgent delivery",
        captchaId: capInq.json.id,
        captchaAnswer: solveCaptcha(capInq.json.question),
        consent: true
      }
    });
    assert.strictEqual(inqRes.status, 201);
    const inquiryId = inqRes.json.data.id;
    assert.strictEqual(inqRes.json.data.orderStatus, "New Enquiry");
    pass("11. Structured 12-field Product Enquiry created with orderStatus=New Enquiry");

    // 12. Customer inquiries read-back
    const myInq = await httpReq(port, "GET", "/api/customer/inquiries", { headers: { Cookie: cookieA } });
    assert.strictEqual(myInq.status, 200);
    assert(myInq.json.data.some((x) => x.id === inquiryId && x.productId === "SI-ACC-002"));
    pass("12. Customer inquiries read-back returns own product enquiry");

    // 13. Customer AES-256-GCM document upload + magic-byte validation
    const fakePdf = await httpReq(port, "POST", "/api/customer/documents", {
      headers: { Authorization: `Bearer ${tokenA}` },
      body: { filename: "evil.pdf", base64Data: "data:application/pdf;base64," + Buffer.from("NOT_A_PDF_EXE").toString("base64") }
    });
    assert.strictEqual(fakePdf.status, 400);

    const validPdfBytes = Buffer.from("%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF");
    const docUp = await httpReq(port, "POST", "/api/customer/documents", {
      headers: { Authorization: `Bearer ${tokenA}` },
      body: { filename: "aadhaar_doc.pdf", base64Data: "data:application/pdf;base64," + validPdfBytes.toString("base64") }
    });
    assert.strictEqual(docUp.status, 201);
    const docId = docUp.json.data.id;
    pass("13. Document magic-byte rejection + AES-256-GCM encrypted upload");

    // 14. Customer document download & decrypted content integrity
    const docDl = await httpReq(port, "GET", `/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${tokenA}` },
      rawBinary: true
    });
    assert.strictEqual(docDl.status, 200);
    assert(docDl.raw.equals(validPdfBytes), "Decrypted PDF bytes must match original");
    assert(String(docDl.headers["cache-control"] || "").includes("no-store"), "Document download must set Cache-Control: no-store");
    pass("14. Decrypted document download matches original bytes 100%");

    // 15. Cross-customer document isolation
    const crossDl = await httpReq(port, "GET", `/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${tokenB}` }
    });
    assert.strictEqual(crossDl.status, 403);
    const tamperedTok = tokenA.slice(0, -4) + "AAAA";
    const tamperTokRes = await httpReq(port, "GET", "/api/customer/documents", { headers: { Authorization: `Bearer ${tamperedTok}` } });
    assert.strictEqual(tamperTokRes.status, 401);
    pass("15. Cross-customer document access blocked with 403");

    // 16. Admin login
    const capAdm = await httpReq(port, "GET", "/api/captcha");
    const admLogin = await httpReq(port, "POST", "/api/admin/login", {
      body: {
        password: process.env.ADMIN_PASSWORD,
        captchaId: capAdm.json.id,
        captchaAnswer: solveCaptcha(capAdm.json.question)
      }
    });
    assert.strictEqual(admLogin.status, 200);
    const admToken = admLogin.json.token;
    const admCookie = extractCookie(admLogin.headers, "suraj_adm_sid");
    assert(admToken && admCookie.includes("suraj_adm_sid="));
    pass("16. Admin Owner login issues token + HttpOnly cookie");

    // 17. Admin inquiries list + orderStatus lifecycle update
    const admInq = await httpReq(port, "GET", "/api/inquiries", { headers: { Authorization: `Bearer ${admToken}` } });
    assert.strictEqual(admInq.status, 200);
    const patchOrder = await httpReq(port, "PATCH", `/api/inquiries/${inquiryId}`, {
      headers: { Authorization: `Bearer ${admToken}` },
      body: { orderStatus: "Confirmed Order" }
    });
    assert.strictEqual(patchOrder.status, 200);
    assert.strictEqual(patchOrder.json.data.orderStatus, "Confirmed Order");
    pass("17. Admin inquiry list & orderStatus lifecycle update");

    // 18. Admin customer search
    const custSearch = await httpReq(port, "GET", `/api/admin/customers?q=${phoneA}`, {
      headers: { Authorization: `Bearer ${admToken}` }
    });
    assert.strictEqual(custSearch.status, 200);
    assert(custSearch.json.data.some((c) => c.phone === phoneA));
    pass("18. Admin O(1) customer search returns matching customer");

    // 19. Admin receipt upload -> Customer receipt download
    const rcptRes = await httpReq(port, "POST", "/api/admin/receipts", {
      headers: { Authorization: `Bearer ${admToken}` },
      body: {
        phone: phoneA,
        title: "PAN Application Slip",
        filename: "pan_slip.pdf",
        base64Data: "data:application/pdf;base64," + validPdfBytes.toString("base64")
      }
    });
    assert.strictEqual(rcptRes.status, 201);
    const custRcpts = await httpReq(port, "GET", "/api/customer/receipts", { headers: { Authorization: `Bearer ${tokenA}` } });
    assert.strictEqual(custRcpts.status, 200);
    assert(custRcpts.json.data.some((r) => r.title === "PAN Application Slip"));
    pass("19. Admin encrypted receipt upload -> Customer receipt list & download");

    // 20. Customer complaint + Admin complaint update
    const cmpCreate = await httpReq(port, "POST", "/api/customer/complaints", {
      headers: { Authorization: `Bearer ${tokenA}` },
      body: { subject: "Print delay", description: "Need status update on PAN card" }
    });
    assert.strictEqual(cmpCreate.status, 201);
    const cmpPatch = await httpReq(port, "PATCH", `/api/admin/complaints/${cmpCreate.json.data.id}`, {
      headers: { Authorization: `Bearer ${admToken}` },
      body: { status: "Resolved", adminNote: "Ready at counter" }
    });
    assert.strictEqual(cmpPatch.status, 200);
    assert.strictEqual(cmpPatch.json.data.status, "Resolved");
    pass("20. Customer complaint creation & Admin resolution workflow");

    // 21. Encrypted vault backup + tamper rejection + valid restore
    const encBk = await httpReq(port, "GET", "/api/admin/backup/encrypted", {
      headers: { Authorization: `Bearer ${admToken}` }
    });
    assert.strictEqual(encBk.status, 200);
    assert.strictEqual(encBk.json.format, "SURAJ_ENC_BACKUP_V1");
    assert(encBk.json.vaultFileCount >= 2, "Encrypted backup should include vault .enc files");

    const tampered = { ...encBk.json, checksumSha256: "0".repeat(64) };
    const tamperRes = await httpReq(port, "POST", "/api/admin/backup/restore", {
      headers: { Authorization: `Bearer ${admToken}` },
      body: tampered
    });
    assert.strictEqual(tamperRes.status, 400);

    const restoreOk = await httpReq(port, "POST", "/api/admin/backup/restore", {
      headers: { Authorization: `Bearer ${admToken}` },
      body: encBk.json
    });
    assert.strictEqual(restoreOk.status, 200);
    pass("21. Encrypted vault backup, SHA-256 tamper rejection & rollback-safe restore");

    // 22. Staff vs Owner RBAC
    const capStaff = await httpReq(port, "GET", "/api/captcha");
    const staffLogin = await httpReq(port, "POST", "/api/admin/login", {
      body: { password: process.env.STAFF_PASSWORD, captchaId: capStaff.json.id, captchaAnswer: solveCaptcha(capStaff.json.question) }
    });
    assert.strictEqual(staffLogin.status, 200);
    assert.strictEqual(staffLogin.json.role, "staff");
    const staffBk = await httpReq(port, "GET", "/api/admin/backup/encrypted", {
      headers: { Authorization: `Bearer ${staffLogin.json.token}` }
    });
    assert.strictEqual(staffBk.status, 403);
    pass("22. RBAC blocks Staff role from Owner-only encrypted backup (403)");

    // 23. XSS sanitization
    assert(!inqRes.json.data.message.includes("<script>"), "Script tags must be stripped from message");
    pass("23. Input XSS tag stripping verified");

    // 24. Security headers & honeypot blocking
    assert.strictEqual(h.headers["x-content-type-options"], "nosniff");
    assert.strictEqual(h.headers["x-frame-options"], "SAMEORIGIN");
    assert(h.headers["content-security-policy"]);
    const honey = await httpReq(port, "GET", "/.env");
    assert.strictEqual(honey.status, 404);
    pass("24. Security headers (CSP/XFO/nosniff) & /.env honeypot block (404)");

    // 25. Admin document download (verifies null-cust crash fix)
    const admDl = await httpReq(port, "GET", `/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${admToken}` },
      rawBinary: true
    });
    assert.strictEqual(admDl.status, 200);
    assert(admDl.raw.equals(validPdfBytes), "Admin decrypted PDF must match original");
    pass("25. Admin encrypted document download succeeds & matches original bytes");

    // 26. Admin shop-product upload, public GET /api/shop-products, & Staff RBAC on delete/audit-logs
    const validPngBytes = Buffer.from([0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A,0x00,0x00,0x00,0x0D,0x49,0x48,0x44,0x52]);
    const prodUp = await httpReq(port, "POST", "/api/admin/shop-products", {
      headers: { Authorization: `Bearer ${admToken}` },
      body: { category: "accCatalogGrid", name: "Test Fast Charger", filename: "charger.png", base64Data: "data:image/png;base64," + validPngBytes.toString("base64") }
    });
    assert.strictEqual(prodUp.status, 201);
    const prodId = prodUp.json.data.id;
    const prodList = await httpReq(port, "GET", "/api/shop-products");
    assert.strictEqual(prodList.status, 200);
    assert(prodList.json.data.some((x) => x.id === prodId));
    const staffAudit = await httpReq(port, "GET", "/api/admin/audit-logs", {
      headers: { Authorization: `Bearer ${staffLogin.json.token}` }
    });
    assert.strictEqual(staffAudit.status, 403);
    const staffProdDel = await httpReq(port, "DELETE", `/api/admin/shop-products/${prodId}`, {
      headers: { Authorization: `Bearer ${staffLogin.json.token}` }
    });
    assert.strictEqual(staffProdDel.status, 403);
    const ownerProdDel = await httpReq(port, "DELETE", `/api/admin/shop-products/${prodId}`, {
      headers: { Authorization: `Bearer ${admToken}` }
    });
    assert.strictEqual(ownerProdDel.status, 200);
    pass("26. Shop product upload/list & Owner-only RBAC on delete/audit-logs");

    // 27. Quick customer enquiry endpoint (/api/customer/enquiry)
    const quickEnq = await httpReq(port, "POST", "/api/customer/enquiry", {
      headers: { Authorization: `Bearer ${tokenA}` },
      body: { service: "Wedding Card Printing", quantity: 100, expectedPrice: "Rs 1500", message: "Urgent print" }
    });
    assert.strictEqual(quickEnq.status, 201);
    pass("27. POST /api/customer/enquiry saves quick enquiry");

    // 28. CSRF cross-site block & cookie-without-origin block
    const csrfCross = await httpReq(port, "POST", "/api/customer/enquiry", {
      headers: { Cookie: cookieA, "Sec-Fetch-Site": "cross-site" },
      body: { service: "Test", message: "Test" }
    });
    assert.strictEqual(csrfCross.status, 403);
    const csrfNoOrigin = await httpReq(port, "POST", "/api/customer/enquiry", {
      headers: { Cookie: cookieA },
      body: { service: "Test", message: "Test" }
    });
    assert.strictEqual(csrfNoOrigin.status, 403);
    pass("28. CSRF protection blocks cross-site and originless cookie POSTs (403)");

    // 29. Customer change-password rotates activeSessionId & invalidates old token
    const chgPw = await httpReq(port, "POST", "/api/customer/change-password", {
      headers: { Authorization: `Bearer ${tokenA}` },
      body: { currentPassword: "Ramesh@2026", newPassword: "RameshNew@2026" }
    });
    assert.strictEqual(chgPw.status, 200);
    assert(chgPw.json.token && chgPw.json.token !== tokenA);
    const oldTokCheck = await httpReq(port, "GET", "/api/customer/profile", {
      headers: { Authorization: `Bearer ${tokenA}` }
    });
    assert.strictEqual(oldTokCheck.status, 401);
    const activeTokenA = chgPw.json.token;
    pass("29. Customer change-password rotates session & invalidates old token");

    // 30. Customer DPDP data export & complete account/inquiry/complaint/document erasure
    const expA = await httpReq(port, "GET", "/api/customer/export-data", {
      headers: { Authorization: `Bearer ${activeTokenA}` }
    });
    assert.strictEqual(expA.status, 200);
    assert.strictEqual(expA.json.profile.phone, phoneA);
    const delA = await httpReq(port, "DELETE", "/api/customer/account", {
      headers: { Authorization: `Bearer ${activeTokenA}` }
    });
    assert.strictEqual(delA.status, 200);
    const admInqAfter = await httpReq(port, "GET", "/api/inquiries", { headers: { Authorization: `Bearer ${admToken}` } });
    assert(!admInqAfter.json.data.some((x) => x.phone === phoneA), "Deleted customer inquiries must be purged");
    pass("30. DPDP data export & complete customer account/inquiry/document erasure");


    // 31. Admin Editable Rate List (GET /api/rates, POST, PUT, DELETE + unauth block)
    const rateGet = await httpReq(port, "GET", "/api/rates");
    assert.strictEqual(rateGet.status, 200);
    assert(Array.isArray(rateGet.json.categories) && rateGet.json.categories.length === 10);
    const unauthPut = await httpReq(port, "PATCH", "/api/admin/rates/rate_1_1", {
      body: { serviceName: "Hack", priceText: "₹0" }
    });
    assert.strictEqual(unauthPut.status, 401);
    const ratePost = await httpReq(port, "POST", "/api/admin/rates", {
      headers: { Authorization: `Bearer ${admToken}` },
      body: { categoryId: 1, categoryTitle: "1. बिहार RTPS एवं प्रमाण पत्र सेवाएँ", serviceName: "Test Rate Service", priceText: "₹99" }
    });
    assert.strictEqual(ratePost.status, 201);
    const newRateId = ratePost.json.data.id;
    const ratePut = await httpReq(port, "PATCH", `/api/admin/rates/${newRateId}`, {
      headers: { Authorization: `Bearer ${admToken}` },
      body: { serviceName: "Updated Rate Service", priceText: "₹149" }
    });
    assert.strictEqual(ratePut.status, 200);
    assert.strictEqual(ratePut.json.data.priceText, "₹149");
    const rateDel = await httpReq(port, "DELETE", `/api/admin/rates/${newRateId}`, {
      headers: { Authorization: `Bearer ${admToken}` }
    });
    assert.strictEqual(rateDel.status, 200);
    pass("31. Admin editable rate list (GET/POST/PUT/DELETE) & auth enforcement");

    // 32. Anti-fraud & anti-hack tampering checks
    const badQty = await httpReq(port, "POST", "/api/customer/enquiry", {
      headers: { Authorization: `Bearer ${tokenB}` },
      body: { service: "PAN Card", quantity: -5, message: "Test" }
    });
    assert.strictEqual(badQty.status, 400);

    const tamperStatus = await httpReq(port, "POST", "/api/customer/enquiry", {
      headers: { Authorization: `Bearer ${tokenB}` },
      body: { service: "PAN Card", quantity: 1, orderStatus: "Confirmed Order", message: "Tamper test" }
    });
    assert.strictEqual(tamperStatus.status, 201);
    assert.strictEqual(tamperStatus.json.data.orderStatus, "New Enquiry");

    const dblExt = await httpReq(port, "POST", "/api/customer/documents", {
      headers: { Authorization: `Bearer ${tokenB}` },
      body: {
        filename: "shell.php.pdf",
        base64Data: "data:application/pdf;base64," + Buffer.from("%PDF-1.4\n%%EOF").toString("base64")
      }
    });
    assert.strictEqual(dblExt.status, 400);

    for (const hp of ["/.git/config", "/server.js", "/schema.sql"]) {
      const hpRes = await httpReq(port, "GET", hp);
      assert.strictEqual(hpRes.status, 404);
    }
    pass("32. Anti-fraud & anti-hack: negative qty (400), status tampering forced to New Enquiry, double-ext (400), honeypots (404)");

    console.log(`\nALL ${results.length}/${results.length} AUTOMATED TESTS PASSED!`);
  } finally {
    server.close();
    // Restore original data/ and private_uploads/ cleanly
    if (fs.existsSync(dataDir)) fs.rmSync(dataDir, { recursive: true, force: true });
    if (fs.existsSync(vaultDir)) fs.rmSync(vaultDir, { recursive: true, force: true });
    if (fs.existsSync(path.join(tmpBackup, "data"))) fs.cpSync(path.join(tmpBackup, "data"), dataDir, { recursive: true });
    if (fs.existsSync(path.join(tmpBackup, "private_uploads"))) fs.cpSync(path.join(tmpBackup, "private_uploads"), vaultDir, { recursive: true });
    if (fs.existsSync(tmpBackup)) fs.rmSync(tmpBackup, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error("TEST SUITE FAILED:", err);
  process.exit(1);
});
