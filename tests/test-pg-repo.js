#!/usr/bin/env node
/**
 * Suraj Infotech — PostgreSQL Repository, Transaction, Migration & Fail-Closed Tests
 * NOTE: Uses an in-memory stateful `pg` Pool mock because no PostgreSQL daemon
 * is installed in this offline sandbox. Verifies parameterized SQL, BEGIN/COMMIT/ROLLBACK,
 * duplicate customer/order prevention, idempotent migration, and NODE_ENV=production fail-closed.
 */
const assert = require("assert");
const fs = require("fs");
const path = require("path");
const os = require("os");
const Module = require("module");
const { spawnSync } = require("child_process");

const ROOT = path.join(__dirname, "..");

// Stateful in-memory PG mock verifying parameterized queries & transactions
function createMockPg() {
  const state = {
    customers: [],
    products: [],
    inquiries: [],
    complaints: [],
    customer_documents: [],
    otp_requests: [],
    audit_logs: [],
    backup_metadata: []
  };
  let txSnapshot = null;
  const queryLog = [];

  function cloneState() {
    return JSON.parse(JSON.stringify(state));
  }

  function execSql(sql, params = []) {
    const cleanSql = String(sql).replace(/\s+/g, " ").trim();
    queryLog.push({ sql: cleanSql, params });

    if (cleanSql === "SELECT 1") return { rows: [{ "?column?": 1 }], rowCount: 1 };
    if (cleanSql.startsWith("-- Suraj Infotech") || cleanSql.includes("CREATE TABLE IF NOT EXISTS")) {
      return { rows: [], rowCount: 0 };
    }
    if (cleanSql === "BEGIN") {
      txSnapshot = cloneState();
      return { rows: [], rowCount: 0 };
    }
    if (cleanSql === "COMMIT") {
      txSnapshot = null;
      return { rows: [], rowCount: 0 };
    }
    if (cleanSql === "ROLLBACK") {
      if (txSnapshot) {
        for (const k of Object.keys(state)) state[k] = txSnapshot[k];
        txSnapshot = null;
      }
      return { rows: [], rowCount: 0 };
    }

    // CUSTOMERS
    if (cleanSql.startsWith("SELECT * FROM customers WHERE phone = $1")) {
      const row = state.customers.find((c) => c.phone === params[0]);
      return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
    }
    if (cleanSql.startsWith("SELECT id, phone FROM customers")) {
      return { rows: state.customers.map((c) => ({ id: c.id, phone: c.phone })), rowCount: state.customers.length };
    }
    if (cleanSql.startsWith("SELECT * FROM customers ORDER BY")) {
      return { rows: state.customers.slice(), rowCount: state.customers.length };
    }
    if (cleanSql.startsWith("INSERT INTO customers")) {
      const [id, name, phone, password_hash, active_session_id, consent_accepted_at] = params;
      if (state.customers.some((c) => c.phone === phone || c.id === id)) {
        return { rows: [], rowCount: 0 };
      }
      const row = {
        id,
        name,
        phone,
        password_hash,
        active_session_id: active_session_id || "",
        consent_accepted_at,
        password_changed_at: params.length === 9 ? params[6] : null,
        password_reset_at: params.length === 9 ? params[7] : null,
        created_at: params[params.length - 1]
      };
      state.customers.push(row);
      return { rows: [row], rowCount: 1 };
    }
    if (cleanSql.startsWith("UPDATE customers SET active_session_id = $1 WHERE phone = $2")) {
      const c = state.customers.find((x) => x.phone === params[1]);
      if (c) c.active_session_id = params[0];
      return { rows: [], rowCount: c ? 1 : 0 };
    }

    // PRODUCTS
    if (cleanSql.startsWith("DELETE FROM products WHERE category = $1 AND replace_index = $2")) {
      const idx = state.products.findIndex((p) => p.category === params[0] && p.replace_index === params[1]);
      if (idx === -1) return { rows: [], rowCount: 0 };
      const [removed] = state.products.splice(idx, 1);
      return { rows: [{ stored_file: removed.stored_file }], rowCount: 1 };
    }
    if (cleanSql.startsWith("INSERT INTO products")) {
      const [id, category, name, image_path, stored_file, replace_index, created_at] = params;
      if (state.products.some((p) => p.id === id || (replace_index !== null && p.category === category && p.replace_index === replace_index))) {
        return { rows: [], rowCount: 0 };
      }
      const row = { id, category, name, image_path, stored_file, replace_index, active: true, created_at };
      state.products.push(row);
      return { rows: [row], rowCount: 1 };
    }
    if (cleanSql.startsWith("SELECT * FROM products")) {
      return { rows: state.products.slice().reverse(), rowCount: state.products.length };
    }

    // INQUIRIES
    if (cleanSql.startsWith("INSERT INTO inquiries")) {
      const [
        id, customer_id, name, phone, alt_phone, service,
        product_category, product_name, product_id, product_image,
        quantity, expected_price, address, enquiry_date, message,
        status, order_status, dedupe_key, consent_accepted_at, created_at
      ] = params;
      if (state.inquiries.some((i) => i.id === id || (dedupe_key && i.dedupe_key === dedupe_key))) {
        return { rows: [], rowCount: 0 };
      }
      const row = {
        id, customer_id, name, phone, alt_phone, service,
        product_category, product_name, product_id, product_image,
        quantity, expected_price, address, enquiry_date, message,
        status, order_status, dedupe_key, consent_accepted_at, created_at
      };
      state.inquiries.push(row);
      return { rows: [row], rowCount: 1 };
    }
    if (cleanSql.startsWith("SELECT * FROM inquiries WHERE dedupe_key = $1")) {
      const row = state.inquiries.find((i) => i.dedupe_key === params[0]);
      return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
    }
    if (cleanSql.startsWith("SELECT * FROM inquiries ORDER BY")) {
      return { rows: state.inquiries.slice().reverse(), rowCount: state.inquiries.length };
    }

    // COMPLAINTS
    if (cleanSql.startsWith("INSERT INTO complaints")) {
      const [id, customer_id, phone, name, subject, description, status, admin_note, created_at, updated_at] = params;
      if (state.complaints.some((c) => c.id === id)) return { rows: [], rowCount: 0 };
      const row = { id, customer_id, phone, name, subject, description, status, admin_note, created_at, updated_at };
      state.complaints.push(row);
      return { rows: [row], rowCount: 1 };
    }
    if (cleanSql.startsWith("SELECT * FROM complaints ORDER BY")) {
      return { rows: state.complaints.slice().reverse(), rowCount: state.complaints.length };
    }

    // DOCUMENTS
    if (cleanSql.startsWith("UPDATE customer_documents SET customer_id = $1 WHERE phone = $2 AND customer_id IS NULL")) {
      let count = 0;
      for (const d of state.customer_documents) {
        if (d.phone === params[1] && !d.customer_id) {
          d.customer_id = params[0];
          count++;
        }
      }
      return { rows: [], rowCount: count };
    }
    if (cleanSql.startsWith("INSERT INTO customer_documents")) {
      const [
        id, customer_id, phone, doc_type, direction, title, original_name,
        stored_name, ext, mime_type, size_bytes, iv_hex, auth_tag_hex, sha256_hex, uploaded_by, created_at
      ] = params;
      if (state.customer_documents.some((d) => d.id === id || d.stored_name === stored_name)) {
        return { rows: [], rowCount: 0 };
      }
      const row = {
        id, customer_id, phone, doc_type, direction, title, original_name,
        stored_name, ext, mime_type, size_bytes, iv_hex, auth_tag_hex, sha256_hex, uploaded_by, created_at
      };
      state.customer_documents.push(row);
      return { rows: [row], rowCount: 1 };
    }
    if (cleanSql.startsWith("SELECT * FROM customer_documents ORDER BY")) {
      return { rows: state.customer_documents.slice().reverse(), rowCount: state.customer_documents.length };
    }

    // AUDIT LOGS
    if (cleanSql.startsWith("INSERT INTO audit_logs")) {
      const [id, action, actor, ip, details, created_at] = params;
      if (state.audit_logs.some((l) => l.id === id)) return { rows: [], rowCount: 0 };
      const row = { id, action, actor, ip, details: typeof details === "string" ? JSON.parse(details) : details, created_at };
      state.audit_logs.push(row);
      return { rows: [row], rowCount: 1 };
    }
    if (cleanSql.startsWith("SELECT * FROM audit_logs ORDER BY")) {
      return { rows: state.audit_logs.slice().reverse(), rowCount: state.audit_logs.length };
    }

    // OTP
    if (cleanSql.startsWith("INSERT INTO otp_requests")) {
      const [phone, otp_hash, expires_at] = params;
      const idx = state.otp_requests.findIndex((o) => o.phone === phone);
      const row = { phone, otp_hash, attempts: 0, expires_at };
      if (idx >= 0) state.otp_requests[idx] = row;
      else state.otp_requests.push(row);
      return { rows: [row], rowCount: 1 };
    }
    if (cleanSql.startsWith("SELECT * FROM otp_requests WHERE phone = $1")) {
      const row = state.otp_requests.find((o) => o.phone === params[0]);
      return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
    }
    if (cleanSql.startsWith("UPDATE otp_requests SET attempts = attempts + 1")) {
      const row = state.otp_requests.find((o) => o.phone === params[0]);
      if (row) row.attempts += 1;
      return { rows: row ? [{ attempts: row.attempts }] : [], rowCount: row ? 1 : 0 };
    }
    if (cleanSql.startsWith("DELETE FROM otp_requests WHERE phone = $1")) {
      state.otp_requests = state.otp_requests.filter((o) => o.phone !== params[0]);
      return { rows: [], rowCount: 1 };
    }

    // TRUNCATE (for restoreFullDataSnapshot)
    if (cleanSql.startsWith("TRUNCATE TABLE")) {
      state.inquiries = [];
      state.complaints = [];
      state.customer_documents = [];
      state.products = [];
      state.customers = [];
      return { rows: [], rowCount: 0 };
    }

    return { rows: [], rowCount: 0 };
  }

  class MockPool {
    on() {}
    async query(sql, params) { return execSql(sql, params); }
    async connect() {
      return {
        query: async (sql, params) => execSql(sql, params),
        release: () => {}
      };
    }
    async end() {}
  }

  return { Pool: MockPool, state, queryLog };
}

async function run() {
  console.log("=== Running PostgreSQL Architecture & Migration Tests (Mock Pool) ===");

  // 1. Fail-closed check: NODE_ENV=production without DATABASE_URL must exit(1)
  const shimCode = `
    const Module = require("module");
    const orig = Module._load;
    const noopApp = { disable(){}, set(){}, use(){}, get(){}, post(){}, patch(){}, delete(){}, listen(){} };
    const expressShim = Object.assign(() => noopApp, { json: () => (r,s,n)=>n(), static: () => (r,s,n)=>n() });
    Module._load = function(req) {
      if (req === "express") return expressShim;
      if (req === "cors") return () => (r,s,n)=>n();
      return orig.apply(this, arguments);
    };
    require("./server.js");
  `;
  const failClosedRes = spawnSync(process.execPath, ["-e", shimCode], {
    cwd: ROOT,
    env: {
      ...process.env,
      NODE_ENV: "production",
      ADMIN_PASSWORD_HASH: "salt:hash",
      ENCRYPTION_SECRET: "12345678901234567890123456789012",
      ADMIN_TOTP_SECRET: "JBSWY3DPEHPK3PXP",
      DATABASE_URL: ""
    },
    encoding: "utf8"
  });
  assert.strictEqual(failClosedRes.status, 1, "Production without DATABASE_URL must exit(1)");
  assert(failClosedRes.stderr.includes("DATABASE_URL is required"), "Should log DATABASE_URL required error");
  console.log("  [PASS] 01. NODE_ENV=production fails closed when DATABASE_URL is missing (no JSON fallback)");

  // Inject mock `pg` module
  const mockPg = createMockPg();
  const origLoad = Module._load;
  Module._load = function (request, parent, isMain) {
    if (request === "pg") return { Pool: mockPg.Pool };
    return origLoad.apply(this, arguments);
  };

  process.env.NODE_ENV = "production";
  process.env.DATABASE_URL = "postgres://mock:mock@localhost:5432/suraj_test";

  const db = require("../db");
  const { createRepo } = require("../repo");
  const { runMigration } = require("../scripts/migrate-json-to-pg");

  assert.strictEqual(db.isDbUnavailableError({ code: "ECONNREFUSED" }), true);
  assert.strictEqual(db.isDbUnavailableError({ code: "57P01" }), true);
  assert.strictEqual(db.isDbUnavailableError({ code: "23505" }), false);
  console.log("  [PASS] 02. db.isDbUnavailableError identifies PG connection outages accurately");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "suraj-pg-test-"));
  const repo = createRepo({
    DATA_DIR: tmpDir,
    INQUIRIES_FILE: path.join(tmpDir, "inquiries.json"),
    CUSTOMERS_SHARDS_DIR: path.join(tmpDir, "customers_shards"),
    AUDIT_LOG_FILE: path.join(tmpDir, "audit.json"),
    COMPLAINTS_FILE: path.join(tmpDir, "complaints.json"),
    DOCUMENTS_FILE: path.join(tmpDir, "documents.json"),
    SHOP_PRODUCTS_FILE: path.join(tmpDir, "shop-products.json"),
    PRIVATE_UPLOADS_DIR: path.join(tmpDir, "vault"),
    ADMIN_LOCK_FILE: path.join(tmpDir, "adm-lock.json"),
    CUSTOMER_LOCK_FILE: path.join(tmpDir, "cust-lock.json"),
    INQUIRY_LOCK_FILE: path.join(tmpDir, "inq-lock.json")
  });
  assert.strictEqual(repo.usePg(), true, "repo.usePg() must be true in production");

  // 3. Pre-registration admin receipt -> customer registration links receipt inside transaction
  await repo.createDocument({
    id: "REC-PRE-1",
    customerId: null,
    phone: "9876543210",
    docType: "receipt",
    direction: "admin_to_customer",
    title: "PAN Receipt",
    originalName: "pan.pdf",
    storedName: "uuid1.pdf.enc",
    ext: ".pdf",
    mimeType: "application/pdf",
    sizeBytes: 120,
    ivHex: "a".repeat(24),
    tagHex: "b".repeat(32),
    sha256: "c".repeat(64),
    uploadedBy: "owner",
    createdAt: new Date().toISOString()
  });

  const reg1 = await repo.createCustomer({
    id: "cust_1",
    name: "Suraj Kumar",
    phone: "9876543210",
    passwordHash: "salt:hash",
    consentAcceptedAt: new Date().toISOString(),
    createdAt: new Date().toISOString()
  });
  assert.strictEqual(reg1.duplicate, false);
  assert.strictEqual(mockPg.state.customer_documents[0].customer_id, "cust_1", "Pre-reg receipt auto-linked");

  const regDup = await repo.createCustomer({
    id: "cust_2",
    name: "Duplicate",
    phone: "9876543210",
    passwordHash: "salt:hash",
    consentAcceptedAt: new Date().toISOString(),
    createdAt: new Date().toISOString()
  });
  assert.strictEqual(regDup.duplicate, true, "Duplicate customer phone rejected");
  console.log("  [PASS] 03. Customer registration prevents duplicate phone & auto-links prior receipts in TX");

  // 4. Transaction rollback verification
  await assert.rejects(async () => {
    await db.withTransaction(async (client) => {
      await client.query("INSERT INTO customers (id, name, phone, password_hash, active_session_id, consent_accepted_at, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7)", [
        "cust_rollback", "Rollback User", "9111111111", "s:h", "", new Date().toISOString(), new Date().toISOString()
      ]);
      throw new Error("Simulated failure");
    });
  }, /Simulated failure/);
  assert.strictEqual(mockPg.state.customers.some((c) => c.id === "cust_rollback"), false, "Rollback must undo customer insert");
  console.log("  [PASS] 04. PostgreSQL transaction ROLLBACK restores prior state on error");

  // 5. Duplicate order/inquiry prevention
  const inqPayload = {
    id: "inq_1",
    customerId: "cust_1",
    name: "Suraj Kumar",
    phone: "9876543210",
    service: "PAN Card",
    quantity: 1,
    expectedPrice: "150",
    message: "New PAN",
    consentAcceptedAt: new Date().toISOString(),
    createdAt: new Date().toISOString()
  };
  const inq1 = await repo.createInquiry(inqPayload);
  const inq2 = await repo.createInquiry({ ...inqPayload, id: "inq_2" });
  assert.strictEqual(inq1.duplicate, false);
  assert.strictEqual(inq2.duplicate, true, "Duplicate inquiry within 30s window prevented");
  console.log("  [PASS] 05. Duplicate order/inquiry prevented via dedupe_key");

  // 6. Snapshot & Restore round-trip
  const snap = await repo.buildFullDataSnapshot(false);
  assert.strictEqual(snap.inquiries.length, 1);
  assert.strictEqual(Object.keys(snap.customersShards).length, 1);
  await repo.restoreFullDataSnapshot(snap);
  assert.strictEqual(mockPg.state.customers.length, 1);
  assert.strictEqual(mockPg.state.inquiries.length, 1);
  console.log("  [PASS] 06. PostgreSQL full snapshot & transactional restore verified");

  // 7. Idempotent JSON-to-PostgreSQL Migration
  const migDataDir = path.join(tmpDir, "mig_data");
  fs.mkdirSync(path.join(migDataDir, "customers_shards"), { recursive: true });
  fs.writeFileSync(path.join(migDataDir, "customers_shards", "222.json"), JSON.stringify({
    "9222222222": { id: "cust_mig_1", name: "Migrated User", phone: "9222222222", passwordHash: "s:h", createdAt: new Date().toISOString() }
  }));
  fs.writeFileSync(path.join(migDataDir, "shop-products.json"), JSON.stringify([
    { id: "prod_mig_1", category: "accCatalogGrid", name: "Charger", img: "uploads/products/c.jpg", storedFile: "c.jpg", createdAt: new Date().toISOString() }
  ]));
  fs.writeFileSync(path.join(migDataDir, "inquiries.json"), JSON.stringify([
    { id: "inq_mig_1", customerId: "cust_mig_1", name: "Migrated User", phone: "9222222222", service: "Charger", createdAt: new Date().toISOString() }
  ]));
  fs.writeFileSync(path.join(migDataDir, "complaints.json"), JSON.stringify([
    { id: "cmp_mig_1", customerId: "cust_mig_1", phone: "9222222222", subject: "Delay", description: "Please check", createdAt: new Date().toISOString() }
  ]));
  fs.writeFileSync(path.join(migDataDir, "documents.json"), JSON.stringify([
    { id: "doc_mig_1", customerId: null, direction: "admin_to_customer", phone: "9222222222", storedName: "r.pdf.enc", ivHex: "a".repeat(24), tagHex: "b".repeat(32), sizeBytes: 50, createdAt: new Date().toISOString() }
  ]));
  fs.writeFileSync(path.join(migDataDir, "audit-log.json"), JSON.stringify([
    { id: "aud_mig_1", action: "TEST", actor: "owner", ip: "127.0.0.1", createdAt: new Date().toISOString() }
  ]));

  const r1 = await runMigration(migDataDir);
  assert.strictEqual(r1.customers.migrated, 1);
  assert.strictEqual(r1.products.migrated, 1);
  assert.strictEqual(r1.inquiries.migrated, 1);
  assert.strictEqual(r1.complaints.migrated, 1);
  assert.strictEqual(r1.documents.migrated, 1);
  assert.strictEqual(r1.auditLogs.migrated, 1);

  const r2 = await runMigration(migDataDir);
  assert.strictEqual(r2.customers.migrated, 0);
  assert.strictEqual(r2.products.migrated, 0);
  assert.strictEqual(r2.inquiries.migrated, 0);
  assert.strictEqual(r2.complaints.migrated, 0);
  assert.strictEqual(r2.documents.migrated, 0);
  assert.strictEqual(r2.auditLogs.migrated, 0);
  console.log("  [PASS] 07. JSON-to-PostgreSQL migration is 100% idempotent (0 duplicates on re-run)");

  fs.rmSync(tmpDir, { recursive: true, force: true });
  await db.closePool();
  console.log("\nALL 7/7 POSTGRESQL ARCHITECTURE TESTS PASSED (with mock pg Pool)!");
}

run().catch((err) => {
  console.error("PG TEST FAILED:", err);
  process.exit(1);
});
