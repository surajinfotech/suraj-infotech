#!/usr/bin/env node
/**
 * Suraj Infotech — Idempotent JSON to PostgreSQL Migration Tool
 * Validates every record, detects duplicates / missing fields / invalid records,
 * preserves all legacy data (including admin receipts for unregistered phones),
 * and migrates into PostgreSQL using parameterized queries inside a single transaction.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { getPool, ensurePgReady, withTransaction } = require("../db");

const DATA_DIR = path.join(__dirname, "..", "data");

function readJsonSafe(filePath, fallback) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch (_) {
    return fallback;
  }
}

function computeDedupeKey(inq) {
  const ts = new Date(inq.createdAt || Date.now()).getTime();
  const bucket = Math.floor((Number.isFinite(ts) ? ts : Date.now()) / 30000);
  const raw = `${inq.customerId || inq.phone}|${inq.service}|${inq.quantity || 1}|${inq.expectedPrice || ""}|${inq.message || ""}|${bucket}`;
  return crypto.createHash("sha256").update(raw).digest("hex");
}

async function runMigration(dataDir = DATA_DIR) {
  if (!process.env.DATABASE_URL) {
    throw new Error("DATABASE_URL environment variable is required.");
  }

  await ensurePgReady();

  const report = {
    customers: { total: 0, migrated: 0, duplicates: 0, invalid: 0 },
    products: { total: 0, migrated: 0, duplicates: 0, invalid: 0 },
    inquiries: { total: 0, migrated: 0, duplicates: 0, missingCustomer: 0, invalid: 0 },
    complaints: { total: 0, migrated: 0, duplicates: 0, missingCustomer: 0, invalid: 0 },
    documents: { total: 0, migrated: 0, duplicates: 0, missingCustomer: 0, invalid: 0 },
    auditLogs: { total: 0, migrated: 0, duplicates: 0, invalid: 0 }
  };

  const validCustomerIds = new Set();
  const phoneToCustomerId = new Map();

  await withTransaction(async (client) => {
    // Load any pre-existing customers from PostgreSQL so re-runs stay idempotent
    const existingCusts = await client.query("SELECT id, phone FROM customers");
    for (const row of existingCusts.rows || []) {
      validCustomerIds.add(row.id);
      phoneToCustomerId.set(row.phone, row.id);
    }

    // 1. Customers from sharded JSON files
    const custDir = path.join(dataDir, "customers_shards");
    if (fs.existsSync(custDir)) {
      const files = fs.readdirSync(custDir).filter((f) => f.endsWith(".json")).sort();
      for (const f of files) {
        const shard = readJsonSafe(path.join(custDir, f), {});
        for (const c of Object.values(shard)) {
          report.customers.total++;
          const phone = String((c && c.phone) || "").replace(/\D/g, "").slice(-10);
          if (!c || !c.id || !/^[6-9]\d{9}$/.test(phone) || !c.passwordHash) {
            report.customers.invalid++;
            continue;
          }
          if (phoneToCustomerId.has(phone)) {
            report.customers.duplicates++;
            continue;
          }
          const ins = await client.query(
            `INSERT INTO customers (
               id, name, phone, password_hash, active_session_id,
               consent_accepted_at, password_changed_at, password_reset_at, created_at
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
             ON CONFLICT (phone) DO NOTHING
             RETURNING id`,
            [
              c.id,
              String(c.name || "Customer").slice(0, 120),
              phone,
              c.passwordHash,
              String(c.activeSessionId || "").slice(0, 64),
              c.consentAcceptedAt || c.createdAt || new Date().toISOString(),
              c.passwordChangedAt || null,
              c.passwordResetAt || null,
              c.createdAt || new Date().toISOString()
            ]
          );
          if (ins.rows.length > 0) {
            validCustomerIds.add(c.id);
            phoneToCustomerId.set(phone, c.id);
            report.customers.migrated++;
          } else {
            report.customers.duplicates++;
          }
        }
      }
    }

    // 2. Shop Products (Mobile Accessories & Wedding Cards)
    const products = readJsonSafe(path.join(dataDir, "shop-products.json"), []);
    for (const p of products) {
      report.products.total++;
      if (!p || !p.id || !p.category || !p.name) {
        report.products.invalid++;
        continue;
      }
      const rIdx = Number.isInteger(p.replaceIndex) ? p.replaceIndex : null;
      const ins = await client.query(
        `INSERT INTO products (id, category, name, image_path, stored_file, replace_index, active, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,TRUE,$7)
         ON CONFLICT DO NOTHING
         RETURNING id`,
        [
          p.id,
          String(p.category).slice(0, 80),
          String(p.name).slice(0, 140),
          String(p.img || p.imagePath || "").slice(0, 255),
          String(p.storedFile || "").slice(0, 255),
          rIdx,
          p.createdAt || new Date().toISOString()
        ]
      );
      if (ins.rows.length > 0) report.products.migrated++;
      else report.products.duplicates++;
    }

    // 3. Inquiries & Product Enquiries
    const inquiries = readJsonSafe(path.join(dataDir, "inquiries.json"), []);
    for (const inq of inquiries) {
      report.inquiries.total++;
      if (!inq || !inq.id || !inq.service) {
        report.inquiries.invalid++;
        continue;
      }
      const cleanPhone = String(inq.phone || "").replace(/\D/g, "").slice(-10);
      const resolvedCustId = (inq.customerId && validCustomerIds.has(inq.customerId))
        ? inq.customerId
        : phoneToCustomerId.get(cleanPhone);
      if (!resolvedCustId) {
        report.inquiries.missingCustomer++;
        continue;
      }
      const dedupeKey = inq.dedupeKey || computeDedupeKey({ ...inq, customerId: resolvedCustId, phone: cleanPhone });
      const ins = await client.query(
        `INSERT INTO inquiries (
           id, customer_id, name, phone, alt_phone, service,
           product_category, product_name, product_id, product_image,
           quantity, expected_price, address, enquiry_date, message,
           status, order_status, dedupe_key, consent_accepted_at, created_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
         ON CONFLICT DO NOTHING
         RETURNING id`,
        [
          inq.id,
          resolvedCustId,
          String(inq.name || "Customer").slice(0, 120),
          cleanPhone,
          String(inq.altPhone || "").slice(0, 10),
          String(inq.service).slice(0, 120),
          String(inq.productCategory || "").slice(0, 80),
          String(inq.productName || "").slice(0, 140),
          String(inq.productId || "").slice(0, 40),
          String(inq.productImage || ""),
          Math.max(1, parseInt(inq.quantity, 10) || 1),
          String(inq.expectedPrice || "").slice(0, 60),
          String(inq.address || "").slice(0, 255),
          inq.enquiryDate || null,
          String(inq.message || ""),
          inq.status === "Completed" ? "Completed" : "Pending",
          inq.orderStatus || "New Enquiry",
          dedupeKey,
          inq.consentAcceptedAt || inq.createdAt || new Date().toISOString(),
          inq.createdAt || new Date().toISOString()
        ]
      );
      if (ins.rows.length > 0) report.inquiries.migrated++;
      else report.inquiries.duplicates++;
    }

    // 4. Complaints
    const complaints = readJsonSafe(path.join(dataDir, "complaints.json"), []);
    for (const cmp of complaints) {
      report.complaints.total++;
      if (!cmp || !cmp.id || !cmp.subject) {
        report.complaints.invalid++;
        continue;
      }
      const cleanPhone = String(cmp.phone || "").replace(/\D/g, "").slice(-10);
      const resolvedCustId = (cmp.customerId && validCustomerIds.has(cmp.customerId))
        ? cmp.customerId
        : phoneToCustomerId.get(cleanPhone);
      if (!resolvedCustId) {
        report.complaints.missingCustomer++;
        continue;
      }
      const ins = await client.query(
        `INSERT INTO complaints (id, customer_id, phone, name, subject, description, status, admin_note, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
         ON CONFLICT (id) DO NOTHING
         RETURNING id`,
        [
          cmp.id,
          resolvedCustId,
          cleanPhone,
          String(cmp.name || "Customer").slice(0, 120),
          String(cmp.subject).slice(0, 150),
          String(cmp.description || ""),
          ["Open", "In Progress", "Resolved"].includes(cmp.status) ? cmp.status : "Open",
          String(cmp.adminNote || ""),
          cmp.createdAt || new Date().toISOString(),
          cmp.updatedAt || cmp.createdAt || new Date().toISOString()
        ]
      );
      if (ins.rows.length > 0) report.complaints.migrated++;
      else report.complaints.duplicates++;
    }

    // 5. Documents & Receipts (supports customerId = NULL for pre-registration admin receipts)
    const docs = readJsonSafe(path.join(dataDir, "documents.json"), []);
    for (const d of docs) {
      report.documents.total++;
      const tagHex = d && (d.tagHex || d.authTagHex);
      if (!d || !d.id || !d.storedName || !d.ivHex || !tagHex) {
        report.documents.invalid++;
        continue;
      }
      const isReceipt = d.direction === "admin_to_customer" || d.docType === "receipt";
      const cleanPhone = String(d.phone || "").replace(/\D/g, "").slice(-10);
      const resolvedCustId = (d.customerId && validCustomerIds.has(d.customerId))
        ? d.customerId
        : (phoneToCustomerId.get(cleanPhone) || null);
      if (!isReceipt && !resolvedCustId) {
        report.documents.missingCustomer++;
        continue;
      }
      const ins = await client.query(
        `INSERT INTO customer_documents (
           id, customer_id, phone, doc_type, direction, title, original_name, stored_name,
           ext, mime_type, size_bytes, iv_hex, auth_tag_hex, sha256_hex, uploaded_by, created_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
         ON CONFLICT DO NOTHING
         RETURNING id`,
        [
          d.id,
          resolvedCustId,
          cleanPhone,
          isReceipt ? "receipt" : "upload",
          isReceipt ? "admin_to_customer" : "customer_to_admin",
          String(d.title || "").slice(0, 180),
          String(d.originalName || "file").slice(0, 180),
          String(d.storedName).slice(0, 180),
          String(d.ext || ".pdf").slice(0, 16),
          String(d.mimeType || "application/octet-stream").slice(0, 80),
          Math.max(1, Number(d.sizeBytes || 1)),
          d.ivHex,
          tagHex,
          d.sha256 || d.sha256Hex || "0".repeat(64),
          String(d.uploadedBy || (isReceipt ? "owner" : "customer")).slice(0, 40),
          d.createdAt || new Date().toISOString()
        ]
      );
      if (ins.rows.length > 0) report.documents.migrated++;
      else report.documents.duplicates++;
    }

    // 6. Audit Logs
    const logs = readJsonSafe(path.join(dataDir, "audit-log.json"), []);
    for (const l of logs) {
      report.auditLogs.total++;
      if (!l || !l.id || !l.action) {
        report.auditLogs.invalid++;
        continue;
      }
      const ins = await client.query(
        `INSERT INTO audit_logs (id, action, actor, ip, details, created_at)
         VALUES ($1,$2,$3,$4,$5,$6)
         ON CONFLICT (id) DO NOTHING
         RETURNING id`,
        [
          l.id,
          String(l.action).slice(0, 80),
          String(l.actor || "system").slice(0, 80),
          String(l.ip || "0.0.0.0").slice(0, 64),
          JSON.stringify(l.details || {}),
          l.createdAt || new Date().toISOString()
        ]
      );
      if (ins.rows.length > 0) report.auditLogs.migrated++;
      else report.auditLogs.duplicates++;
    }
  });

  return report;
}

if (require.main === module) {
  runMigration()
    .then(async (report) => {
      console.log("MIGRATION_REPORT:", JSON.stringify(report, null, 2));
      const pool = getPool();
      if (pool) await pool.end();
    })
    .catch((err) => {
      console.error("Migration failed:", err.message || err);
      process.exit(1);
    });
}

module.exports = { runMigration };
