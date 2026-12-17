/**
 * Suraj Infotech — Unified Data Repository
 * Production: Strictly PostgreSQL (parameterized queries + ACID transactions).
 * Development (when DATABASE_URL is unset): Local sharded JSON store for offline testing only.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const DEFAULT_RATE_ITEMS = require("./default-rates");
const db = require("./db");

function usePg() {
  if (process.env.NODE_ENV === "production") {
    if (!db.isPgConfigured()) {
      throw new Error("FATAL: DATABASE_URL is required in production. JSON fallback is disabled.");
    }
    return true;
  }
  return db.isPgConfigured();
}

function createRepo(paths) {
  const {
    INQUIRIES_FILE,
    CUSTOMERS_SHARDS_DIR,
    COMPLAINTS_FILE,
    DOCUMENTS_FILE,
    SHOP_PRODUCTS_FILE,
    AUDIT_LOG_FILE,
    PRIVATE_UPLOADS_DIR,
    ADMIN_LOCK_FILE,
    CUSTOMER_LOCK_FILE,
    INQUIRY_LOCK_FILE,
    SESSIONS_FILE,
    RATE_LIMITS_FILE
  } = paths;

  const SHARD_CACHE_MAX = 150;
  const shardCache = new Map();

  function readJson(filePath, fallback) {
    try {
      return JSON.parse(fs.readFileSync(filePath, "utf8") || JSON.stringify(fallback));
    } catch (_) {
      return fallback;
    }
  }

  function writeJsonAtomic(filePath, data) {
    const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), "utf8");
    fs.renameSync(tmpPath, filePath);
  }

  function getShardKey(phone) {
    const clean = String(phone || "").replace(/\D/g, "").slice(-10);
    return clean.length >= 3 ? clean.slice(-3) : "000";
  }

  function getShardPath(key) {
    return path.join(CUSTOMERS_SHARDS_DIR, `${key}.json`);
  }

  function loadShard(key) {
    if (shardCache.has(key)) {
      const val = shardCache.get(key);
      shardCache.delete(key);
      shardCache.set(key, val);
      return val;
    }
    const obj = readJson(getShardPath(key), {});
    if (shardCache.size >= SHARD_CACHE_MAX) {
      shardCache.delete(shardCache.keys().next().value);
    }
    shardCache.set(key, obj);
    return obj;
  }

  function saveCustomerShardJson(customer) {
    const key = getShardKey(customer.phone);
    const shard = loadShard(key);
    shard[customer.phone] = customer;
    writeJsonAtomic(getShardPath(key), shard);
  }

  function mapCustomerRow(r) {
    if (!r) return null;
    return {
      id: r.id,
      name: r.name,
      phone: r.phone,
      passwordHash: r.password_hash,
      activeSessionId: r.active_session_id || "",
      consentAcceptedAt: r.consent_accepted_at ? new Date(r.consent_accepted_at).toISOString() : null,
      passwordChangedAt: r.password_changed_at ? new Date(r.password_changed_at).toISOString() : null,
      passwordResetAt: r.password_reset_at ? new Date(r.password_reset_at).toISOString() : null,
      mustChangePassword: Boolean(r.must_change_password),
      createdAt: r.created_at ? new Date(r.created_at).toISOString() : new Date().toISOString()
    };
  }

  function mapInquiryRow(r) {
    return {
      id: r.id,
      customerId: r.customer_id,
      name: r.name,
      phone: r.phone,
      altPhone: r.alt_phone || "",
      service: r.service,
      productCategory: r.product_category || "",
      productName: r.product_name || "",
      productId: r.product_id || "",
      productImage: r.product_image || "",
      quantity: r.quantity || 1,
      expectedPrice: r.expected_price || "",
      address: r.address || "",
      enquiryDate: r.enquiry_date ? String(r.enquiry_date).slice(0, 10) : "",
      message: r.message || "",
      status: r.status || "Pending",
      orderStatus: r.order_status || "New Enquiry",
      consentAcceptedAt: r.consent_accepted_at ? new Date(r.consent_accepted_at).toISOString() : null,
      createdAt: r.created_at ? new Date(r.created_at).toISOString() : new Date().toISOString()
    };
  }

  function mapComplaintRow(r) {
    return {
      id: r.id,
      customerId: r.customer_id,
      phone: r.phone,
      name: r.name || "",
      subject: r.subject,
      description: r.description,
      status: r.status,
      adminNote: r.admin_note || "",
      createdAt: r.created_at ? new Date(r.created_at).toISOString() : new Date().toISOString(),
      updatedAt: r.updated_at ? new Date(r.updated_at).toISOString() : new Date().toISOString()
    };
  }

  function mapDocRow(r) {
    return {
      id: r.id,
      customerId: r.customer_id || null,
      phone: r.phone,
      docType: r.doc_type || "upload",
      direction: r.direction || (r.doc_type === "receipt" ? "admin_to_customer" : "customer_to_admin"),
      title: r.title || "",
      originalName: r.original_name,
      storedName: r.stored_name,
      ext: r.ext || path.extname(r.original_name || ".pdf"),
      mimeType: r.mime_type,
      sizeBytes: Number(r.size_bytes || 0),
      ivHex: r.iv_hex,
      tagHex: r.auth_tag_hex,
      sha256: r.sha256_hex,
      uploadedBy: r.uploaded_by || "customer",
      adminDownloadCount: Number(r.admin_download_count || 0),
      lastAdminDownloadAt: r.last_admin_download_at ? new Date(r.last_admin_download_at).toISOString() : null,
      expiresAt: r.expires_at ? new Date(r.expires_at).toISOString() : null,
      createdAt: r.created_at ? new Date(r.created_at).toISOString() : new Date().toISOString()
    };
  }

  // ==================== CUSTOMERS ====================
  async function findCustomerByPhone(phone) {
    if (!usePg()) {
      const key = getShardKey(phone);
      return loadShard(key)[phone] || null;
    }
    const res = await db.query("SELECT * FROM customers WHERE phone = $1 LIMIT 1", [phone]);
    return mapCustomerRow(res.rows[0]);
  }

  async function createCustomer(customer) {
    if (!usePg()) {
      const existing = loadShard(getShardKey(customer.phone))[customer.phone];
      if (existing) return { duplicate: true, customer: null };
      saveCustomerShardJson(customer);
      return { duplicate: false, customer };
    }
    return db.withTransaction(async (client) => {
      const ins = await client.query(
        `INSERT INTO customers (id, name, phone, password_hash, active_session_id, consent_accepted_at, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (phone) DO NOTHING
         RETURNING *`,
        [
          customer.id,
          customer.name,
          customer.phone,
          customer.passwordHash,
          customer.activeSessionId || "",
          customer.consentAcceptedAt || customer.createdAt,
          customer.createdAt
        ]
      );
      if (ins.rows.length === 0) return { duplicate: true, customer: null };
      // Link any prior admin receipts sent to this phone number before registration
      await client.query(
        `UPDATE customer_documents SET customer_id = $1
         WHERE phone = $2 AND customer_id IS NULL`,
        [customer.id, customer.phone]
      );
      return { duplicate: false, customer: mapCustomerRow(ins.rows[0]) };
    });
  }

  async function updateCustomerSession(phone, activeSessionId) {
    if (!usePg()) {
      const cust = loadShard(getShardKey(phone))[phone];
      if (!cust) return false;
      cust.activeSessionId = activeSessionId;
      saveCustomerShardJson(cust);
      return true;
    }
    await db.query("UPDATE customers SET active_session_id = $1 WHERE phone = $2", [activeSessionId, phone]);
    return true;
  }

  async function updateCustomerPassword(phone, { passwordHash, activeSessionId = "", isReset = false, mustChangePassword = false }) {
    const ts = new Date().toISOString();
    if (!usePg()) {
      const cust = loadShard(getShardKey(phone))[phone];
      if (!cust) return null;
      cust.passwordHash = passwordHash;
      cust.activeSessionId = activeSessionId;
      cust.mustChangePassword = Boolean(mustChangePassword);
      if (isReset) cust.passwordResetAt = ts;
      else cust.passwordChangedAt = ts;
      saveCustomerShardJson(cust);
      return cust;
    }
    const sql = isReset
      ? "UPDATE customers SET password_hash = $1, active_session_id = $2, password_reset_at = $3, must_change_password = $4 WHERE phone = $5 RETURNING *"
      : "UPDATE customers SET password_hash = $1, active_session_id = $2, password_changed_at = $3, must_change_password = $4 WHERE phone = $5 RETURNING *";
    const res = await db.query(sql, [passwordHash, activeSessionId, ts, Boolean(mustChangePassword), phone]);
    return mapCustomerRow(res.rows[0]);
  }

  async function listAdminCustomers({ q = "", exactPhone = "", page = 1, limit = 50 }) {
    if (!usePg()) {
      const inquiries = readJson(INQUIRIES_FILE, []);
      const docs = readJson(DOCUMENTS_FILE, []);
      const inqMap = new Map();
      const docMap = new Map();
      for (const i of inquiries) inqMap.set(i.phone, (inqMap.get(i.phone) || 0) + 1);
      for (const d of docs) docMap.set(d.phone, (docMap.get(d.phone) || 0) + 1);
      const results = [];
      if (exactPhone) {
        const c = loadShard(getShardKey(exactPhone))[exactPhone];
        if (c) {
          results.push({
            id: c.id, name: c.name, phone: c.phone, createdAt: c.createdAt,
            inquiryCount: inqMap.get(c.phone) || 0, docCount: docMap.get(c.phone) || 0
          });
        }
      } else if (fs.existsSync(CUSTOMERS_SHARDS_DIR)) {
        const ql = q.toLowerCase();
        for (const f of fs.readdirSync(CUSTOMERS_SHARDS_DIR)) {
          if (!f.endsWith(".json")) continue;
          const shard = readJson(path.join(CUSTOMERS_SHARDS_DIR, f), {});
          for (const c of Object.values(shard || {})) {
            if (!c || !c.phone) continue;
            if (!ql || String(c.name || "").toLowerCase().includes(ql) || String(c.phone).includes(ql)) {
              results.push({
                id: c.id, name: c.name, phone: c.phone, createdAt: c.createdAt,
                inquiryCount: inqMap.get(c.phone) || 0, docCount: docMap.get(c.phone) || 0
              });
            }
          }
        }
      }
      results.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
      const start = (page - 1) * limit;
      return { total: results.length, data: results.slice(start, start + limit) };
    }

    const offset = (page - 1) * limit;
    if (exactPhone) {
      const res = await db.query(
        `SELECT c.id, c.name, c.phone, c.created_at,
                (SELECT COUNT(*)::int FROM inquiries i WHERE i.customer_id = c.id) AS inquiry_count,
                (SELECT COUNT(*)::int FROM customer_documents d WHERE d.customer_id = c.id) AS doc_count
         FROM customers c WHERE c.phone = $1 LIMIT 1`,
        [exactPhone]
      );
      const rows = res.rows.map((r) => ({
        id: r.id, name: r.name, phone: r.phone,
        createdAt: new Date(r.created_at).toISOString(),
        inquiryCount: r.inquiry_count, docCount: r.doc_count
      }));
      return { total: rows.length, data: rows };
    }

    const pattern = q ? `%${q}%` : "%";
    const countRes = await db.query(
      "SELECT COUNT(*)::int AS total FROM customers WHERE ($1 = '%' OR name ILIKE $1 OR phone LIKE $1)",
      [pattern]
    );
    const listRes = await db.query(
      `SELECT c.id, c.name, c.phone, c.created_at,
              (SELECT COUNT(*)::int FROM inquiries i WHERE i.customer_id = c.id) AS inquiry_count,
              (SELECT COUNT(*)::int FROM customer_documents d WHERE d.customer_id = c.id) AS doc_count
       FROM customers c
       WHERE ($1 = '%' OR c.name ILIKE $1 OR c.phone LIKE $1)
       ORDER BY c.created_at DESC
       LIMIT $2 OFFSET $3`,
      [pattern, limit, offset]
    );
    return {
      total: countRes.rows[0]?.total || 0,
      data: listRes.rows.map((r) => ({
        id: r.id, name: r.name, phone: r.phone,
        createdAt: new Date(r.created_at).toISOString(),
        inquiryCount: r.inquiry_count, docCount: r.doc_count
      }))
    };
  }

  async function deleteCustomerAccount(custId, phone) {
    if (!usePg()) {
      const docs = readJson(DOCUMENTS_FILE, []);
      const removedStoredNames = [];
      const keepDocs = [];
      for (const d of docs) {
        if (d.customerId === custId || (d.direction === "admin_to_customer" && d.phone === phone)) {
          removedStoredNames.push(d.storedName);
        } else keepDocs.push(d);
      }
      writeJsonAtomic(DOCUMENTS_FILE, keepDocs);
      writeJsonAtomic(INQUIRIES_FILE, readJson(INQUIRIES_FILE, []).filter((i) => i.customerId !== custId && i.phone !== phone));
      writeJsonAtomic(COMPLAINTS_FILE, readJson(COMPLAINTS_FILE, []).filter((c) => c.customerId !== custId && c.phone !== phone));
      const sk = getShardKey(phone);
      const shard = loadShard(sk);
      if (shard[phone]) { delete shard[phone]; writeJsonAtomic(getShardPath(sk), shard); }
      return removedStoredNames;
    }

    return db.withTransaction(async (client) => {
      const docRows = await client.query(
        "SELECT stored_name FROM customer_documents WHERE customer_id = $1 OR phone = $2",
        [custId, phone]
      );
      await client.query("DELETE FROM customer_documents WHERE customer_id = $1 OR phone = $2", [custId, phone]);
      await client.query("DELETE FROM inquiries WHERE customer_id = $1 OR phone = $2", [custId, phone]);
      await client.query("DELETE FROM complaints WHERE customer_id = $1 OR phone = $2", [custId, phone]);
      await client.query("DELETE FROM sessions WHERE subject_id = $1 OR phone = $2", [custId, phone]);
      await client.query("DELETE FROM customers WHERE id = $1", [custId]);
      return docRows.rows.map((r) => r.stored_name);
    });
  }

  // ==================== INQUIRIES & ORDERS (DUPLICATE ORDER PREVENTION) ====================
  function computeInquiryDedupeKey(inq) {
    // Prevents accidental double-submit of identical order within a 30-second bucket
    const bucket = Math.floor(Date.now() / 30000);
    const raw = `${inq.customerId}|${inq.service}|${inq.quantity || 1}|${inq.expectedPrice || ""}|${inq.message || ""}|${bucket}`;
    return crypto.createHash("sha256").update(raw).digest("hex");
  }

  async function createInquiry(inq) {
    const dedupeKey = inq.dedupeKey || computeInquiryDedupeKey(inq);
    if (!usePg()) {
      const list = readJson(INQUIRIES_FILE, []);
      const dup = list.find((x) => x.dedupeKey === dedupeKey);
      if (dup) return { duplicate: true, data: dup };
      const item = { ...inq, dedupeKey };
      list.push(item);
      writeJsonAtomic(INQUIRIES_FILE, list);
      return { duplicate: false, data: item };
    }
    const res = await db.query(
      `INSERT INTO inquiries (
         id, customer_id, name, phone, alt_phone, service,
         product_category, product_name, product_id, product_image,
         quantity, expected_price, address, enquiry_date, message,
         status, order_status, dedupe_key, consent_accepted_at, created_at
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
       ON CONFLICT (dedupe_key) DO NOTHING
       RETURNING *`,
      [
        inq.id, inq.customerId, inq.name, inq.phone, inq.altPhone || "", inq.service,
        inq.productCategory || "", inq.productName || "", inq.productId || "", inq.productImage || "",
        inq.quantity || 1, inq.expectedPrice || "", inq.address || "", inq.enquiryDate || null,
        inq.message || "", inq.status || "Pending", inq.orderStatus || "New Enquiry",
        dedupeKey, inq.consentAcceptedAt || inq.createdAt, inq.createdAt
      ]
    );
    if (res.rows.length === 0) {
      const existing = await db.query("SELECT * FROM inquiries WHERE dedupe_key = $1 LIMIT 1", [dedupeKey]);
      return { duplicate: true, data: existing.rows[0] ? mapInquiryRow(existing.rows[0]) : inq };
    }
    return { duplicate: false, data: mapInquiryRow(res.rows[0]) };
  }

  async function listCustomerInquiries(customerId, phone) {
    if (!usePg()) {
      return readJson(INQUIRIES_FILE, [])
        .filter((i) => (i.customerId ? i.customerId === customerId : String(i.phone).replace(/\D/g, "").slice(-10) === phone))
        .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    }
    const res = await db.query(
      "SELECT * FROM inquiries WHERE customer_id = $1 ORDER BY created_at DESC LIMIT 200",
      [customerId]
    );
    return res.rows.map(mapInquiryRow);
  }

  async function listAdminInquiries({ page = 1, limit = 200 }) {
    if (!usePg()) {
      const all = readJson(INQUIRIES_FILE, []).sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
      const start = (page - 1) * limit;
      return { total: all.length, data: all.slice(start, start + limit) };
    }
    const offset = (page - 1) * limit;
    const countRes = await db.query("SELECT COUNT(*)::int AS total FROM inquiries");
    const listRes = await db.query(
      "SELECT * FROM inquiries ORDER BY created_at DESC LIMIT $1 OFFSET $2",
      [limit, offset]
    );
    return { total: countRes.rows[0]?.total || 0, data: listRes.rows.map(mapInquiryRow) };
  }

  async function updateInquiryStatus(id, { status, orderStatus, validOrderStatuses }) {
    if (!usePg()) {
      const inquiries = readJson(INQUIRIES_FILE, []);
      const idx = inquiries.findIndex((item) => item.id === id);
      if (idx === -1) return null;
      if (orderStatus && validOrderStatuses.has(orderStatus)) {
        inquiries[idx].orderStatus = orderStatus;
        if (orderStatus === "Delivered") inquiries[idx].status = "Completed";
        else if (orderStatus === "New Enquiry") inquiries[idx].status = "Pending";
      }
      if (status === "Pending" || status === "Completed") {
        inquiries[idx].status = status;
        if (status === "Completed" && (!inquiries[idx].orderStatus || inquiries[idx].orderStatus === "New Enquiry")) {
          inquiries[idx].orderStatus = "Delivered";
        }
      }
      writeJsonAtomic(INQUIRIES_FILE, inquiries);
      return inquiries[idx];
    }
    return db.withTransaction(async (client) => {
      const curRes = await client.query("SELECT * FROM inquiries WHERE id = $1 FOR UPDATE", [id]);
      if (curRes.rows.length === 0) return null;
      const cur = curRes.rows[0];
      let nextStatus = cur.status;
      let nextOrderStatus = cur.order_status;
      if (orderStatus && validOrderStatuses.has(orderStatus)) {
        nextOrderStatus = orderStatus;
        if (orderStatus === "Delivered") nextStatus = "Completed";
        else if (orderStatus === "New Enquiry") nextStatus = "Pending";
      }
      if (status === "Pending" || status === "Completed") {
        nextStatus = status;
        if (status === "Completed" && (!nextOrderStatus || nextOrderStatus === "New Enquiry")) {
          nextOrderStatus = "Delivered";
        }
      }
      const upd = await client.query(
        "UPDATE inquiries SET status = $1, order_status = $2 WHERE id = $3 RETURNING *",
        [nextStatus, nextOrderStatus, id]
      );
      return mapInquiryRow(upd.rows[0]);
    });
  }

  async function deleteInquiry(id) {
    if (!usePg()) {
      const inquiries = readJson(INQUIRIES_FILE, []);
      const filtered = inquiries.filter((item) => item.id !== id);
      if (filtered.length === inquiries.length) return false;
      writeJsonAtomic(INQUIRIES_FILE, filtered);
      return true;
    }
    const res = await db.query("DELETE FROM inquiries WHERE id = $1 RETURNING id", [id]);
    return res.rows.length > 0;
  }

  // ==================== COMPLAINTS ====================
  async function createComplaint(cmp) {
    if (!usePg()) {
      const list = readJson(COMPLAINTS_FILE, []);
      list.push(cmp);
      writeJsonAtomic(COMPLAINTS_FILE, list);
      return cmp;
    }
    const res = await db.query(
      `INSERT INTO complaints (id, customer_id, phone, name, subject, description, status, admin_note, created_at, updated_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
      [cmp.id, cmp.customerId, cmp.phone, cmp.name || "", cmp.subject, cmp.description, cmp.status || "Open", cmp.adminNote || "", cmp.createdAt, cmp.createdAt]
    );
    return mapComplaintRow(res.rows[0]);
  }

  async function listCustomerComplaints(customerId) {
    if (!usePg()) {
      return readJson(COMPLAINTS_FILE, [])
        .filter((c) => c.customerId === customerId)
        .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    }
    const res = await db.query("SELECT * FROM complaints WHERE customer_id = $1 ORDER BY created_at DESC LIMIT 100", [customerId]);
    return res.rows.map(mapComplaintRow);
  }

  async function listAdminComplaints() {
    if (!usePg()) {
      return readJson(COMPLAINTS_FILE, []).sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    }
    const res = await db.query("SELECT * FROM complaints ORDER BY created_at DESC LIMIT 200");
    return res.rows.map(mapComplaintRow);
  }

  async function updateComplaint(id, { status, adminNote }) {
    if (!usePg()) {
      const all = readJson(COMPLAINTS_FILE, []);
      const idx = all.findIndex((c) => c.id === id);
      if (idx === -1) return null;
      if (["Open", "In Progress", "Resolved"].includes(status)) all[idx].status = status;
      if (adminNote !== undefined) all[idx].adminNote = adminNote;
      all[idx].updatedAt = new Date().toISOString();
      writeJsonAtomic(COMPLAINTS_FILE, all);
      return all[idx];
    }
    const curRes = await db.query("SELECT * FROM complaints WHERE id = $1 LIMIT 1", [id]);
    if (curRes.rows.length === 0) return null;
    const cur = curRes.rows[0];
    const nextStatus = ["Open", "In Progress", "Resolved"].includes(status) ? status : cur.status;
    const nextNote = adminNote !== undefined ? adminNote : cur.admin_note;
    const upd = await db.query(
      "UPDATE complaints SET status = $1, admin_note = $2, updated_at = NOW() WHERE id = $3 RETURNING *",
      [nextStatus, nextNote, id]
    );
    return mapComplaintRow(upd.rows[0]);
  }

  // ==================== ENCRYPTED DOCUMENTS & RECEIPTS ====================
  function computeReceiptExpiry(createdAt, expiresAt, retentionDays = 30) {
    if (expiresAt) return new Date(expiresAt).toISOString();
    const baseMs = createdAt ? new Date(createdAt).getTime() : Date.now();
    return new Date(baseMs + retentionDays * 24 * 60 * 60 * 1000).toISOString();
  }

  async function createDocument(doc) {
    const isReceipt = doc.direction === "admin_to_customer" || doc.docType === "receipt";
    const expiresAt = doc.expiresAt || (isReceipt ? computeReceiptExpiry(doc.createdAt, null, 30) : null);
    if (!usePg()) {
      const docs = readJson(DOCUMENTS_FILE, []);
      const record = {
        ...doc,
        adminDownloadCount: Number(doc.adminDownloadCount || 0),
        lastAdminDownloadAt: doc.lastAdminDownloadAt || null,
        expiresAt
      };
      docs.push(record);
      writeJsonAtomic(DOCUMENTS_FILE, docs);
      return record;
    }
    const docType = isReceipt ? "receipt" : "upload";
    const direction = doc.direction || "customer_to_admin";
    const mime = doc.ext === ".pdf" ? "application/pdf" : (doc.ext === ".png" ? "image/png" : "image/jpeg");
    const res = await db.query(
      `INSERT INTO customer_documents (
         id, customer_id, phone, doc_type, direction, title, original_name, stored_name,
         ext, mime_type, size_bytes, iv_hex, auth_tag_hex, sha256_hex, uploaded_by, created_at, expires_at
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
       RETURNING *`,
      [
        doc.id, doc.customerId || null, doc.phone, docType, direction, doc.title || "",
        doc.originalName, doc.storedName, doc.ext || ".pdf", mime, doc.sizeBytes,
        doc.ivHex, doc.tagHex, doc.sha256, doc.uploadedBy || "customer", doc.createdAt, expiresAt
      ]
    );
    return mapDocRow(res.rows[0]);
  }

  async function listCustomerDocuments(customerId, maxAdminDownloads = 5) {
    if (!usePg()) {
      return readJson(DOCUMENTS_FILE, [])
        .filter((d) => d.customerId === customerId && (!d.direction || d.direction === "customer_to_admin"))
        .map((d) => ({
          id: d.id,
          originalName: d.originalName,
          sizeBytes: d.sizeBytes,
          createdAt: d.createdAt,
          adminDownloadCount: Number(d.adminDownloadCount || 0),
          maxAdminDownloads
        }));
    }
    const res = await db.query(
      "SELECT id, original_name, size_bytes, created_at, admin_download_count FROM customer_documents WHERE customer_id = $1 AND doc_type = 'upload' ORDER BY created_at DESC LIMIT 200",
      [customerId]
    );
    return res.rows.map((d) => ({
      id: d.id,
      originalName: d.original_name,
      sizeBytes: d.size_bytes,
      createdAt: new Date(d.created_at).toISOString(),
      adminDownloadCount: Number(d.admin_download_count || 0),
      maxAdminDownloads
    }));
  }

  async function listCustomerReceipts(phone, customerId, receiptRetentionDays = 30) {
    const now = Date.now();
    if (!usePg()) {
      return readJson(DOCUMENTS_FILE, [])
        .filter((d) => {
          if (d.direction !== "admin_to_customer" || d.phone !== phone) return false;
          const expIso = computeReceiptExpiry(d.createdAt, d.expiresAt, receiptRetentionDays);
          return new Date(expIso).getTime() > now;
        })
        .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
        .map((d) => ({
          id: d.id,
          title: d.title || "Work Slip / Receipt",
          originalName: d.originalName,
          sizeBytes: d.sizeBytes,
          createdAt: d.createdAt,
          expiresAt: computeReceiptExpiry(d.createdAt, d.expiresAt, receiptRetentionDays)
        }));
    }
    const res = await db.query(
      `SELECT id, title, original_name, size_bytes, created_at, expires_at
       FROM customer_documents
       WHERE doc_type = 'receipt'
         AND (phone = $1 OR ($2::text IS NOT NULL AND customer_id = $2))
         AND COALESCE(expires_at, created_at + ($3 * INTERVAL '1 day')) > NOW()
       ORDER BY created_at DESC LIMIT 200`,
      [phone, customerId || null, receiptRetentionDays]
    );
    return res.rows.map((d) => ({
      id: d.id,
      title: d.title || "Work Slip / Receipt",
      originalName: d.original_name,
      sizeBytes: d.size_bytes,
      createdAt: new Date(d.created_at).toISOString(),
      expiresAt: computeReceiptExpiry(d.created_at, d.expires_at, receiptRetentionDays)
    }));
  }

  async function listAdminDocuments(limit = 200, maxAdminDownloads = 5) {
    if (!usePg()) {
      return readJson(DOCUMENTS_FILE, [])
        .filter((d) => !d.direction || d.direction === "customer_to_admin")
        .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
        .slice(0, limit)
        .map((d) => ({
          id: d.id,
          phone: d.phone,
          originalName: d.originalName,
          sizeBytes: d.sizeBytes,
          createdAt: d.createdAt,
          adminDownloadCount: Number(d.adminDownloadCount || 0),
          maxAdminDownloads
        }));
    }
    const res = await db.query(
      "SELECT id, phone, original_name, size_bytes, created_at, admin_download_count FROM customer_documents WHERE doc_type = 'upload' ORDER BY created_at DESC LIMIT $1",
      [limit]
    );
    return res.rows.map((d) => ({
      id: d.id,
      phone: d.phone,
      originalName: d.original_name,
      sizeBytes: d.size_bytes,
      createdAt: new Date(d.created_at).toISOString(),
      adminDownloadCount: Number(d.admin_download_count || 0),
      maxAdminDownloads
    }));
  }

  async function listAdminReceipts(limit = 200, receiptRetentionDays = 30) {
    const now = Date.now();
    if (!usePg()) {
      return readJson(DOCUMENTS_FILE, [])
        .filter((d) => {
          if (d.direction !== "admin_to_customer") return false;
          const expIso = computeReceiptExpiry(d.createdAt, d.expiresAt, receiptRetentionDays);
          return new Date(expIso).getTime() > now;
        })
        .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
        .slice(0, limit)
        .map((d) => ({
          id: d.id,
          phone: d.phone,
          title: d.title || "Work Slip / Receipt",
          originalName: d.originalName,
          sizeBytes: d.sizeBytes,
          createdAt: d.createdAt,
          expiresAt: computeReceiptExpiry(d.createdAt, d.expiresAt, receiptRetentionDays)
        }));
    }
    const res = await db.query(
      `SELECT id, phone, title, original_name, size_bytes, created_at, expires_at
       FROM customer_documents
       WHERE doc_type = 'receipt'
         AND COALESCE(expires_at, created_at + ($2 * INTERVAL '1 day')) > NOW()
       ORDER BY created_at DESC LIMIT $1`,
      [limit, receiptRetentionDays]
    );
    return res.rows.map((d) => ({
      id: d.id,
      phone: d.phone,
      title: d.title || "Work Slip / Receipt",
      originalName: d.original_name,
      sizeBytes: d.size_bytes,
      createdAt: new Date(d.created_at).toISOString(),
      expiresAt: computeReceiptExpiry(d.created_at, d.expires_at, receiptRetentionDays)
    }));
  }

  async function findDocumentById(id) {
    if (!usePg()) {
      return readJson(DOCUMENTS_FILE, []).find((d) => d.id === id) || null;
    }
    const res = await db.query("SELECT * FROM customer_documents WHERE id = $1 LIMIT 1", [id]);
    return res.rows[0] ? mapDocRow(res.rows[0]) : null;
  }

  async function listAllDocumentsMeta() {
    if (!usePg()) return readJson(DOCUMENTS_FILE, []);
    const res = await db.query("SELECT * FROM customer_documents ORDER BY created_at ASC");
    return res.rows.map(mapDocRow);
  }

  async function updateDocumentEncryption(id, { ivHex, tagHex }) {
    if (!usePg()) {
      const docs = readJson(DOCUMENTS_FILE, []);
      const idx = docs.findIndex((d) => d.id === id);
      if (idx === -1) return false;
      docs[idx].ivHex = ivHex;
      docs[idx].tagHex = tagHex;
      writeJsonAtomic(DOCUMENTS_FILE, docs);
      return true;
    }
    const res = await db.query(
      "UPDATE customer_documents SET iv_hex = $1, auth_tag_hex = $2 WHERE id = $3",
      [ivHex, tagHex, id]
    );
    return res.rowCount > 0;
  }

  async function deleteCustomerDocument(id, customerId) {
    if (!usePg()) {
      const docs = readJson(DOCUMENTS_FILE, []);
      const idx = docs.findIndex((d) => d.id === id && d.customerId === customerId);
      if (idx === -1) return null;
      const [doc] = docs.splice(idx, 1);
      writeJsonAtomic(DOCUMENTS_FILE, docs);
      return doc;
    }
    const res = await db.query(
      "DELETE FROM customer_documents WHERE id = $1 AND customer_id = $2 RETURNING *",
      [id, customerId]
    );
    return res.rows[0] ? mapDocRow(res.rows[0]) : null;
  }

  async function deleteAdminReceipt(id) {
    if (!usePg()) {
      const docs = readJson(DOCUMENTS_FILE, []);
      const idx = docs.findIndex((d) => d.id === id && d.direction === "admin_to_customer");
      if (idx === -1) return null;
      const [doc] = docs.splice(idx, 1);
      writeJsonAtomic(DOCUMENTS_FILE, docs);
      return doc;
    }
    const res = await db.query(
      "DELETE FROM customer_documents WHERE id = $1 AND doc_type = 'receipt' RETURNING *",
      [id]
    );
    return res.rows[0] ? mapDocRow(res.rows[0]) : null;
  }

  async function recordAdminDocumentDownload(id, maxDownloads = 5, debounceMs = 10000) {
    const now = Date.now();
    if (!usePg()) {
      const docs = readJson(DOCUMENTS_FILE, []);
      const idx = docs.findIndex((d) => d.id === id && (!d.direction || d.direction === "customer_to_admin"));
      if (idx === -1) return { found: false };
      const doc = docs[idx];
      const lastMs = doc.lastAdminDownloadAt ? new Date(doc.lastAdminDownloadAt).getTime() : 0;
      const debounced = Boolean(debounceMs > 0 && lastMs && (now - lastMs) < debounceMs);
      if (!debounced) {
        doc.adminDownloadCount = Number(doc.adminDownloadCount || 0) + 1;
        doc.lastAdminDownloadAt = new Date(now).toISOString();
      }
      const count = Number(doc.adminDownloadCount || 0);
      const deleted = count >= maxDownloads;
      if (deleted) {
        docs.splice(idx, 1);
      }
      if (!debounced || deleted) {
        writeJsonAtomic(DOCUMENTS_FILE, docs);
      }
      return {
        found: true,
        count,
        maxDownloads,
        remaining: Math.max(0, maxDownloads - count),
        debounced,
        deleted,
        doc
      };
    }
    return db.withTransaction(async (client) => {
      const sel = await client.query(
        "SELECT * FROM customer_documents WHERE id = $1 AND doc_type = 'upload' FOR UPDATE",
        [id]
      );
      if (!sel.rows[0]) return { found: false };
      const row = sel.rows[0];
      const lastMs = row.last_admin_download_at ? new Date(row.last_admin_download_at).getTime() : 0;
      const debounced = Boolean(debounceMs > 0 && lastMs && (now - lastMs) < debounceMs);
      const count = debounced ? Number(row.admin_download_count || 0) : Number(row.admin_download_count || 0) + 1;
      const deleted = count >= maxDownloads;
      if (deleted) {
        await client.query("DELETE FROM customer_documents WHERE id = $1", [id]);
      } else if (!debounced) {
        await client.query(
          "UPDATE customer_documents SET admin_download_count = $1, last_admin_download_at = NOW() WHERE id = $2",
          [count, id]
        );
      }
      return {
        found: true,
        count,
        maxDownloads,
        remaining: Math.max(0, maxDownloads - count),
        debounced,
        deleted,
        doc: mapDocRow(row)
      };
    });
  }

  async function purgeExpiredDocuments(docCutoffMs, receiptCutoffMs = docCutoffMs) {
    const now = Date.now();
    const docCutoffIso = new Date(docCutoffMs).toISOString();
    const receiptCutoffIso = new Date(receiptCutoffMs).toISOString();
    if (!usePg()) {
      const docs = readJson(DOCUMENTS_FILE, []);
      const fresh = [];
      const removed = [];
      for (const d of docs) {
        const isReceipt = d.direction === "admin_to_customer" || d.docType === "receipt";
        const createdMs = new Date(d.createdAt).getTime();
        const expired = isReceipt
          ? ((d.expiresAt && new Date(d.expiresAt).getTime() <= now) || createdMs < receiptCutoffMs)
          : (createdMs < docCutoffMs);
        if (expired) removed.push(d.storedName);
        else fresh.push(d);
      }
      if (removed.length) writeJsonAtomic(DOCUMENTS_FILE, fresh);
      return removed;
    }
    const res = await db.query(
      `DELETE FROM customer_documents
       WHERE (doc_type = 'receipt' AND (expires_at <= NOW() OR (expires_at IS NULL AND created_at < $2)))
          OR (doc_type <> 'receipt' AND created_at < $1)
       RETURNING stored_name`,
      [docCutoffIso, receiptCutoffIso]
    );
    return res.rows.map((r) => r.stored_name);
  }

  // ==================== SHOP PRODUCTS ====================
  async function listShopProducts() {
    if (!usePg()) {
      return readJson(SHOP_PRODUCTS_FILE, []).slice().reverse();
    }
    const res = await db.query("SELECT * FROM products WHERE active = TRUE ORDER BY created_at DESC");
    return res.rows.map((p) => ({
      id: p.id,
      category: p.category,
      name: p.name,
      replaceIndex: p.replace_index === null || p.replace_index === undefined ? null : Number(p.replace_index),
      img: p.image_path,
      storedFile: p.stored_file,
      createdAt: new Date(p.created_at).toISOString()
    }));
  }

  async function createShopProduct(item) {
    if (!usePg()) {
      let list = readJson(SHOP_PRODUCTS_FILE, []);
      let removedFile = null;
      if (item.replaceIndex !== null) {
        const prev = list.find((p) => p.category === item.category && p.replaceIndex === item.replaceIndex);
        if (prev && prev.storedFile) removedFile = prev.storedFile;
        list = list.filter((p) => !(p.category === item.category && p.replaceIndex === item.replaceIndex));
      }
      list.push(item);
      writeJsonAtomic(SHOP_PRODUCTS_FILE, list);
      return { item, removedFile };
    }
    return db.withTransaction(async (client) => {
      let removedFile = null;
      if (item.replaceIndex !== null) {
        const prev = await client.query(
          "DELETE FROM products WHERE category = $1 AND replace_index = $2 RETURNING stored_file",
          [item.category, item.replaceIndex]
        );
        if (prev.rows[0]?.stored_file) removedFile = prev.rows[0].stored_file;
      }
      await client.query(
        `INSERT INTO products (id, category, name, image_path, stored_file, replace_index, active, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,TRUE,$7)`,
        [item.id, item.category, item.name, item.img, item.storedFile, item.replaceIndex, item.createdAt]
      );
      return { item, removedFile };
    });
  }

  async function deleteShopProduct(id) {
    if (!usePg()) {
      const list = readJson(SHOP_PRODUCTS_FILE, []);
      const item = list.find((p) => p.id === id);
      if (!item) return null;
      writeJsonAtomic(SHOP_PRODUCTS_FILE, list.filter((p) => p.id !== id));
      return item;
    }
    const res = await db.query("DELETE FROM products WHERE id = $1 RETURNING *", [id]);
    if (res.rows.length === 0) return null;
    const p = res.rows[0];
    return { id: p.id, name: p.name, storedFile: p.stored_file };
  }

  // ==================== REPORTS & AUDIT LOGS ====================
  async function getReports() {
    if (!usePg()) {
      const inquiries = readJson(INQUIRIES_FILE, []);
      const complaints = readJson(COMPLAINTS_FILE, []);
      const today = new Date().toISOString().slice(0, 10);
      const month = today.slice(0, 7);
      return {
        daily: {
          inquiries: inquiries.filter((i) => String(i.createdAt).startsWith(today)).length,
          complaints: complaints.filter((c) => String(c.createdAt).startsWith(today)).length
        },
        monthly: {
          inquiries: inquiries.filter((i) => String(i.createdAt).startsWith(month)).length,
          completedInquiries: inquiries.filter((i) => String(i.createdAt).startsWith(month) && i.status === "Completed").length,
          complaints: complaints.filter((c) => String(c.createdAt).startsWith(month)).length
        }
      };
    }
    const inqRes = await db.query(`
      SELECT
        COUNT(*) FILTER (WHERE created_at >= date_trunc('day', NOW()))::int AS daily_inq,
        COUNT(*) FILTER (WHERE created_at >= date_trunc('month', NOW()))::int AS monthly_inq,
        COUNT(*) FILTER (WHERE created_at >= date_trunc('month', NOW()) AND status = 'Completed')::int AS monthly_done
      FROM inquiries
    `);
    const cmpRes = await db.query(`
      SELECT
        COUNT(*) FILTER (WHERE created_at >= date_trunc('day', NOW()))::int AS daily_cmp,
        COUNT(*) FILTER (WHERE created_at >= date_trunc('month', NOW()))::int AS monthly_cmp
      FROM complaints
    `);
    return {
      daily: { inquiries: inqRes.rows[0]?.daily_inq || 0, complaints: cmpRes.rows[0]?.daily_cmp || 0 },
      monthly: {
        inquiries: inqRes.rows[0]?.monthly_inq || 0,
        completedInquiries: inqRes.rows[0]?.monthly_done || 0,
        complaints: cmpRes.rows[0]?.monthly_cmp || 0
      }
    };
  }

  async function appendAuditLog(entry) {
    if (!usePg()) {
      try {
        const logs = readJson(AUDIT_LOG_FILE, []);
        logs.push(entry);
        if (logs.length > 5000) logs.splice(0, logs.length - 5000);
        writeJsonAtomic(AUDIT_LOG_FILE, logs);
      } catch (_) {}
      return;
    }
    try {
      await db.query(
        "INSERT INTO audit_logs (id, action, actor, ip, details, created_at) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO NOTHING",
        [entry.id, entry.action, entry.actor, entry.ip, JSON.stringify(entry.details || {}), entry.createdAt]
      );
    } catch (_) {}
  }

  async function listAuditLogs(limit = 200) {
    if (!usePg()) {
      return readJson(AUDIT_LOG_FILE, []).slice().reverse().slice(0, limit);
    }
    const res = await db.query("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT $1", [limit]);
    return res.rows.map((r) => ({
      id: r.id, action: r.action, actor: r.actor, ip: r.ip, details: r.details || {},
      createdAt: new Date(r.created_at).toISOString()
    }));
  }

  async function clearAuditLogs() {
    if (!usePg()) {
      writeJsonAtomic(AUDIT_LOG_FILE, []);
      return;
    }
    await db.query("DELETE FROM audit_logs");
  }

  // ==================== OTP STORE (PG IN PROD, MEMORY IN DEV) ====================
  const devOtpMap = new Map();
  async function saveOtp(phone, otpHash, expiresAtMs) {
    const nowMs = Date.now();
    if (!usePg()) {
      const prev = devOtpMap.get(phone);
      devOtpMap.set(phone, {
        otpHash,
        attempts: 0,
        lastSentAt: nowMs,
        resendCount: prev ? (prev.resendCount || 1) + 1 : 1,
        expiresAt: expiresAtMs
      });
      return;
    }
    await db.query(
      `INSERT INTO otp_requests (phone, otp_hash, attempts, last_sent_at, resend_count, expires_at, created_at)
       VALUES ($1, $2, 0, NOW(), 1, $3, NOW())
       ON CONFLICT (phone) DO UPDATE
       SET otp_hash = EXCLUDED.otp_hash,
           attempts = 0,
           last_sent_at = NOW(),
           resend_count = otp_requests.resend_count + 1,
           expires_at = EXCLUDED.expires_at,
           created_at = NOW()`,
      [phone, otpHash, new Date(expiresAtMs).toISOString()]
    );
  }

  async function getOtp(phone) {
    if (!usePg()) return devOtpMap.get(phone) || null;
    const res = await db.query("SELECT * FROM otp_requests WHERE phone = $1 LIMIT 1", [phone]);
    const r = res.rows[0];
    if (!r) return null;
    return {
      otpHash: r.otp_hash,
      attempts: r.attempts,
      lastSentAt: r.last_sent_at ? new Date(r.last_sent_at).getTime() : 0,
      resendCount: r.resend_count || 1,
      expiresAt: new Date(r.expires_at).getTime()
    };
  }

  // ==================== DURABLE SESSIONS (PG IN PROD, JSON IN DEV) ====================
  function loadDevSessionsObj() {
    if (!SESSIONS_FILE) return { admin: {}, customer: {} };
    return readJson(SESSIONS_FILE, { admin: {}, customer: {} });
  }
  function saveDevSessionsObj(obj) {
    if (SESSIONS_FILE) writeJsonAtomic(SESSIONS_FILE, obj);
  }

  async function createSession({ tokenHash, subjectType, subjectId, role = "customer", phone = "", userAgentHash = "", expiresAtMs }) {
    if (!usePg()) {
      const obj = loadDevSessionsObj();
      const bucket = subjectType === "admin" ? "admin" : "customer";
      if (!obj[bucket]) obj[bucket] = {};
      obj[bucket][tokenHash] = {
        subjectType,
        subjectId,
        role,
        phone,
        userAgentHash,
        expiresAt: expiresAtMs,
        createdAt: Date.now()
      };
      saveDevSessionsObj(obj);
      return;
    }
    await db.query(
      `INSERT INTO sessions (token_hash, subject_type, subject_id, role, phone, user_agent_hash, expires_at, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,NOW())
       ON CONFLICT (token_hash) DO UPDATE
       SET subject_type = EXCLUDED.subject_type,
           subject_id = EXCLUDED.subject_id,
           role = EXCLUDED.role,
           phone = EXCLUDED.phone,
           user_agent_hash = EXCLUDED.user_agent_hash,
           expires_at = EXCLUDED.expires_at`,
      [tokenHash, subjectType, subjectId, role, phone, userAgentHash, new Date(expiresAtMs).toISOString()]
    );
  }

  async function getSession(tokenHash) {
    if (!tokenHash) return null;
    if (!usePg()) {
      const obj = loadDevSessionsObj();
      return (obj.admin && obj.admin[tokenHash]) || (obj.customer && obj.customer[tokenHash]) || null;
    }
    const res = await db.query("SELECT * FROM sessions WHERE token_hash = $1 LIMIT 1", [tokenHash]);
    const r = res.rows[0];
    if (!r) return null;
    return {
      tokenHash: r.token_hash,
      subjectType: r.subject_type,
      subjectId: r.subject_id,
      role: r.role,
      phone: r.phone || "",
      userAgentHash: r.user_agent_hash || "",
      expiresAt: new Date(r.expires_at).getTime()
    };
  }

  async function deleteSession(tokenHash) {
    if (!tokenHash) return;
    if (!usePg()) {
      const obj = loadDevSessionsObj();
      let changed = false;
      if (obj.admin && obj.admin[tokenHash]) { delete obj.admin[tokenHash]; changed = true; }
      if (obj.customer && obj.customer[tokenHash]) { delete obj.customer[tokenHash]; changed = true; }
      if (changed) saveDevSessionsObj(obj);
      return;
    }
    await db.query("DELETE FROM sessions WHERE token_hash = $1", [tokenHash]);
  }

  async function deleteSessionsBySubject(subjectType, subjectId, exceptTokenHash = "") {
    if (!usePg()) {
      const obj = loadDevSessionsObj();
      const bucket = subjectType === "admin" ? "admin" : "customer";
      if (!obj[bucket]) return;
      let changed = false;
      for (const [k, v] of Object.entries(obj[bucket])) {
        if (k !== exceptTokenHash && v && v.subjectId === subjectId) {
          delete obj[bucket][k];
          changed = true;
        }
      }
      if (changed) saveDevSessionsObj(obj);
      return;
    }
    if (exceptTokenHash) {
      await db.query(
        "DELETE FROM sessions WHERE subject_type = $1 AND subject_id = $2 AND token_hash <> $3",
        [subjectType, subjectId, exceptTokenHash]
      );
    } else {
      await db.query(
        "DELETE FROM sessions WHERE subject_type = $1 AND subject_id = $2",
        [subjectType, subjectId]
      );
    }
  }

  async function pruneExpiredSessions() {
    if (!usePg()) {
      const obj = loadDevSessionsObj();
      const now = Date.now();
      let changed = false;
      for (const bucket of ["admin", "customer"]) {
        if (!obj[bucket]) continue;
        for (const [k, v] of Object.entries(obj[bucket])) {
          if (!v || now > v.expiresAt) { delete obj[bucket][k]; changed = true; }
        }
      }
      if (changed) saveDevSessionsObj(obj);
      return;
    }
    await db.query("DELETE FROM sessions WHERE expires_at < NOW()");
  }

  // ==================== DURABLE LOCKOUTS & RATE LIMITS ====================
  function getLockFileForScope(scope) {
    if (scope === "admin_login") return ADMIN_LOCK_FILE;
    if (scope === "inquiry") return INQUIRY_LOCK_FILE;
    return CUSTOMER_LOCK_FILE;
  }

  async function getLockout(scope, lockKey) {
    if (!usePg()) {
      const file = getLockFileForScope(scope);
      const map = file ? readJson(file, {}) : {};
      const rec = map[lockKey];
      if (!rec) return { count: 0, lockedUntil: 0 };
      return { count: rec.count || 0, lockedUntil: rec.lockedUntil || 0 };
    }
    const fullKey = `${scope}:${lockKey}`;
    const res = await db.query("SELECT fail_count, locked_until FROM auth_lockouts WHERE lock_key = $1 LIMIT 1", [fullKey]);
    const r = res.rows[0];
    if (!r) return { count: 0, lockedUntil: 0 };
    return { count: r.fail_count || 0, lockedUntil: r.locked_until ? new Date(r.locked_until).getTime() : 0 };
  }

  async function recordLockoutFailure(scope, lockKey, maxAttempts, lockoutDurationMs) {
    const now = Date.now();
    if (!usePg()) {
      const file = getLockFileForScope(scope);
      const map = file ? readJson(file, {}) : {};
      let rec = map[lockKey] || { count: 0, lockedUntil: 0 };
      if (rec.lockedUntil && now >= rec.lockedUntil) rec = { count: 0, lockedUntil: 0 };
      rec.count = (rec.count || 0) + 1;
      if (rec.count >= maxAttempts) rec.lockedUntil = now + lockoutDurationMs;
      map[lockKey] = rec;
      if (file) writeJsonAtomic(file, map);
      return rec;
    }
    const fullKey = `${scope}:${lockKey}`;
    const cur = await getLockout(scope, lockKey);
    const nextCount = (cur.lockedUntil && now >= cur.lockedUntil) ? 1 : (cur.count + 1);
    const nextLockedUntil = nextCount >= maxAttempts ? new Date(now + lockoutDurationMs).toISOString() : null;
    await db.query(
      `INSERT INTO auth_lockouts (lock_key, scope, fail_count, locked_until, updated_at)
       VALUES ($1, $2, $3, $4, NOW())
       ON CONFLICT (lock_key) DO UPDATE
       SET fail_count = EXCLUDED.fail_count, locked_until = EXCLUDED.locked_until, updated_at = NOW()`,
      [fullKey, scope, nextCount, nextLockedUntil]
    );
    return { count: nextCount, lockedUntil: nextLockedUntil ? new Date(nextLockedUntil).getTime() : 0 };
  }

  async function clearLockout(scope, lockKey) {
    if (!usePg()) {
      const file = getLockFileForScope(scope);
      if (!file) return;
      const map = readJson(file, {});
      if (map[lockKey]) {
        delete map[lockKey];
        writeJsonAtomic(file, map);
      }
      return;
    }
    await db.query("DELETE FROM auth_lockouts WHERE lock_key = $1", [`${scope}:${lockKey}`]);
  }

  async function consumeRateLimit(rateKey, windowMs, maxHits) {
    const now = Date.now();
    if (!usePg()) {
      const map = RATE_LIMITS_FILE ? readJson(RATE_LIMITS_FILE, {}) : {};
      let rec = map[rateKey];
      if (!rec || (now - rec.windowStart) >= windowMs) {
        rec = { hits: 1, windowStart: now };
        map[rateKey] = rec;
        if (RATE_LIMITS_FILE) writeJsonAtomic(RATE_LIMITS_FILE, map);
        return { allowed: true, hits: 1, retryAfterMs: 0 };
      }
      if (rec.hits >= maxHits) {
        return { allowed: false, hits: rec.hits, retryAfterMs: windowMs - (now - rec.windowStart) };
      }
      rec.hits += 1;
      map[rateKey] = rec;
      if (RATE_LIMITS_FILE) writeJsonAtomic(RATE_LIMITS_FILE, map);
      return { allowed: true, hits: rec.hits, retryAfterMs: 0 };
    }
    const res = await db.query(
      `INSERT INTO rate_limits (rate_key, hits, window_start)
       VALUES ($1, 1, NOW())
       ON CONFLICT (rate_key) DO UPDATE
       SET hits = CASE
         WHEN EXTRACT(EPOCH FROM (NOW() - rate_limits.window_start)) * 1000 >= $2 THEN 1
         ELSE rate_limits.hits + 1
       END,
       window_start = CASE
         WHEN EXTRACT(EPOCH FROM (NOW() - rate_limits.window_start)) * 1000 >= $2 THEN NOW()
         ELSE rate_limits.window_start
       END
       RETURNING hits, window_start`,
      [rateKey, windowMs]
    );
    const row = res.rows[0];
    const hits = row ? Number(row.hits) : 1;
    const winStart = row ? new Date(row.window_start).getTime() : now;
    if (hits > maxHits) {
      return { allowed: false, hits, retryAfterMs: Math.max(1000, windowMs - (now - winStart)) };
    }
    return { allowed: true, hits, retryAfterMs: 0 };
  }

  async function incrementOtpAttempts(phone) {
    if (!usePg()) {
      const e = devOtpMap.get(phone);
      if (e) e.attempts += 1;
      return e ? e.attempts : 0;
    }
    const res = await db.query("UPDATE otp_requests SET attempts = attempts + 1 WHERE phone = $1 RETURNING attempts", [phone]);
    return res.rows[0]?.attempts || 0;
  }

  async function deleteOtp(phone) {
    if (!usePg()) { devOtpMap.delete(phone); return; }
    await db.query("DELETE FROM otp_requests WHERE phone = $1", [phone]);
  }


  // ==================== SHOP RATE LIST (EDITABLE BY ADMIN) ====================
  const RATE_LIST_FILE = path.join(path.dirname(INQUIRIES_FILE), "rate-list.json");

  function mapRateRow(r) {
    return {
      id: r.id,
      categoryId: Number(r.category_id),
      categoryTitle: r.category_title,
      serviceName: r.service_name,
      priceText: r.price_text,
      sortOrder: Number(r.sort_order || 0),
      updatedBy: r.updated_by || "admin",
      updatedAt: r.updated_at ? new Date(r.updated_at).toISOString() : new Date().toISOString()
    };
  }

  async function listRateItems() {
    if (!usePg()) {
      let items = readJson(RATE_LIST_FILE, null);
      if (!Array.isArray(items) || items.length === 0) {
        items = DEFAULT_RATE_ITEMS.map((x) => ({ ...x, updatedBy: "system", updatedAt: new Date().toISOString() }));
        writeJsonAtomic(RATE_LIST_FILE, items);
      }
      return [...items].sort((a, b) => (a.categoryId - b.categoryId) || (a.sortOrder - b.sortOrder) || String(a.id).localeCompare(String(b.id)));
    }
    let res = await db.query("SELECT * FROM rate_items ORDER BY category_id ASC, sort_order ASC, id ASC");
    if (res.rows.length === 0) {
      await db.withTransaction(async (client) => {
        for (const item of DEFAULT_RATE_ITEMS) {
          await client.query(
            `INSERT INTO rate_items (id, category_id, category_title, service_name, price_text, sort_order, updated_by)
             VALUES ($1, $2, $3, $4, $5, $6, 'system')
             ON CONFLICT (id) DO NOTHING`,
            [item.id, item.categoryId, item.categoryTitle, item.serviceName, item.priceText, item.sortOrder]
          );
        }
      });
      res = await db.query("SELECT * FROM rate_items ORDER BY category_id ASC, sort_order ASC, id ASC");
    }
    return res.rows.map(mapRateRow);
  }

  async function upsertRateItem({ id, categoryId, categoryTitle, serviceName, priceText, sortOrder, updatedBy }) {
    const cleanId = String(id || `rate_${categoryId}_${crypto.randomBytes(4).toString("hex")}`).slice(0, 64);
    const catId = Math.max(1, Math.min(99, Number(categoryId) || 1));
    const catTitle = ((v, m) => String(v || '').replace(/[<>]/g, '').trim().slice(0, m))(categoryTitle, 180);
    const svcName = ((v, m) => String(v || '').replace(/[<>]/g, '').trim().slice(0, m))(serviceName, 180);
    const price = ((v, m) => String(v || '').replace(/[<>]/g, '').trim().slice(0, m))(priceText, 80);
    const order = Number.isFinite(Number(sortOrder)) ? Number(sortOrder) : 99;
    const actor = ((v, m) => String(v || '').replace(/[<>]/g, '').trim().slice(0, m))(updatedBy || "admin", 60);

    if (!usePg()) {
      const items = await listRateItems();
      const idx = items.findIndex((x) => x.id === cleanId);
      const next = {
        id: cleanId,
        categoryId: catId,
        categoryTitle: catTitle || (idx >= 0 ? items[idx].categoryTitle : `Category ${catId}`),
        serviceName: svcName,
        priceText: price,
        sortOrder: idx >= 0 && sortOrder === undefined ? items[idx].sortOrder : order,
        updatedBy: actor,
        updatedAt: new Date().toISOString()
      };
      if (idx >= 0) items[idx] = next;
      else items.push(next);
      writeJsonAtomic(RATE_LIST_FILE, items);
      return next;
    }

    const res = await db.query(
      `INSERT INTO rate_items (id, category_id, category_title, service_name, price_text, sort_order, updated_by, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
       ON CONFLICT (id) DO UPDATE SET
         category_id = EXCLUDED.category_id,
         category_title = COALESCE(NULLIF(EXCLUDED.category_title, ''), rate_items.category_title),
         service_name = EXCLUDED.service_name,
         price_text = EXCLUDED.price_text,
         sort_order = EXCLUDED.sort_order,
         updated_by = EXCLUDED.updated_by,
         updated_at = NOW()
       RETURNING *`,
      [cleanId, catId, catTitle, svcName, price, order, actor]
    );
    return mapRateRow(res.rows[0]);
  }

  async function deleteRateItem(id) {
    if (!usePg()) {
      const items = await listRateItems();
      const next = items.filter((x) => x.id !== id);
      if (next.length === items.length) return false;
      writeJsonAtomic(RATE_LIST_FILE, next);
      return true;
    }
    const res = await db.query("DELETE FROM rate_items WHERE id = $1 RETURNING id", [id]);
    return res.rowCount > 0;
  }

  // ==================== SNAPSHOT BACKUP & TRANSACTIONAL RESTORE ====================
  async function buildFullDataSnapshot(includeVault = false) {
    const vaultFiles = {};
    if (includeVault && fs.existsSync(PRIVATE_UPLOADS_DIR)) {
      for (const f of fs.readdirSync(PRIVATE_UPLOADS_DIR)) {
        if (/^[a-zA-Z0-9._-]+\.enc$/.test(f)) {
          vaultFiles[f] = fs.readFileSync(path.join(PRIVATE_UPLOADS_DIR, f)).toString("base64");
        }
      }
    }

    if (!usePg()) {
      const shards = {};
      if (fs.existsSync(CUSTOMERS_SHARDS_DIR)) {
        for (const f of fs.readdirSync(CUSTOMERS_SHARDS_DIR)) {
          if (f.endsWith(".json")) shards[f] = readJson(path.join(CUSTOMERS_SHARDS_DIR, f), {});
        }
      }
      return {
        createdAt: new Date().toISOString(),
        inquiries: readJson(INQUIRIES_FILE, []),
        complaints: readJson(COMPLAINTS_FILE, []),
        documentsMeta: readJson(DOCUMENTS_FILE, []),
        shopProducts: readJson(SHOP_PRODUCTS_FILE, []),
        customersShards: shards,
        vaultFiles,
        auditLogs: readJson(AUDIT_LOG_FILE, []),
        lockStates: {
          admin: readJson(ADMIN_LOCK_FILE, {}),
          customer: readJson(CUSTOMER_LOCK_FILE, {}),
          inquiry: readJson(INQUIRY_LOCK_FILE, {})
        }
      };
    }

    const [custs, inqs, cmps, docs, prods, logs] = await Promise.all([
      db.query("SELECT * FROM customers ORDER BY created_at ASC"),
      db.query("SELECT * FROM inquiries ORDER BY created_at ASC"),
      db.query("SELECT * FROM complaints ORDER BY created_at ASC"),
      db.query("SELECT * FROM customer_documents ORDER BY created_at ASC"),
      db.query("SELECT * FROM products ORDER BY created_at ASC"),
      db.query("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 5000")
    ]);
    const shards = {};
    for (const r of custs.rows) {
      const c = mapCustomerRow(r);
      const sk = `${getShardKey(c.phone)}.json`;
      if (!shards[sk]) shards[sk] = {};
      shards[sk][c.phone] = c;
    }
    return {
      createdAt: new Date().toISOString(),
      inquiries: inqs.rows.map(mapInquiryRow),
      complaints: cmps.rows.map(mapComplaintRow),
      documentsMeta: docs.rows.map(mapDocRow),
      shopProducts: prods.rows.map((p) => ({
        id: p.id, category: p.category, name: p.name, replaceIndex: p.replace_index,
        img: p.image_path, storedFile: p.stored_file, createdAt: new Date(p.created_at).toISOString()
      })),
      customersShards: shards,
      vaultFiles,
      auditLogs: logs.rows.map((r) => ({
        id: r.id, action: r.action, actor: r.actor, ip: r.ip, details: r.details || {},
        createdAt: new Date(r.created_at).toISOString()
      }))
    };
  }

  async function restoreFullDataSnapshot(snap) {
    if (!usePg()) {
      if (Array.isArray(snap.inquiries)) writeJsonAtomic(INQUIRIES_FILE, snap.inquiries);
      if (Array.isArray(snap.complaints)) writeJsonAtomic(COMPLAINTS_FILE, snap.complaints);
      if (Array.isArray(snap.documentsMeta)) writeJsonAtomic(DOCUMENTS_FILE, snap.documentsMeta);
      if (Array.isArray(snap.shopProducts)) writeJsonAtomic(SHOP_PRODUCTS_FILE, snap.shopProducts);
      if (snap.customersShards && typeof snap.customersShards === "object") {
        for (const [fname, obj] of Object.entries(snap.customersShards)) {
          if (/^\d{3}\.json$/.test(fname)) {
            writeJsonAtomic(path.join(CUSTOMERS_SHARDS_DIR, fname), obj);
            shardCache.delete(fname.replace(".json", ""));
          }
        }
      }
      if (snap.vaultFiles && typeof snap.vaultFiles === "object") {
        for (const [vname, b64] of Object.entries(snap.vaultFiles)) {
          if (/^[a-zA-Z0-9._-]+\.enc$/.test(vname) && typeof b64 === "string") {
            fs.writeFileSync(path.join(PRIVATE_UPLOADS_DIR, path.basename(vname)), Buffer.from(b64, "base64"), { mode: 0o600 });
          }
        }
      }
      return;
    }

    // Transactional PostgreSQL Restore (auto-ROLLBACK on any error)
    await db.withTransaction(async (client) => {
      await client.query("DELETE FROM customer_documents");
      await client.query("DELETE FROM complaints");
      await client.query("DELETE FROM inquiries");
      await client.query("DELETE FROM products");
      await client.query("DELETE FROM customers");

      const validCustIds = new Set();
      for (const shard of Object.values(snap.customersShards || {})) {
        for (const c of Object.values(shard || {})) {
          if (!c || !c.id || !c.phone || !c.passwordHash) continue;
          validCustIds.add(c.id);
          await client.query(
            `INSERT INTO customers (id, name, phone, password_hash, active_session_id, consent_accepted_at, created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (phone) DO NOTHING`,
            [c.id, c.name || "Customer", c.phone, c.passwordHash, c.activeSessionId || "", c.consentAcceptedAt || c.createdAt || new Date().toISOString(), c.createdAt || new Date().toISOString()]
          );
        }
      }
      for (const inq of (snap.inquiries || [])) {
        if (!inq || !inq.id || !validCustIds.has(inq.customerId)) continue;
        await client.query(
          `INSERT INTO inquiries (id, customer_id, name, phone, alt_phone, service, product_category, product_name, product_id, product_image, quantity, expected_price, address, enquiry_date, message, status, order_status, consent_accepted_at, created_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19) ON CONFLICT (id) DO NOTHING`,
          [inq.id, inq.customerId, inq.name || "Customer", inq.phone, inq.altPhone || "", inq.service, inq.productCategory || "", inq.productName || "", inq.productId || "", inq.productImage || "", inq.quantity || 1, inq.expectedPrice || "", inq.address || "", inq.enquiryDate || null, inq.message || "", inq.status || "Pending", inq.orderStatus || "New Enquiry", inq.consentAcceptedAt || inq.createdAt || new Date().toISOString(), inq.createdAt || new Date().toISOString()]
        );
      }
      for (const cmp of (snap.complaints || [])) {
        if (!cmp || !cmp.id || !validCustIds.has(cmp.customerId)) continue;
        await client.query(
          `INSERT INTO complaints (id, customer_id, phone, name, subject, description, status, admin_note, created_at, updated_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (id) DO NOTHING`,
          [cmp.id, cmp.customerId, cmp.phone, cmp.name || "", cmp.subject, cmp.description || "", cmp.status || "Open", cmp.adminNote || "", cmp.createdAt || new Date().toISOString(), cmp.updatedAt || new Date().toISOString()]
        );
      }
      for (const d of (snap.documentsMeta || [])) {
        if (!d || !d.id || !d.storedName || !d.ivHex) continue;
        const custId = d.customerId && validCustIds.has(d.customerId) ? d.customerId : null;
        const docType = (d.direction === "admin_to_customer" || d.docType === "receipt") ? "receipt" : "upload";
        await client.query(
          `INSERT INTO customer_documents (id, customer_id, phone, doc_type, direction, title, original_name, stored_name, ext, mime_type, size_bytes, iv_hex, auth_tag_hex, sha256_hex, uploaded_by, created_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) ON CONFLICT (id) DO NOTHING`,
          [d.id, custId, d.phone, docType, d.direction || "customer_to_admin", d.title || "", d.originalName || "file", d.storedName, d.ext || ".pdf", d.mimeType || "application/pdf", Math.max(1, Number(d.sizeBytes || 1)), d.ivHex, d.tagHex || d.authTagHex, d.sha256 || d.sha256Hex || "0".repeat(64), d.uploadedBy || "customer", d.createdAt || new Date().toISOString()]
        );
      }
      for (const p of (snap.shopProducts || [])) {
        if (!p || !p.id) continue;
        await client.query(
          `INSERT INTO products (id, category, name, image_path, stored_file, replace_index, active, created_at)
           VALUES ($1,$2,$3,$4,$5,$6,TRUE,$7) ON CONFLICT (id) DO NOTHING`,
          [p.id, p.category, p.name, p.img, p.storedFile || "", p.replaceIndex ?? null, p.createdAt || new Date().toISOString()]
        );
      }
    });

    if (snap.vaultFiles && typeof snap.vaultFiles === "object") {
      for (const [vname, b64] of Object.entries(snap.vaultFiles)) {
        if (/^[a-zA-Z0-9._-]+\.enc$/.test(vname) && typeof b64 === "string") {
          fs.writeFileSync(path.join(PRIVATE_UPLOADS_DIR, path.basename(vname)), Buffer.from(b64, "base64"), { mode: 0o600 });
        }
      }
    }
  }

  async function recordBackupMetadata(meta) {
    if (!usePg()) return;
    await db.query(
      `INSERT INTO backup_metadata (id, filename, checksum_sha256, customer_count, vault_file_count, size_bytes, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7)`,
      [meta.id, meta.filename, meta.checksumSha256, meta.customerCount, meta.vaultFileCount, meta.sizeBytes, meta.createdBy || "owner"]
    );
  }

  return {
    usePg,
    readJson,
    writeJsonAtomic,
    findCustomerByPhone,
    createCustomer,
    updateCustomerSession,
    updateCustomerPassword,
    listAdminCustomers,
    deleteCustomerAccount,
    createInquiry,
    listCustomerInquiries,
    listAdminInquiries,
    updateInquiryStatus,
    deleteInquiry,
    createComplaint,
    listCustomerComplaints,
    listAdminComplaints,
    updateComplaint,
    createDocument,
    listCustomerDocuments,
    listCustomerReceipts,
    listAdminDocuments,
    listAdminReceipts,
    findDocumentById,
    listAllDocumentsMeta,
    updateDocumentEncryption,
    deleteCustomerDocument,
    deleteAdminReceipt,
    recordAdminDocumentDownload,
    purgeExpiredDocuments,
    listShopProducts,
    createShopProduct,
    deleteShopProduct,
    getReports,
    appendAuditLog,
    listAuditLogs,
    clearAuditLogs,
    saveOtp,
    getOtp,
    incrementOtpAttempts,
    deleteOtp,
    createSession,
    getSession,
    deleteSession,
    deleteSessionsBySubject,
    pruneExpiredSessions,
    getLockout,
    recordLockoutFailure,
    clearLockout,
    consumeRateLimit,
    buildFullDataSnapshot,
    restoreFullDataSnapshot,
    recordBackupMetadata,
    listRateItems,
    upsertRateItem,
    deleteRateItem
  };
}

module.exports = { createRepo, usePg };
